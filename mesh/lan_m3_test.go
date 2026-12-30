//go:build unix

package mesh

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLANDiscoveryTagRotationAndMatching(t *testing.T) {
	id := strings.Repeat("a", 64)
	base := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	day := base.Unix() / 86400

	tagToday := mdnsTagForDay(id, day)
	tagPrev := mdnsTagForDay(id, day-1)
	tagNext := mdnsTagForDay(id, day+1)
	tagTooOld := mdnsTagForDay(id, day-2)
	tagTooFuture := mdnsTagForDay(id, day+2)

	if !isValidMDNSTag(tagToday) || tagToday == tagPrev || tagToday == tagNext {
		t.Fatalf("tags did not rotate cleanly: today=%q prev=%q next=%q", tagToday, tagPrev, tagNext)
	}
	if !mdnsMatchesInstance(tagToday, id, base) || !mdnsMatchesInstance(tagPrev, id, base) || !mdnsMatchesInstance(tagNext, id, base) {
		t.Fatal("day±1 clock-skew window failed to match")
	}
	if mdnsMatchesInstance(tagTooOld, id, base) || mdnsMatchesInstance(tagTooFuture, id, base) {
		t.Fatal("matched tag outside day±1 window")
	}
	if d := durationUntilNextUTCMidnight(base); d != 12*time.Hour {
		t.Fatalf("durationUntilNextUTCMidnight = %v, want 12h", d)
	}
}

func TestMDNSWireCodecAndServiceParsing(t *testing.T) {
	tag := mdnsCurrentTag(strings.Repeat("b", 64), time.Now())
	iface := mdnsBoundIface{
		ifaceIndex: 7,
		ifaceName:  "eth0",
		localIP:    netip.MustParseAddr("192.168.10.25"),
		subnet:     netip.MustParsePrefix("192.168.10.0/24"),
		port:       7443,
	}
	pkt, err := buildMDNSAnnouncement(tag, true, iface, mdnsDefaultTTL)
	if err != nil {
		t.Fatalf("buildMDNSAnnouncement: %v", err)
	}
	// Ensure OS hostname is never leaked inside announcement wire bytes.
	if bytes.Contains(bytes.ToLower(pkt), []byte("desktop")) {
		t.Fatal("unexpected hostname text in mDNS announcement")
	}
	msg, err := decodeMDNSMessage(pkt)
	if err != nil {
		t.Fatalf("decodeMDNSMessage: %v", err)
	}
	svcs := parseMDNSServicesFromMessage(msg, iface.ifaceIndex, iface.subnet)
	if len(svcs) != 1 || svcs[0].tag != tag || !svcs[0].pairingOpen || len(svcs[0].addrs) != 1 || svcs[0].addrs[0].String() != "192.168.10.25:7443" {
		t.Fatalf("unexpected parsed mDNS services: %+v", svcs)
	}
	// Cross-subnet filter must drop out-of-subnet A records!
	otherSubnet := netip.MustParsePrefix("10.0.0.0/24")
	if dropped := parseMDNSServicesFromMessage(msg, iface.ifaceIndex, otherSubnet); len(dropped) != 0 {
		t.Fatalf("cross-subnet A record was not filtered: %+v", dropped)
	}
	// Goodbye packet (TTL=0) must emit a goodbye removal event with no active addrs.
	byePkt, err := buildMDNSAnnouncement(tag, false, iface, 0)
	if err != nil {
		t.Fatal(err)
	}
	byeMsg, err := decodeMDNSMessage(byePkt)
	if err != nil {
		t.Fatal(err)
	}
	byes := parseMDNSServicesFromMessage(byeMsg, iface.ifaceIndex, iface.subnet)
	if len(byes) != 1 || !byes[0].goodbye || byes[0].tag != tag || len(byes[0].addrs) != 0 {
		t.Fatalf("TTL=0 goodbye record parsed as %+v, want single goodbye event", byes)
	}
	// Compression pointer loop must fail closed without hanging.
	loopPkt := []byte{
		0, 0, 0x84, 0, 0, 1, 0, 0, 0, 0, 0, 0,
		0xC0, 0x0C, // self-referencing pointer at offset 12
		0, 12, 0, 1,
	}
	if _, err := decodeMDNSMessage(loopPkt); err == nil {
		t.Fatal("compression pointer loop was accepted")
	}
}

func TestLANInterfaceTrustPolicyVirtualRoutersAndWindowsPublic(t *testing.T) {
	// RFC 1918 checks.
	for _, good := range []string{"10.0.0.1", "172.16.5.4", "192.168.1.99"} {
		if !isRFC1918IPv4(netip.MustParseAddr(good)) {
			t.Errorf("isRFC1918IPv4(%q) = false, want true", good)
		}
	}
	for _, bad := range []string{"127.0.0.1", "::1", "169.254.1.1", "100.64.0.1", "8.8.8.8", "224.0.0.251", "fd00::1"} {
		if isRFC1918IPv4(netip.MustParseAddr(bad)) {
			t.Errorf("isRFC1918IPv4(%q) = true, want false", bad)
		}
	}
	// Subnet check rejects cross-subnet and IPv4-mapped IPv6 bypasses outside subnet.
	sub := netip.MustParsePrefix("192.168.1.0/24")
	if !remoteAddrInSubnet("192.168.1.50:54321", sub) {
		t.Fatal("valid in-subnet addr rejected")
	}
	if remoteAddrInSubnet("192.168.2.50:54321", sub) || remoteAddrInSubnet("[::ffff:10.0.0.5]:54321", sub) || remoteAddrInSubnet("127.0.0.1:54321", sub) {
		t.Fatal("cross-subnet or loopback addr accepted")
	}
	// Excluded interface names.
	for _, excl := range []string{"lo", "utun3", "wg0", "tailscale0", "docker0", "br-abc", "veth123", "vEthernet (WSL)"} {
		if !isExcludedInterfaceName(excl) {
			t.Errorf("expected interface %q excluded", excl)
		}
	}
	// MAC normalization & virtual router OUI detection.
	if _, ok := normalizeMAC("00:00:00:00:00:00"); ok {
		t.Fatal("accepted zero MAC")
	}
	if _, ok := normalizeMAC("ff:ff:ff:ff:ff:ff"); ok {
		t.Fatal("accepted broadcast MAC")
	}
	if _, ok := normalizeMAC("01:00:5e:00:00:fb"); ok {
		t.Fatal("accepted multicast MAC")
	}
	for _, vr := range []string{"00:00:5e:00:01:0a", "00:00:0c:07:ac:01", "00:07:b4:00:01:01"} {
		if !isVirtualRouterMAC(vr) {
			t.Errorf("expected %q flagged as virtual router MAC", vr)
		}
	}

	// Host trust policy: Windows "public" unconditionally blocked, explicit trust
	// moves suspended_unrecognized -> online, and ForgetLANNetwork fails closed on save fault!
	dir := privateTemp(t)
	h, err := Open(dir, "desk", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	var winCat string = "public"
	var fpHome string
	h.lanDisableMDNS = true
	h.lanListenAddrOverride = "127.0.0.1:0"
	h.evaluateLANInterfaces = func(salt []byte, trusted []TrustedNetwork) []interfaceTrustDecision {
		subnet := netip.MustParsePrefix("192.168.50.0/24")
		gw := netip.MustParseAddr("192.168.50.1")
		fp := lanNetworkFingerprint(salt, "aa:bb:cc:dd:ee:01", gw, subnet)
		fpHome = fp
		isTrusted := false
		for _, tn := range trusted {
			if tn.ID == fp {
				isTrusted = true
			}
		}
		return []interfaceTrustDecision{{
			IfaceIndex:    2,
			IfaceName:     "eth0",
			LocalAddrs:    []netip.Prefix{netip.MustParsePrefix("192.168.50.10/24")},
			Subnet:        subnet,
			GatewayIP:     gw,
			GatewayMAC:    "aa:bb:cc:dd:ee:01",
			WinCategory:   winCat,
			FingerprintID: fp,
			Trusted:       isTrusted,
			Eligible:      isTrusted && winCat != "public",
		}}
	}

	if err := h.SetLANEnabled(true); err != nil {
		t.Fatal(err)
	}
	// Starts suspended_unrecognized until explicitly trusted; never auto-trusts RFC 1918!
	h.lanListenAddrOverride = "" // ensure empty eligible yields suspended_unrecognized
	if err := h.SetLANEnabled(false); err != nil {
		t.Fatal(err)
	}
	if err := h.SetLANEnabled(true); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return h.Status().LAN.State == "suspended_unrecognized" })

	// Trying to trust a Windows Public network MUST fail closed!
	if err := h.TrustLANNetwork(fpHome, "Coffee Shop"); !errors.Is(err, ErrLANPublicNetwork) {
		t.Fatalf("TrustLANNetwork on Windows Public = %v, want ErrLANPublicNetwork", err)
	}
	// Switch OS profile to "private" -> explicit trust brings LAN online!
	winCat = "private"
	h.lanListenAddrOverride = "127.0.0.1:0"
	if err := h.TrustLANNetwork(fpHome, "Home"); err != nil {
		t.Fatalf("TrustLANNetwork on Private: %v", err)
	}
	await(t, func() bool { return h.Status().LAN.State == "online" && h.Status().LAN.Port != 0 })

	// ForgetLANNetwork with pre-rename disk save fault MUST STILL FAIL CLOSED (stop lanSlot)!
	restore := injectPersistenceFault(t, h, false)
	if err := h.ForgetLANNetwork(fpHome); err == nil {
		t.Fatal("ForgetLANNetwork hid persistence fault")
	}
	restore()
	if st := h.Status().LAN.State; st != "suspended_unrecognized" {
		t.Fatalf("ForgetLANNetwork save fault left LAN state=%q, want fail-closed suspended_unrecognized", st)
	}
}

func TestLANDefaultDenyAllowlistAllSevenRoutes(t *testing.T) {
	ingress, _ := echoIngress(t)
	// Wire ShareHost + ContextHost + SSH + RPC on server to prove EVERY route is
	// explicitly checked against the pre-dispatch LAN allowlist!
	server := openLANTestHost(t, "srv-allowlist", ingress)
	ctxEndpoint := filepath.Join(privateTemp(t), "ctx.sock")
	ctxLn, err := net.Listen("unix", ctxEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer ctxLn.Close()
	go func() {
		for {
			c, err := ctxLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				_, _ = readLine(r, maxControlLine)
				_ = writeJSON(c, map[string]any{"ok": true, "value": "context-ok"})
			}()
		}
	}()
	server.host = &fullCapabilityHost{
		testHost: *server.host.(*testHost),
		ctxPath:  ctxEndpoint,
	}

	pairedClient := openLANTestController(t, "paired-cli")
	pairOverLAN(t, pairedClient, server)

	strangerCert := mustTestIdentity(t)
	lanAddr := fmt.Sprintf("127.0.0.1:%d", server.Status().LAN.Port)

	dialRawLAN := func(t *testing.T, clientCert tls.Certificate, mux bool) *tls.Conn {
		t.Helper()
		raw, err := net.DialTimeout("tcp4", lanAddr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial LAN %s: %v", lanAddr, err)
		}
		protos := []string{"http/1.1"}
		if mux {
			protos = []string{muxALPN, "http/1.1"}
		}
		conn := tls.Client(raw, &tls.Config{
			MinVersion:         tls.VersionTLS13,
			MaxVersion:         tls.VersionTLS13,
			Certificates:       []tls.Certificate{clientCert},
			NextProtos:         protos,
			InsecureSkipVerify: true,
		})
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if err := conn.Handshake(); err != nil {
			_ = raw.Close()
			t.Fatalf("LAN TLS handshake: %v", err)
		}
		return conn
	}

	httpStatus := func(t *testing.T, cert tls.Certificate, method, path string, body []byte) (int, http.Header) {
		t.Helper()
		c := dialRawLAN(t, cert, false)
		defer c.Close()
		resp, _, err := request(c, method, path, body)
		if err != nil {
			t.Fatalf("%s %s request failed: %v", method, path, err)
		}
		if resp.Body != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
		}
		return resp.StatusCode, resp.Header
	}

	checkMuxDenied := func(t *testing.T, cert tls.Certificate) {
		t.Helper()
		c := dialRawLAN(t, cert, true)
		defer c.Close()
		var hdr [muxHeaderSize]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			t.Fatalf("expected GoAway(Denied) on LAN mux, got %v", err)
		}
		_, ft, _, _, reason := decodeMuxHeader(hdr[:])
		if ft != muxFrameGoAway || reason != muxGoAwayDenied {
			t.Fatalf("LAN mux frame = (type=%d reason=%d), want GoAway(Denied)", ft, reason)
		}
	}

	validCtxBody := []byte(`{"op":"check","reference_id":"ref"}`)

	// 1. Unknown SPKI + Pairing Window CLOSED -> ALL 7 routes MUST be denied!
	resetRates := func() {
		server.lanRateMu.Lock()
		server.lanRates = nil
		server.lanRateMu.Unlock()
	}

	t.Run("unknown_spki_window_closed_denies_all_7_routes", func(t *testing.T) {
		resetRates()
		for _, tc := range []struct {
			method, path string
			body         []byte
		}{
			{"GET", "/v1/discovery", nil},
			{"POST", "/v1/pair", []byte(`{}`)},
			{"CONNECT", "/v1/rpc", nil},
			{"CONNECT", "/v1/ssh", nil},
			{"GET", "/v1/ssh-info", nil},
			{"POST", "/v1/context", validCtxBody},
			{"CONNECT", "/v1/share", nil},
		} {
			code, _ := httpStatus(t, strangerCert, tc.method, tc.path, tc.body)
			if code != http.StatusForbidden {
				t.Errorf("unknown SPKI (window closed) %s %s = %d, want 403", tc.method, tc.path, code)
			}
		}
		checkMuxDenied(t, strangerCert)
	})

	// 2. Unknown SPKI + Pairing Window OPEN -> ONLY /v1/discovery (NO Noli-Share!) and /v1/pair allowed!
	t.Run("unknown_spki_window_open_allows_only_discovery_and_pair", func(t *testing.T) {
		resetRates()
		if _, err := server.OpenPairingWindow(5 * time.Minute); err != nil {
			t.Fatal(err)
		}
		defer server.ClosePairingWindow()

		code, hdr := httpStatus(t, strangerCert, "GET", "/v1/discovery", nil)
		if code != http.StatusOK {
			t.Fatalf("unknown SPKI (window open) GET /v1/discovery = %d, want 200", code)
		}
		if hdr.Get("Noli-Share") != "" {
			t.Fatalf("LAN discovery leaked Noli-Share header: %q", hdr.Get("Noli-Share"))
		}
		// /v1/pair reaches pairing handler (400 on invalid empty JSON body, NOT 403 allowlist block).
		if code, _ := httpStatus(t, strangerCert, "POST", "/v1/pair", []byte(`{}`)); code == http.StatusForbidden {
			t.Fatal("unknown SPKI (window open) POST /v1/pair was blocked by allowlist")
		}
		// /v1/context, /v1/rpc, /v1/ssh, /v1/ssh-info, /v1/share, and mux MUST STILL BE 403/Denied!
		for _, tc := range []struct {
			method, path string
			body         []byte
		}{
			{"POST", "/v1/context", validCtxBody},
			{"CONNECT", "/v1/rpc", nil},
			{"CONNECT", "/v1/ssh", nil},
			{"GET", "/v1/ssh-info", nil},
			{"CONNECT", "/v1/share", nil},
		} {
			code, _ := httpStatus(t, strangerCert, tc.method, tc.path, tc.body)
			if code != http.StatusForbidden {
				t.Errorf("unknown SPKI (window open) %s %s = %d, want 403", tc.method, tc.path, code)
			}
		}
		checkMuxDenied(t, strangerCert)
	})

	// 3. Paired SPKI (window CLOSED) -> /v1/discovery (NO Noli-Share!), /v1/context, /v1/rpc, mux, /v1/ssh-info allowed; /v1/share STILL 403!
	t.Run("paired_spki_allows_paired_routes_and_denies_share", func(t *testing.T) {
		resetRates()
		code, hdr := httpStatus(t, pairedClient.identity, "GET", "/v1/discovery", nil)
		if code != http.StatusOK || hdr.Get("Noli-Share") != "" {
			t.Fatalf("paired LAN /v1/discovery = %d Noli-Share=%q, want 200 and empty", code, hdr.Get("Noli-Share"))
		}
		if code, _ := httpStatus(t, pairedClient.identity, "POST", "/v1/context", validCtxBody); code != http.StatusOK {
			t.Fatalf("paired LAN /v1/context = %d, want 200", code)
		}
		if code, _ := httpStatus(t, pairedClient.identity, "GET", "/v1/ssh-info", nil); code != http.StatusOK {
			t.Fatalf("paired LAN /v1/ssh-info = %d, want 200", code)
		}
		if code, _ := httpStatus(t, pairedClient.identity, "CONNECT", "/v1/share", nil); code != http.StatusForbidden {
			t.Fatalf("paired LAN /v1/share = %d, want 403 (Tailscale-only)", code)
		}
		// DialShare from LAN-only client MUST refuse with ErrOffline (never over LAN!).
		if conn, err := pairedClient.DialShare(server.id); err == nil {
			conn.Close()
			t.Fatal("DialShare succeeded over LAN")
		}
	})

	// 4. Pre-TLS per-IP handshake rate limiter enforces burst 20 and drops excess connections pre-TLS.
	t.Run("lan_handshake_rate_limit_enforced", func(t *testing.T) {
		resetRates()
		dropped := 0
		for range lanHandshakeBurstPerIP + 10 {
			raw, err := net.DialTimeout("tcp4", lanAddr, time.Second)
			if err != nil {
				dropped++
				continue
			}
			tlsConn := tls.Client(raw, &tls.Config{
				MinVersion:         tls.VersionTLS13,
				Certificates:       []tls.Certificate{strangerCert},
				InsecureSkipVerify: true,
			})
			_ = tlsConn.SetDeadline(time.Now().Add(time.Second))
			if err := tlsConn.Handshake(); err != nil {
				dropped++
			}
			_ = tlsConn.Close()
		}
		if dropped == 0 {
			t.Fatalf("expected pre-TLS handshake rate limiter to drop connections beyond burst %d", lanHandshakeBurstPerIP)
		}
	})

	// 4. LAN pair rate limiter: per-IP burst 3, global burst 6, one IP cannot starve another.
	t.Run("lan_pair_rate_limiter_per_ip_isolation", func(t *testing.T) {
		h := &Node{}
		// IP A burns its 3-burst budget and gets rejected on #4.
		for i := range 3 {
			if !h.allowLANPairRate("192.168.1.10:1234") {
				t.Fatalf("IP A attempt %d unexpectedly rate limited", i+1)
			}
		}
		for range 10 {
			if h.allowLANPairRate("192.168.1.10:1234") {
				t.Fatal("IP A exceeded per-IP burst")
			}
		}
		// IP B must STILL get its 3 tokens (IP A's rejected calls didn't burn global budget!).
		for i := range 3 {
			if !h.allowLANPairRate("192.168.1.11:1234") {
				t.Fatalf("IP B attempt %d was starved by IP A", i+1)
			}
		}
		// Global burst of 6 is now full -> IP C blocked.
		if h.allowLANPairRate("192.168.1.12:1234") {
			t.Fatal("global LAN pair rate limit did not trigger at burst 6")
		}
	})
}

func TestMobileSetLANPeersSSRFAndPairedOnlyAutoDial(t *testing.T) {
	cli := openLANTestController(t, "mobile-ssrf")
	tag := mdnsCurrentTag(strings.Repeat("c", 64), time.Now())

	// SSRF / malformed snapshots MUST be rejected with ErrInvalidLANPeers.
	badPayloads := []string{
		`not json`,
		fmt.Sprintf(`[{"tag":"badtag","pairing_open":true,"addrs":["192.168.1.5:7443"]}]`),
		fmt.Sprintf(`[{"tag":"%s","pairing_open":true,"addrs":["127.0.0.1:7443"]}]`, tag),
		fmt.Sprintf(`[{"tag":"%s","pairing_open":true,"addrs":["[::1]:7443"]}]`, tag),
		fmt.Sprintf(`[{"tag":"%s","pairing_open":true,"addrs":["169.254.1.5:7443"]}]`, tag),
		fmt.Sprintf(`[{"tag":"%s","pairing_open":true,"addrs":["100.64.0.5:7443"]}]`, tag),
		fmt.Sprintf(`[{"tag":"%s","pairing_open":true,"addrs":["8.8.8.8:7443"]}]`, tag),
		fmt.Sprintf(`[{"tag":"%s","pairing_open":true,"addrs":["224.0.0.251:5353"]}]`, tag),
		fmt.Sprintf(`[{"tag":"%s","pairing_open":true,"addrs":["192.168.1.5:0"]}]`, tag),
		fmt.Sprintf(`[{"tag":"%s","pairing_open":true,"addrs":["192.168.1.1:1","192.168.1.2:2","192.168.1.3:3","192.168.1.4:4","192.168.1.5:5"]}]`, tag),
	}
	for _, bad := range badPayloads {
		if err := cli.SetLANPeers([]byte(bad)); !errors.Is(err, ErrInvalidLANPeers) {
			t.Errorf("SetLANPeers(%s) = %v, want ErrInvalidLANPeers", bad, err)
		}
	}
	// Oversized payload (>64 KiB) rejected.
	if err := cli.SetLANPeers(bytes.Repeat([]byte(" "), maxLANPeersJSONBytes+1)); !errors.Is(err, ErrInvalidLANPeers) {
		t.Fatalf("oversized SetLANPeers = %v, want ErrInvalidLANPeers", err)
	}

	// Valid RFC 1918 snapshot: unpaired p=1 candidate MUST NOT appear in Status.Peers
	// and MUST NOT trigger any outbound dial until explicit DiscoverLAN()!
	var dialCount int
	cli.lanDial = func(context.Context, string) (net.Conn, error) {
		dialCount++
		return nil, errors.New("should not auto-dial unpaired")
	}
	snap, _ := json.Marshal([]lanPeerSnapshotInput{{
		Tag:         tag,
		PairingOpen: true,
		Addrs:       []string{"192.168.1.20:7443"},
	}})
	if err := cli.SetLANPeers(snap); err != nil {
		t.Fatalf("valid SetLANPeers: %v", err)
	}
	if dialCount != 0 || len(cli.Status().Peers) != 0 {
		t.Fatalf("unpaired p=1 snapshot caused dial=%d or peers=%d", dialCount, len(cli.Status().Peers))
	}

	// Add a paired Outgoing server matching tag -> SetLANPeers marks it online over "lan"
	// with zero unsolicited probes!
	spki := []byte("paired-mobile-lan-server")
	srvID := fingerprint(spki)
	srvTag := mdnsCurrentTag(srvID, time.Now())
	cli.mu.Lock()
	cli.disk.Outgoing[srvID] = outgoingGrant{
		PairedServer: PairedServer{InstanceID: srvID, PeerID: "", Name: "Home Mac"},
		SPKI:         spki,
	}
	cli.mu.Unlock()
	snap2, _ := json.Marshal([]lanPeerSnapshotInput{{
		Tag:         srvTag,
		PairingOpen: false,
		Addrs:       []string{"192.168.1.25:7443"},
	}})
	if err := cli.SetLANPeers(snap2); err != nil {
		t.Fatalf("paired SetLANPeers: %v", err)
	}
	st := cli.Status()
	if len(st.Peers) != 1 || st.Peers[0].InstanceID != srvID || !st.Peers[0].Online || len(st.Peers[0].Transports) != 1 || st.Peers[0].Transports[0] != "lan" {
		t.Fatalf("paired SetLANPeers did not surface LAN peer: %+v", st.Peers)
	}
	if dialCount != 0 {
		t.Fatalf("SetLANPeers made unsolicited dial (%d)", dialCount)
	}

	// Network change on mobile clears injected LAN peers immediately!
	cli.onNetworkChanged(cli.run)
	st = cli.Status()
	if len(st.Peers) != 1 || st.Peers[0].Online || len(st.Peers[0].Transports) != 0 {
		t.Fatalf("onNetworkChanged did not clear mobile LAN peers: %+v", st.Peers)
	}
}

type fullCapabilityHost struct {
	testHost
	ctxPath string
}

func (h *fullCapabilityHost) DialContextIngress(ctx context.Context) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "unix", h.ctxPath)
}

func (h *fullCapabilityHost) DialShareIngress(ctx context.Context) (net.Conn, error) {
	return nil, errors.New("share ingress unused")
}

// Shared test helpers for LAN-only host & controller setups across M1/M2/M3/M4 tests.

func openLANTestHost(t *testing.T, name, ingress string) *Node {
	t.Helper()
	var host Host
	if ingress != "" {
		host = &testHost{ingress: ingress}
	}
	h, err := Open(privateTemp(t), name, host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	h.lanDisableMDNS = true
	h.lanListenAddrOverride = "127.0.0.1:0"
	h.evaluateLANInterfaces = func(salt []byte, _ []TrustedNetwork) []interfaceTrustDecision {
		sub := netip.MustParsePrefix("192.168.77.0/24")
		gw := netip.MustParseAddr("192.168.77.1")
		return []interfaceTrustDecision{{
			IfaceIndex:    1,
			IfaceName:     "eth0",
			LocalAddrs:    []netip.Prefix{netip.MustParsePrefix("192.168.77.10/24")},
			Subnet:        sub,
			GatewayIP:     gw,
			GatewayMAC:    "aa:bb:cc:dd:ee:ff",
			FingerprintID: lanNetworkFingerprint(salt, "aa:bb:cc:dd:ee:ff", gw, sub),
			Trusted:       true,
			Eligible:      true,
		}}
	}
	if err := h.SetLANEnabled(true); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return h.Status().LAN.State == "online" && h.Status().LAN.Port != 0 })
	return h
}

func openLANTestController(t *testing.T, name string) *Node {
	t.Helper()
	h, err := OpenController(privateTemp(t), name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	if err := h.SetLANEnabled(true); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return h.Status().LAN.State == "online" })
	return h
}

func pairOverLAN(t *testing.T, client, server *Node) {
	t.Helper()
	if _, err := server.OpenPairingWindow(5 * time.Minute); err != nil {
		t.Fatal(err)
	}
	lanAddr := fmt.Sprintf("127.0.0.1:%d", server.Status().LAN.Port)
	srvTag := mdnsCurrentTag(server.id, time.Now())
	// Inject localhost test address directly into client's lanCandidates (bypassing
	// RFC 1918 check only for local test harness) and run DiscoverLAN().
	client.mu.Lock()
	r := client.run
	if r.lanCandidates == nil {
		r.lanCandidates = make(map[string]lanCandidateEntry)
	}
	r.lanCandidates[srvTag] = lanCandidateEntry{
		tag:         srvTag,
		pairingOpen: true,
		addrs:       []string{lanAddr},
		lanGen:      r.lan.gen,
		lastSeen:    time.Now(),
	}
	client.mu.Unlock()
	if err := client.DiscoverLAN(); err != nil {
		t.Fatalf("DiscoverLAN: %v", err)
	}
	p, err := client.StartPair(server.id)
	if err != nil {
		t.Fatalf("StartPair over LAN: %v", err)
	}
	await(t, func() bool { return findPair(server, p.RequestID).State == "pending" })
	if p.Code != findPair(server, p.RequestID).Code {
		t.Fatalf("LAN pairing compare code mismatch: %q vs %q", p.Code, findPair(server, p.RequestID).Code)
	}
	if err := server.ApprovePair(p.RequestID, RoleControl); err != nil {
		t.Fatalf("ApprovePair: %v", err)
	}
	await(t, func() bool { return findPair(client, p.RequestID).State == "approved" })
	if err := client.DecidePair(p.RequestID, "confirm"); err != nil {
		t.Fatalf("DecidePair confirm: %v", err)
	}
	await(t, func() bool {
		return findPair(client, p.RequestID).State == "complete" && findPair(server, p.RequestID).State == "complete"
	})
	_ = server.ClosePairingWindow()
}
