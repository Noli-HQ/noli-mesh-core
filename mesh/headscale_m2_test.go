//go:build unix

package mesh

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/types/key"
)

func TestNormalizeControlURLAndSafeAuthURL(t *testing.T) {
	validCases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"   ", ""},
		{"https://controlplane.tailscale.com", ""},
		{"https://controlplane.tailscale.com/", ""},
		{"https://controlplane.tailscale.com:443", ""},
		{"HTTPS://ControlPlane.Tailscale.COM:443/", ""},
		{"https://hs.example.com", "https://hs.example.com"},
		{"https://hs.example.com/", "https://hs.example.com"},
		{"https://HS.Example.COM:443/", "https://hs.example.com"},
		{"https://hs.example.com:8443", "https://hs.example.com:8443"},
		{"https://203.0.113.10:8443", "https://203.0.113.10:8443"},
	}
	for _, tc := range validCases {
		got, err := normalizeControlURL(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("normalizeControlURL(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}

	invalidCases := []string{
		"http://hs.example.com",
		"https://hs.example.com/subpath",
		"https://hs.example.com/?a=1",
		"https://hs.example.com/#frag",
		"https://user:pass@hs.example.com",
		"https://localhost",
		"https://foo.localhost",
		"https://127.0.0.1",
		"https://[::1]",
		"https://0.0.0.0",
		"https://169.254.169.254",
		"https://100.64.0.1",
		"https://hs.example.com:0",
		"https://hs.example.com:99999",
		"https://hs.example.com.",
		"https://bad host.example.com",
	}
	for _, bad := range invalidCases {
		if got, err := normalizeControlURL(bad); err == nil {
			t.Errorf("normalizeControlURL(%q) unexpectedly succeeded with %q", bad, got)
		}
	}

	// safeAuthURLForControl: strict origin binding.
	if !safeAuthURLForControl("https://login.tailscale.com/a/abc", "") {
		t.Fatal("rejected official login.tailscale.com")
	}
	if !safeAuthURLForControl("https://controlplane.tailscale.com/a/abc", "") {
		t.Fatal("rejected official controlplane.tailscale.com")
	}
	if safeAuthURLForControl("https://login.tailscale.com:8443/a/abc", "") {
		t.Fatal("accepted non-443 port for official Tailscale")
	}
	if safeAuthURLForControl("https://hs.example.com/register/abc", "") {
		t.Fatal("accepted custom Headscale URL on default control server")
	}
	if !safeAuthURLForControl("https://hs.example.com/register/abc", "https://hs.example.com") {
		t.Fatal("rejected matching Headscale origin")
	}
	if !safeAuthURLForControl("https://hs.example.com:443/register/abc", "https://hs.example.com") {
		t.Fatal("rejected matching canonical :443 Headscale origin")
	}
	if !safeAuthURLForControl("https://hs.example.com:8443/register/abc", "https://hs.example.com:8443") {
		t.Fatal("rejected matching custom-port Headscale origin")
	}
	if safeAuthURLForControl("https://evil.example.com/register/abc", "https://hs.example.com") {
		t.Fatal("accepted mismatched Headscale auth origin")
	}
	if safeAuthURLForControl("https://login.tailscale.com/a/abc", "https://hs.example.com") {
		t.Fatal("accepted Tailscale auth URL on Headscale control server")
	}
}

func TestAuthKeyValidationAndRetrySemantics(t *testing.T) {
	if err := validateAuthKey("tskey-client-k123456CNTRL-secret"); !errors.Is(err, ErrInvalidAuthKey) {
		t.Fatalf("OAuth client secret got %v, want ErrInvalidAuthKey", err)
	}
	if err := validateAuthKey("key with spaces"); !errors.Is(err, ErrInvalidAuthKey) {
		t.Fatalf("whitespace auth key got %v, want ErrInvalidAuthKey", err)
	}
	if err := validateAuthKey("hskey-valid-preauth-12345"); err != nil {
		t.Fatalf("valid pre-auth key rejected: %v", err)
	}

	// Verify tailscaleBackend.start copies AuthKey ONLY on local bind error and
	// drops AuthKey reference on return.
	b := newTailscaleBackend(privateTemp(t), "auth-retry").(*tailscaleBackend)
	b.authKey = "hskey-one-shot"
	b.server.AuthKey = "hskey-one-shot"
	b.server.Port = 41299
	var secondKey string
	var attempts int
	b.startServer = func(s *tsnet.Server) error {
		attempts++
		if attempts == 1 {
			return errors.New("listen udp4 :41299: bind: address already in use")
		}
		secondKey = s.AuthKey
		return errors.New("stop after capture")
	}
	_ = b.start(context.Background(), false, func(string, string) {})
	if attempts != 2 || secondKey != "hskey-one-shot" {
		t.Fatalf("local bind retry attempts=%d secondKey=%q, want 2 and hskey-one-shot", attempts, secondKey)
	}
	if b.authKey != "" || b.server.AuthKey != "" {
		t.Fatalf("AuthKey reference was not dropped after start(): b=%q srv=%q", b.authKey, b.server.AuthKey)
	}
}

func TestSetControlServerAndTailscaleSignOutPreserveIdentityAndLiveLAN(t *testing.T) {
	ingress, _ := echoIngress(t)
	server := openLANTestHost(t, "srv", ingress)
	// Attach a FriendsHost so we can test Headscale Friends short-circuit & MTU!
	server.host = &friendsHost{testHost: *server.host.(*testHost)}
	server.mu.Lock()
	server.friends = FriendsStatus{State: "off"}
	server.mu.Unlock()

	client := openLANTestController(t, "cli")
	pairOverLAN(t, client, server)

	// Add a live Tailscale slot on server alongside LAN, plus a PeerID on client's Outgoing grant.
	var tsBuilds atomic.Int32
	server.newBackend = func() networkBackend {
		tsBuilds.Add(1)
		return &friendsLifecycleBackend{initialState: "online"}
	}
	if err := server.Enable(true); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return server.Status().Tailscale.State == "online" })

	// Open a live LAN RPC mux stream BEFORE any Tailscale transitions.
	lanConn, err := client.Dial(server.id)
	if err != nil {
		t.Fatalf("LAN dial: %v", err)
	}
	defer lanConn.Close()
	assertEcho(t, lanConn)

	// 1. SetFriends(true) on default Tailscale restarts ONLY tsSlot (1200 -> 1280)
	// while keeping live LAN stream 100% untouched!
	pub := "sharehost"
	if err := server.SetFriends(true, &pub); err != nil {
		t.Fatalf("SetFriends(true) on default Tailscale: %v", err)
	}
	await(t, func() bool { return server.Status().Tailscale.State == "online" })
	server.mu.Lock()
	mtuOnTailscale := server.run.ts.mtu
	server.mu.unlockQuiet()
	if mtuOnTailscale != friendsGatewayMTU {
		t.Fatalf("Friends on default Tailscale mtu=%q, want %q", mtuOnTailscale, friendsGatewayMTU)
	}
	assertEcho(t, lanConn)

	// Seed a tailscale state file and PeerID on Outgoing/Peers to verify SetControlServer wipes both.
	tsDir := filepath.Join(server.store.dir, "tailscale")
	if err := os.MkdirAll(tsDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tsDir, "tailscaled.state"), []byte("ts-creds"), 0600); err != nil {
		t.Fatal(err)
	}
	spkiOther := []byte("other-peer-spki")
	otherID := fingerprint(spkiOther)
	server.mu.Lock()
	server.disk.Outgoing[otherID] = outgoingGrant{
		PairedServer: PairedServer{InstanceID: otherID, PeerID: "123", Name: "Other"},
		SPKI:         spkiOther,
	}
	server.disk.Peers[otherID] = Peer{InstanceID: otherID, PeerID: "123", Name: "Other", Online: false}
	_ = server.store.save(server.disk)
	origID := server.id
	server.mu.Unlock()

	// 2. Switch to self-hosted Headscale!
	if err := server.SetControlServer("https://hs.example.com:443/"); err != nil {
		t.Fatalf("SetControlServer: %v", err)
	}
	await(t, func() bool { return server.Status().Tailscale.State == "online" })

	// Live LAN stream MUST still be alive and echoing!
	assertEcho(t, lanConn)

	st := server.Status()
	if server.id != origID {
		t.Fatal("SetControlServer rotated Ed25519 identity")
	}
	if st.Tailscale.ControlURL != "https://hs.example.com" {
		t.Fatalf("ControlURL = %q, want https://hs.example.com", st.Tailscale.ControlURL)
	}
	if st.Friends == nil || st.Friends.State != "unsupported" {
		t.Fatalf("Friends state on Headscale = %+v, want unsupported", st.Friends)
	}
	if _, err := os.Stat(tsDir); !os.IsNotExist(err) {
		t.Fatalf("SetControlServer did not wipe tailscale/: %v", err)
	}
	// PeerIDs on Outgoing AND Peers must both be cleared (Headscale small-integer collision defense).
	server.mu.Lock()
	if server.disk.Outgoing[otherID].PeerID != "" || server.disk.Peers[otherID].PeerID != "" {
		server.mu.unlockQuiet()
		t.Fatal("SetControlServer did not clear PeerID on Outgoing and Peers")
	}
	hsMTU := server.run.ts.mtu
	server.mu.unlockQuiet()
	if hsMTU != vpnTunnelSafeMTU {
		t.Fatalf("Headscale run mtu=%q, want %q (Friends must not bump MTU on Headscale)", hsMTU, vpnTunnelSafeMTU)
	}

	// SetFriends(true, &pub) on Headscale MUST short-circuit cleanly with "unsupported" and ZERO restart!
	buildsBefore := tsBuilds.Load()
	if err := server.SetFriends(true, &pub); err != nil {
		t.Fatalf("SetFriends(true) on Headscale: %v", err)
	}
	if tsBuilds.Load() != buildsBefore {
		t.Fatal("SetFriends(true) on Headscale restarted tsSlot")
	}
	if server.Status().Friends.State != "unsupported" {
		t.Fatalf("Friends state after SetFriends(true) on Headscale = %q, want unsupported", server.Status().Friends.State)
	}
	// SetFriends(false, nil) on Headscale is a clean no-op!
	if err := server.SetFriends(false, nil); err != nil {
		t.Fatalf("SetFriends(false) on Headscale: %v", err)
	}

	// EnableWithAuthKey while already online must return ErrAlreadyEnrolled.
	if err := server.EnableWithAuthKey("hskey-fresh-123"); !errors.Is(err, ErrAlreadyEnrolled) {
		t.Fatalf("EnableWithAuthKey while online = %v, want ErrAlreadyEnrolled", err)
	}

	// 3. TailscaleSignOut preserves identity, ControlURL, pairings, AND live LAN stream!
	if err := server.TailscaleSignOut(); err != nil {
		t.Fatalf("TailscaleSignOut: %v", err)
	}
	assertEcho(t, lanConn)
	st = server.Status()
	if st.State != "online" || st.LAN.State != "online" || st.Tailscale.State != "disabled" || st.Tailscale.Enabled {
		t.Fatalf("unexpected status after TailscaleSignOut with live LAN: state=%q lan=%q ts=%+v", st.State, st.LAN.State, st.Tailscale)
	}
	if st.Tailscale.ControlURL != "https://hs.example.com" || len(st.Controllers) != 1 || len(st.Servers) != 1 {
		t.Fatalf("TailscaleSignOut lost ControlURL or grants: control=%q ctrls=%d srvs=%d", st.Tailscale.ControlURL, len(st.Controllers), len(st.Servers))
	}
}

func TestHeadscaleNonCGNATIPv4WarningInInitialAndDelta(t *testing.T) {
	b := newTailscaleBackend(privateTemp(t), "cgnat-warn").(*tailscaleBackend)
	var lastWarning string
	b.onNonCGNATWarning = func(msg string) { lastWarning = msg }

	// 1. applyInitialStatus with a custom Headscale IPv4 prefix (10.99.0.5) MUST warn.
	b.applyInitialStatus(&ipnstate.Status{
		Self: &ipnstate.PeerStatus{ID: "self-1", NodeID: 1},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			{}: {
				ID:           "hs-peer-1",
				NodeID:       2,
				Online:       true,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("10.99.0.5")},
			},
		},
	})
	if !strings.Contains(lastWarning, "100.64.0.0/10") {
		t.Fatalf("applyInitialStatus did not emit non-CGNAT warning: %q", lastWarning)
	}

	// 2. applyPeerDelta moving the peer onto CGNAT 100.64.0.5 clears the warning.
	online := true
	b.applyPeerDelta([]*tailcfg.Node{{
		ID:        2,
		StableID:  "hs-peer-1",
		Online:    &online,
		Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.5/32")},
	}}, nil, false)
	if lastWarning != "" {
		t.Fatalf("applyPeerDelta did not clear warning for CGNAT peer: %q", lastWarning)
	}

	// 3. applyPeerDelta introducing a non-CGNAT peer emits the warning again.
	b.applyPeerDelta([]*tailcfg.Node{{
		ID:        3,
		StableID:  "hs-peer-2",
		Online:    &online,
		Addresses: []netip.Prefix{netip.MustParsePrefix("172.30.0.8/32")},
	}}, nil, false)
	if !strings.Contains(lastWarning, "100.64.0.0/10") {
		t.Fatalf("applyPeerDelta did not emit non-CGNAT warning: %q", lastWarning)
	}

	// 4. Removing that peer clears the warning.
	b.applyPeerDelta(nil, []tailcfg.NodeID{3}, false)
	if lastWarning != "" {
		t.Fatalf("removing non-CGNAT peer did not clear warning: %q", lastWarning)
	}
}

type callbackTestBackend struct {
	onStart func(interactive bool, update func(string, string)) error
}

func (b *callbackTestBackend) start(_ context.Context, interactive bool, update func(string, string)) error {
	if b.onStart != nil {
		return b.onStart(interactive, update)
	}
	update("online", "")
	return nil
}
func (*callbackTestBackend) listen() (net.Listener, error) { return net.Listen("tcp4", "127.0.0.1:0") }
func (*callbackTestBackend) dial(context.Context, string) (net.Conn, error) {
	return nil, net.ErrClosed
}
func (*callbackTestBackend) peers(context.Context) ([]networkPeer, error) { return nil, nil }
func (*callbackTestBackend) sameTailnetPeer(context.Context, string) (networkPeer, bool, error) {
	return networkPeer{}, false, nil
}
func (*callbackTestBackend) peerID(context.Context, string, bool) (string, error) {
	return "", errors.New("unused")
}
func (*callbackTestBackend) logout(context.Context) error { return nil }
func (*callbackTestBackend) networkChanged() error        { return nil }
func (*callbackTestBackend) close()                       {}
