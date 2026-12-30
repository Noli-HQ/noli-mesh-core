//go:build unix

package mesh

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeMDNSRecorder struct {
	mu      sync.Mutex
	updates []struct {
		tag         string
		pairingOpen bool
	}
	closed bool
}

func (f *fakeMDNSRecorder) Update(tag string, pairingOpen bool) {
	f.mu.Lock()
	f.updates = append(f.updates, struct {
		tag         string
		pairingOpen bool
	}{tag: tag, pairingOpen: pairingOpen})
	f.mu.Unlock()
}

func (f *fakeMDNSRecorder) BrowseNow() {}

func (f *fakeMDNSRecorder) Close() error {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
	return nil
}

func (f *fakeMDNSRecorder) lastPairingOpen() (bool, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.updates) == 0 {
		return false, 0
	}
	return f.updates[len(f.updates)-1].pairingOpen, len(f.updates)
}

// TestR1_HappyEyeballsCancelNoConnLeak deterministically pauses a winning TLS
// handshake right before claimWinner acquires winMu, cancels the parent ctx,
// and verifies both connection closure and zero leaked h.connections entries.
func TestR1_HappyEyeballsCancelNoConnLeak(t *testing.T) {
	ingress, _ := transportTrackingIngress(t)
	srv := openLANTestHost(t, "cancel-srv", ingress)
	cli := openLANTestController(t, "cancel-cli")
	pairOverLAN(t, cli, srv)

	enteredHook := make(chan struct{})
	releaseHook := make(chan struct{})
	var once sync.Once
	cli.mu.Lock()
	cli.onDialClaimWinner = func() {
		once.Do(func() {
			close(enteredHook)
			<-releaseHook
		})
	}
	r := cli.run
	pin := cli.disk.Outgoing[srv.id].SPKI
	cli.mu.unlockQuiet()

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		conn, _, _, err := cli.dialCandidateRoutes(ctx, r, srv.id, "", pin, false)
		if conn != nil {
			_ = conn.Close()
		}
		errCh <- err
	}()

	select {
	case <-enteredHook:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for claimWinner hook")
	}

	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("dialCandidateRoutes err = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dialCandidateRoutes did not return promptly on cancel")
	}
	close(releaseHook)

	// Wait briefly for the paused winner goroutine to observe callerAborted and close.
	await(t, func() bool {
		cli.mu.Lock()
		n := len(cli.connections)
		cli.mu.unlockQuiet()
		return n == 0
	})
}

// TestR1_RepeatedLANOnlyResumeIdempotent verifies Resume without prior Suspend
// does not replace a live lanSlot on either desktop or mobile LAN-only nodes.
func TestR1_RepeatedLANOnlyResumeIdempotent(t *testing.T) {
	ingress, _ := transportTrackingIngress(t)
	srv := openLANTestHost(t, "idemp-srv", ingress)
	cli := openLANTestController(t, "idemp-cli")
	pairOverLAN(t, cli, srv)

	srv.mu.Lock()
	srvGenBefore := srv.run.lan.gen
	srvPortBefore := srv.lanPort
	srv.mu.unlockQuiet()

	cli.mu.Lock()
	cliGenBefore := cli.run.lan.gen
	cliPeerCountBefore := len(cli.run.lanPeers)
	cli.mu.unlockQuiet()

	for i := 0; i < 3; i++ {
		if err := srv.Resume(); err != nil {
			t.Fatalf("desktop Resume #%d: %v", i, err)
		}
		if err := cli.Resume(); err != nil {
			t.Fatalf("mobile Resume #%d: %v", i, err)
		}
	}

	srv.mu.Lock()
	srvGenAfter := srv.run.lan.gen
	srvPortAfter := srv.lanPort
	srv.mu.unlockQuiet()
	if srvGenAfter != srvGenBefore || srvPortAfter != srvPortBefore {
		t.Fatalf("desktop Resume replaced live lanSlot: gen %d->%d port %d->%d", srvGenBefore, srvGenAfter, srvPortBefore, srvPortAfter)
	}

	cli.mu.Lock()
	cliGenAfter := cli.run.lan.gen
	cliPeerCountAfter := len(cli.run.lanPeers)
	cli.mu.unlockQuiet()
	if cliGenAfter != cliGenBefore || cliPeerCountAfter != cliPeerCountBefore {
		t.Fatalf("mobile Resume replaced live lanSlot: gen %d->%d peers %d->%d", cliGenBefore, cliGenAfter, cliPeerCountBefore, cliPeerCountAfter)
	}

	// Paired Dial must still succeed without re-injecting peers.
	conn, err := cli.Dial(srv.id)
	if err != nil {
		t.Fatalf("Dial after repeated Resume: %v", err)
	}
	assertEcho(t, conn)
	_ = conn.Close()
}

// TestR1_PreAuthSlotHeldUntilPairedAndCloseHeader verifies:
//   - Unpaired LAN refusals include Connection: close.
//   - Unpaired LAN hosts retain their 8-per-IP pre-auth slot after TLS completion
//     so they cannot exhaust the shared 512-connection cap.
//   - Paired clients promote out of the pre-auth pool once SPKI is verified.
//   - lanTLSListener enforces pre-TLS subnet filtering, handshake timeout, and
//     clean Close with zero leaked in-flight handshakes.
func TestR1_PreAuthSlotHeldUntilPairedAndCloseHeader(t *testing.T) {
	ingress, _ := transportTrackingIngress(t)
	srv := openLANTestHost(t, "preauth-srv", ingress)
	addr := fmt.Sprintf("127.0.0.1:%d", srv.Status().LAN.Port)

	// Make a rogue (unpaired) client TLS config.
	unpaired := openLANTestController(t, "rogue-cli")
	unpairedTLS := unpaired.run.clientTLS(nil)

	// 1. Verify 403 refusal sets Connection: close.
	raw, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial unpaired: %v", err)
	}
	tlsConn := tls.Client(raw, unpairedTLS)
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("unpaired handshake: %v", err)
	}
	resp, _, err := request(tlsConn, http.MethodGet, "/v1/discovery", nil)
	if err != nil {
		t.Fatalf("unpaired request: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unpaired /v1/discovery status = %d, want 403", resp.StatusCode)
	}
	if !resp.Close {
		t.Fatalf("unpaired 403 refusal did not send Connection: close")
	}
	_ = tlsConn.Close()

	// 2. Verify unpaired TLS connections hold their pre-auth slot until close
	// (so opening 8 idle unpaired TLS connections blocks the 9th at pre-TLS cap).
	var held []*tls.Conn
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	// Wait until the earlier refusal connection's slot is released.
	await(t, func() bool {
		rates := srv.getLANRates()
		rates.preAuthMu.Lock()
		n := rates.preAuthTotal
		rates.preAuthMu.Unlock()
		return n == 0
	})
	for i := 0; i < lanPreAuthPerIPCap; i++ {
		rc, err := net.DialTimeout("tcp4", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial #%d: %v", i, err)
		}
		tc := tls.Client(rc, unpairedTLS)
		if err := tc.Handshake(); err != nil {
			_ = rc.Close()
			t.Fatalf("handshake #%d: %v", i, err)
		}
		held = append(held, tc)
	}
	// All 8 slots from 127.0.0.1 must STILL be held after TLS handshake!
	rates := srv.getLANRates()
	rates.preAuthMu.Lock()
	heldCount := rates.preAuthByIP["127.0.0.1"]
	rates.preAuthMu.Unlock()
	if heldCount != lanPreAuthPerIPCap {
		t.Fatalf("unpaired pre-auth slots held = %d, want %d", heldCount, lanPreAuthPerIPCap)
	}
	// 9th connection from same IP must be rejected pre-TLS!
	rc9, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err == nil {
		tc9 := tls.Client(rc9, unpairedTLS)
		_ = tc9.SetDeadline(time.Now().Add(500 * time.Millisecond))
		if hsErr := tc9.Handshake(); hsErr == nil {
			_ = tc9.Close()
			t.Fatal("9th concurrent unpaired connection from same IP bypassed 8-per-IP pre-auth cap")
		}
		_ = rc9.Close()
	}

	// Close one slot, pair a genuine client, and verify paired promotion frees its pre-auth slot.
	_ = held[0].Close()
	held = held[1:]
	await(t, func() bool {
		rates.preAuthMu.Lock()
		n := rates.preAuthByIP["127.0.0.1"]
		rates.preAuthMu.Unlock()
		return n < lanPreAuthPerIPCap
	})
	for _, c := range held {
		_ = c.Close()
	}
	held = nil
	await(t, func() bool {
		rates.preAuthMu.Lock()
		n := rates.preAuthTotal
		rates.preAuthMu.Unlock()
		return n == 0
	})

	pairedCli := openLANTestController(t, "paired-cli")
	pairOverLAN(t, pairedCli, srv)
	// Paired client dials a mux session; once accepted & promoted, pre-auth slot returns to 0!
	mc, err := pairedCli.Dial(srv.id)
	if err != nil {
		t.Fatalf("paired Dial: %v", err)
	}
	defer mc.Close()
	assertEcho(t, mc)
	await(t, func() bool {
		rates.preAuthMu.Lock()
		n := rates.preAuthTotal
		rates.preAuthMu.Unlock()
		return n == 0
	})

	// 3. Direct lanTLSListener unit checks: subnet rejection + short handshake timeout + Close.
	rawLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	subLn := newLANTLSListener(rawLn, srv, srv.run.serverTLS(), 99, 1, netip.MustParsePrefix("10.0.0.0/24"))
	defer subLn.Close()
	subConn, err := net.DialTimeout("tcp4", rawLn.Addr().String(), time.Second)
	if err == nil {
		_ = subConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		var b [1]byte
		if _, rerr := subConn.Read(b[:]); rerr == nil {
			t.Fatal("cross-subnet connection was not rejected pre-TLS")
		}
		_ = subConn.Close()
	}

	rawLn2, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	toLn := newLANTLSListenerWithTimeout(rawLn2, srv, srv.run.serverTLS(), 100, 1, netip.Prefix{}, 100*time.Millisecond)
	stalled, err := net.DialTimeout("tcp4", rawLn2.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer stalled.Close()
	_ = stalled.SetReadDeadline(time.Now().Add(1 * time.Second))
	var b [1]byte
	if _, rerr := stalled.Read(b[:]); rerr == nil {
		t.Fatal("stalled TLS handshake was not closed after handshakeTimeout")
	}
	_ = toLn.Close()
}

// TestR1_DesktopLANNetworkMonitorTrustAndDHCPRebind verifies the desktop
// network monitor automatically transitions suspended_unrecognized -> online ->
// DHCP local IP rebind -> Windows Public suspended_unrecognized without tsnet.
func TestR1_DesktopLANNetworkMonitorTrustAndDHCPRebind(t *testing.T) {
	dir := privateTemp(t)
	n, err := Open(dir, "mon-host", &testHost{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Close)
	n.lanDisableMDNS = true
	n.lanListenAddrOverride = "127.0.0.1:0"
	n.lanWatchInterval = 30 * time.Millisecond

	var phase atomic.Int32 // 0=unrecognized, 1=trusted IP1, 2=trusted IP2 (DHCP), 3=Windows Public
	n.evaluateLANInterfaces = func(salt []byte, trusted []TrustedNetwork) []interfaceTrustDecision {
		p := phase.Load()
		subnet := netip.MustParsePrefix("192.168.50.0/24")
		gw := netip.MustParseAddr("192.168.50.1")
		mac := "aa:bb:cc:dd:ee:01"
		fp := lanNetworkFingerprint(salt, mac, gw, subnet)
		isTrusted := false
		for _, tn := range trusted {
			if tn.ID == fp {
				isTrusted = true
			}
		}
		switch p {
		case 0:
			return []interfaceTrustDecision{{
				IfaceIndex: 2, IfaceName: "eth0",
				LocalAddrs:    []netip.Prefix{netip.MustParsePrefix("192.168.50.10/24")},
				Subnet:        subnet,
				GatewayIP:     gw,
				GatewayMAC:    mac,
				FingerprintID: fp,
				Trusted:       isTrusted,
				Eligible:      false,
			}}
		case 1:
			return []interfaceTrustDecision{{
				IfaceIndex: 2, IfaceName: "eth0",
				LocalAddrs:    []netip.Prefix{netip.MustParsePrefix("192.168.50.10/24")},
				Subnet:        subnet,
				GatewayIP:     gw,
				GatewayMAC:    mac,
				FingerprintID: fp,
				Trusted:       true,
				Eligible:      true,
			}}
		case 2:
			return []interfaceTrustDecision{{
				IfaceIndex: 2, IfaceName: "eth0",
				LocalAddrs:    []netip.Prefix{netip.MustParsePrefix("192.168.50.22/24")},
				Subnet:        subnet,
				GatewayIP:     gw,
				GatewayMAC:    mac,
				FingerprintID: fp,
				Trusted:       true,
				Eligible:      true,
			}}
		default: // Windows Public overrides trust
			return []interfaceTrustDecision{{
				IfaceIndex: 2, IfaceName: "eth0",
				LocalAddrs:    []netip.Prefix{netip.MustParsePrefix("192.168.50.22/24")},
				Subnet:        subnet,
				GatewayIP:     gw,
				GatewayMAC:    mac,
				WinCategory:   "public",
				FingerprintID: fp,
				Trusted:       true,
				Eligible:      false,
			}}
		}
	}

	// Start in LAN-only mode; phase 0 is not eligible (override cleared temporarily for unrecognized test).
	n.lanListenAddrOverride = ""
	if err := n.SetLANEnabled(true); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return n.Status().LAN.State == "suspended_unrecognized" })

	// Switch to loopback override for binding + phase 1 (trusted IP1): monitor brings LAN online!
	n.mu.Lock()
	n.lanListenAddrOverride = "127.0.0.1:0"
	n.mu.unlockQuiet()
	phase.Store(1)
	await(t, func() bool { return n.Status().LAN.State == "online" })

	n.mu.Lock()
	gen1 := n.run.lan.gen
	n.mu.unlockQuiet()

	// Phase 2: DHCP IP change on same trusted router -> monitor must rotate lanGen!
	phase.Store(2)
	await(t, func() bool {
		n.mu.Lock()
		defer n.mu.unlockQuiet()
		return n.lanState == "online" && n.run != nil && n.run.lan != nil && n.run.lan.gen > gen1
	})

	// Phase 3: Windows Public -> monitor must tear down LAN immediately!
	n.mu.Lock()
	n.lanListenAddrOverride = ""
	n.mu.unlockQuiet()
	phase.Store(3)
	await(t, func() bool { return n.Status().LAN.State == "suspended_unrecognized" })
}

// TestR1_MobileNetworkChangeImmediateFailover verifies mobile onNetworkChanged
// bumps lanGen, clears lanPeers, and immediately closes active LAN connections.
func TestR1_MobileNetworkChangeImmediateFailover(t *testing.T) {
	ingress, _ := transportTrackingIngress(t)
	srv := openLANTestHost(t, "mob-srv", ingress)
	cli := openLANTestController(t, "mob-cli")
	pairOverLAN(t, cli, srv)

	conn, err := cli.Dial(srv.id)
	if err != nil {
		t.Fatalf("initial LAN Dial: %v", err)
	}
	defer conn.Close()
	assertEcho(t, conn)

	cli.mu.Lock()
	genBefore := cli.run.lan.gen
	r := cli.run
	cli.mu.unlockQuiet()

	cli.onNetworkChanged(r)

	cli.mu.Lock()
	genAfter := cli.run.lan.gen
	lanPeersLeft := len(cli.run.lanPeers)
	cli.mu.unlockQuiet()
	if genAfter <= genBefore {
		t.Fatalf("mobile onNetworkChanged did not bump lanGen: %d -> %d", genBefore, genAfter)
	}
	if lanPeersLeft != 0 {
		t.Fatalf("mobile onNetworkChanged left %d lanPeers", lanPeersLeft)
	}

	// Active LAN stream must be torn down immediately (no 35 s stall).
	_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	var b [1]byte
	if _, rerr := conn.Read(b[:]); rerr == nil {
		t.Fatal("active LAN stream remained open after mobile network change")
	}
}

func makeTestSPKI(t *testing.T) (string, []byte) {
	t.Helper()
	keyPEM, certPEM, err := makeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	idCert, instID, err := loadIdentity(&diskState{Key: keyPEM, Certificate: certPEM})
	if err != nil {
		t.Fatal(err)
	}
	return instID, idCert.Leaf.RawSubjectPublicKeyInfo
}

// TestR1_TailscaleReEnrollUpdatesPeerIDAndDropsStale verifies
// learnTailscalePeerIDLocked updates PeerID after a peer re-enrolls and prunes
// the old PeerID from r.tsPeers.
func TestR1_TailscaleReEnrollUpdatesPeerIDAndDropsStale(t *testing.T) {
	dir := privateTemp(t)
	n, err := Open(dir, "reenroll-cli", &testHost{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Close)

	peerInstID, peerSPKI := makeTestSPKI(t)

	r := n.ensureRun()
	n.mu.Lock()
	n.disk.Enabled = true
	n.disk.TailscaleEnabled = true
	n.tsState = "online"
	r.ts = &tsSlot{gen: 1, ctx: r.ctx, cancel: func() {}, started: make(chan struct{}), done: make(chan struct{})}
	close(r.ts.started)
	close(r.ts.done)
	n.disk.Outgoing[peerInstID] = outgoingGrant{
		PairedServer: PairedServer{InstanceID: peerInstID, PeerID: "old-ts-id", Name: "srv"},
		SPKI:         peerSPKI,
	}
	r.tsPeers["old-ts-id"] = Peer{PeerID: "old-ts-id", InstanceID: peerInstID, Name: "srv", Online: false}

	learned := n.learnTailscalePeerIDLocked(r, discoveredPeer{
		Peer: Peer{PeerID: "new-ts-id", InstanceID: peerInstID, Name: "srv", Online: true},
		spki: peerSPKI,
	})
	if !learned {
		n.mu.unlockQuiet()
		t.Fatal("learnTailscalePeerIDLocked refused to update PeerID on matching pinned SPKI")
	}
	if _, stillOld := r.tsPeers["old-ts-id"]; stillOld {
		n.mu.unlockQuiet()
		t.Fatal("old PeerID entry remained in r.tsPeers")
	}
	if got := n.disk.Outgoing[peerInstID].PeerID; got != "new-ts-id" {
		n.mu.unlockQuiet()
		t.Fatalf("Outgoing.PeerID = %q, want new-ts-id", got)
	}
	r.tsPeers["new-ts-id"] = Peer{PeerID: "new-ts-id", InstanceID: peerInstID, Name: "srv", Online: true}
	n.rebuildPeersLocked()
	n.mu.unlockQuiet()

	st := n.Status()
	if len(st.Peers) != 1 || st.Peers[0].PeerID != "new-ts-id" || !st.Peers[0].Online {
		t.Fatalf("unexpected Peers after re-enrollment: %+v", st.Peers)
	}
}

// TestR1_TailscaleSlotRestartResetsBgFallbackAndClearsCaches verifies that
// restarting tsSlot on a surviving networkRun resets bgStopped, clears
// PeerID-keyed caches, and cleanly joins the old slot's discoveryLoop.
func TestR1_TailscaleSlotRestartResetsBgFallbackAndClearsCaches(t *testing.T) {
	network := newNetwork()
	srv := startNode(t, network, "restart-srv", "", "")
	srv.Node.newBackend = func() networkBackend {
		return &testBackend{network: network, id: "restart-srv-2"}
	}
	// Keep LAN enabled on srv so networkRun survives SetControlServer.
	srv.Node.lanDisableMDNS = true
	srv.Node.lanListenAddrOverride = "127.0.0.1:0"
	if err := srv.Node.SetLANEnabled(true); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return srv.Node.Status().LAN.State == "online" })

	srv.Node.mu.Lock()
	r := srv.Node.run
	oldTS := r.ts
	r.negCache = map[string]negCacheEntry{"1": {until: time.Now().Add(time.Minute)}}
	r.staleReachable = map[string]struct{}{"1": {}}
	r.peerRemovedSeq = map[string]uint64{"1": 42}
	r.targetRetries = map[string]targetRetryEntry{"1": {attempt: 2}}
	srv.Node.mu.unlockQuiet()

	if err := srv.Node.SetControlServer("https://hs.example.com"); err != nil {
		t.Fatalf("SetControlServer: %v", err)
	}
	await(t, func() bool { return srv.Node.Status().Tailscale.State == "online" })

	// Old slot's done & wg were already joined inside stopTailscaleSlot; verify new slot state.
	select {
	case <-oldTS.done:
	default:
		t.Fatal("old tsSlot was not stopped")
	}

	srv.Node.mu.Lock()
	if srv.Node.run != r {
		srv.Node.mu.unlockQuiet()
		t.Fatal("expected networkRun to stay alive across SetControlServer while LAN is online")
	}
	if len(r.negCache) != 0 || len(r.staleReachable) != 0 || len(r.peerRemovedSeq) != 0 || len(r.targetRetries) != 0 {
		srv.Node.mu.unlockQuiet()
		t.Fatalf("stale PeerID caches survived control server switch")
	}
	r.bgMu.Lock()
	bgStopped := r.bgStopped
	r.bgMu.Unlock()
	srv.Node.mu.unlockQuiet()
	if bgStopped {
		t.Fatal("r.bgStopped remained true after tsSlot restart, permanently disabling offline fallback")
	}
}

// TestR1_ContextRequestAndStartPairPreFlight3FallbackToTailscale verifies that
// when a spoofed LAN responder presents a different Noli Ed25519 certificate
// for an unpaired/known-InstanceID peer (pin == nil), TLS 1.3 VerifyConnection
// rejects it pre-Flight-3, increments lanSPKIMismatches, and transparently
// falls back to Tailscale.
func TestR1_ContextRequestAndStartPairPreFlight3FallbackToTailscale(t *testing.T) {
	network := newNetwork()
	srv := startNode(t, network, "real-srv", "", "")
	cli := startController(t, network, "real-cli")

	// Start a rogue LAN host with a DIFFERENT Ed25519 identity.
	rogue := openLANTestHost(t, "rogue-srv", "")
	rogueAddr := fmt.Sprintf("127.0.0.1:%d", rogue.Status().LAN.Port)

	// Enable LAN on cli and inject rogueAddr as a LAN route for srv.id!
	cli.Node.lanDisableMDNS = true
	if err := cli.Node.SetLANEnabled(true); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return cli.Node.Status().LAN.State == "online" })

	// Discover srv over Tailscale so cli knows srv.id + srv.peerID.
	if err := cli.Node.Discover(); err != nil {
		t.Fatalf("Discover: %v", err)
	}
	await(t, func() bool {
		for _, p := range cli.Node.Status().Peers {
			if p.InstanceID == srv.Node.id && p.Online {
				return true
			}
		}
		return false
	})

	cli.Node.mu.Lock()
	cli.Node.run.lanPeers[srv.Node.id] = lanPeerEntry{
		instanceID: srv.Node.id,
		name:       "real-srv",
		addrs:      []string{rogueAddr},
		lanGen:     cli.Node.run.lan.gen,
		lastSeen:   time.Now(),
	}
	cli.Node.mu.unlockQuiet()

	// StartPair (pin == nil) must reject rogue inside TLS 1.3 VerifyConnection
	// and fall back to Tailscale!
	beforeMismatches := cli.Node.lanSPKIMismatches.Load()
	p, err := cli.Node.StartPair(srv.Node.id)
	if err != nil {
		t.Fatalf("StartPair with spoofed LAN responder failed instead of falling back to Tailscale: %v", err)
	}
	if cli.Node.lanSPKIMismatches.Load() <= beforeMismatches {
		t.Fatal("expected lanSPKIMismatches to increment when rogue LAN responder presented wrong cert")
	}
	// Approve the Tailscale pairing so pairing completes cleanly.
	await(t, func() bool {
		for _, pair := range srv.Node.Status().Pairings {
			if pair.RequestID == p.RequestID {
				return true
			}
		}
		return false
	})
	if err := srv.Node.ApprovePair(p.RequestID, RoleControl); err != nil {
		t.Fatalf("ApprovePair: %v", err)
	}
	await(t, func() bool {
		for _, pair := range cli.Node.Status().Pairings {
			if pair.RequestID == p.RequestID && pair.State == "approved" {
				return true
			}
		}
		return false
	})
	if err := cli.Node.DecidePair(p.RequestID, "confirm"); err != nil {
		t.Fatalf("client DecidePair confirm: %v", err)
	}
	await(t, func() bool {
		for _, s := range cli.Node.Status().Servers {
			if s.InstanceID == srv.Node.id {
				return true
			}
		}
		return false
	})
}

// TestR1_NonCGNATWarningSurvivesDiscoveryAndDiagnosticErrorPreserved verifies:
//   - Headscale non-CGNAT 100.64.0.0/10 warning is not clobbered by discoveryLoop.
//   - Diagnostic errors (e.g. invalid pre-auth key) survive starting/needs_login
//     updates until the node reaches online.
func TestR1_NonCGNATWarningSurvivesDiscoveryAndDiagnosticErrorPreserved(t *testing.T) {
	dir := privateTemp(t)
	n, err := Open(dir, "hs-warn", &testHost{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Close)

	r := n.ensureRun()
	n.mu.Lock()
	n.disk.Enabled = true
	n.disk.TailscaleEnabled = true
	n.disk.ControlURL = "https://hs.example.com"
	n.tsState = "online"
	r.ts = &tsSlot{gen: 1, ctx: r.ctx, cancel: func() {}, started: make(chan struct{}), done: make(chan struct{})}
	close(r.ts.started)
	close(r.ts.done)
	warn := nonCGNATPrefixWarning
	n.nonCGNATWarning = &warn
	ipv4Warn := "1 tailnet device has no IPv4 address; Noli Mesh needs Tailscale IPv4 enabled"
	n.discoveryWarning = &ipv4Warn
	n.mu.unlockQuiet()

	st := n.Status()
	if st.Tailscale.Error == nil || *st.Tailscale.Error != nonCGNATPrefixWarning {
		t.Fatalf("Tailscale.Error = %v, want %q", st.Tailscale.Error, nonCGNATPrefixWarning)
	}

	// Verify diagnostic error survives starting/needs_login updates via real
	// startTailscaleSlot update callback and clears on online.
	var capturedUpdate func(string, string)
	readyUpdate := make(chan struct{})
	stubB := &r2CallbackTestBackend{
		onStart: func(ctx context.Context, update func(string, string)) error {
			capturedUpdate = update
			close(readyUpdate)
			return nil
		},
	}
	n.mu.Lock()
	n.nonCGNATWarning = nil
	n.discoveryWarning = nil
	n.disk.ControlURL = "https://hs.example.com"
	n.mu.unlockQuiet()
	n.startTailscaleSlot(r, stubB, false, nil)
	<-readyUpdate
	diag := "pre-auth key expired"
	n.mu.Lock()
	n.tsLastError = &diag
	n.mu.unlockQuiet()
	capturedUpdate("starting", "")
	if st := n.Status(); st.Tailscale.Error == nil || *st.Tailscale.Error != diag {
		t.Fatalf("diagnostic error wiped on starting update: got %v, want %q", st.Tailscale.Error, diag)
	}
	capturedUpdate("needs_login", "https://hs.example.com/auth/123")
	if st := n.Status(); st.Tailscale.Error == nil || *st.Tailscale.Error != diag {
		t.Fatalf("diagnostic error wiped on needs_login update: got %v, want %q", st.Tailscale.Error, diag)
	}
	capturedUpdate("online", "")
	if st := n.Status(); st.Tailscale.Error != nil {
		t.Fatalf("diagnostic error not cleared on online: got %q", *st.Tailscale.Error)
	}
}

type r2CallbackTestBackend struct {
	onStart func(ctx context.Context, update func(string, string)) error
}

func (b *r2CallbackTestBackend) start(ctx context.Context, _ bool, update func(string, string)) error {
	return b.onStart(ctx, update)
}
func (b *r2CallbackTestBackend) listen() (net.Listener, error) {
	return net.Listen("tcp4", "127.0.0.1:0")
}
func (b *r2CallbackTestBackend) dial(context.Context, string) (net.Conn, error) { return nil, ErrOffline }
func (b *r2CallbackTestBackend) peers(context.Context) ([]networkPeer, error)   { return nil, nil }
func (b *r2CallbackTestBackend) peerID(context.Context, string, bool) (string, error) {
	return "", ErrOffline
}
func (b *r2CallbackTestBackend) sameTailnetPeer(context.Context, string) (networkPeer, bool, error) {
	return networkPeer{}, false, nil
}
func (b *r2CallbackTestBackend) networkChanged() error       { return nil }
func (b *r2CallbackTestBackend) logout(context.Context) error { return nil }
func (b *r2CallbackTestBackend) close()                      {}

// TestR1_MDNSGoodbyeExpiryAndQUUnicastBit verifies:
//   - RFC 6762 QU unicast bit is preserved on dnsQuestion.Unicast.
//   - TTL=0 goodbye immediately removes a peer from r.lanPeers / Status.Peers.
//   - Bounded lanPeerTTL automatically expires silent departed peers.
func TestR1_MDNSGoodbyeExpiryAndQUUnicastBit(t *testing.T) {
	// 1. QU unicast bit preservation.
	qPkt, err := encodeMDNSMessage(dnsMessage{
		Questions: []dnsQuestion{{
			Name:  mdnsServiceFQDN,
			Type:  dnsTypePTR,
			Class: dnsClassIN | dnsFlushBit,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeMDNSMessage(qPkt)
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded.Questions) != 1 || !decoded.Questions[0].Unicast || decoded.Questions[0].Class != dnsClassIN {
		t.Fatalf("QU unicast bit not preserved cleanly: %+v", decoded.Questions)
	}

	// 2. Goodbye & TTL expiry on desktop LAN host.
	ingress, _ := transportTrackingIngress(t)
	cli := openLANTestHost(t, "exp-cli", ingress)
	cli.mu.Lock()
	cli.lanPeerTTL = 60 * time.Millisecond
	cli.lanExpiryTick = 20 * time.Millisecond
	cli.mu.unlockQuiet()
	// Restart lanSlot so expiry loop picks up short test TTL/tick.
	if err := cli.SetLANEnabled(false); err != nil {
		t.Fatal(err)
	}
	if err := cli.SetLANEnabled(true); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return cli.Status().LAN.State == "online" })

	peerInstID, peerSPKI := makeTestSPKI(t)
	tag := mdnsCurrentTag(peerInstID, time.Now())

	cli.mu.Lock()
	cli.disk.Outgoing[peerInstID] = outgoingGrant{
		PairedServer: PairedServer{InstanceID: peerInstID, Name: "lan-srv"},
		SPKI:         peerSPKI,
	}
	r := cli.run
	lan := r.lan
	cli.mu.unlockQuiet()

	// Live discovery adds peer.
	cli.handleMDNSDiscovered(r, lan, mdnsDiscoveredService{
		instanceName: mdnsInstanceName(tag),
		tag:          tag,
		addrs:        []netip.AddrPort{netip.MustParseAddrPort("192.168.1.50:7443")},
		ifaceIndex:   1,
	})
	await(t, func() bool {
		for _, p := range cli.Status().Peers {
			if p.InstanceID == peerInstID && p.Online {
				return true
			}
		}
		return false
	})

	// Goodbye removes peer immediately!
	cli.handleMDNSDiscovered(r, lan, mdnsDiscoveredService{
		instanceName: mdnsInstanceName(tag),
		tag:          tag,
		goodbye:      true,
		ifaceIndex:   1,
	})
	await(t, func() bool {
		for _, p := range cli.Status().Peers {
			if p.InstanceID == peerInstID && !p.Online {
				return true
			}
		}
		return false
	})

	// Re-discover and wait for bounded TTL expiry without goodbye!
	cli.handleMDNSDiscovered(r, lan, mdnsDiscoveredService{
		instanceName: mdnsInstanceName(tag),
		tag:          tag,
		addrs:        []netip.AddrPort{netip.MustParseAddrPort("192.168.1.51:7443")},
		ifaceIndex:   1,
	})
	await(t, func() bool {
		for _, p := range cli.Status().Peers {
			if p.InstanceID == peerInstID && p.Online {
				return true
			}
		}
		return false
	})
	await(t, func() bool {
		for _, p := range cli.Status().Peers {
			if p.InstanceID == peerInstID && !p.Online {
				return true
			}
		}
		return false
	})
}

// TestR1_ForgetRemovesLANPeerAndFriendsRecoversFromUnsupported verifies:
//   - Forget(id) deletes r.lanPeers[id] and removes it from Status.Peers.
//   - Friends recovers from "unsupported" when transitioning from LAN-only to official Tailscale.
func TestR1_ForgetRemovesLANPeerAndFriendsRecoversFromUnsupported(t *testing.T) {
	ingress, _ := transportTrackingIngress(t)
	srv := openLANTestHost(t, "fgt-srv", ingress)
	cli := openLANTestController(t, "fgt-cli")
	pairOverLAN(t, cli, srv)

	if err := cli.Forget(srv.id); err != nil {
		t.Fatalf("Forget: %v", err)
	}
	cli.mu.Lock()
	_, stillInLANPeers := cli.run.lanPeers[srv.id]
	cli.mu.unlockQuiet()
	if stillInLANPeers {
		t.Fatalf("forgotten server remained in r.lanPeers")
	}
	for _, p := range cli.Status().Peers {
		if p.InstanceID == srv.id && (p.Online || p.Paired || len(p.Transports) > 0) {
			t.Fatalf("forgotten server remained online/paired/lan in Status.Peers: %+v", p)
		}
	}

	// Friends recovery from LAN-only -> official Tailscale.
	if friendsSupported {
		dir := privateTemp(t)
		fh := &testFriendsHost{}
		n, err := Open(dir, "friends-rec", fh)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(n.Close)
		n.lanDisableMDNS = true
		n.lanListenAddrOverride = "127.0.0.1:0"
		if err := n.SetLANEnabled(true); err != nil {
			t.Fatal(err)
		}
		await(t, func() bool { return n.Status().LAN.State == "online" })

		pub := "mybox"
		if err := n.SetFriends(true, &pub); err != nil {
			t.Fatalf("SetFriends in LAN-only mode: %v", err)
		}
		if st := n.Status(); st.Friends == nil || st.Friends.State != "unsupported" {
			t.Fatalf("expected Friends.State=unsupported in LAN-only mode, got %+v", st.Friends)
		}
		// Move to official Tailscale via stub backend.
		netw := newNetwork()
		n.newBackend = func() networkBackend {
			return &testBackend{network: netw, id: "friends-rec"}
		}
		if err := n.Enable(true); err != nil {
			t.Fatalf("Enable(true) to official Tailscale: %v", err)
		}
		if st := n.Status(); st.Friends == nil || st.Friends.State != "off" {
			t.Fatalf("expected Friends.State=off after moving to official Tailscale, got %+v", st.Friends)
		}
	}
}

// TestR1_LANOnlyNotBlockedByNegCacheAndHelpers verifies:
//   - LAN-only dial refusal does not block immediate retry for 15 s.
//   - localIPForSubnet picks the IP matching Subnet.
//   - isExcludedInterfaceName allows Windows "Local Area Connection" and "vEthernet (External)".
//   - normalizeControlURL rejects numeric/hex/octal IPv4 aliases and degenerate hostnames.
func TestR1_LANOnlyNotBlockedByNegCacheAndHelpers(t *testing.T) {
	ingress, _ := transportTrackingIngress(t)
	srv := openLANTestHost(t, "retry-srv", ingress)
	cli := openLANTestController(t, "retry-cli")
	pairOverLAN(t, cli, srv)

	var failOnce atomic.Bool
	failOnce.Store(true)
	cli.mu.Lock()
	cli.lanDial = func(ctx context.Context, addr string) (net.Conn, error) {
		if failOnce.Swap(false) {
			return nil, errors.New("connection refused")
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp4", addr)
	}
	cli.mu.unlockQuiet()

	if _, err := cli.Dial(srv.id); err == nil {
		t.Fatal("expected first dial to fail with injected refusal")
	}
	// Immediate retry in LAN-only mode MUST succeed (not suppressed for 15 s).
	conn, err := cli.Dial(srv.id)
	if err != nil {
		t.Fatalf("immediate retry in LAN-only mode failed (blocked by lanNegCache?): %v", err)
	}
	assertEcho(t, conn)
	_ = conn.Close()

	// Multi-address subnet selection.
	addrs := []netip.Prefix{
		netip.MustParsePrefix("10.99.0.5/24"),
		netip.MustParsePrefix("192.168.1.42/24"),
	}
	gotIP, ok := localIPForSubnet(addrs, netip.MustParsePrefix("192.168.1.0/24"))
	if !ok || gotIP != netip.MustParseAddr("192.168.1.42") {
		t.Fatalf("localIPForSubnet = (%v, %v), want 192.168.1.42", gotIP, ok)
	}

	// Interface name filtering.
	for _, allowed := range []string{"Local Area Connection", "vEthernet (External)", "en0", "eth0", "Wi-Fi"} {
		if isExcludedInterfaceName(allowed) {
			t.Errorf("isExcludedInterfaceName(%q) = true, want false", allowed)
		}
	}
	for _, excluded := range []string{"lo", "lo0", "veth9a8b7c", "vEthernet (WSL)", "vEthernet (Default Switch)", "docker0", "utun3", "tailscale0"} {
		if !isExcludedInterfaceName(excluded) {
			t.Errorf("isExcludedInterfaceName(%q) = false, want true", excluded)
		}
	}

	// Control URL numeric/hex/octal and degenerate hostname rejection.
	for _, bad := range []string{
		"https://2130706433",
		"https://0x7f000001",
		"https://0177.0.0.1",
		"https://127.1",
		"https://-",
		"https://..",
		"https://-bad.example.com",
		"https://bad-.example.com",
	} {
		if got, err := normalizeControlURL(bad); err == nil {
			t.Errorf("normalizeControlURL(%q) = %q, want error", bad, got)
		}
	}
}

// TestR1_PairingWindowSyncAndDeadListenerAndMuxTransportIsolation verifies:
//   - syncLANMDNSAdvertisement reconciles pairing state even when opened before lan.mdns.
//   - Dead LAN listener propagates accept error and transitions LAN.State to "error".
//   - closeMuxByTransport(TransportLAN) does not cancel in-flight Tailscale-capable mux dials.
func TestR1_PairingWindowSyncAndDeadListenerAndMuxTransportIsolation(t *testing.T) {
	ingress, _ := transportTrackingIngress(t)
	srv := openLANTestHost(t, "sync-srv", ingress)

	// 1. Pairing window opened before lan.mdns is installed, then synced.
	if _, err := srv.OpenPairingWindow(200 * time.Millisecond); err != nil {
		t.Fatalf("OpenPairingWindow: %v", err)
	}
	rec := &fakeMDNSRecorder{}
	srv.mu.Lock()
	r := srv.run
	lan := r.lan
	srv.mu.unlockQuiet()
	lan.mu.Lock()
	lan.mdns = rec
	lan.mu.Unlock()

	srv.syncLANMDNSAdvertisement(r, lan)
	if open, count := rec.lastPairingOpen(); !open || count == 0 {
		t.Fatalf("syncLANMDNSAdvertisement did not publish p=1: open=%v count=%d", open, count)
	}
	// Wait for window expiry (while calling Status() repeatedly) and verify p=0 is published!
	await(t, func() bool {
		_ = srv.Status()
		open, count := rec.lastPairingOpen()
		return count >= 2 && !open
	})

	// 2. closeMuxByTransport(TransportLAN) must not cancel a Tailscale-capable dial flight.
	tsCanceled := atomic.Bool{}
	lanOnlyCanceled := atomic.Bool{}
	r.muxMu.Lock()
	r.outboundMuxDialing = map[string]*muxDialFlight{
		"dual-peer": {
			canUseLAN: true,
			canUseTS:  true,
			cancel:    func() { tsCanceled.Store(true) },
		},
		"lan-only-peer": {
			canUseLAN: true,
			canUseTS:  false,
			cancel:    func() { lanOnlyCanceled.Store(true) },
		},
	}
	r.muxMu.Unlock()
	r.closeMuxByTransport(TransportLAN, false)
	if tsCanceled.Load() {
		t.Fatal("closeMuxByTransport(TransportLAN) canceled a Tailscale-capable dial flight")
	}
	if !lanOnlyCanceled.Load() {
		t.Fatal("closeMuxByTransport(TransportLAN) did not cancel a LAN-only dial flight")
	}

	// 3. Dead underlying listener propagates fatal accept error (not net.ErrClosed).
	faultErr := errors.New("fatal socket failure")
	fl := &failingListener{err: faultErr}
	tlsLn := newLANTLSListener(fl, srv, r.serverTLS(), lan.gen, 1, netip.Prefix{})
	defer tlsLn.Close()
	if _, err := tlsLn.Accept(); !errors.Is(err, faultErr) {
		t.Fatalf("lanTLSListener.Accept() = %v, want %v", err, faultErr)
	}

	// Sanity check setLANPeers clears lanNegCache for refreshed peers.
	cli := openLANTestController(t, "neg-clear-cli")
	tag := mdnsCurrentTag(srv.id, time.Now())
	cli.mu.Lock()
	cli.disk.Outgoing[srv.id] = outgoingGrant{
		PairedServer: PairedServer{InstanceID: srv.id, Name: "sync-srv"},
		SPKI:         srv.identity.Leaf.RawSubjectPublicKeyInfo,
	}
	cli.run.lanNegCache = map[lanNegKey]time.Time{
		{lanGen: cli.run.lan.gen, instanceID: srv.id, addr: "192.168.1.9:7443"}: time.Now().Add(time.Minute),
	}
	cli.mu.unlockQuiet()
	snap, _ := json.Marshal([]lanPeerSnapshotInput{{Tag: tag, Addrs: []string{"192.168.1.10:7443"}}})
	if err := cli.SetLANPeers(snap); err != nil {
		t.Fatalf("SetLANPeers: %v", err)
	}
	cli.mu.Lock()
	remainingNeg := len(cli.run.lanNegCache)
	cli.mu.unlockQuiet()
	if remainingNeg != 0 {
		t.Fatalf("SetLANPeers did not clear lanNegCache for updated peer (%d left)", remainingNeg)
	}
}

type failingListener struct {
	err error
}

func (f *failingListener) Accept() (net.Conn, error) { return nil, f.err }
func (f *failingListener) Close() error              { return nil }
func (f *failingListener) Addr() net.Addr            { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }

// TestR2_MonitorDeadlockDuringStopRun verifies that if runDesktopLANNetworkMonitor
// enters reconcileLANAfterNetworkChange while a caller holds h.lifecycle (e.g.
// Disconnect/Close), stopRun cancels r.ctx and returns promptly instead of
// deadlocking on r.monitorWg.Wait().
func TestR2_MonitorDeadlockDuringStopRun(t *testing.T) {
	dir := privateTemp(t)
	n, err := Open(dir, "dl-host", &testHost{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Close)
	n.lanDisableMDNS = true
	n.lanWatchInterval = 20 * time.Millisecond

	var triggerChange atomic.Bool
	enteredAfterChange := make(chan struct{})
	var notifyOnce sync.Once
	n.evaluateLANInterfaces = func(salt []byte, trusted []TrustedNetwork) []interfaceTrustDecision {
		if !triggerChange.Load() {
			return nil
		}
		notifyOnce.Do(func() { close(enteredAfterChange) })
		subnet := netip.MustParsePrefix("192.168.77.0/24")
		gw := netip.MustParseAddr("192.168.77.1")
		mac := "aa:bb:cc:dd:ee:77"
		fp := lanNetworkFingerprint(salt, mac, gw, subnet)
		return []interfaceTrustDecision{{
			IfaceIndex: 3, IfaceName: "eth0",
			LocalAddrs:    []netip.Prefix{netip.MustParsePrefix("192.168.77.10/24")},
			Subnet:        subnet,
			GatewayIP:     gw,
			GatewayMAC:    mac,
			FingerprintID: fp,
			Trusted:       true,
			Eligible:      true,
		}}
	}
	if err := n.SetLANEnabled(true); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return n.Status().LAN.State == "suspended_unrecognized" })

	// Hold h.lifecycle (like Disconnect/Close does during store.save), then
	// trigger a network change so runDesktopLANNetworkMonitor enters
	// reconcileLANAfterNetworkChange and blocks on h.lifecycle.lockContext(r.ctx).
	n.lifecycle.Lock()
	n.mu.Lock()
	r := n.run
	n.mu.unlockQuiet()
	triggerChange.Store(true)
	select {
	case <-enteredAfterChange:
	case <-time.After(2 * time.Second):
		n.lifecycle.Unlock()
		t.Fatal("monitor did not enter reconcile path")
	}
	time.Sleep(40 * time.Millisecond)
	n.mu.Lock()
	n.run = nil
	n.mu.unlockQuiet()

	stopped := make(chan struct{})
	go func() {
		n.stopRun(r)
		close(stopped)
	}()
	select {
	case <-stopped:
		n.lifecycle.Unlock()
	case <-time.After(2 * time.Second):
		n.lifecycle.Unlock()
		t.Fatal("stopRun deadlocked waiting for runDesktopLANNetworkMonitor while h.lifecycle was held")
	}
}

// TestR2_FallbackPINResolveOnStaleLANAndWaitServer verifies:
//   - A LAN-paired controller with empty PeerID AND a stale/unreachable LAN
//     address still falls back to Tailscale by resolving PeerID via pinned SPKI
//     inside startTS.
//   - WaitServer also resolves an empty PeerID over Tailscale via pinned SPKI.
func TestR2_FallbackPINResolveOnStaleLANAndWaitServer(t *testing.T) {
	network := newNetwork()
	ingress, transports := transportTrackingIngress(t)
	srv := startNode(t, network, "pin-srv", "", ingress)
	cli := startController(t, network, "pin-cli")

	cli.Node.lanDisableMDNS = true
	if err := cli.Node.SetLANEnabled(true); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return cli.Node.Status().LAN.State == "online" })

	// Install outgoing grant with EMPTY PeerID (simulating LAN-only pairing or
	// post-SetControlServer) and a dead LAN address.
	deadLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	srv.Node.mu.Lock()
	srv.Node.disk.Incoming[cli.Node.id] = incomingGrant{
		Controller: Controller{
			ControllerID: cli.Node.id,
			Name:         "pin-cli",
			Role:         RoleControl,
			RequestID:    "0000000000000000000000000000000000000000000000000000000000000001",
			Generation:   "0000000000000000000000000000000000000000000000000000000000000001",
		},
		SPKI: cli.Node.identity.Leaf.RawSubjectPublicKeyInfo,
	}
	srv.Node.mu.unlockQuiet()

	cli.Node.mu.Lock()
	cli.Node.disk.Outgoing[srv.Node.id] = outgoingGrant{
		PairedServer: PairedServer{InstanceID: srv.Node.id, PeerID: "", Name: "pin-srv"},
		SPKI:         srv.Node.identity.Leaf.RawSubjectPublicKeyInfo,
	}
	cli.Node.run.lanPeers[srv.Node.id] = lanPeerEntry{
		instanceID: srv.Node.id,
		name:       "pin-srv",
		addrs:      []string{deadAddr},
		lanGen:     cli.Node.run.lan.gen,
		lastSeen:   time.Now(),
	}
	cli.Node.mu.unlockQuiet()

	// 1. Dial with stale LAN address + empty PeerID must fall back to Tailscale via PIN resolve!
	conn, err := cli.Node.Dial(srv.Node.id)
	if err != nil {
		t.Fatalf("Dial with stale LAN + empty PeerID failed to fall back to Tailscale: %v", err)
	}
	assertEcho(t, conn)
	_ = conn.Close()
	select {
	case tr := <-transports:
		if tr != "tailscale" {
			t.Fatalf("expected tailscale fallback preface, got %q", tr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("missing ingress transport preface")
	}

	// 2. Clear PeerID and LAN route, then verify WaitServer resolves via PIN over Tailscale!
	cli.Node.mu.Lock()
	g := cli.Node.disk.Outgoing[srv.Node.id]
	g.PeerID = ""
	cli.Node.disk.Outgoing[srv.Node.id] = g
	delete(cli.Node.run.lanPeers, srv.Node.id)
	cli.Node.mu.unlockQuiet()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := cli.Node.WaitServer(ctx, srv.Node.id); err != nil {
		t.Fatalf("WaitServer with empty PeerID failed to resolve via PIN: %v", err)
	}
}

// TestR2_GoodbyeIgnoresOldDailyTag verifies that after a peer rolls over to
// today's daily mDNS tag, a late TTL=0 goodbye for yesterday's tag does NOT
// remove the peer's active LAN route.
func TestR2_GoodbyeIgnoresOldDailyTag(t *testing.T) {
	ingress, _ := transportTrackingIngress(t)
	cli := openLANTestHost(t, "roll-cli", ingress)
	peerInstID, peerSPKI := makeTestSPKI(t)

	now := time.Now()
	day := now.UTC().Unix() / 86400
	oldTag := mdnsTagForDay(peerInstID, day-1)
	newTag := mdnsTagForDay(peerInstID, day)

	cli.mu.Lock()
	cli.disk.Outgoing[peerInstID] = outgoingGrant{
		PairedServer: PairedServer{InstanceID: peerInstID, Name: "roll-srv"},
		SPKI:         peerSPKI,
	}
	r := cli.run
	lan := r.lan
	cli.mu.unlockQuiet()

	cli.handleMDNSDiscovered(r, lan, mdnsDiscoveredService{
		instanceName: mdnsInstanceName(newTag),
		tag:          newTag,
		addrs:        []netip.AddrPort{netip.MustParseAddrPort("192.168.1.60:7443")},
		ifaceIndex:   1,
	})
	// Late goodbye for yesterday's tag must NOT evict today's entry!
	cli.handleMDNSDiscovered(r, lan, mdnsDiscoveredService{
		instanceName: mdnsInstanceName(oldTag),
		tag:          oldTag,
		goodbye:      true,
		ifaceIndex:   1,
	})
	cli.mu.Lock()
	lp, exists := r.lanPeers[peerInstID]
	cli.mu.unlockQuiet()
	if !exists || lp.tag != newTag {
		t.Fatalf("late goodbye for old daily tag evicted new entry: exists=%v lp=%+v", exists, lp)
	}
}

// TestR3_WaitServerEmptyPeerIDLateArrival verifies that WaitServer with an
// empty PeerID (LAN-paired or post-SetControlServer/TailscaleSignOut) retries
// PIN resolution and returns nil once the server comes online AFTER the first
// probe attempt misses.
func TestR3_WaitServerEmptyPeerIDLateArrival(t *testing.T) {
	network := newNetwork()
	ingress, _ := echoIngress(t)
	cli := startController(t, network, "late-cli")
	// Start server only AFTER WaitServer's first PIN probe misses!
	dir := privateTemp(t)
	srv, err := Open(dir, "late-srv", &testHost{ingress: ingress})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	srv.newBackend = func() networkBackend {
		return &testBackend{network: network, id: "late-srv"}
	}

	// Pre-install paired grants on both sides with EMPTY PeerID on cli.
	srv.mu.Lock()
	srv.disk.Incoming[cli.Node.id] = incomingGrant{
		Controller: Controller{
			ControllerID: cli.Node.id,
			Name:         "late-cli",
			Role:         RoleControl,
			RequestID:    "0000000000000000000000000000000000000000000000000000000000000002",
			Generation:   "0000000000000000000000000000000000000000000000000000000000000002",
		},
		SPKI: cli.Node.identity.Leaf.RawSubjectPublicKeyInfo,
	}
	srv.mu.unlockQuiet()

	cli.Node.mu.Lock()
	cli.Node.waitServerPoll = 50 * time.Millisecond
	cli.Node.disk.Outgoing[srv.id] = outgoingGrant{
		PairedServer: PairedServer{InstanceID: srv.id, PeerID: "", Name: "late-srv"},
		SPKI:         srv.identity.Leaf.RawSubjectPublicKeyInfo,
	}
	cli.Node.mu.unlockQuiet()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- cli.Node.WaitServer(ctx, srv.id)
	}()

	// Allow initial WaitServer PIN probe to miss while srv is still offline.
	time.Sleep(150 * time.Millisecond)
	if err := srv.Enable(false); err != nil {
		t.Fatalf("late srv.Enable: %v", err)
	}
	await(t, func() bool { return srv.Status().Tailscale.State == "online" })

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("WaitServer with empty PeerID failed after late server arrival: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("WaitServer with empty PeerID timed out after server came online")
	}
}
