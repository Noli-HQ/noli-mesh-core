//go:build unix

package mesh

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func transportTrackingIngress(t *testing.T) (string, <-chan string) {
	t.Helper()
	path := filepath.Join(privateTemp(t), "ingress-tr.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	transports := make(chan string, 32)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				var preface struct {
					Version      int    `json:"version"`
					ControllerID string `json:"controller_id"`
					Role         string `json:"role"`
					Generation   string `json:"generation"`
					Forwarded    bool   `json:"forwarded"`
					Transport    string `json:"transport,omitempty"`
				}
				if readJSON(r, &preface) != nil {
					return
				}
				transports <- preface.Transport
				_, _ = io.Copy(c, r)
			}()
		}
	}()
	return path, transports
}

func TestZeroTailscaleLANOnlyOnboardingAndPairFlow(t *testing.T) {
	ingress, transports := transportTrackingIngress(t)
	server := openLANTestHost(t, "lan-only-srv", ingress)
	client := openLANTestController(t, "lan-only-cli")

	// Assert neither node ever enabled or started Tailscale!
	if server.Status().Tailscale.Enabled || server.Status().Tailscale.State != "disabled" {
		t.Fatalf("LAN-only server started Tailscale: %+v", server.Status().Tailscale)
	}
	if client.Status().Tailscale.Enabled || client.Status().Tailscale.State != "disabled" {
		t.Fatalf("LAN-only client started Tailscale: %+v", client.Status().Tailscale)
	}

	pairOverLAN(t, client, server)

	// WaitServer must succeed immediately via LAN readiness without Tailscale!
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := client.WaitServer(ctx, server.id); err != nil {
		t.Fatalf("WaitServer in LAN-only mode: %v", err)
	}

	// Dial over LAN mTLS + noli-mux/1 and verify preface reports transport="lan"!
	conn, err := client.Dial(server.id)
	if err != nil {
		t.Fatalf("LAN-only Dial: %v", err)
	}
	defer conn.Close()
	assertEcho(t, conn)
	select {
	case tr := <-transports:
		if tr != "lan" {
			t.Fatalf("ingress preface transport = %q, want lan", tr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("missing ingress transport preface")
	}

	// Suspend + Resume in LAN-only mode must restart LAN without starting Tailscale.
	if err := client.Suspend(context.Background()); err != nil {
		t.Fatal(err)
	}
	if client.Status().State != "suspended" {
		t.Fatalf("expected suspended, got %q", client.Status().State)
	}
	if err := client.Resume(); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return client.Status().LAN.State == "online" })
	if client.Status().Tailscale.State != "disabled" {
		t.Fatalf("Resume in LAN-only mode started Tailscale: %+v", client.Status().Tailscale)
	}
}

func TestHappyEyeballsLANWinsFastFailStalledRaceAndSPKIMismatch(t *testing.T) {
	setupDual := func(t *testing.T) (*testNode, *controllerNode, <-chan string, string) {
		t.Helper()
		network := newNetwork()
		ingress, transports := transportTrackingIngress(t)
		srv := startNode(t, network, "dual-srv", "", ingress)
		// Also enable LAN on srv!
		srv.Node.lanDisableMDNS = true
		srv.Node.lanListenAddrOverride = "127.0.0.1:0"
		srv.Node.evaluateLANInterfaces = func(salt []byte, _ []TrustedNetwork) []interfaceTrustDecision {
			sub := netip.MustParsePrefix("192.168.88.0/24")
			gw := netip.MustParseAddr("192.168.88.1")
			return []interfaceTrustDecision{{
				IfaceIndex:    1,
				IfaceName:     "eth0",
				LocalAddrs:    []netip.Prefix{netip.MustParsePrefix("192.168.88.10/24")},
				Subnet:        sub,
				GatewayIP:     gw,
				GatewayMAC:    "aa:bb:cc:dd:ee:11",
				FingerprintID: lanNetworkFingerprint(salt, "aa:bb:cc:dd:ee:11", gw, sub),
				Trusted:       true,
				Eligible:      true,
			}}
		}
		if err := srv.Node.SetLANEnabled(true); err != nil {
			t.Fatal(err)
		}
		await(t, func() bool { return srv.Node.Status().LAN.State == "online" && srv.Node.Status().LAN.Port != 0 })

		cli := startController(t, network, "dual-cli")
		pairController(t, cli, srv)
		if err := cli.Node.SetLANEnabled(true); err != nil {
			t.Fatal(err)
		}
		await(t, func() bool { return cli.Node.Status().LAN.State == "online" })

		lanAddr := fmt.Sprintf("127.0.0.1:%d", srv.Node.Status().LAN.Port)
		return srv, cli, transports, lanAddr
	}

	setClientLANAddrs := func(cli *Node, srvID string, addrs []string) {
		cli.mu.Lock()
		r := cli.run
		if r.lanPeers == nil {
			r.lanPeers = make(map[string]lanPeerEntry)
		}
		r.lanPeers[srvID] = lanPeerEntry{
			instanceID: srvID,
			addrs:      addrs,
			ifaceIndex: 1,
			lanGen:     r.lan.gen,
			lastSeen:   time.Now(),
		}
		clear(r.lanNegCache)
		cli.rebuildPeersLocked()
		cli.mu.Unlock()
	}

	t.Run("lan_wins_at_t0_without_dialing_tailscale", func(t *testing.T) {
		srv, cli, transports, lanAddr := setupDual(t)
		setClientLANAddrs(cli.Node, srv.Node.id, []string{lanAddr})
		beforeTSDials := cli.backend.dials.Load()

		conn, err := cli.Node.DialBulk(srv.Node.id)
		if err != nil {
			t.Fatalf("DialBulk: %v", err)
		}
		defer conn.Close()
		assertEcho(t, conn)
		if got := <-transports; got != "lan" {
			t.Fatalf("transport = %q, want lan", got)
		}
		if cli.backend.dials.Load() != beforeTSDials {
			t.Fatalf("Tailscale was unnecessarily dialed when LAN won immediately")
		}
	})

	t.Run("lan_fast_fail_launches_tailscale_immediately", func(t *testing.T) {
		srv, cli, transports, _ := setupDual(t)
		cli.Node.happyEyeballsHeadStart = 2 * time.Second
		cli.Node.lanDial = func(context.Context, string) (net.Conn, error) {
			return nil, errors.New("connection refused")
		}
		setClientLANAddrs(cli.Node, srv.Node.id, []string{"192.168.88.99:7443"})

		start := time.Now()
		conn, err := cli.Node.DialBulk(srv.Node.id)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("DialBulk fast-fail fallback: %v", err)
		}
		defer conn.Close()
		assertEcho(t, conn)
		if got := <-transports; got != "tailscale" {
			t.Fatalf("transport = %q, want tailscale", got)
		}
		if elapsed >= 500*time.Millisecond {
			t.Fatalf("LAN fast-fail waited for 2s head-start timer: elapsed=%v", elapsed)
		}
		// Failed LAN address must now be in generation-scoped negative cache.
		cli.Node.mu.Lock()
		negCount := len(cli.Node.run.lanNegCache)
		cli.Node.mu.unlockQuiet()
		if negCount != 1 {
			t.Fatalf("expected 1 lanNegCache entry, got %d", negCount)
		}
	})

	t.Run("stalled_lan_races_tailscale_and_closes_loser_cleanly", func(t *testing.T) {
		srv, cli, transports, _ := setupDual(t)
		cli.Node.happyEyeballsHeadStart = 40 * time.Millisecond
		var loserCanceled atomic.Bool
		cli.Node.lanDial = func(ctx context.Context, _ string) (net.Conn, error) {
			<-ctx.Done()
			loserCanceled.Store(true)
			return nil, ctx.Err()
		}
		setClientLANAddrs(cli.Node, srv.Node.id, []string{"192.168.88.200:7443"})

		conn, err := cli.Node.DialBulk(srv.Node.id)
		if err != nil {
			t.Fatalf("DialBulk stalled LAN fallback: %v", err)
		}
		defer conn.Close()
		assertEcho(t, conn)
		if got := <-transports; got != "tailscale" {
			t.Fatalf("transport = %q, want tailscale", got)
		}
		await(t, func() bool { return loserCanceled.Load() })
	})

	t.Run("lan_spki_mismatch_recorded_and_tailscale_fallback_verifies_real_host", func(t *testing.T) {
		srv, cli, transports, _ := setupDual(t)
		// Stand up a rogue TLS 1.3 LAN listener with a DIFFERENT Ed25519 certificate!
		rogueCert := mustTestIdentity(t)
		rogueLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer rogueLn.Close()
		rogueTLS := tls.NewListener(rogueLn, &tls.Config{
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{rogueCert},
			NextProtos:   []string{"http/1.1"},
		})
		go func() {
			for {
				c, err := rogueTLS.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					_ = c.(*tls.Conn).Handshake()
				}()
			}
		}()

		var mismatchAddr string
		var mismatchMu sync.Mutex
		cli.Node.onLANSPKIMismatch = func(_, addr string) {
			mismatchMu.Lock()
			mismatchAddr = addr
			mismatchMu.Unlock()
		}
		setClientLANAddrs(cli.Node, srv.Node.id, []string{rogueLn.Addr().String()})

		conn, err := cli.Node.DialBulk(srv.Node.id)
		if err != nil {
			t.Fatalf("Tailscale fallback after LAN SPKI mismatch failed: %v", err)
		}
		defer conn.Close()
		assertEcho(t, conn)
		if got := <-transports; got != "tailscale" {
			t.Fatalf("transport = %q, want tailscale", got)
		}
		await(t, func() bool { return cli.Node.lanSPKIMismatches.Load() >= 1 })
		mismatchMu.Lock()
		gotAddr := mismatchAddr
		mismatchMu.Unlock()
		if gotAddr != rogueLn.Addr().String() {
			t.Fatalf("mismatch addr = %q, want %q", gotAddr, rogueLn.Addr().String())
		}
	})
}

func TestTrustedToUnrecognizedMidSessionTeardownLeavesTailscaleAlive(t *testing.T) {
	network := newNetwork()
	ingress, transports := transportTrackingIngress(t)
	srv := startNode(t, network, "roam-srv", "", ingress)

	var trustedNow atomic.Bool
	trustedNow.Store(true)
	srv.Node.lanDisableMDNS = true
	srv.Node.lanListenAddrOverride = "127.0.0.1:0"
	srv.Node.evaluateLANInterfaces = func(salt []byte, _ []TrustedNetwork) []interfaceTrustDecision {
		sub := netip.MustParsePrefix("192.168.99.0/24")
		gw := netip.MustParseAddr("192.168.99.1")
		ok := trustedNow.Load()
		return []interfaceTrustDecision{{
			IfaceIndex:    1,
			IfaceName:     "wlan0",
			LocalAddrs:    []netip.Prefix{netip.MustParsePrefix("192.168.99.10/24")},
			Subnet:        sub,
			GatewayIP:     gw,
			GatewayMAC:    "aa:bb:cc:dd:ee:99",
			FingerprintID: lanNetworkFingerprint(salt, "aa:bb:cc:dd:ee:99", gw, sub),
			Trusted:       ok,
			Eligible:      ok,
		}}
	}
	if err := srv.Node.SetLANEnabled(true); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return srv.Node.Status().LAN.State == "online" && srv.Node.Status().LAN.Port != 0 })

	cli := startController(t, network, "roam-cli")
	pairController(t, cli, srv)
	if err := cli.Node.SetLANEnabled(true); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return cli.Node.Status().LAN.State == "online" })

	// 1. Open a Tailscale stream first (no LAN addrs injected yet).
	tsConn, err := cli.Node.DialBulk(srv.Node.id)
	if err != nil {
		t.Fatalf("TS dial: %v", err)
	}
	defer tsConn.Close()
	assertEcho(t, tsConn)
	if got := <-transports; got != "tailscale" {
		t.Fatalf("first stream transport = %q, want tailscale", got)
	}

	// 2. Inject LAN addr and open a concurrent LAN stream!
	lanAddr := fmt.Sprintf("127.0.0.1:%d", srv.Node.Status().LAN.Port)
	cli.Node.mu.Lock()
	cli.Node.run.lanPeers[srv.Node.id] = lanPeerEntry{
		instanceID: srv.Node.id,
		addrs:      []string{lanAddr},
		lanGen:     cli.Node.run.lan.gen,
		lastSeen:   time.Now(),
	}
	cli.Node.mu.Unlock()
	lanConn, err := cli.Node.DialBulk(srv.Node.id)
	if err != nil {
		t.Fatalf("LAN dial: %v", err)
	}
	defer lanConn.Close()
	assertEcho(t, lanConn)
	if got := <-transports; got != "lan" {
		t.Fatalf("second stream transport = %q, want lan", got)
	}

	// 3. Host moves onto an unrecognized network -> LAN immediately tears down,
	//    LAN stream closes, AND Tailscale stream stays 100% alive!
	trustedNow.Store(false)
	srv.Node.lanListenAddrOverride = ""
	srv.Node.onNetworkChanged(srv.Node.run)
	await(t, func() bool { return srv.Node.Status().LAN.State == "suspended_unrecognized" })

	assertClosed(t, lanConn)
	assertEcho(t, tsConn)
	if st := srv.Node.Status(); st.State != "online" || st.Tailscale.State != "online" {
		t.Fatalf("unrecognized network broke Tailscale: state=%q ts=%q", st.State, st.Tailscale.State)
	}
}
