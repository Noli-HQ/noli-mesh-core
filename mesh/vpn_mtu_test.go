//go:build unix

package mesh

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/netcheck"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tstun"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/views"
)

func TestMeshIPv4Addresses(t *testing.T) {
	v4 := netip.MustParseAddr("100.64.0.1")
	v6 := netip.MustParseAddr("fd7a:115c:a1e0::1")
	if got := meshIPv4Addresses([]netip.Addr{v6, v4}); !slices.Equal(got, []string{"100.64.0.1:7443"}) {
		t.Fatalf("mesh addresses = %v, want only IPv4", got)
	}
	if got := meshIPv4Addresses([]netip.Addr{v6}); len(got) != 0 {
		t.Fatalf("IPv6-only peer has dialable addresses: %v", got)
	}
	node := new(Node)
	_, err := node.dialAddresses(context.Background(), nil, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "this tailnet disables IPv4; Noli Mesh needs it") {
		t.Fatalf("IPv6-only peer error = %v", err)
	}
}

// The production backend leaves Addresses empty for IPv6-only devices.
type ipv4DiscoveryBackend struct {
	*testBackend
	withoutIPv4 []networkPeer
}

func (b *ipv4DiscoveryBackend) peers(ctx context.Context) ([]networkPeer, error) {
	peers, err := b.testBackend.peers(ctx)
	if err != nil {
		return nil, err
	}
	return append(peers, b.withoutIPv4...), nil
}

func TestDiscoveryIPv4WarningLifecycle(t *testing.T) {
	network := newNetwork()
	h, err := OpenController(privateTemp(t), "controller")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.close)
	missing := []networkPeer{{ID: "ipv6-only", Online: true}, {ID: "ipv6-only-offline"}}
	var backend *ipv4DiscoveryBackend
	h.newBackend = func() networkBackend {
		backend = &ipv4DiscoveryBackend{
			testBackend: &testBackend{network: network, id: "controller"},
			withoutIPv4: missing,
		}
		return backend
	}
	if err := h.Enable(false); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return h.Status().State == "online" })
	const warning = "2 tailnet devices have no IPv4 address; Noli Mesh needs Tailscale IPv4 enabled"
	assertWarning := func(wantPeers int) {
		t.Helper()
		status := h.Status()
		if status.State != "online" || status.Error == nil || *status.Error != warning {
			t.Fatalf("discovery status = %s, error %v; want online with IPv4 policy warning", status.State, status.Error)
		}
		if len(status.Peers) != wantPeers || len(status.Servers) != 0 || len(status.Controllers) != 0 || len(status.Pairings) != 0 {
			t.Fatalf("discovery invented peers or grants: %+v", status)
		}
	}
	if err := h.Discover(); err != nil {
		t.Fatalf("IPv6-only discovery failed: %v", err)
	}
	assertWarning(0)
	if backend.dials.Load() != 0 {
		t.Fatal("discovery dialled an IPv6-only device")
	}

	server := startNode(t, network, "real-server", "", "")
	if err := h.Discover(); err != nil {
		t.Fatal(err)
	}
	assertWarning(1)
	peer := h.Status().Peers[0]
	if peer.PeerID != server.backend.id || peer.InstanceID != server.Node.id || !peer.Online || peer.Paired {
		t.Fatalf("partial discovery lost the real unpaired application identity: %+v", peer)
	}
	backend.withoutIPv4 = nil
	if err := h.Discover(); err != nil {
		t.Fatal(err)
	}
	if status := h.Status(); status.Error != nil || len(status.Peers) != 1 || !status.Peers[0].Online {
		t.Fatalf("clean discovery did not clear only the warning: %+v", status)
	}

	// A real failed save takes priority, and a later clean discovery must not
	// clear that error along with the IPv4 warning. Because unchanged discovery
	// passes skip redundant state writes, add a peer so the pass has a genuine
	// state delta to persist.
	extra := startNode(t, network, "real-server-2", "", "")
	backend.withoutIPv4 = missing
	h.mu.Lock()
	h.store.syncFile = persistenceSyncFault(false)
	h.mu.Unlock()
	err = h.Discover()
	h.mu.Lock()
	h.store.syncFile = nil
	h.mu.Unlock()
	extra.close()
	assertPersistenceError(t, err, false)
	assertPersistenceStatus := func() {
		t.Helper()
		status := h.Status()
		if status.State != "online" || status.Error == nil || *status.Error != persistenceErrorMessage(false) {
			t.Fatalf("discovery warning replaced persistence error: %+v", status)
		}
	}
	assertPersistenceStatus()
	backend.withoutIPv4 = nil
	if err := h.Discover(); err != nil {
		t.Fatal(err)
	}
	assertPersistenceStatus()
	backend.withoutIPv4 = missing
	if err := h.Discover(); err != nil {
		t.Fatal(err)
	}
	assertPersistenceStatus()

	if err := h.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if status := h.Status(); status.Error != nil {
		t.Fatalf("offline status exposed the discovery warning: %+v", status)
	}
	if err := h.Enable(false); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return h.Status().State == "online" })
	if status := h.Status(); status.Error != nil {
		t.Fatalf("new backend run retained the old discovery warning: %+v", status)
	}
	if err := h.Discover(); err != nil {
		t.Fatal(err)
	}
	assertWarning(1)
}

type directDiscoOpts struct {
	client       *local.Client
	peerClient   *local.Client
	server       *tsnet.Server
	peerServer   *tsnet.Server
	control      *testcontrol.Server
	peerIP       netip.Addr
	selfKey      key.NodePublic
	peerKey      key.NodePublic
	readyTimeout time.Duration
	pingTimeout  time.Duration
	perPing      time.Duration
	pollInterval time.Duration
	pingFn       func(context.Context, netip.Addr, tailcfg.PingType) (*ipnstate.PingResult, error)
	netcheckFn   func(context.Context) (*netcheck.Report, error)
}

const (
	defaultDirectDiscoReadyTimeout = 30 * time.Second
	defaultDirectDiscoPingTimeout  = 30 * time.Second
	defaultDirectDiscoPerPing      = 2 * time.Second
	defaultDirectDiscoPollInterval = 25 * time.Millisecond
	directDiscoStatusRPCTimeout    = 2 * time.Second
)

func resolveControlNodeByIP(control *testcontrol.Server, ip netip.Addr) *tailcfg.Node {
	if control == nil || !ip.IsValid() {
		return nil
	}
	for _, n := range control.AllNodes() {
		if n == nil {
			continue
		}
		for _, pfx := range n.Addresses {
			if pfx.Addr() == ip {
				return n
			}
		}
	}
	return nil
}

func findPeerStatusByIP(st *ipnstate.Status, ip netip.Addr) *ipnstate.PeerStatus {
	if st == nil || !ip.IsValid() {
		return nil
	}
	for _, peer := range st.Peer {
		if peer != nil && slices.Contains(peer.TailscaleIPs, ip) {
			return peer
		}
	}
	return nil
}

func findPeerStatusByKeyOrIPs(st *ipnstate.Status, pk key.NodePublic, ips []netip.Addr) *ipnstate.PeerStatus {
	if st == nil {
		return nil
	}
	if !pk.IsZero() {
		if peer := st.Peer[pk]; peer != nil {
			return peer
		}
		for _, peer := range st.Peer {
			if peer != nil && peer.PublicKey == pk {
				return peer
			}
		}
	}
	for _, ip := range ips {
		if peer := findPeerStatusByIP(st, ip); peer != nil {
			return peer
		}
	}
	return nil
}

// checkDirectDiscoReady runs Phase 1 bounded readiness checks before issuing
// PingDisco. Every LocalAPI RPC uses a bounded sub-context derived from ctx.
func checkDirectDiscoReady(ctx context.Context, opts directDiscoOpts) (bool, string) {
	if opts.client == nil {
		return false, "nil client"
	}
	statusRPC := func(c *local.Client) (*ipnstate.Status, error) {
		subCtx, cancel := context.WithTimeout(ctx, directDiscoStatusRPCTimeout)
		defer cancel()
		return c.Status(subCtx)
	}
	peerByIDRPC := func(c *local.Client, id tailcfg.NodeID) (*tailcfg.Node, error) {
		subCtx, cancel := context.WithTimeout(ctx, directDiscoStatusRPCTimeout)
		defer cancel()
		return c.PeerByID(subCtx, id)
	}

	st, err := statusRPC(opts.client)
	if err != nil {
		return false, fmt.Sprintf("client.Status error: %v", err)
	}
	if st == nil || st.Self == nil {
		return false, "client status missing Self"
	}
	if len(st.Self.Addrs) == 0 || st.Self.Relay == "" {
		return false, fmt.Sprintf("client Self not ready (addrs=%d relay=%q)", len(st.Self.Addrs), st.Self.Relay)
	}
	peer := findPeerStatusByIP(st, opts.peerIP)
	if peer == nil {
		return false, fmt.Sprintf("peer %v missing from client status", opts.peerIP)
	}
	if !peer.InNetworkMap || !peer.InMagicSock || peer.Relay == "" {
		return false, fmt.Sprintf("client peer %v not ready (inNetmap=%v inMagicSock=%v relay=%q)",
			opts.peerIP, peer.InNetworkMap, peer.InMagicSock, peer.Relay)
	}
	peerNode, err := peerByIDRPC(opts.client, peer.NodeID)
	if err != nil || peerNode == nil {
		return false, fmt.Sprintf("client.PeerByID(%v) error: %v", peer.NodeID, err)
	}
	if peerNode.DiscoKey.IsZero() || len(peerNode.Endpoints) == 0 {
		return false, fmt.Sprintf("client PeerByID(%v) missing disco/endpoints (discoZero=%v endpoints=%d)",
			peer.NodeID, peerNode.DiscoKey.IsZero(), len(peerNode.Endpoints))
	}

	selfKey := opts.selfKey
	if selfKey.IsZero() {
		selfKey = st.Self.PublicKey
	}
	peerKey := opts.peerKey
	if peerKey.IsZero() {
		peerKey = peer.PublicKey
	}

	var ctrlSelf, ctrlPeer *tailcfg.Node
	if opts.control != nil {
		if peerKey.IsZero() {
			if n := resolveControlNodeByIP(opts.control, opts.peerIP); n != nil {
				peerKey = n.Key
			}
		}
		if !peerKey.IsZero() {
			ctrlPeer = opts.control.Node(peerKey)
		}
		if ctrlPeer == nil {
			return false, "control missing peer node"
		}
		if ctrlPeer.DiscoKey.IsZero() || len(ctrlPeer.Endpoints) == 0 || ctrlPeer.HomeDERP == 0 {
			return false, fmt.Sprintf("control peer not ready (discoZero=%v endpoints=%d homeDERP=%d)",
				ctrlPeer.DiscoKey.IsZero(), len(ctrlPeer.Endpoints), ctrlPeer.HomeDERP)
		}
		if peerNode.DiscoKey != ctrlPeer.DiscoKey {
			return false, fmt.Sprintf("client peer DiscoKey mismatch (local=%s control=%s)",
				peerNode.DiscoKey.ShortString(), ctrlPeer.DiscoKey.ShortString())
		}
		if selfKey.IsZero() && len(st.Self.TailscaleIPs) > 0 {
			if n := resolveControlNodeByIP(opts.control, st.Self.TailscaleIPs[0]); n != nil {
				selfKey = n.Key
			}
		}
		if !selfKey.IsZero() {
			ctrlSelf = opts.control.Node(selfKey)
		}
		if ctrlSelf == nil {
			return false, "control missing self node"
		}
		if ctrlSelf.DiscoKey.IsZero() || len(ctrlSelf.Endpoints) == 0 || ctrlSelf.HomeDERP == 0 {
			return false, fmt.Sprintf("control self not ready (discoZero=%v endpoints=%d homeDERP=%d)",
				ctrlSelf.DiscoKey.IsZero(), len(ctrlSelf.Endpoints), ctrlSelf.HomeDERP)
		}
	}

	if opts.peerClient != nil {
		pst, err := statusRPC(opts.peerClient)
		if err != nil {
			return false, fmt.Sprintf("peerClient.Status error: %v", err)
		}
		if pst == nil || pst.Self == nil {
			return false, "peerClient status missing Self"
		}
		if len(pst.Self.Addrs) == 0 || pst.Self.Relay == "" {
			return false, fmt.Sprintf("peerClient Self not ready (addrs=%d relay=%q)", len(pst.Self.Addrs), pst.Self.Relay)
		}
		selfOnPeer := findPeerStatusByKeyOrIPs(pst, selfKey, st.Self.TailscaleIPs)
		if selfOnPeer == nil {
			return false, "self missing from peerClient status"
		}
		if !selfOnPeer.InNetworkMap || !selfOnPeer.InMagicSock || selfOnPeer.Relay == "" {
			return false, fmt.Sprintf("peerClient self entry not ready (inNetmap=%v inMagicSock=%v relay=%q)",
				selfOnPeer.InNetworkMap, selfOnPeer.InMagicSock, selfOnPeer.Relay)
		}
		selfNodeOnPeer, err := peerByIDRPC(opts.peerClient, selfOnPeer.NodeID)
		if err != nil || selfNodeOnPeer == nil {
			return false, fmt.Sprintf("peerClient.PeerByID(%v) error: %v", selfOnPeer.NodeID, err)
		}
		if selfNodeOnPeer.DiscoKey.IsZero() || len(selfNodeOnPeer.Endpoints) == 0 {
			return false, fmt.Sprintf("peerClient PeerByID(%v) missing disco/endpoints (discoZero=%v endpoints=%d)",
				selfOnPeer.NodeID, selfNodeOnPeer.DiscoKey.IsZero(), len(selfNodeOnPeer.Endpoints))
		}
		if ctrlSelf != nil && selfNodeOnPeer.DiscoKey != ctrlSelf.DiscoKey {
			return false, fmt.Sprintf("peerClient self DiscoKey mismatch (peer=%s control=%s)",
				selfNodeOnPeer.DiscoKey.ShortString(), ctrlSelf.DiscoKey.ShortString())
		}
	}

	return true, ""
}

func formatNetcheckReport(rep *netcheck.Report) string {
	if rep == nil {
		return "<nil>"
	}
	return fmt.Sprintf("{UDP:%v IPv4:%v IPv6:%v PreferredDERP:%d GlobalV4:%v GlobalV6:%v RegionLatency:%v}",
		rep.UDP, rep.IPv4, rep.IPv6, rep.PreferredDERP, rep.GlobalV4, rep.GlobalV6, rep.RegionLatency)
}

func collectBoundedNetcheck(ctx context.Context, client *local.Client, srv *tsnet.Server, override func(context.Context) (*netcheck.Report, error)) (*netcheck.Report, string, error) {
	if override != nil {
		rep, err := override(ctx)
		return rep, "override", err
	}
	if srv != nil {
		if sys := srv.Sys(); sys != nil {
			if mc, ok := sys.MagicSock.GetOK(); ok && mc != nil {
				if rep := mc.GetLastNetcheckReport(ctx); rep != nil {
					return rep, "magicsock", nil
				}
			}
		}
	}
	if client == nil {
		return nil, "none", nil
	}
	dm, err := client.CurrentDERPMap(ctx)
	if err != nil {
		return nil, "standalone", fmt.Errorf("CurrentDERPMap: %w", err)
	}
	nc := &netcheck.Client{
		NetMon:              netmon.NewStatic(),
		SkipExternalNetwork: true,
		Logf:                logger.Discard,
	}
	ncCtx, ncCancel := context.WithCancel(ctx)
	defer ncCancel()
	if err := nc.Standalone(ncCtx, ""); err != nil {
		return nil, "standalone", fmt.Errorf("netcheck.Standalone: %w", err)
	}
	rep, err := nc.GetReport(ncCtx, dm, nil)
	if err != nil {
		return nil, "standalone", fmt.Errorf("netcheck.GetReport: %w", err)
	}
	return rep, "standalone", nil
}

func formatDirectDiscoDiagnostics(opts directDiscoOpts, phase, reason string, attempts int, lastPong *ipnstate.PingResult, lastErr error) string {
	var b strings.Builder
	fmt.Fprintf(&b, "phase=%s reason=%q peerIP=%v attempts=%d lastErr=%v", phase, reason, opts.peerIP, attempts, lastErr)
	if lastPong != nil {
		fmt.Fprintf(&b, " lastPong={Endpoint:%q DERPRegionID:%d Err:%q}", lastPong.Endpoint, lastPong.DERPRegionID, lastPong.Err)
	} else {
		b.WriteString(" lastPong=<nil>")
	}

	diagCtx, diagCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer diagCancel()

	var selfKey, peerKey key.NodePublic
	selfKey = opts.selfKey
	peerKey = opts.peerKey
	var selfIPs []netip.Addr

	dumpClient := func(label string, c *local.Client, matchPeer func(*ipnstate.Status) *ipnstate.PeerStatus) {
		if c == nil {
			fmt.Fprintf(&b, "\n  %s: <nil>", label)
			return
		}
		subCtx, cancel := context.WithTimeout(diagCtx, time.Second)
		st, err := c.Status(subCtx)
		cancel()
		if err != nil || st == nil {
			fmt.Fprintf(&b, "\n  %s: Status err=%v", label, err)
			return
		}
		var selfAddrs []string
		var selfRelay string
		if st.Self != nil {
			selfAddrs = st.Self.Addrs
			selfRelay = st.Self.Relay
			if label == "client" {
				if selfKey.IsZero() {
					selfKey = st.Self.PublicKey
				}
				selfIPs = st.Self.TailscaleIPs
			}
		}
		fmt.Fprintf(&b, "\n  %s: BackendState=%q Self.Addrs=%v Self.Relay=%q", label, st.BackendState, selfAddrs, selfRelay)
		peer := matchPeer(st)
		if peer == nil {
			b.WriteString(" targetPeer=<missing>")
			return
		}
		if label == "client" && peerKey.IsZero() {
			peerKey = peer.PublicKey
		}
		fmt.Fprintf(&b, " targetPeer={InNetworkMap:%v InMagicSock:%v CurAddr:%q Relay:%q Online:%v}",
			peer.InNetworkMap, peer.InMagicSock, peer.CurAddr, peer.Relay, peer.Online)
		pCtx, pCancel := context.WithTimeout(diagCtx, time.Second)
		node, pErr := c.PeerByID(pCtx, peer.NodeID)
		pCancel()
		if pErr != nil || node == nil {
			fmt.Fprintf(&b, " PeerByID(%v)=err(%v)", peer.NodeID, pErr)
			return
		}
		fmt.Fprintf(&b, " PeerByID={DiscoKey:%s Endpoints:%v}", node.DiscoKey.ShortString(), node.Endpoints)
	}

	dumpNetcheck := func(label string, c *local.Client, srv *tsnet.Server, override func(context.Context) (*netcheck.Report, error)) {
		ncCtx, ncCancel := context.WithTimeout(diagCtx, time.Second)
		rep, source, err := collectBoundedNetcheck(ncCtx, c, srv, override)
		ncCancel()
		if err != nil {
			fmt.Fprintf(&b, "\n  %s.netcheck(%s): err=%v", label, source, err)
			return
		}
		if rep == nil {
			fmt.Fprintf(&b, "\n  %s.netcheck(%s): <unavailable>", label, source)
			return
		}
		fmt.Fprintf(&b, "\n  %s.netcheck(%s): %s", label, source, formatNetcheckReport(rep))
	}

	dumpClient("client", opts.client, func(st *ipnstate.Status) *ipnstate.PeerStatus {
		return findPeerStatusByIP(st, opts.peerIP)
	})
	dumpNetcheck("client", opts.client, opts.server, opts.netcheckFn)
	if opts.peerClient != nil || opts.peerServer != nil {
		dumpClient("peerClient", opts.peerClient, func(st *ipnstate.Status) *ipnstate.PeerStatus {
			return findPeerStatusByKeyOrIPs(st, selfKey, selfIPs)
		})
		dumpNetcheck("peerClient", opts.peerClient, opts.peerServer, nil)
	}
	if opts.control != nil {
		if peerKey.IsZero() {
			if n := resolveControlNodeByIP(opts.control, opts.peerIP); n != nil {
				peerKey = n.Key
			}
		}
		dumpControlNode := func(label string, k key.NodePublic) {
			if k.IsZero() {
				fmt.Fprintf(&b, "\n  control.%s: <unknown key>", label)
				return
			}
			n := opts.control.Node(k)
			if n == nil {
				fmt.Fprintf(&b, "\n  control.%s: <nil>", label)
				return
			}
			fmt.Fprintf(&b, "\n  control.%s: DiscoKey=%s Endpoints=%v HomeDERP=%d",
				label, n.DiscoKey.ShortString(), n.Endpoints, n.HomeDERP)
		}
		dumpControlNode("self", selfKey)
		dumpControlNode("peer", peerKey)
	}
	return b.String()
}

// awaitDirectDiscoErr waits for mutual control/netmap/magicsock readiness
// (Phase 1) and then runs bounded per-attempt PingDisco RPCs until a direct
// UDP endpoint is confirmed (Phase 2).
func awaitDirectDiscoErr(ctx context.Context, opts directDiscoOpts) (*ipnstate.PingResult, error) {
	if opts.readyTimeout <= 0 {
		opts.readyTimeout = defaultDirectDiscoReadyTimeout
	}
	if opts.pingTimeout <= 0 {
		opts.pingTimeout = defaultDirectDiscoPingTimeout
	}
	if opts.perPing <= 0 {
		opts.perPing = defaultDirectDiscoPerPing
	}
	if opts.pollInterval <= 0 {
		opts.pollInterval = defaultDirectDiscoPollInterval
	}
	pingFn := opts.pingFn
	if pingFn == nil {
		if opts.client == nil {
			return nil, fmt.Errorf("awaitDirectDisco requires client or pingFn")
		}
		pingFn = opts.client.Ping
	}

	if opts.client != nil {
		readyCtx, readyCancel := context.WithTimeout(ctx, opts.readyTimeout)
		defer readyCancel()
		var lastReason string
		for {
			ready, reason := checkDirectDiscoReady(readyCtx, opts)
			if ready {
				break
			}
			lastReason = reason
			if readyCtx.Err() != nil {
				return nil, fmt.Errorf("direct disco readiness timed out: %s",
					formatDirectDiscoDiagnostics(opts, "phase1_readiness", lastReason, 0, nil, readyCtx.Err()))
			}
			timer := time.NewTimer(opts.pollInterval)
			select {
			case <-readyCtx.Done():
				timer.Stop()
				return nil, fmt.Errorf("direct disco readiness timed out: %s",
					formatDirectDiscoDiagnostics(opts, "phase1_readiness", lastReason, 0, nil, readyCtx.Err()))
			case <-timer.C:
			}
		}
	}

	pingBudgetCtx, pingBudgetCancel := context.WithTimeout(ctx, opts.pingTimeout)
	defer pingBudgetCancel()
	var (
		attempts int
		lastPong *ipnstate.PingResult
		lastErr  error
	)
	for {
		if pingBudgetCtx.Err() != nil {
			break
		}
		attempts++
		pctx, pcancel := context.WithTimeout(pingBudgetCtx, opts.perPing)
		pong, err := pingFn(pctx, opts.peerIP, tailcfg.PingDisco)
		pcancel()
		lastPong, lastErr = pong, err
		if err == nil && pong != nil && pong.Err == "" && pong.Endpoint != "" {
			return pong, nil
		}
		if pingBudgetCtx.Err() != nil {
			break
		}
		timer := time.NewTimer(opts.pollInterval)
		select {
		case <-pingBudgetCtx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	return nil, fmt.Errorf("direct disco path was not discovered: %s",
		formatDirectDiscoDiagnostics(opts, "phase2_ping", "no direct endpoint", attempts, lastPong, lastErr))
}

func awaitDirectDisco(t *testing.T, ctx context.Context, opts directDiscoOpts) *ipnstate.PingResult {
	t.Helper()
	pong, err := awaitDirectDiscoErr(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	return pong
}

// TestVPNTunnelLargeTransfer uses two real tsnet nodes and a private control,
// DERP and STUN server. In generic Unix CI it exercises unchunked full-duplex
// 8.8 MB bidirectional transfer over a direct disco path. In a disposable Linux
// network namespace, set NOLI_MESH_TEST_VPN_LINK=1 to lower the egress MTU to
// 1280 after both nodes start (fragment dropping is installed by
// scripts/smoke/vpn-mtu-linux.sh); the 1280-byte control run must fail while
// the default 1200-byte run must pass.
func TestVPNTunnelLargeTransfer(t *testing.T) {
	privileged := os.Getenv("NOLI_MESH_TEST_VPN_LINK") == "1"
	control := startTestControl(t)
	a := startPolicyRun(t, privateTemp(t), control.HTTPTestServer.URL)
	b := startPolicyRun(t, privateTemp(t), control.HTTPTestServer.URL)
	a.await("online")
	b.await("online")
	v4, _ := b.backend.server.TailscaleIPs()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	client, err := a.backend.localClient()
	if err != nil {
		t.Fatal(err)
	}
	peerClient, err := b.backend.localClient()
	if err != nil {
		t.Fatal(err)
	}
	// Require a real direct path before transferring, so DERP cannot conceal a
	// black-holed UDP path. Its small disco packets fit either MTU.
	awaitDirectDisco(t, ctx, directDiscoOpts{
		client:     client,
		peerClient: peerClient,
		server:     a.backend.server,
		peerServer: b.backend.server,
		control:    control,
		peerIP:     v4,
	})
	if privileged {
		for _, name := range []string{"lo", "eth0"} {
			if output, err := exec.Command("ip", "link", "set", "dev", name, "mtu", "1280").CombinedOutput(); err != nil {
				t.Fatalf("lower disposable interface MTU: %v: %s", err, output)
			}
		}
		t.Log("egress MTU lowered to 1280 after both tsnet nodes started; IP fragments are dropped by the namespace harness")
	}
	listener, err := b.backend.listen()
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	payload := bytes.Repeat([]byte("Noli VPN MTU transfer\n"), 400000)
	transferTimeout := 45 * time.Second
	if privileged {
		transferTimeout = 15 * time.Second
	}
	result := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			result <- err
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(transferTimeout))
		// Full-duplex unchunked transfer: both sides stream the entire 8.8 MB
		// payload concurrently, qualifying both VPN MTU sizing and Tailscale's
		// 3c0508fa outbound-queue deadlock fix in v1.106.8.
		writeErr := make(chan error, 1)
		go func() {
			_, err := io.Copy(conn, bytes.NewReader(payload))
			writeErr <- err
		}()
		srvGot := make([]byte, len(payload))
		_, readErr := io.ReadFull(conn, srvGot)
		wErr := <-writeErr
		if readErr != nil {
			result <- readErr
			return
		}
		if wErr != nil {
			result <- wErr
			return
		}
		if !bytes.Equal(srvGot, payload) {
			result <- io.ErrUnexpectedEOF
			return
		}
		result <- nil
	}()
	conn, err := a.backend.dial(ctx, net.JoinHostPort(v4.String(), meshPort))
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(transferTimeout))
	cliWriteErr := make(chan error, 1)
	go func() {
		_, err := io.Copy(conn, bytes.NewReader(payload))
		cliWriteErr <- err
	}()
	got := make([]byte, len(payload))
	nRead, cliReadErr := io.ReadFull(conn, got)
	wErr := <-cliWriteErr
	srvErr := <-result
	conn.Close()
	if cliReadErr != nil {
		t.Fatalf("transfer read at %d/%d bytes: %v (write=%v server=%v)", nRead, len(payload), cliReadErr, wErr, srvErr)
	}
	if wErr != nil {
		t.Fatalf("transfer write failed: %v (server=%v)", wErr, srvErr)
	}
	if srvErr != nil {
		t.Fatalf("server transfer failed: %v", srvErr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("bidirectional transfer corrupted data")
	}
	// Preserve the completion-time no-DERP assertion in both privileged and
	// generic CI runs: magicsock's populatePeerStatus computes CurAddr directly
	// from the current sending path, so polling after completion could let a
	// post-transfer direct recovery mask a DERP fallback.
	status, err := client.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, peer := range status.Peer {
		if slices.Contains(peer.TailscaleIPs, v4) && peer.CurAddr != "" {
			t.Logf("VPN_MTU_TRANSFER_OK: %d bytes in each direction, direct path %s", len(payload), peer.CurAddr)
			return
		}
	}
	if privileged {
		t.Fatal("transfer fell back to DERP instead of using the constrained direct path")
	}
	t.Fatal("transfer fell back to DERP instead of using the direct path")
}

func TestDiscoveryIgnoresFunnelRelayWithoutIPv4(t *testing.T) {
	v4 := netip.MustParseAddr("100.64.0.9")
	relayV6 := netip.MustParseAddr("fd7a:115c:a1e0:efe3::1")
	userV6 := netip.MustParseAddr("fd7a:115c:a1e0::99")
	tags := views.SliceOf([]string{"tag:ingress"})

	// Dual-stack peer must remain dialable and never be marked as a Funnel relay
	// even if lookup would report UnsignedPeerAPIOnly.
	dualKey := key.NewNode().Public()
	dualStatus := &ipnstate.Status{
		MagicDNSSuffix: "example.ts.net",
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			dualKey: {
				ID: "dual-funnel-name", PublicKey: dualKey, HostName: "funnel-ingress-node",
				DNSName: "funnel-ingress-node.tailscale.com.", ShareeNode: true,
				Tags: &tags, Online: true, TailscaleIPs: []netip.Addr{v4, relayV6},
			},
		},
	}
	dualPeers := (&tailscaleBackend{}).tailscalePeersWithLookup(context.Background(), dualStatus, func(context.Context, key.NodePublic) (*tailcfg.Node, bool) {
		return &tailcfg.Node{UnsignedPeerAPIOnly: true}, true
	})
	if len(dualPeers) != 1 || dualPeers[0].funnelRelay || !slices.Equal(dualPeers[0].Addresses, []string{"100.64.0.9:7443"}) {
		t.Fatalf("dual-stack peer misclassified: %+v", dualPeers)
	}

	// Build >512 IPv6-only Funnel relay networkPeers (verifying discoverLocked
	// excludes them from both withoutIPv4 and the 512-peer probe cap).
	relays := make([]networkPeer, 0, 602)
	for i := range 600 {
		relays = append(relays, networkPeer{
			ID:          fmt.Sprintf("000-funnel-relay-%03d", i),
			Online:      true,
			funnelRelay: true,
		})
	}

	network := newNetwork()
	h, err := OpenController(privateTemp(t), "controller")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.close)
	var backend *ipv4DiscoveryBackend
	h.newBackend = func() networkBackend {
		backend = &ipv4DiscoveryBackend{
			testBackend: &testBackend{network: network, id: "controller"},
			withoutIPv4: slices.Clone(relays),
		}
		return backend
	}
	if err := h.Enable(false); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return h.Status().State == "online" })

	server := startNode(t, network, "z-real-server", "", "")
	if err := h.Discover(); err != nil {
		t.Fatal(err)
	}
	st := h.Status()
	if st.Error != nil {
		t.Fatalf("Funnel relay peers triggered spurious IPv4 warning: %q", *st.Error)
	}
	if len(st.Peers) != 1 || st.Peers[0].InstanceID != server.Node.id || !st.Peers[0].Online {
		t.Fatalf("Funnel relays crowded out real server from discovery: %+v", st.Peers)
	}

	// Adding a genuine IPv6-only user device alongside the 600 relays must warn for exactly 1 device.
	userKey := key.NewNode().Public()
	shareeKey := key.NewNode().Public()
	tsBackend := &tailscaleBackend{}
	userStatus := &ipnstate.Status{
		MagicDNSSuffix: "example.ts.net",
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			userKey: {
				ID: "user-ipv6-only", PublicKey: userKey, HostName: "macbook",
				DNSName: "macbook.example.ts.net.", Online: true, TailscaleIPs: []netip.Addr{userV6},
			},
		},
	}
	signedLookup := func(context.Context, key.NodePublic) (*tailcfg.Node, bool) {
		return &tailcfg.Node{UnsignedPeerAPIOnly: false}, true
	}
	backend.withoutIPv4 = append(slices.Clone(relays), tsBackend.tailscalePeersWithLookup(context.Background(), userStatus, signedLookup)...)
	if err := h.Discover(); err != nil {
		t.Fatal(err)
	}
	st = h.Status()
	const wantOne = "1 tailnet devices have no IPv4 address; Noli Mesh needs Tailscale IPv4 enabled"
	if st.Error == nil || *st.Error != wantOne {
		t.Fatalf("IPv4 warning with 1 genuine IPv6-only user device = %v, want %q", st.Error, wantOne)
	}

	// Adding a signed IPv6-only ShareeNode user device with spoofed funnel hostname and tag:ingress must also count.
	userStatus.Peer[shareeKey] = &ipnstate.PeerStatus{
		ID: "sharee-ipv6-only", PublicKey: shareeKey, HostName: "funnel-ingress-lab",
		DNSName: "funnel-ingress-lab.bob.ts.net.", ShareeNode: true, Tags: &tags,
		Online: true, TailscaleIPs: []netip.Addr{userV6},
	}
	backend.withoutIPv4 = append(slices.Clone(relays), tsBackend.tailscalePeersWithLookup(context.Background(), userStatus, signedLookup)...)
	if err := h.Discover(); err != nil {
		t.Fatal(err)
	}
	st = h.Status()
	const wantTwo = "2 tailnet devices have no IPv4 address; Noli Mesh needs Tailscale IPv4 enabled"
	if st.Error == nil || *st.Error != wantTwo {
		t.Fatalf("IPv4 warning with 2 IPv6-only user devices = %v, want %q", st.Error, wantTwo)
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestVPNTunnelMixedMTUTransfer verifies bidirectional bulk transfer between a
// default 1200-byte non-gateway node (parent) and a 1280-byte Friends gateway
// node (isolated subprocess with its own TS_DEBUG_MTU=1280) after egress MTU is
// lowered to 1280 and IP fragments are dropped. TCP MSS negotiation from the
// 1200-byte peer keeps full-size segments unfragmented in both directions.
func TestVPNTunnelMixedMTUTransfer(t *testing.T) {
	if os.Getenv("NOLI_MESH_TEST_VPN_LINK") != "1" {
		t.Skip("requires the privileged Linux late-link qualification harness")
	}
	if got := tstun.DefaultTUNMTU(); got != 1200 {
		t.Fatalf("parent DefaultTUNMTU = %d, want 1200", got)
	}
	control := startTestControl(t)
	a := startPolicyRun(t, privateTemp(t), control.HTTPTestServer.URL)
	a.await("online")

	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	readyR, readyW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer readyR.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "-test.run=^TestVPNTunnelMixedMTUChild$", "-test.v")
	cmd.Env = append(
		envWithout(tunnelMTUKnob, "NOLI_TEST_MIXED_MTU_CHILD", "NOLI_TEST_MIXED_MTU_CONTROL", "NOLI_TEST_MIXED_MTU_DIR"),
		tunnelMTUKnob+"="+friendsGatewayMTU,
		"NOLI_TEST_MIXED_MTU_CHILD=1",
		"NOLI_TEST_MIXED_MTU_CONTROL="+control.HTTPTestServer.URL,
		"NOLI_TEST_MIXED_MTU_DIR="+privateTemp(t),
	)
	cmd.ExtraFiles = []*os.File{readyW}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		readyW.Close()
		t.Fatal(err)
	}
	var childOut lockedBuffer
	cmd.Stdout = &childOut
	cmd.Stderr = &childOut
	if err := cmd.Start(); err != nil {
		readyW.Close()
		stdin.Close()
		t.Fatal(err)
	}
	// Close parent's duplicate write end immediately so early child exit yields EOF.
	readyW.Close()

	var waitOnce sync.Once
	var waitErr error
	waitChild := func() error {
		waitOnce.Do(func() {
			waitErr = cmd.Wait()
		})
		return waitErr
	}
	t.Cleanup(func() {
		stdin.Close()
		cancel()
		_ = waitChild()
	})

	readyLine := make(chan string, 1)
	readyErr := make(chan error, 1)
	go func() {
		line, err := bufio.NewReader(readyR).ReadString('\n')
		if err != nil {
			readyErr <- err
			return
		}
		readyLine <- strings.TrimSpace(line)
	}()
	var v4 netip.Addr
	select {
	case line := <-readyLine:
		v4, err = netip.ParseAddr(line)
		if err != nil || !v4.Is4() {
			t.Fatalf("invalid child Tailscale IPv4 %q: %v\nchild output:\n%s", line, err, childOut.String())
		}
	case err := <-readyErr:
		_ = waitChild()
		t.Fatalf("mixed-MTU child exited before ready: %v\nchild output:\n%s", err, childOut.String())
	case <-ctx.Done():
		_ = waitChild()
		t.Fatalf("timed out waiting for mixed-MTU child readiness\nchild output:\n%s", childOut.String())
	}

	client, err := a.backend.localClient()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := awaitDirectDiscoErr(ctx, directDiscoOpts{
		client:  client,
		server:  a.backend.server,
		control: control,
		peerIP:  v4,
	}); err != nil {
		t.Fatalf("direct path to 1280-MTU child was not discovered: %v\nchild output:\n%s", err, childOut.String())
	}
	for _, name := range []string{"lo", "eth0"} {
		if output, err := exec.Command("ip", "link", "set", "dev", name, "mtu", "1280").CombinedOutput(); err != nil {
			t.Fatalf("lower disposable interface MTU: %v: %s", err, output)
		}
	}
	t.Log("egress MTU lowered to 1280 after 1200-MTU parent and 1280-MTU child started; IP fragments are dropped")

	payload := bytes.Repeat([]byte("Noli VPN MTU transfer\n"), 400000)
	const chunkSize = 128 * 1024
	const transferTimeout = 15 * time.Second
	conn, err := a.backend.dial(ctx, net.JoinHostPort(v4.String(), meshPort))
	if err != nil {
		t.Fatalf("dial 1280-MTU child: %v\nchild output:\n%s", err, childOut.String())
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(transferTimeout))
	got := make([]byte, len(payload))
	for offset := 0; offset < len(payload); {
		end := min(offset+chunkSize, len(payload))
		if _, err := io.Copy(conn, bytes.NewReader(payload[offset:end])); err != nil {
			t.Fatalf("mixed transfer write at %d/%d bytes: %v\nchild output:\n%s", offset, len(payload), err, childOut.String())
		}
		if _, err := io.ReadFull(conn, got[offset:end]); err != nil {
			t.Fatalf("mixed transfer read at %d/%d bytes: %v\nchild output:\n%s", offset, len(payload), err, childOut.String())
		}
		offset = end
	}
	conn.Close()
	if !bytes.Equal(got, payload) {
		t.Fatal("mixed-MTU bidirectional transfer corrupted data")
	}
	status, err := client.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	directAddr := ""
	for _, peer := range status.Peer {
		if slices.Contains(peer.TailscaleIPs, v4) && peer.CurAddr != "" {
			directAddr = peer.CurAddr
			break
		}
	}
	stdin.Close()
	if err := waitChild(); err != nil {
		t.Fatalf("mixed-MTU child failed: %v\nchild output:\n%s", err, childOut.String())
	}
	if directAddr == "" {
		t.Fatalf("mixed-MTU transfer fell back to DERP instead of using the constrained direct path\nchild output:\n%s", childOut.String())
	}
	t.Logf("VPN_MTU_MIXED_TRANSFER_OK: %d bytes in each direction (1200 <-> 1280), direct path %s", len(payload), directAddr)
}

func TestVPNTunnelMixedMTUChild(t *testing.T) {
	if os.Getenv("NOLI_TEST_MIXED_MTU_CHILD") != "1" {
		t.Skip("helper subprocess for TestVPNTunnelMixedMTUTransfer")
	}
	if got := tstun.DefaultTUNMTU(); got != 1280 {
		t.Fatalf("child DefaultTUNMTU = %d, want 1280", got)
	}
	dir := os.Getenv("NOLI_TEST_MIXED_MTU_DIR")
	controlURL := os.Getenv("NOLI_TEST_MIXED_MTU_CONTROL")
	b := startPolicyRun(t, dir, controlURL)
	b.await("online")
	v4, _ := b.backend.server.TailscaleIPs()
	if !v4.IsValid() || !v4.Is4() {
		t.Fatalf("child has no valid IPv4 address: %v", v4)
	}
	listener, err := b.backend.listen()
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	stdinClosed := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		close(stdinClosed)
		listener.Close()
	}()

	readyPipe := os.NewFile(3, "ready")
	if readyPipe == nil {
		t.Fatal("missing ready pipe fd 3")
	}
	if _, err := fmt.Fprintln(readyPipe, v4.String()); err != nil {
		readyPipe.Close()
		t.Fatal(err)
	}
	if err := readyPipe.Close(); err != nil {
		t.Fatal(err)
	}

	conn, err := listener.Accept()
	if err != nil {
		t.Fatalf("accept failed: %v", err)
	}
	defer conn.Close()
	payloadLen := len(bytes.Repeat([]byte("Noli VPN MTU transfer\n"), 400000))
	const chunkSize = 128 * 1024
	const transferTimeout = 15 * time.Second
	conn.SetDeadline(time.Now().Add(transferTimeout))
	buffer := make([]byte, chunkSize)
	for remaining := payloadLen; remaining > 0; {
		chunk := buffer[:min(remaining, len(buffer))]
		if _, err := io.ReadFull(conn, chunk); err != nil {
			t.Fatalf("child read failed with %d bytes remaining: %v", remaining, err)
		}
		if _, err := io.Copy(conn, bytes.NewReader(chunk)); err != nil {
			t.Fatalf("child write failed with %d bytes remaining: %v", remaining, err)
		}
		remaining -= len(chunk)
	}
	select {
	case <-stdinClosed:
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for parent shutdown signal")
	}
}

func TestAwaitDirectDiscoRetriesAndRejectsRelayOnly(t *testing.T) {
	peerIP := netip.MustParseAddr("100.64.0.42")

	t.Run("retries_timeout_and_relay_until_direct", func(t *testing.T) {
		var attempts atomic.Int32
		var firstDeadlineOK atomic.Bool
		var firstCanceledQuickly atomic.Bool

		pong, err := awaitDirectDiscoErr(context.Background(), directDiscoOpts{
			peerIP:       peerIP,
			pingTimeout:  2 * time.Second,
			perPing:      80 * time.Millisecond,
			pollInterval: 10 * time.Millisecond,
			pingFn: func(ctx context.Context, ip netip.Addr, pt tailcfg.PingType) (*ipnstate.PingResult, error) {
				if ip != peerIP || pt != tailcfg.PingDisco {
					return nil, fmt.Errorf("unexpected ping args: ip=%v type=%v", ip, pt)
				}
				n := attempts.Add(1)
				switch n {
				case 1:
					if dl, ok := ctx.Deadline(); ok && time.Until(dl) < 500*time.Millisecond {
						firstDeadlineOK.Store(true)
					}
					start := time.Now()
					<-ctx.Done()
					if time.Since(start) < 500*time.Millisecond {
						firstCanceledQuickly.Store(true)
					}
					return nil, ctx.Err()
				case 2:
					return &ipnstate.PingResult{DERPRegionID: 1, Endpoint: ""}, nil
				case 3:
					return &ipnstate.PingResult{Endpoint: "127.0.0.1:41641"}, nil
				default:
					return nil, fmt.Errorf("unexpected attempt %d", n)
				}
			},
		})
		if err != nil {
			t.Fatalf("awaitDirectDiscoErr failed: %v", err)
		}
		if pong == nil || pong.Endpoint != "127.0.0.1:41641" {
			t.Fatalf("got pong=%+v, want direct endpoint 127.0.0.1:41641", pong)
		}
		if got := attempts.Load(); got != 3 {
			t.Fatalf("attempts = %d, want 3", got)
		}
		if !firstDeadlineOK.Load() || !firstCanceledQuickly.Load() {
			t.Fatalf("attempt 1 per-ping context did not cancel promptly (deadlineOK=%v quick=%v)",
				firstDeadlineOK.Load(), firstCanceledQuickly.Load())
		}
	})

	t.Run("relay_only_exhaustion_fails_with_diagnostics", func(t *testing.T) {
		var attempts atomic.Int32
		pong, err := awaitDirectDiscoErr(context.Background(), directDiscoOpts{
			peerIP:       peerIP,
			pingTimeout:  200 * time.Millisecond,
			perPing:      50 * time.Millisecond,
			pollInterval: 10 * time.Millisecond,
			pingFn: func(context.Context, netip.Addr, tailcfg.PingType) (*ipnstate.PingResult, error) {
				attempts.Add(1)
				return &ipnstate.PingResult{DERPRegionID: 1, Endpoint: ""}, nil
			},
			netcheckFn: func(context.Context) (*netcheck.Report, error) {
				return &netcheck.Report{UDP: true, IPv4: true, PreferredDERP: 1}, nil
			},
		})
		if err == nil || pong != nil {
			t.Fatalf("expected relay-only exhaustion failure, got pong=%+v err=%v", pong, err)
		}
		if got := attempts.Load(); got < 2 {
			t.Fatalf("expected multiple retry attempts before budget exhaustion, got %d", got)
		}
		msg := err.Error()
		for _, want := range []string{"phase=phase2_ping", "DERPRegionID:1", `Endpoint:""`, "attempts=", "client.netcheck(override):", "UDP:true", "PreferredDERP:1"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("diagnostics missing %q:\n%s", want, msg)
			}
		}

		// Collection errors must also be surfaced cleanly without masking the
		// primary readiness/ping failure.
		errDiag := formatDirectDiscoDiagnostics(directDiscoOpts{
			peerIP: peerIP,
			netcheckFn: func(context.Context) (*netcheck.Report, error) {
				return nil, io.ErrUnexpectedEOF
			},
		}, "phase1_readiness", "mock failure", 0, nil, context.DeadlineExceeded)
		if !strings.Contains(errDiag, "client.netcheck(override): err=unexpected EOF") {
			t.Fatalf("diagnostics missing netcheck collection error:\n%s", errDiag)
		}
	})
}

// TestDirectDiscoRecoversAfterHeldEndpointUpdate reproduces Issue #3
// deterministically using testcontrol.HoldMapRequest: node a receives peer b's
// full DiscoKey and Endpoints over a's streaming MapRequest while a's own
// non-streaming endpoint/DiscoKey update is held before reaching control/peer b.
func TestDirectDiscoRecoversAfterHeldEndpointUpdate(t *testing.T) {
	setupHeldUpdate := func(t *testing.T) (
		control *testcontrol.Server,
		a, b *policyRun,
		aClient, bClient *local.Client,
		bV4 netip.Addr,
		release func(),
	) {
		t.Helper()
		var (
			bKeyPtr     atomic.Pointer[key.NodePublic]
			holdArmed   atomic.Bool
			hitOnce     sync.Once
			holdHit     = make(chan struct{})
			releaseOnce sync.Once
			releaseHold = make(chan struct{})
		)
		release = func() {
			releaseOnce.Do(func() { close(releaseHold) })
		}

		control = &testcontrol.Server{
			DERPMap: localDERPMap(t),
			Logf:    logger.Discard,
			HoldMapRequest: func(req *tailcfg.MapRequest) func() {
				if !holdArmed.Load() {
					return nil
				}
				bk := bKeyPtr.Load()
				if bk == nil || req.NodeKey == *bk {
					return nil
				}
				if !req.Stream && !req.ReadOnly {
					hitOnce.Do(func() { close(holdHit) })
					<-releaseHold
				}
				return nil
			},
		}
		control.HTTPTestServer = httptest.NewUnstartedServer(control)
		control.HTTPTestServer.Start()
		t.Cleanup(control.HTTPTestServer.Close)
		// Registered after HTTPTestServer.Close (LIFO) so any held handler
		// always unblocks before HTTPTestServer.Close waits for handlers.
		t.Cleanup(release)

		b = startPolicyRun(t, privateTemp(t), control.HTTPTestServer.URL)
		b.await("online")
		var err error
		bClient, err = b.backend.localClient()
		if err != nil {
			t.Fatal(err)
		}
		bV4, _ = b.backend.server.TailscaleIPs()
		if !bV4.IsValid() {
			t.Fatal("peer b has no Tailscale IPv4")
		}

		// Wait for peer b to publish its DiscoKey, Endpoints, and HomeDERP
		// before arming the hold for node a's non-streaming updates.
		pubDeadline := time.Now().Add(15 * time.Second)
		var bk key.NodePublic
		for {
			subCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			st, stErr := bClient.StatusWithoutPeers(subCtx)
			cancel()
			if stErr == nil && st != nil && st.Self != nil && !st.Self.PublicKey.IsZero() {
				bk = st.Self.PublicKey
				if bn := control.Node(bk); bn != nil && !bn.DiscoKey.IsZero() && len(bn.Endpoints) > 0 && bn.HomeDERP != 0 {
					break
				}
			}
			if time.Now().After(pubDeadline) {
				t.Fatal("timed out waiting for peer b to publish DiscoKey and Endpoints")
			}
			time.Sleep(25 * time.Millisecond)
		}
		bKeyPtr.Store(&bk)
		holdArmed.Store(true)

		a = startPolicyRun(t, privateTemp(t), control.HTTPTestServer.URL)
		// Register release again after a.stop (LIFO) so cleanup releases the
		// hold before stopping a/b or closing the HTTP server.
		t.Cleanup(release)
		a.await("online")
		aClient, err = a.backend.localClient()
		if err != nil {
			t.Fatal(err)
		}

		select {
		case <-holdHit:
		case <-time.After(15 * time.Second):
			t.Fatal("timed out waiting for HoldMapRequest to intercept node a's non-streaming update")
		}

		// Wait until a sees b's non-zero DiscoKey + Endpoints and has its own
		// DERP relay, while b still lacks a's DiscoKey.
		asymDeadline := time.Now().Add(15 * time.Second)
		for {
			subCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			ast, aErr := aClient.Status(subCtx)
			var aSeesB bool
			var aKey key.NodePublic
			if aErr == nil && ast != nil && ast.Self != nil && ast.Self.Relay != "" {
				aKey = ast.Self.PublicKey
				if bp := findPeerStatusByIP(ast, bV4); bp != nil && bp.InNetworkMap && bp.InMagicSock && bp.Relay != "" {
					if bn, pErr := aClient.PeerByID(subCtx, bp.NodeID); pErr == nil && bn != nil && !bn.DiscoKey.IsZero() && len(bn.Endpoints) > 0 {
						aSeesB = true
					}
				}
			}
			bLacksA := false
			if aSeesB && !aKey.IsZero() {
				bst, bErr := bClient.Status(subCtx)
				if bErr == nil && bst != nil {
					ap := findPeerStatusByKeyOrIPs(bst, aKey, nil)
					if ap == nil {
						bLacksA = true
					} else if an, pErr := bClient.PeerByID(subCtx, ap.NodeID); pErr == nil && an != nil && an.DiscoKey.IsZero() {
						bLacksA = true
					}
				}
			}
			cancel()
			if aSeesB && bLacksA {
				break
			}
			if time.Now().After(asymDeadline) {
				t.Fatalf("timed out waiting for asymmetric disco state (aSeesB=%v bLacksA=%v)", aSeesB, bLacksA)
			}
			time.Sleep(25 * time.Millisecond)
		}
		return control, a, b, aClient, bClient, bV4, release
	}

	t.Run("readiness_blocks_while_held_and_recovers_after_release", func(t *testing.T) {
		control, a, b, aClient, bClient, bV4, release := setupHeldUpdate(t)
		opts := directDiscoOpts{
			client:     aClient,
			peerClient: bClient,
			server:     a.backend.server,
			peerServer: b.backend.server,
			control:    control,
			peerIP:     bV4,
		}
		checkCtx, checkCancel := context.WithTimeout(context.Background(), 5*time.Second)
		ready, reason := checkDirectDiscoReady(checkCtx, opts)
		subprocReady, subprocReason := checkDirectDiscoReady(checkCtx, directDiscoOpts{
			client:  aClient,
			server:  a.backend.server,
			control: control,
			peerIP:  bV4,
		})
		checkCancel()
		if ready || subprocReady {
			t.Fatalf("checkDirectDiscoReady unexpectedly returned true while held (inproc=%v subproc=%v)", ready, subprocReady)
		}
		isHeldSelfReason := func(r string) bool {
			return strings.Contains(r, "control self not ready") || strings.Contains(r, "client Self not ready (addrs=0")
		}
		if !isHeldSelfReason(reason) || !isHeldSelfReason(subprocReason) {
			t.Fatalf("expected readiness block to cite held self/control state, got inproc=%q subproc=%q", reason, subprocReason)
		}
		t.Logf("confirmed readiness blocked while held: inproc=%q subproc=%q", reason, subprocReason)
		diag := formatDirectDiscoDiagnostics(opts, "phase1_readiness", reason, 0, nil, context.DeadlineExceeded)
		if !strings.Contains(diag, "client.netcheck(") || !strings.Contains(diag, "peerClient.netcheck(") {
			t.Fatalf("live diagnostics missing netcheck report:\n%s", diag)
		}

		release()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		pong := awaitDirectDisco(t, ctx, opts)
		if pong.Endpoint == "" {
			t.Fatalf("expected direct endpoint after releasing hold, got %+v", pong)
		}
	})

	t.Run("unbounded_ping_during_hold_stalls_while_bounded_ping_succeeds", func(t *testing.T) {
		control, a, b, aClient, bClient, bV4, release := setupHeldUpdate(t)

		unboundedCtx, unboundedCancel := context.WithCancel(context.Background())
		defer unboundedCancel()
		type pingOut struct {
			pong *ipnstate.PingResult
			err  error
		}
		unboundedDone := make(chan pingOut, 1)
		go func() {
			p, err := aClient.Ping(unboundedCtx, bV4, tailcfg.PingDisco)
			unboundedDone <- pingOut{pong: p, err: err}
		}()

		// Confirm the unbounded ping stays blocked while a's DiscoKey update is
		// still held (b drops pings from unknown disco keys). Give it 500 ms so
		// dispatch runs even on slow 3-core runners under -race.
		select {
		case res := <-unboundedDone:
			t.Fatalf("unbounded ping unexpectedly completed while held: pong=%+v err=%v", res.pong, res.err)
		case <-time.After(500 * time.Millisecond):
		}

		release()

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		pong := awaitDirectDisco(t, ctx, directDiscoOpts{
			client:     aClient,
			peerClient: bClient,
			server:     a.backend.server,
			peerServer: b.backend.server,
			control:    control,
			peerIP:     bV4,
		})
		if pong.Endpoint == "" {
			t.Fatalf("bounded awaitDirectDisco returned empty endpoint: %+v", pong)
		}

		// Record whether the earlier unbounded ping remained wedged after
		// release (diagnostic only — do not fail if runner scheduling delayed
		// its dispatch past release or if upstream adds CLI ping retries;
		// TestAwaitDirectDiscoRetriesAndRejectsRelayOnly is the deterministic
		// proof of per-ping timeout retry).
		select {
		case res := <-unboundedDone:
			t.Logf("unbounded ping completed after release (delayed dispatch or upstream retry): pong=%+v err=%v", res.pong, res.err)
		case <-time.After(300 * time.Millisecond):
			t.Log("confirmed unbounded ping remained wedged after release while bounded awaitDirectDisco succeeded")
			unboundedCancel()
			select {
			case res := <-unboundedDone:
				if res.err == nil {
					t.Logf("unbounded ping completed concurrently with cancel: pong=%+v", res.pong)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("cancelled unbounded ping goroutine did not exit")
			}
		}
	})
}
