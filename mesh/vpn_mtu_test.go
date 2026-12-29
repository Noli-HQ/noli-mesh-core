//go:build unix

package mesh

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/tstun"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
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

// TestVPNTunnelLargeTransfer uses two real tsnet nodes and a private control,
// DERP and STUN server. In a disposable Linux network namespace, set
// NOLI_MESH_TEST_VPN_LINK=1 to lower the egress MTU after both nodes start.
// Fragment dropping is installed by scripts/smoke/vpn-mtu-linux.sh. The
// 1280-byte control run must fail while the default 1200-byte run must pass.
func TestVPNTunnelLargeTransfer(t *testing.T) {
	// Generic CI can fail to establish disco before any data is sent (Mesh
	// Core #13). Keep this real-network proof in the privileged Linux late-link
	// job, where it exercises the constrained path rather than host networking.
	if os.Getenv("NOLI_MESH_TEST_VPN_LINK") != "1" {
		t.Skip("requires the privileged Linux late-link qualification harness; see Mesh Core #13")
	}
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
	// Require a real direct path before transferring, so DERP cannot conceal a
	// black-holed UDP path. Its small disco packets fit either MTU.
	for {
		pong, err := client.Ping(ctx, v4, tailcfg.PingDisco)
		if err == nil && pong.Endpoint != "" {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("direct path was not discovered: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, name := range []string{"lo", "eth0"} {
		if output, err := exec.Command("ip", "link", "set", "dev", name, "mtu", "1280").CombinedOutput(); err != nil {
			t.Fatalf("lower disposable interface MTU: %v: %s", err, output)
		}
	}
	t.Log("egress MTU lowered to 1280 after both tsnet nodes started; IP fragments are dropped by the namespace harness")
	listener, err := b.backend.listen()
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	payload := bytes.Repeat([]byte("Noli VPN MTU transfer\n"), 400000)
	const transferTimeout = 15 * time.Second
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
	t.Fatal("transfer fell back to DERP instead of using the constrained direct path")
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
		t.Skip("requires the privileged Linux late-link qualification harness; see Mesh Core #13")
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
	for {
		pong, err := client.Ping(ctx, v4, tailcfg.PingDisco)
		if err == nil && pong.Endpoint != "" {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("direct path to 1280-MTU child was not discovered: %v\nchild output:\n%s", err, childOut.String())
		}
		time.Sleep(20 * time.Millisecond)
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
