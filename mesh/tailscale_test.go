//go:build unix

package mesh

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/derp/derpserver"
	"tailscale.com/envknob"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/net/tstun"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/views"
)

// localDERPMap serves one loopback DERP/STUN region. A node reports Running
// only once it has a live DERP home, and this keeps tests off the internet.
func localDERPMap(t *testing.T) *tailcfg.DERPMap {
	t.Helper()
	derp := derpserver.New(key.NewNode(), logger.Discard)
	t.Cleanup(func() { derp.Close() })
	server := httptest.NewUnstartedServer(derpserver.Handler(derp))
	server.Config.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
	server.StartTLS()
	t.Cleanup(server.Close)
	stun, stopSTUN := stuntest.Serve(t)
	t.Cleanup(stopSTUN)
	return &tailcfg.DERPMap{Regions: map[int]*tailcfg.DERPRegion{1: {RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
		Name: "t1", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none", STUNTestIP: "127.0.0.1",
		STUNPort: stun.Port, DERPPort: server.Listener.Addr().(*net.TCPAddr).Port, InsecureForTests: true,
	}}}}}
}

func startTestControl(t *testing.T) *testcontrol.Server {
	t.Helper()
	control := &testcontrol.Server{DERPMap: localDERPMap(t), Logf: logger.Discard}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Start()
	t.Cleanup(control.HTTPTestServer.Close)
	return control
}

// policyRun is one real embedded-node run that records every reported state.
type policyRun struct {
	t        *testing.T
	backend  *tailscaleBackend
	cancel   context.CancelFunc
	stopOnce sync.Once
	mu       sync.Mutex
	states   []string
}

func startPolicyRun(t *testing.T, dir, controlURL string) *policyRun {
	t.Helper()
	r := &policyRun{t: t, backend: newTailscaleBackend(dir, "policy").(*tailscaleBackend)}
	r.backend.server.ControlURL = controlURL
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	t.Cleanup(r.stop)
	if err := r.backend.start(ctx, false, func(state, _ string) {
		r.mu.Lock()
		r.states = append(r.states, state)
		r.mu.Unlock()
	}); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *policyRun) stop() {
	r.stopOnce.Do(func() {
		r.cancel()
		r.backend.close()
	})
}

func (r *policyRun) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.states)
}

func (r *policyRun) await(want string) {
	r.t.Helper()
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if slices.Contains(r.snapshot(), want) {
			return
		}
	}
	r.t.Fatalf("embedded node never reported %q; saw %v", want, r.snapshot())
}

// assertRefused checks the upstream refusal and that the policy state is
// terminal for the run: no online state, no flapping and no retry.
func (r *policyRun) assertRefused() {
	r.t.Helper()
	r.await(statePolicyRequiresLogs)
	client, err := r.backend.localClient()
	if err != nil {
		r.t.Fatal(err)
	}
	prefs, err := client.GetPrefs(context.Background())
	if err != nil || prefs.WantRunning {
		r.t.Fatal("upstream no-logs refusal did not stop the embedded node")
	}
	reported := len(r.snapshot())
	time.Sleep(time.Second)
	if after := r.snapshot(); len(after) != reported || after[len(after)-1] != statePolicyRequiresLogs {
		r.t.Fatalf("log-policy state was not terminal: %v", after)
	}
}

func (r *policyRun) nodeKey() key.NodePublic {
	r.t.Helper()
	client, err := r.backend.localClient()
	if err != nil {
		r.t.Fatal(err)
	}
	status, err := client.StatusWithoutPeers(context.Background())
	if err != nil || status.Self == nil {
		r.t.Fatal("cannot read embedded node identity")
	}
	return status.Self.PublicKey
}

// TestAuditLogTailnetReportsPolicyStatus drives the real embedded node against
// a local test control server, then grants the node the data-plane audit-log
// capability that a tailnet with network flow logs sends. A restart then
// receives an initial netmap that already requires logs.
func TestAuditLogTailnetReportsPolicyStatus(t *testing.T) {
	control := startTestControl(t)
	dir := privateTemp(t)
	run := startPolicyRun(t, dir, control.HTTPTestServer.URL)
	run.await("online")
	if slices.Contains(run.snapshot(), statePolicyRequiresLogs) {
		t.Fatal("tailnet without audit logs was reported as requiring logs")
	}
	control.SetNodeCapMap(run.nodeKey(), tailcfg.NodeCapMap{tailcfg.CapabilityDataPlaneAuditLogs: nil})
	run.assertRefused()
	run.stop()

	restart := startPolicyRun(t, dir, control.HTTPTestServer.URL)
	restart.assertRefused()
	if slices.Contains(restart.snapshot(), "online") {
		t.Fatalf("restart into an audit-log tailnet reported online: %v", restart.snapshot())
	}
}

// TestCachedAuditLogNetmapReportsPolicyAtStart covers a refusal that happens
// inside tsnet Start, before the status watcher exists: a node allowed to cache
// netmaps restarts offline and upstream refuses the cached audit-log netmap.
func TestCachedAuditLogNetmapReportsPolicyAtStart(t *testing.T) {
	control := startTestControl(t)
	dir := privateTemp(t)
	run := startPolicyRun(t, dir, control.HTTPTestServer.URL)
	run.await("online")
	control.SetNodeCapMap(run.nodeKey(), tailcfg.NodeCapMap{
		tailcfg.NodeAttrCacheNetworkMaps: nil, tailcfg.CapabilityDataPlaneAuditLogs: nil})
	run.assertRefused()
	run.stop()

	// No live netmap can arrive: only the cached one is refused, during Start.
	controlURL := control.HTTPTestServer.URL
	control.HTTPTestServer.Close()
	restart := startPolicyRun(t, dir, controlURL)
	restart.assertRefused()
	if slices.Contains(restart.snapshot(), "online") {
		t.Fatalf("offline restart from a cached audit-log netmap reported online: %v", restart.snapshot())
	}
}

// TestEmbeddedLocalAPIStartsNoProcesses guards noli-mesh-core#9. The in-process
// LocalAPI must never fork: on macOS a credentialed local.Client ran lsof on
// every request, and a child stalled before exec under load hung logout and
// shutdown. A PATH shim records any lsof start through the run's whole
// lifecycle: start and the status watcher, peers, WhoIs and logout.
func TestEmbeddedLocalAPIStartsNoProcesses(t *testing.T) {
	shims := t.TempDir()
	started := filepath.Join(shims, "started")
	script := "#!/bin/sh\necho \"$0 $*\" >> '" + started + "'\nexit 1\n"
	if err := os.WriteFile(filepath.Join(shims, "lsof"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", shims)
	control := startTestControl(t)
	run := startPolicyRun(t, privateTemp(t), control.HTTPTestServer.URL)
	run.await("online")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := run.backend.peers(ctx); err != nil {
		t.Fatal(err)
	}
	client, err := run.backend.localClient()
	if err != nil {
		t.Fatal(err)
	}
	status, err := client.StatusWithoutPeers(ctx)
	if err != nil || status.Self == nil || len(status.Self.TailscaleIPs) == 0 {
		t.Fatal("cannot read embedded node address")
	}
	if _, err := run.backend.peerID(ctx, status.Self.TailscaleIPs[0].String(), false); err != nil {
		t.Fatal(err)
	}
	if err := run.backend.logout(ctx); err != nil {
		t.Fatal(err)
	}
	run.stop()
	if record, err := os.ReadFile(started); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("embedded LocalAPI started a process: %q (%v)", record, err)
	}
}

func TestEmbeddedTailscaleFollowsHostRouting(t *testing.T) {
	// Construct without starting tsnet or enrolling a node. Package startup must
	// disable netns before this first server exists, for both TCP and UDP sockets.
	backend := newTailscaleBackend(t.TempDir(), "routing-test")
	defer backend.close()
	monitor := netmon.NewStatic()
	defer monitor.Close()

	dialer, ok := netns.NewDialer(logger.Discard, monitor).(*net.Dialer)
	if !ok {
		t.Fatal("embedded Tailscale dialer unexpectedly wraps host routing")
	}
	if dialer.Control != nil || dialer.ControlContext != nil {
		t.Fatal("embedded Tailscale dialer still installs socket routing controls")
	}
	if netns.Listener(logger.Discard, monitor).Control != nil {
		t.Fatal("embedded Tailscale listener still installs socket routing controls")
	}
}

func TestEmbeddedTailscalePacketsFitVPNTunnel(t *testing.T) {
	// tsnet sizes its netstack link from DefaultTUNMTU. Every encrypted peer datagram,
	// with worst-case IPv6 overhead, must fit a 1280-byte host VPN tunnel unfragmented.
	const vpnTunnelMTU = 1280
	inner := tstun.DefaultTUNMTU()
	if inner != 1200 {
		t.Fatalf("embedded Tailscale inner MTU = %d, want 1200", inner)
	}
	if wire := tstun.TUNToWireMTU(inner); wire > vpnTunnelMTU {
		t.Fatalf("embedded Tailscale wire MTU = %d, exceeds a %d-byte VPN tunnel", wire, vpnTunnelMTU)
	}
}

func envWithout(names ...string) []string {
	env := os.Environ()
	out := make([]string, 0, len(env))
	for _, entry := range env {
		drop := false
		for _, name := range names {
			if strings.HasPrefix(entry, name+"=") {
				drop = true
				break
			}
		}
		if !drop {
			out = append(out, entry)
		}
	}
	return out
}

func TestEmbeddedTailscaleIPv6RequiresMinMTU(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		mtu    string
		wantV6 string
	}{
		{mtu: vpnTunnelSafeMTU, wantV6: "fail"},
		{mtu: friendsGatewayMTU, wantV6: "succeed"},
	} {
		t.Run("mtu_"+tc.mtu, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, "-test.run=^TestEmbeddedTailscaleIPv6Child$", "-test.v")
			cmd.Env = append(
				envWithout(tunnelMTUKnob, "NOLI_TEST_TS_IPV6_CHILD", "NOLI_TEST_TS_IPV6_EXPECT", "NOLI_TEST_TS_IPV6_MTU"),
				tunnelMTUKnob+"="+tc.mtu,
				"NOLI_TEST_TS_IPV6_CHILD=1",
				"NOLI_TEST_TS_IPV6_MTU="+tc.mtu,
				"NOLI_TEST_TS_IPV6_EXPECT="+tc.wantV6,
			)
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("IPv6 MTU %s child failed: %v\n%s", tc.mtu, err, output)
			}
		})
	}
}

func TestEmbeddedTailscaleIPv6Child(t *testing.T) {
	if os.Getenv("NOLI_TEST_TS_IPV6_CHILD") != "1" {
		t.Skip("helper subprocess for TestEmbeddedTailscaleIPv6RequiresMinMTU")
	}
	wantMTU := os.Getenv("NOLI_TEST_TS_IPV6_MTU")
	expect := os.Getenv("NOLI_TEST_TS_IPV6_EXPECT")
	gotMTU := tstun.DefaultTUNMTU()
	if (wantMTU == "1200" && gotMTU != 1200) || (wantMTU == "1280" && gotMTU != 1280) {
		t.Fatalf("DefaultTUNMTU = %d, want %s", gotMTU, wantMTU)
	}
	control := startTestControl(t)
	a := startPolicyRun(t, privateTemp(t), control.HTTPTestServer.URL)
	b := startPolicyRun(t, privateTemp(t), control.HTTPTestServer.URL)
	a.await("online")
	b.await("online")

	av4, av6 := a.backend.server.TailscaleIPs()
	bv4, bv6 := b.backend.server.TailscaleIPs()
	if !av4.IsValid() || !av4.Is4() || !av6.IsValid() || !av6.Is6() {
		t.Fatalf("node a missing dual-stack Tailscale IPs: v4=%v v6=%v", av4, av6)
	}
	if !bv4.IsValid() || !bv4.Is4() || !bv6.IsValid() || !bv6.Is6() {
		t.Fatalf("node b missing dual-stack Tailscale IPs: v4=%v v6=%v", bv4, bv6)
	}

	// Wait until both nodes see each other in their netmaps so tsnet's dialer
	// routes both IPv4 and IPv6 through netstack rather than host sockets.
	waitPeer := func(src *policyRun, target key.NodePublic) {
		t.Helper()
		client, err := src.backend.localClient()
		if err != nil {
			t.Fatal(err)
		}
		await(t, func() bool {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			st, err := client.Status(ctx)
			if err != nil {
				return false
			}
			_, ok := st.Peer[target]
			return ok
		})
	}
	waitPeer(a, b.nodeKey())
	waitPeer(b, a.nodeKey())

	// Positive control: IPv4 TCP must work over DERP at both 1200 and 1280.
	ln4, err := b.backend.server.Listen("tcp4", ":7444")
	if err != nil {
		t.Fatalf("tcp4 listen failed at MTU %d: %v", gotMTU, err)
	}
	defer ln4.Close()
	echoOne := func(ln net.Listener, want string) <-chan error {
		ch := make(chan error, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				ch <- err
				return
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(15 * time.Second))
			buf := make([]byte, len(want))
			if _, err := io.ReadFull(conn, buf); err != nil {
				ch <- err
				return
			}
			_, err = conn.Write(buf)
			ch <- err
		}()
		return ch
	}
	v4Done := echoOne(ln4, "v4-ok")
	v4Ctx, cancelV4 := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancelV4()
	c4, err := a.backend.server.Dial(v4Ctx, "tcp4", net.JoinHostPort(bv4.String(), "7444"))
	if err != nil {
		t.Fatalf("tcp4 dial failed at MTU %d: %v", gotMTU, err)
	}
	c4.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := c4.Write([]byte("v4-ok")); err != nil {
		c4.Close()
		t.Fatalf("tcp4 write failed at MTU %d: %v", gotMTU, err)
	}
	got4 := make([]byte, 5)
	if _, err := io.ReadFull(c4, got4); err != nil || string(got4) != "v4-ok" {
		c4.Close()
		t.Fatalf("tcp4 echo failed at MTU %d: %q %v", gotMTU, got4, err)
	}
	c4.Close()
	if err := <-v4Done; err != nil {
		t.Fatalf("tcp4 server failed at MTU %d: %v", gotMTU, err)
	}

	// Now exercise gVisor IPv6 TCP at the configured MTU.
	ln6, listenErr := b.backend.server.Listen("tcp6", ":7445")
	if listenErr == nil {
		defer ln6.Close()
	}
	if expect == "fail" {
		if listenErr != nil {
			t.Logf("MTU %d rejected tcp6 listen as expected: %v", gotMTU, listenErr)
			return
		}
		go func() {
			conn, err := ln6.Accept()
			if err == nil {
				conn.Close()
			}
		}()
		v6Ctx, cancelV6 := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancelV6()
		c6, err := a.backend.server.Dial(v6Ctx, "tcp6", net.JoinHostPort(bv6.String(), "7445"))
		if err == nil {
			c6.Close()
			t.Fatalf("tcp6 dial unexpectedly succeeded at MTU %d (gVisor should refuse IPv6 below 1280)", gotMTU)
		}
		t.Logf("MTU %d rejected tcp6 dial as expected: %v", gotMTU, err)
		return
	}
	if listenErr != nil {
		t.Fatalf("tcp6 listen failed at MTU %d: %v", gotMTU, listenErr)
	}
	v6Done := echoOne(ln6, "v6-ok")
	v6Ctx, cancelV6 := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancelV6()
	c6, err := a.backend.server.Dial(v6Ctx, "tcp6", net.JoinHostPort(bv6.String(), "7445"))
	if err != nil {
		t.Fatalf("tcp6 dial failed at MTU %d: %v", gotMTU, err)
	}
	c6.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := c6.Write([]byte("v6-ok")); err != nil {
		c6.Close()
		t.Fatalf("tcp6 write failed at MTU %d: %v", gotMTU, err)
	}
	got6 := make([]byte, 5)
	if _, err := io.ReadFull(c6, got6); err != nil || string(got6) != "v6-ok" {
		c6.Close()
		t.Fatalf("tcp6 echo failed at MTU %d: %q %v", gotMTU, got6, err)
	}
	c6.Close()
	if err := <-v6Done; err != nil {
		t.Fatalf("tcp6 server failed at MTU %d: %v", gotMTU, err)
	}
}

func TestOperatorTSDebugMTUOverride(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"1200", "1400"} {
		t.Run("override_"+want, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, "-test.run=^TestOperatorTSDebugMTUOverrideChild$", "-test.v")
			cmd.Env = append(
				envWithout(tunnelMTUKnob, "NOLI_TEST_OP_MTU_CHILD", "NOLI_TEST_OP_MTU_WANT"),
				tunnelMTUKnob+"="+want,
				"NOLI_TEST_OP_MTU_CHILD=1",
				"NOLI_TEST_OP_MTU_WANT="+want,
			)
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("operator override %s child failed: %v\n%s", want, err, output)
			}
		})
	}
}

func TestOperatorTSDebugMTUOverrideChild(t *testing.T) {
	if os.Getenv("NOLI_TEST_OP_MTU_CHILD") != "1" {
		t.Skip("helper subprocess for TestOperatorTSDebugMTUOverride")
	}
	want := os.Getenv("NOLI_TEST_OP_MTU_WANT")
	if !tunnelMTUOperatorSet || tunnelMTUOperatorValue != want {
		t.Fatalf("operator capture = (%v, %q), want (true, %q)", tunnelMTUOperatorSet, tunnelMTUOperatorValue, want)
	}
	if got := desiredTunnelMTU(false); got != want {
		t.Fatalf("desiredTunnelMTU(false) = %q, want %q", got, want)
	}
	if got := desiredTunnelMTU(true); got != want {
		t.Fatalf("desiredTunnelMTU(true) = %q, want %q", got, want)
	}
	h, err := Open(privateTemp(t), "desktop", &friendsHost{})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	builds := 0
	h.newBackend = func() networkBackend {
		builds++
		return &friendsLifecycleBackend{initialState: "online"}
	}
	if err := h.Enable(false); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return h.Status().State == "online" })
	h.mu.Lock()
	firstRun := h.run
	firstMTU := firstRun.mtu
	h.mu.Unlock()
	if firstMTU != want || builds != 1 {
		t.Fatalf("initial run mtu=%q builds=%d, want %q and 1", firstMTU, builds, want)
	}
	name := "share"
	if err := h.SetFriends(true, &name); err != nil {
		t.Fatal(err)
	}
	if builds != 2 {
		t.Fatalf("rename should restart once, builds=%d", builds)
	}
	h.mu.Lock()
	secondRun := h.run
	secondMTU := secondRun.mtu
	h.mu.Unlock()
	if secondMTU != want {
		t.Fatalf("renamed run mtu=%q, want %q", secondMTU, want)
	}
	for range 2 {
		if err := h.SetFriends(true, &name); err != nil {
			t.Fatal(err)
		}
	}
	h.mu.Lock()
	afterRun := h.run
	h.mu.Unlock()
	if afterRun != secondRun || builds != 2 {
		t.Fatalf("repeated SetFriends(true) under operator override restarted: builds=%d", builds)
	}
	if got := os.Getenv(tunnelMTUKnob); got != want {
		t.Fatalf("TS_DEBUG_MTU mutated to %q, want %q", got, want)
	}
}

func TestTailscaleBackendEarlyStartFailureReleasesEnv(t *testing.T) {
	b := newTailscaleBackend(privateTemp(t), "early-fail").(*tailscaleBackend)
	// A non-ephemeral mem.Store fails inside tsnet.Server.start before s.sys is
	// initialized (tsnet.go:804 vs 836). Closing must not panic on nil s.sys and
	// must release the activeTsnetServers refcount cleanly.
	b.server.Store = new(mem.Store)
	if err := b.start(context.Background(), false, func(string, string) {}); err == nil {
		t.Fatal("expected early tsnet Start failure for non-ephemeral mem.Store")
	}
	b.close()
	tsnetEnvMu.Lock()
	active, pending := activeTsnetServers, len(pendingTsnetRes)
	tsnetEnvMu.Unlock()
	if active != 0 || pending != 0 {
		t.Fatalf("leaked tsnet env state after early Start failure: active=%d pending=%d", active, pending)
	}
}

func TestTailscaleBackendWatcherJoinOnFailure(t *testing.T) {
	t.Run("close_joins_in_flight_status_and_suppresses_callbacks", func(t *testing.T) {
		inStatus := make(chan struct{})
		allowExit := make(chan struct{})
		var tailnetCalls atomic.Int32
		var updateCalls atomic.Int32

		b := &tailscaleBackend{
			onTailnet: func(string) { tailnetCalls.Add(1) },
		}
		client := &local.Client{
			OmitAuth: true,
			Transport: watchRequest(func(req *http.Request) (*http.Response, error) {
				switch req.URL.Path {
				case "/localapi/v0/watch-ipn-bus":
					pr, pw := io.Pipe()
					go func() {
						_, _ = pw.Write([]byte("{\"State\":6}\n"))
						<-req.Context().Done()
						pw.CloseWithError(req.Context().Err())
					}()
					return &http.Response{StatusCode: http.StatusOK, Body: pr}, nil
				case "/localapi/v0/status":
					close(inStatus)
					<-req.Context().Done()
					<-allowExit
					return nil, req.Context().Err()
				default:
					return nil, errors.New("unexpected path: " + req.URL.Path)
				}
			}),
		}
		if err := b.startWatcher(context.Background(), client, func(string, string) {
			updateCalls.Add(1)
		}); err != nil {
			t.Fatal(err)
		}
		<-inStatus

		closeDone := make(chan struct{})
		go func() {
			defer close(closeDone)
			b.close()
		}()
		select {
		case <-closeDone:
			t.Fatal("close() returned while watcher goroutine was still inside StatusWithoutPeers")
		case <-time.After(100 * time.Millisecond):
		}
		close(allowExit)
		select {
		case <-closeDone:
		case <-time.After(5 * time.Second):
			t.Fatal("close() did not finish joining watcher goroutine")
		}
		if got := tailnetCalls.Load(); got != 0 {
			t.Fatalf("cancelled watcher called onTailnet %d times, want 0", got)
		}
		if got := updateCalls.Load(); got != 0 {
			t.Fatalf("cancelled watcher called update %d times, want 0", got)
		}
		// Calling close() a second time must return promptly.
		b.close()
	})

	t.Run("watch_ipn_bus_error_does_not_hang_close", func(t *testing.T) {
		b := &tailscaleBackend{}
		client := &local.Client{
			OmitAuth: true,
			Transport: watchRequest(func(req *http.Request) (*http.Response, error) {
				return nil, errors.New("watch refused")
			}),
		}
		if err := b.startWatcher(context.Background(), client, func(string, string) {}); err == nil {
			t.Fatal("expected WatchIPNBus error")
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			b.close()
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("close() hung after WatchIPNBus failure")
		}
	})
}

func TestTsnetEnvMTUCoordination(t *testing.T) {
	if !allowRuntimeTunnelMTUMutation {
		t.Skip("runtime tunnel MTU switching is disabled on mobile")
	}
	if tunnelMTUOperatorSet {
		t.Skip("TS_DEBUG_MTU is explicitly overridden in test environment")
	}
	// Register cleanup FIRST (LIFO) so it runs strictly after every node/backend
	// created below has closed, restoring both envknob and activeTsnetMTU.
	t.Cleanup(func() {
		tsnetEnvMu.Lock()
		active, pending := activeTsnetServers, len(pendingTsnetRes)
		if active == 0 {
			envknob.Setenv(tunnelMTUKnob, vpnTunnelSafeMTU)
			activeTsnetMTU = vpnTunnelSafeMTU
		}
		tsnetEnvMu.Unlock()
		if active != 0 || pending != 0 {
			t.Errorf("tsnet env state leaked on cleanup: active=%d pending=%d", active, pending)
		}
	})

	control := startTestControl(t)
	// Keep test nodes in NeedsMachineAuth ("needs_approval") so watchFriends
	// does not invoke QueryFeature("funnel") (unhandled by testcontrol) or ACME
	// while still starting full tsnet.Server stacks against testcontrol.
	control.RequireMachineAuth = true
	openRealNode := func(label string) *Node {
		t.Helper()
		h, err := Open(privateTemp(t), label, &friendsHost{})
		if err != nil {
			t.Fatal(err)
		}
		base := h.newBackend
		h.newBackend = func() networkBackend {
			b := base().(*tailscaleBackend)
			b.server.ControlURL = control.HTTPTestServer.URL
			return b
		}
		t.Cleanup(h.Close)
		return h
	}

	nodeA := openRealNode("node-a")
	nodeB := openRealNode("node-b")
	if err := nodeA.Enable(false); err != nil {
		t.Fatal(err)
	}
	if err := nodeB.Enable(false); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool {
		return nodeA.Status().State == "needs_approval" && nodeB.Status().State == "needs_approval"
	})

	tsnetEnvMu.Lock()
	active := activeTsnetServers
	tsnetEnvMu.Unlock()
	if active != 2 || tstun.DefaultTUNMTU() != 1200 {
		t.Fatalf("active=%d mtu=%d, want 2 and 1200", active, tstun.DefaultTUNMTU())
	}

	nodeB.mu.Lock()
	origBRun := nodeB.run
	nodeB.mu.Unlock()

	// Concurrent opt-in and direct 1280 backend starts while nodeA runs at 1200
	// must all fail cleanly with errConflictingTunnelMTU without mutating env.
	var wg sync.WaitGroup
	errs := make(chan error, 6)
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := "share"
			errs <- nodeB.SetFriends(true, &name)
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			b := newTailscaleBackend(privateTemp(t), "conflict-1280").(*tailscaleBackend)
			b.server.ControlURL = control.HTTPTestServer.URL
			b.mtu = friendsGatewayMTU
			defer b.close()
			errs <- b.start(context.Background(), false, func(string, string) {})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if !errors.Is(err, errConflictingTunnelMTU) {
			t.Fatalf("conflicting 1280 opt-in/start error = %v, want %v", err, errConflictingTunnelMTU)
		}
	}
	if tstun.DefaultTUNMTU() != 1200 || os.Getenv(tunnelMTUKnob) != vpnTunnelSafeMTU {
		t.Fatalf("TS_DEBUG_MTU mutated during conflict: env=%q mtu=%d", os.Getenv(tunnelMTUKnob), tstun.DefaultTUNMTU())
	}
	nodeB.mu.Lock()
	stillOrigBRun := nodeB.run == origBRun
	nodeB.mu.Unlock()
	if !stillOrigBRun || nodeB.Status().Friends.PublicName != "" {
		t.Fatalf("failed conflict opt-in disturbed nodeB run or persisted name: %+v", nodeB.Status().Friends)
	}
	tsnetEnvMu.Lock()
	active, pending := activeTsnetServers, len(pendingTsnetRes)
	tsnetEnvMu.Unlock()
	if active != 2 || pending != 0 {
		t.Fatalf("after conflicts active=%d pending=%d, want 2 and 0", active, pending)
	}

	// Stop nodeA so nodeB is the sole running node.
	nodeA.Close()
	tsnetEnvMu.Lock()
	active = activeTsnetServers
	tsnetEnvMu.Unlock()
	if active != 1 {
		t.Fatalf("after closing nodeA active=%d, want 1", active)
	}

	// Deterministic reservation-window conflict: pause nodeB inside writePrivateFile
	// sync while holding its 1280 reservation and prove another node cannot acquire 1200.
	syncEntered := make(chan struct{})
	releaseSync := make(chan struct{})
	var syncOnce sync.Once
	nodeB.mu.Lock()
	nodeB.store.syncFile = func(f *os.File) error {
		syncOnce.Do(func() {
			close(syncEntered)
			<-releaseSync
		})
		return f.Sync()
	}
	nodeB.mu.Unlock()

	setFriendsDone := make(chan error, 1)
	go func() {
		name := "gateway"
		setFriendsDone <- nodeB.SetFriends(true, &name)
	}()
	<-syncEntered

	// While nodeB holds the pending 1280 reservation, another node trying 1200 is refused.
	racer := newTailscaleBackend(privateTemp(t), "racer-1200").(*tailscaleBackend)
	racer.server.ControlURL = control.HTTPTestServer.URL
	racer.mtu = vpnTunnelSafeMTU
	if err := racer.start(context.Background(), false, func(string, string) {}); !errors.Is(err, errConflictingTunnelMTU) {
		racer.close()
		close(releaseSync)
		t.Fatalf("concurrent 1200 start during 1280 reservation = %v, want %v", err, errConflictingTunnelMTU)
	}
	racer.close()

	close(releaseSync)
	if err := <-setFriendsDone; err != nil {
		t.Fatalf("nodeB SetFriends(true) failed: %v", err)
	}
	nodeB.mu.Lock()
	nodeB.store.syncFile = nil
	nodeB.mu.Unlock()
	await(t, func() bool { return nodeB.Status().State == "needs_approval" })

	tsnetEnvMu.Lock()
	active, pending = activeTsnetServers, len(pendingTsnetRes)
	tsnetEnvMu.Unlock()
	if active != 1 || pending != 0 || tstun.DefaultTUNMTU() != 1280 || os.Getenv(tunnelMTUKnob) != friendsGatewayMTU {
		t.Fatalf("gateway start state: active=%d pending=%d mtu=%d env=%q", active, pending, tstun.DefaultTUNMTU(), os.Getenv(tunnelMTUKnob))
	}

	// While nodeB runs at 1280, an ordinary non-gateway Node C calling Enable(false)
	// must fail cleanly with errConflictingTunnelMTU in Status().Error without mutating MTU.
	nodeC := openRealNode("node-c")
	if err := nodeC.Enable(false); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return nodeC.Status().State == "error" })
	if st := nodeC.Status(); st.Error == nil || *st.Error != errConflictingTunnelMTU.Error() {
		t.Fatalf("nodeC conflict status = %+v, want error %q", st, errConflictingTunnelMTU.Error())
	}
	if tstun.DefaultTUNMTU() != 1280 {
		t.Fatalf("MTU changed while gateway running: %d", tstun.DefaultTUNMTU())
	}
	nodeC.Close()

	// Close gateway nodeB; activeTsnetServers returns to 0.
	nodeB.Close()
	tsnetEnvMu.Lock()
	active, pending = activeTsnetServers, len(pendingTsnetRes)
	tsnetEnvMu.Unlock()
	if active != 0 || pending != 0 {
		t.Fatalf("after closing nodeB active=%d pending=%d, want 0 and 0", active, pending)
	}

	// Owning-backend pass-through: a node's own SetFriends(true) reservation
	// must not fail its own still-starting 1200 run (e.g. if writePrivateFile
	// subsequently fails), while an unrelated 1200 backend is still refused.
	owner := newTailscaleBackend(privateTemp(t), "owner-1200").(*tailscaleBackend)
	owner.server.ControlURL = control.HTTPTestServer.URL
	owner.mtu = vpnTunnelSafeMTU
	defer owner.close()
	res, err := reserveTunnelMTU(&networkRun{backend: owner}, friendsGatewayMTU)
	if err != nil {
		t.Fatal(err)
	}
	defer res.release()

	outsider := newTailscaleBackend(privateTemp(t), "outsider-1200").(*tailscaleBackend)
	outsider.server.ControlURL = control.HTTPTestServer.URL
	outsider.mtu = vpnTunnelSafeMTU
	if err := outsider.start(context.Background(), false, func(string, string) {}); !errors.Is(err, errConflictingTunnelMTU) {
		outsider.close()
		t.Fatalf("unrelated 1200 start during reservation = %v, want %v", err, errConflictingTunnelMTU)
	}
	outsider.close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := owner.start(ctx, false, func(string, string) {}); err != nil {
		t.Fatalf("owning backend failed against its own node's reservation: %v", err)
	}
	// Simulate writePrivateFile failing so the reservation is released while owner survives.
	res.release()
	if tstun.DefaultTUNMTU() != 1200 || os.Getenv(tunnelMTUKnob) != vpnTunnelSafeMTU {
		t.Fatalf("owner run did not revert MTU to 1200: mtu=%d env=%q", tstun.DefaultTUNMTU(), os.Getenv(tunnelMTUKnob))
	}
	cancel()
	owner.close()
	tsnetEnvMu.Lock()
	active, pending = activeTsnetServers, len(pendingTsnetRes)
	tsnetEnvMu.Unlock()
	if active != 0 || pending != 0 {
		t.Fatalf("final tsnet env state: active=%d pending=%d, want 0 and 0", active, pending)
	}
}

func TestMobileTunnelMTUImmutabilityPolicy(t *testing.T) {
	// Mobile builds compile with allowRuntimeTunnelMTUMutation = false and must
	// keep the startup MTU regardless of Friends opt-in or operator flags.
	cases := []struct {
		name                 string
		allowRuntimeMutation bool
		operatorSet          bool
		operatorValue        string
		currentMTU           string
		friendsEnabled       bool
		want                 string
	}{
		{"mobile_friends_off_keeps_1200", false, false, "", vpnTunnelSafeMTU, false, vpnTunnelSafeMTU},
		{"mobile_friends_on_keeps_1200", false, false, "", vpnTunnelSafeMTU, true, vpnTunnelSafeMTU},
		{"mobile_operator_keeps_current", false, true, "1400", "1400", true, "1400"},
		{"desktop_friends_off_uses_1200", true, false, "", friendsGatewayMTU, false, vpnTunnelSafeMTU},
		{"desktop_friends_on_uses_1280", true, false, "", vpnTunnelSafeMTU, true, friendsGatewayMTU},
		{"desktop_operator_override_wins", true, true, "1400", "1400", true, "1400"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := desiredTunnelMTUForPolicy(tc.allowRuntimeMutation, tc.operatorSet, tc.operatorValue, tc.currentMTU, tc.friendsEnabled)
			if got != tc.want {
				t.Fatalf("desiredTunnelMTUForPolicy = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestIsFunnelRelayPeer(t *testing.T) {
	v4 := netip.MustParseAddr("100.64.0.10")
	v6 := netip.MustParseAddr("fd7a:115c:a1e0:efe3::1")
	userV6 := netip.MustParseAddr("fd7a:115c:a1e0::42")
	tagsOf := func(values ...string) *views.Slice[string] {
		s := views.SliceOf(values)
		return &s
	}

	cases := []struct {
		name string
		peer *ipnstate.PeerStatus
		node *tailcfg.Node
		want bool
	}{
		{
			name: "nil_peer",
			peer: nil,
			node: &tailcfg.Node{UnsignedPeerAPIOnly: true},
			want: false,
		},
		{
			name: "nil_node",
			peer: &ipnstate.PeerStatus{ID: "relay-nil-node", TailscaleIPs: []netip.Addr{v6}},
			node: nil,
			want: false,
		},
		{
			name: "unsigned_ipv6_only_minimal_no_sharee_no_dns",
			peer: &ipnstate.PeerStatus{
				ID: "relay-1", HostName: "edge-node", DNSName: "",
				ShareeNode: false, TailscaleIPs: []netip.Addr{v6},
			},
			node: &tailcfg.Node{UnsignedPeerAPIOnly: true},
			want: true,
		},
		{
			name: "unsigned_ipv6_only_with_tailscale_dns",
			peer: &ipnstate.PeerStatus{
				ID: "relay-2", HostName: "funnel-ingress-node",
				DNSName: "funnel-ingress-node.tailscale.com.", TailscaleIPs: []netip.Addr{v6},
			},
			node: &tailcfg.Node{UnsignedPeerAPIOnly: true},
			want: true,
		},
		{
			name: "dual_stack_unsigned_never_marked_relay",
			peer: &ipnstate.PeerStatus{
				ID: "dual-1", HostName: "funnel-ingress-node",
				DNSName: "funnel-ingress-node.tailscale.com.", ShareeNode: true,
				Tags: tagsOf("tag:ingress"), TailscaleIPs: []netip.Addr{v4, v6},
			},
			node: &tailcfg.Node{UnsignedPeerAPIOnly: true},
			want: false,
		},
		{
			name: "genuine_ipv6_only_user_device",
			peer: &ipnstate.PeerStatus{
				ID: "user-1", HostName: "macbook", DNSName: "macbook.example.ts.net.",
				TailscaleIPs: []netip.Addr{userV6},
			},
			node: &tailcfg.Node{UnsignedPeerAPIOnly: false},
			want: false,
		},
		{
			name: "genuine_ipv6_only_sharee_with_spoofed_funnel_name_and_tag",
			peer: &ipnstate.PeerStatus{
				ID: "sharee-spoof", HostName: "funnel-ingress-lab",
				DNSName: "funnel-ingress-lab.other.ts.net.", ShareeNode: true,
				Tags: tagsOf("tag:ingress"), TailscaleIPs: []netip.Addr{userV6},
			},
			node: &tailcfg.Node{UnsignedPeerAPIOnly: false},
			want: false,
		},
		{
			name: "genuine_ipv6_only_spoofed_tailscale_com_dns",
			peer: &ipnstate.PeerStatus{
				ID: "user-spoof-dns", HostName: "funnel-ingress-node",
				DNSName: "funnel-ingress-node.tailscale.com.", ShareeNode: false,
				TailscaleIPs: []netip.Addr{userV6},
			},
			node: &tailcfg.Node{UnsignedPeerAPIOnly: false},
			want: false,
		},
		{
			name: "genuine_ipv6_only_user_device_with_funnel_caps",
			peer: &ipnstate.PeerStatus{
				ID: "user-funnel-caps", HostName: "my-gateway", DNSName: "my-gateway.example.ts.net.",
				TailscaleIPs: []netip.Addr{userV6},
				CapMap: tailcfg.NodeCapMap{
					tailcfg.NodeAttrFunnel:                            nil,
					tailcfg.CapabilityFunnelPorts + "?ports=443,8080": nil,
				},
			},
			node: &tailcfg.Node{UnsignedPeerAPIOnly: false},
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isFunnelRelayPeer(tc.peer, tc.node); got != tc.want {
				t.Fatalf("isFunnelRelayPeer(%+v, %+v) = %v, want %v", tc.peer, tc.node, got, tc.want)
			}
		})
	}

	t.Run("caching_bounding_pruning_and_error_fallback", func(t *testing.T) {
		b := &tailscaleBackend{}
		dualKey := key.NewNode().Public()
		relayKey := key.NewNode().Public()
		userKey := key.NewNode().Public()

		var lookups atomic.Int32
		failRelay := true
		lookup := func(_ context.Context, k key.NodePublic) (*tailcfg.Node, bool) {
			lookups.Add(1)
			switch k {
			case relayKey:
				if failRelay {
					return nil, false
				}
				return &tailcfg.Node{UnsignedPeerAPIOnly: true}, true
			case userKey:
				return &tailcfg.Node{UnsignedPeerAPIOnly: false}, true
			default:
				t.Errorf("unexpected lookup for dual-stack key %v", k)
				return nil, false
			}
		}

		// Dual-stack peer alone triggers zero lookups.
		dualOnly := &ipnstate.Status{
			MagicDNSSuffix: "example.ts.net",
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				dualKey: {ID: "dual", PublicKey: dualKey, Online: true, TailscaleIPs: []netip.Addr{v4, v6}},
			},
		}
		peers := b.tailscalePeersWithLookup(context.Background(), dualOnly, lookup)
		if len(peers) != 1 || peers[0].funnelRelay || lookups.Load() != 0 {
			t.Fatalf("dual-only peers=%+v lookups=%d, want non-relay and 0 lookups", peers, lookups.Load())
		}

		// Failed lookup treats relay conservatively as non-relay and does not cache the failure.
		mixed := &ipnstate.Status{
			MagicDNSSuffix: "example.ts.net",
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				dualKey:  {ID: "dual", PublicKey: dualKey, Online: true, TailscaleIPs: []netip.Addr{v4, v6}},
				relayKey: {ID: "relay", PublicKey: relayKey, Online: true, TailscaleIPs: []netip.Addr{v6}},
				userKey:  {ID: "user", PublicKey: userKey, Online: true, TailscaleIPs: []netip.Addr{userV6}},
			},
		}
		peers = b.tailscalePeersWithLookup(context.Background(), mixed, lookup)
		peerByID := func(list []networkPeer) map[string]networkPeer {
			m := make(map[string]networkPeer, len(list))
			for _, p := range list {
				m[p.ID] = p
			}
			return m
		}
		m := peerByID(peers)
		if m["relay"].funnelRelay || m["user"].funnelRelay || m["dual"].funnelRelay {
			t.Fatalf("lookup failure should classify conservatively as non-relay: %+v", m)
		}
		if lookups.Load() != 2 {
			t.Fatalf("pass 1 lookups = %d, want 2", lookups.Load())
		}

		// On retry after lookup recovers: userKey hits cache, only relayKey is queried.
		failRelay = false
		peers = b.tailscalePeersWithLookup(context.Background(), mixed, lookup)
		m = peerByID(peers)
		if !m["relay"].funnelRelay || m["user"].funnelRelay || m["dual"].funnelRelay {
			t.Fatalf("recovered lookup classification wrong: %+v", m)
		}
		if lookups.Load() != 3 {
			t.Fatalf("pass 2 lookups = %d, want 3 (only uncached relay retried)", lookups.Load())
		}

		// Third pass hits cache for both IPv6-only peers (0 additional lookups).
		peers = b.tailscalePeersWithLookup(context.Background(), mixed, lookup)
		m = peerByID(peers)
		if !m["relay"].funnelRelay || m["user"].funnelRelay || lookups.Load() != 3 {
			t.Fatalf("cached pass wrong: peers=%+v lookups=%d", m, lookups.Load())
		}

		// Pruning removes entries when peers leave or gain IPv4.
		b.tailscalePeersWithLookup(context.Background(), dualOnly, lookup)
		b.mu.RLock()
		cacheLen := len(b.unsignedPeers)
		b.mu.RUnlock()
		if cacheLen != 0 {
			t.Fatalf("stale cache entries not pruned: len=%d", cacheLen)
		}

		// Per-pass lookup cap bounds an IPv4-disabled tailnet with >maxFunnelRelayLookupsPerRun peers.
		const totalIPv6 = maxFunnelRelayLookupsPerRun + 40
		bigStatus := &ipnstate.Status{
			MagicDNSSuffix: "example.ts.net",
			Peer:           make(map[key.NodePublic]*ipnstate.PeerStatus, totalIPv6),
		}
		for i := range totalIPv6 {
			k := key.NewNode().Public()
			bigStatus.Peer[k] = &ipnstate.PeerStatus{
				ID:           tailcfg.StableNodeID(fmt.Sprintf("ipv6-%04d", i)),
				PublicKey:    k,
				Online:       true,
				TailscaleIPs: []netip.Addr{userV6},
			}
		}
		var bigLookups atomic.Int32
		bigLookup := func(_ context.Context, _ key.NodePublic) (*tailcfg.Node, bool) {
			bigLookups.Add(1)
			return &tailcfg.Node{UnsignedPeerAPIOnly: false}, true
		}
		b.tailscalePeersWithLookup(context.Background(), bigStatus, bigLookup)
		if got := int(bigLookups.Load()); got != maxFunnelRelayLookupsPerRun {
			t.Fatalf("pass 1 bounded lookups = %d, want %d", got, maxFunnelRelayLookupsPerRun)
		}
		b.tailscalePeersWithLookup(context.Background(), bigStatus, bigLookup)
		if got := int(bigLookups.Load()); got != totalIPv6 {
			t.Fatalf("pass 2 total lookups = %d, want %d", got, totalIPv6)
		}
		b.tailscalePeersWithLookup(context.Background(), bigStatus, bigLookup)
		if got := int(bigLookups.Load()); got != totalIPv6 {
			t.Fatalf("pass 3 cached lookups = %d, want %d", got, totalIPv6)
		}

		// Already-canceled context skips lookups cleanly.
		b2 := &tailscaleBackend{}
		var canceledCalls atomic.Int32
		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		b2.tailscalePeersWithLookup(canceledCtx, mixed, func(_ context.Context, _ key.NodePublic) (*tailcfg.Node, bool) {
			canceledCalls.Add(1)
			return &tailcfg.Node{UnsignedPeerAPIOnly: true}, true
		})
		if canceledCalls.Load() != 0 {
			t.Fatalf("canceled context ran %d lookups, want 0", canceledCalls.Load())
		}
	})
}

func TestUnsignedPeerAPIOnlyFunnelRelayIntegration(t *testing.T) {
	control := startTestControl(t)

	// Start observer as a real Node so Discover() exercises the production
	// tailscaleBackend.peers() -> WhoIsNodeKey -> discoverLocked path end to end.
	observer, err := OpenController(privateTemp(t), "observer")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(observer.Close)
	var obsBackend *tailscaleBackend
	baseNew := observer.newBackend
	observer.newBackend = func() networkBackend {
		b := baseNew().(*tailscaleBackend)
		b.server.ControlURL = control.HTTPTestServer.URL
		obsBackend = b
		return b
	}
	if err := observer.Enable(false); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return observer.Status().State == "online" })

	// Start two real peer nodes on the same testcontrol: one becomes an
	// IPv6-only UnsignedPeerAPIOnly Funnel relay; the other becomes an IPv6-only
	// signed ShareeNode carrying a spoofed funnel hostname and tag:ingress.
	relayRun := startPolicyRun(t, privateTemp(t), control.HTTPTestServer.URL)
	relayRun.await("online")
	shareeRun := startPolicyRun(t, privateTemp(t), control.HTTPTestServer.URL)
	shareeRun.await("online")

	nodeKeyOf := func(t *testing.T, r *policyRun) key.NodePublic {
		t.Helper()
		client, err := r.backend.localClient()
		if err != nil {
			t.Fatal(err)
		}
		st, err := client.StatusWithoutPeers(context.Background())
		if err != nil || st.Self == nil || st.Self.PublicKey.IsZero() {
			t.Fatalf("peer self status = %+v, err = %v", st, err)
		}
		return st.Self.PublicKey
	}
	relayKey := nodeKeyOf(t, relayRun)
	shareeKey := nodeKeyOf(t, shareeRun)

	ipv6Only := func(prefixes []netip.Prefix) []netip.Prefix {
		var out []netip.Prefix
		for _, p := range prefixes {
			if p.Addr().Is6() {
				out = append(out, p)
			}
		}
		if len(out) == 0 {
			t.Fatalf("peer has no IPv6 prefix: %v", prefixes)
		}
		return out
	}

	// Mark relay as IPv6-only + UnsignedPeerAPIOnly (with ordinary hostname and ShareeNode=false).
	relayNode := control.Node(relayKey).Clone()
	relayNode.Addresses = ipv6Only(relayNode.Addresses)
	relayNode.AllowedIPs = ipv6Only(relayNode.AllowedIPs)
	control.UpdateNode(relayNode)
	control.SetUnsignedPeerAPIOnly(relayKey, true)

	obsClient, err := obsBackend.localClient()
	if err != nil {
		t.Fatal(err)
	}
	await(t, func() bool {
		st, err := obsClient.Status(context.Background())
		if err != nil {
			return false
		}
		ps := st.Peer[relayKey]
		if ps == nil || len(ps.TailscaleIPs) == 0 || len(meshIPv4Addresses(ps.TailscaleIPs)) != 0 {
			return false
		}
		who, err := obsClient.WhoIsNodeKey(context.Background(), relayKey)
		return err == nil && who.Node != nil && who.Node.UnsignedPeerAPIOnly
	})

	// Phase 1: only relay is IPv6-only (and UnsignedPeerAPIOnly); sharee is still dual-stack.
	// peers() must classify relay as funnelRelay=true and Discover() must emit no IPv4 warning.
	peers, err := obsBackend.peers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var sawRelay bool
	for _, p := range peers {
		if p.ID == string(relayNode.StableID) {
			sawRelay = true
			if len(p.Addresses) != 0 || !p.funnelRelay {
				t.Fatalf("unsigned IPv6-only relay peer = %+v, want empty Addresses and funnelRelay=true", p)
			}
		}
	}
	if !sawRelay {
		t.Fatalf("relay peer %s missing from peers(): %+v", relayNode.StableID, peers)
	}
	if err := observer.Discover(); err != nil {
		t.Fatal(err)
	}
	if st := observer.Status(); st.Error != nil {
		t.Fatalf("IPv6-only UnsignedPeerAPIOnly Funnel relay triggered spurious warning: %q", *st.Error)
	}

	// Phase 2: convert sharee into a genuine signed IPv6-only ShareeNode with a
	// spoofed funnel hostname and tag:ingress. It must NOT be classified as a
	// Funnel relay and MUST trigger the IPv4 warning for exactly 1 device.
	shareeNode := control.Node(shareeKey).Clone()
	shareeNode.Addresses = ipv6Only(shareeNode.Addresses)
	shareeNode.AllowedIPs = ipv6Only(shareeNode.AllowedIPs)
	hi := shareeNode.Hostinfo.AsStruct()
	if hi == nil {
		hi = &tailcfg.Hostinfo{}
	}
	hi.Hostname = "funnel-ingress-lab"
	hi.ShareeNode = true
	shareeNode.Hostinfo = hi.View()
	shareeNode.Tags = []string{"tag:ingress"}
	control.UpdateNode(shareeNode)

	await(t, func() bool {
		st, err := obsClient.Status(context.Background())
		if err != nil {
			return false
		}
		ps := st.Peer[shareeKey]
		return ps != nil && len(ps.TailscaleIPs) > 0 && len(meshIPv4Addresses(ps.TailscaleIPs)) == 0 && ps.ShareeNode && ps.HostName == "funnel-ingress-lab"
	})

	peers, err = obsBackend.peers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var sawSharee bool
	for _, p := range peers {
		if p.ID == string(shareeNode.StableID) {
			sawSharee = true
			if len(p.Addresses) != 0 || p.funnelRelay {
				t.Fatalf("signed IPv6-only sharee peer = %+v, want empty Addresses and funnelRelay=false", p)
			}
		}
	}
	if !sawSharee {
		t.Fatalf("sharee peer %s missing from peers(): %+v", shareeNode.StableID, peers)
	}
	if err := observer.Discover(); err != nil {
		t.Fatal(err)
	}
	const wantWarning = "1 tailnet devices have no IPv4 address; Noli Mesh needs Tailscale IPv4 enabled"
	if st := observer.Status(); st.Error == nil || *st.Error != wantWarning {
		t.Fatalf("Discover() warning with 1 unsigned relay + 1 signed IPv6-only sharee = %v, want %q", st.Error, wantWarning)
	}
}
