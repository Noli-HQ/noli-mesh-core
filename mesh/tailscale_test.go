//go:build unix

package mesh

import (
	"bytes"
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
	"tailscale.com/feature/buildfeatures"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/net/tstun"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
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
	return &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: {RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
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
	if !buildfeatures.HasCacheNetMap {
		t.Skip("netmap disk cache omitted by build tags")
	}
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
	stopStart := time.Now()
	run.stop()
	stopElapsed := time.Since(stopStart)
	t.Logf("shutdown completed in %v", stopElapsed)
	if stopElapsed >= 4*time.Second {
		t.Fatalf("embedded Tailscale shutdown stalled: took %v (limit 4s)", stopElapsed)
	}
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

func restoreCachedNetmapEnv(t *testing.T) {
	t.Helper()
	prev, had := os.LookupEnv("TS_USE_CACHED_NETMAP")
	t.Cleanup(func() {
		envknob.Setenv("TS_USE_CACHED_NETMAP", prev)
		if !had {
			_ = os.Unsetenv("TS_USE_CACHED_NETMAP")
		}
	})
}

func activeTsnetCount() int {
	tsnetEnvMu.Lock()
	defer tsnetEnvMu.Unlock()
	return activeTsnetServers
}

func hasNetmapCacheFile(tsDir string) bool {
	found := false
	_ = filepath.WalkDir(tsDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if strings.Contains(filepath.ToSlash(path), "/netmap-cache/") {
			if info, statErr := d.Info(); statErr == nil && info.Size() > 0 {
				found = true
				return fs.SkipAll
			}
		}
		return nil
	})
	return found
}

// TestPersistedUDPPortFastRestart verifies desktop UDP port persistence
// (dir/tailscale/udp-port, mode 0600), zero rewrite when the bound port is
// unchanged, direct cached-netmap consumption ("loaded netmap from disk cache"),
// and fast authenticated peer connectivity while control is paused.
func TestPersistedUDPPortFastRestart(t *testing.T) {
	if !buildfeatures.HasCacheNetMap {
		t.Skip("netmap disk cache omitted by build tags")
	}
	restoreCachedNetmapEnv(t)
	envknob.Setenv("TS_USE_CACHED_NETMAP", "true")

	var paused atomic.Bool
	control := &testcontrol.Server{DERPMap: localDERPMap(t), Logf: logger.Discard}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if paused.Load() {
			http.Error(w, "control paused", http.StatusServiceUnavailable)
			return
		}
		control.ServeHTTP(w, r)
	}))
	control.HTTPTestServer = srv
	srv.Start()
	t.Cleanup(srv.Close)

	peer := startPolicyRun(t, privateTemp(t), srv.URL)
	peer.await("online")
	ln, err := peer.backend.listen()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4)
				if _, err := io.ReadFull(conn, buf); err == nil {
					_, _ = conn.Write(buf)
				}
			}(c)
		}
	}()
	peerV4, _ := peer.backend.server.TailscaleIPs()
	peerAddr := net.JoinHostPort(peerV4.String(), meshPort)

	clientDir := privateTemp(t)
	first := startPolicyRun(t, clientDir, srv.URL)
	first.await("online")
	control.SetNodeCapMap(first.nodeKey(), tailcfg.NodeCapMap{tailcfg.NodeAttrCacheNetworkMaps: nil})

	// Establish a direct path first, then wait for the netmap disk cache flush
	// without spamming PingDisco while polling the filesystem.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	firstClient, err := first.backend.localClient()
	if err != nil {
		t.Fatal(err)
	}
	peerClient, err := peer.backend.localClient()
	if err != nil {
		t.Fatal(err)
	}
	awaitDirectDisco(t, ctx, directDiscoOpts{
		client:     firstClient,
		peerClient: peerClient,
		server:     first.backend.server,
		peerServer: peer.backend.server,
		control:    control,
		peerIP:     peerV4,
	})
	cacheDeadline := time.Now().Add(30 * time.Second)
	for !hasNetmapCacheFile(first.backend.server.Dir) {
		if time.Now().After(cacheDeadline) {
			t.Fatal("timed out waiting for netmap disk cache write")
		}
		time.Sleep(25 * time.Millisecond)
	}

	firstPort := first.backend.localUDPPort()
	if firstPort == 0 {
		t.Fatal("first run bound local UDP port 0")
	}
	hintPath := filepath.Join(first.backend.server.Dir, udpPortHintFile)
	info, err := os.Lstat(hintPath)
	if err != nil {
		t.Fatalf("udp-port hint missing: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("udp-port permissions = %#o, want 0600", info.Mode().Perm())
	}
	if got := readUDPPortHint(first.backend.server.Dir); got != firstPort {
		t.Fatalf("saved udp-port = %d, want %d", got, firstPort)
	}
	first.stop()

	// Pause control so the restarted node cannot fetch a fresh netmap: it must
	// consume its cached netmap from disk and reuse the saved local UDP port.
	paused.Store(true)
	srv.CloseClientConnections()

	var logMu sync.Mutex
	var logs bytes.Buffer
	var syncCalls atomic.Int64
	restarted := newTailscaleBackend(clientDir, "policy").(*tailscaleBackend)
	restarted.server.ControlURL = srv.URL
	restarted.server.Logf = func(format string, args ...any) {
		logMu.Lock()
		fmt.Fprintf(&logs, format+"\n", args...)
		logMu.Unlock()
	}
	restarted.syncFile = func(f *os.File) error {
		syncCalls.Add(1)
		return f.Sync()
	}
	rCtx, rCancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		rCancel()
		restarted.close()
	})
	startAt := time.Now()
	if err := restarted.start(rCtx, false, func(string, string) {}); err != nil {
		t.Fatalf("restarted backend failed to start: %v", err)
	}
	if gotPort := restarted.localUDPPort(); gotPort != firstPort {
		t.Fatalf("restarted local UDP port = %d, want persisted %d", gotPort, firstPort)
	}
	if syncCalls.Load() != 0 {
		t.Fatalf("unchanged UDP port triggered %d hint writes, want 0", syncCalls.Load())
	}

	logMu.Lock()
	captured := logs.String()
	logMu.Unlock()
	if !strings.Contains(captured, "loaded netmap from disk cache") {
		t.Fatalf("restarted node did not log disk netmap cache load; logs:\n%s", captured)
	}

	// Prove immediate peer traffic works using only the cached netmap while control is paused.
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dialCancel()
	conn, err := restarted.dial(dialCtx, peerAddr)
	if err != nil {
		t.Fatalf("dial over cached netmap while control paused failed: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("cached-netmap reply failed: %v", err)
	}
	if string(reply) != "ping" {
		t.Fatalf("reply = %q, want %q", reply, "ping")
	}
	elapsed := time.Since(startAt)
	t.Logf("cached-netmap persisted-port restart + first reply completed in %v (port %d)", elapsed, firstPort)
	if elapsed >= 5*time.Second {
		t.Fatalf("persisted-port cached restart stalled: took %v", elapsed)
	}
}

// TestPersistedUDPPortBusyFallsBackToEphemeral exercises upstream
// magicsock.bindSocket's internal [requestedPort, currentPort, 0] fallback when
// the saved UDP4 port is occupied by another listener, and verifies that the
// desktop udp-port hint is rewritten to the newly bound ephemeral port.
func TestPersistedUDPPortBusyFallsBackToEphemeral(t *testing.T) {
	occupied, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	busyPort := uint16(occupied.LocalAddr().(*net.UDPAddr).Port)

	control := startTestControl(t)
	dir := privateTemp(t)
	tsDir := filepath.Join(dir, "tailscale")
	if err := privateDir(tsDir); err != nil {
		t.Fatal(err)
	}
	if err := writeUDPPortHint(tsDir, busyPort, nil); err != nil {
		t.Fatal(err)
	}

	run := startPolicyRun(t, dir, control.HTTPTestServer.URL)
	run.await("online")
	actual := run.backend.localUDPPort()
	if actual == 0 || actual == busyPort {
		t.Fatalf("bound UDP port = %d, want non-zero ephemeral port != occupied %d", actual, busyPort)
	}
	if got := readUDPPortHint(tsDir); got != actual {
		t.Fatalf("updated udp-port hint = %d, want %d", got, actual)
	}
}

// TestUDPPortStartFallbackReconstructsFreshServer deterministically exercises
// tailscaleBackend.start's outer fresh-server Port: 0 reconstruction retry
// (distinct from magicsock's internal bindSocket fallback).
func TestUDPPortStartFallbackReconstructsFreshServer(t *testing.T) {
	control := startTestControl(t)

	t.Run("desktop retry constructs clean fresh server and succeeds", func(t *testing.T) {
		before := activeTsnetCount()
		dir := privateTemp(t)
		tsDir := filepath.Join(dir, "tailscale")
		if err := privateDir(tsDir); err != nil {
			t.Fatal(err)
		}
		if err := writeUDPPortHint(tsDir, 41234, nil); err != nil {
			t.Fatal(err)
		}
		b := newTailscaleBackend(dir, "retry-desktop").(*tailscaleBackend)
		b.server.ControlURL = control.HTTPTestServer.URL
		var attempts int
		var firstSrv, secondSrv *tsnet.Server
		var firstPort, secondPort uint16
		b.startServer = func(s *tsnet.Server) error {
			attempts++
			if attempts == 1 {
				firstSrv = s
				firstPort = s.Port
				return errors.New("injected bind failure")
			}
			secondSrv = s
			secondPort = s.Port
			if s.Store != nil {
				return errors.New("desktop retry leaked non-nil Store from failed server")
			}
			return s.Start()
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer func() {
			cancel()
			b.close()
			if got := activeTsnetCount(); got != before {
				t.Fatalf("activeTsnetServers = %d after close, want %d", got, before)
			}
		}()
		if err := b.start(ctx, false, func(string, string) {}); err != nil {
			t.Fatalf("retry start failed: %v", err)
		}
		if attempts != 2 || firstSrv == nil || secondSrv == nil || firstSrv == secondSrv {
			t.Fatalf("expected 2 attempts on distinct servers; attempts=%d same=%v", attempts, firstSrv == secondSrv)
		}
		if firstPort != 41234 || secondPort != 0 {
			t.Fatalf("attempt ports = (%d, %d), want (41234, 0)", firstPort, secondPort)
		}
		if got := activeTsnetCount(); got != before+1 {
			t.Fatalf("activeTsnetServers = %d while running, want %d", got, before+1)
		}
		if actual := b.localUDPPort(); actual == 0 || readUDPPortHint(tsDir) != actual {
			t.Fatalf("localUDPPort=%d hint=%d", actual, readUDPPortHint(tsDir))
		}
	})

	t.Run("protected retry preserves sealed store without writing hint", func(t *testing.T) {
		restoreCachedNetmapEnv(t)
		before := activeTsnetCount()
		dir := privateTemp(t)
		keys := newTestProtector()
		h, err := OpenController(dir, "retry-prot", WithKeyProtector(keys))
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()

		b := h.store.newBackend("retry-prot").(*tailscaleBackend)
		b.server.ControlURL = control.HTTPTestServer.URL
		b.server.Port = 41235
		var attempts int
		var firstSrv, secondSrv *tsnet.Server
		b.startServer = func(s *tsnet.Server) error {
			attempts++
			if attempts == 1 {
				firstSrv = s
				return errors.New("injected protected start failure")
			}
			secondSrv = s
			if s.Port != 0 {
				return fmt.Errorf("expected Port 0 on retry, got %d", s.Port)
			}
			if s.Store == nil || s.Store != firstSrv.Store {
				return errors.New("protected retry did not preserve sealed store")
			}
			return s.Start()
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer func() {
			cancel()
			b.close()
			if got := activeTsnetCount(); got != before {
				t.Fatalf("activeTsnetServers = %d after close, want %d", got, before)
			}
		}()
		if err := b.start(ctx, false, func(string, string) {}); err != nil {
			t.Fatalf("protected retry failed: %v", err)
		}
		if attempts != 2 || firstSrv == secondSrv {
			t.Fatalf("attempts=%d same=%v", attempts, firstSrv == secondSrv)
		}
		if _, err := os.Lstat(filepath.Join(b.server.Dir, udpPortHintFile)); !os.IsNotExist(err) {
			t.Fatalf("protected mode created plaintext udp-port file: %v", err)
		}
	})

	t.Run("both attempts failing cleans up and restores counter", func(t *testing.T) {
		before := activeTsnetCount()
		b := newTailscaleBackend(privateTemp(t), "fail-both").(*tailscaleBackend)
		b.server.Port = 41236
		var attempts int
		b.startServer = func(*tsnet.Server) error {
			attempts++
			return errors.New("boom")
		}
		if err := b.start(context.Background(), false, func(string, string) {}); err == nil {
			t.Fatal("expected start failure")
		}
		if attempts != 2 {
			t.Fatalf("attempts = %d, want 2", attempts)
		}
		if got := activeTsnetCount(); got != before {
			t.Fatalf("activeTsnetServers leaked after failed start: got %d, want %d", got, before)
		}
		b.mu.RLock()
		initialized, started, client := b.initialized, b.started, b.client
		b.mu.RUnlock()
		if initialized || started || client != nil {
			t.Fatalf("failed start left dirty state: init=%v started=%v client=%v", initialized, started, client)
		}
		// Calling close() after failStart() must be idempotent and never underflow.
		b.close()
		if got := activeTsnetCount(); got != before {
			t.Fatalf("activeTsnetServers changed after redundant close: got %d, want %d", got, before)
		}
	})

	t.Run("cancelled context suppresses retry", func(t *testing.T) {
		before := activeTsnetCount()
		b := newTailscaleBackend(privateTemp(t), "cancel-retry").(*tailscaleBackend)
		b.server.Port = 41237
		ctx, cancel := context.WithCancel(context.Background())
		var attempts int
		b.startServer = func(*tsnet.Server) error {
			attempts++
			cancel()
			return errors.New("first attempt failed after cancel")
		}
		if err := b.start(ctx, false, func(string, string) {}); err == nil {
			t.Fatal("expected start error")
		}
		if attempts != 1 {
			t.Fatalf("cancelled start still retried: attempts = %d", attempts)
		}
		if got := activeTsnetCount(); got != before {
			t.Fatalf("activeTsnetServers = %d, want %d", got, before)
		}
	})
}

func TestUDPPortHintEdgeCases(t *testing.T) {
	// Malformed, out-of-range, oversized, insecure-permission, and symlink files
	// must all be ignored safely (returning 0).
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, dir string)
	}{
		{"missing", func(t *testing.T, dir string) {}},
		{"empty", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, udpPortHintFile), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"non-numeric", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, udpPortHintFile), []byte("abc"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"trailing newline", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, udpPortHintFile), []byte("41234\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"signed", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, udpPortHintFile), []byte("+41234"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"zero", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, udpPortHintFile), []byte("0"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"overflow", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, udpPortHintFile), []byte("65536"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"oversized", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, udpPortHintFile), bytes.Repeat([]byte("1"), 64), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"insecure permissions", func(t *testing.T, dir string) {
			path := filepath.Join(dir, udpPortHintFile)
			if err := os.WriteFile(path, []byte("41234"), 0o644); err != nil {
				t.Fatal(err)
			}
			// Explicit chmod so the test does not depend on runner umask (e.g. 077).
			if err := os.Chmod(path, 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"symlink", func(t *testing.T, dir string) {
			target := filepath.Join(dir, "target")
			if err := os.WriteFile(target, []byte("41234"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(dir, udpPortHintFile)); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := privateTemp(t)
			tc.setup(t, dir)
			if got := readUDPPortHint(dir); got != 0 {
				t.Fatalf("readUDPPortHint = %d, want 0", got)
			}
		})
	}

	// Best-effort hint persistence failure must not fail backend startup, and
	// Logout() removes udp-port along with the tailscale directory.
	control := startTestControl(t)
	dir := privateTemp(t)
	b := newTailscaleBackend(dir, "sync-fail").(*tailscaleBackend)
	b.server.ControlURL = control.HTTPTestServer.URL
	b.syncFile = func(*os.File) error { return errors.New("injected disk sync failure") }
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		b.close()
	}()
	if err := b.start(ctx, false, func(string, string) {}); err != nil {
		t.Fatalf("best-effort udp-port write error broke start: %v", err)
	}
	cancel()
	b.close()

	// Verify Logout() clears udp-port via store.clearTailscale().
	nodeDir := privateTemp(t)
	h, err := OpenController(nodeDir, "logout-hint")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	tsDir := filepath.Join(nodeDir, "tailscale")
	if err := privateDir(tsDir); err != nil {
		t.Fatal(err)
	}
	if err := writeUDPPortHint(tsDir, 41238, nil); err != nil {
		t.Fatal(err)
	}
	if err := h.Logout(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(tsDir, udpPortHintFile)); !os.IsNotExist(err) {
		t.Fatalf("udp-port survived Logout(): %v", err)
	}
}

// TestUnprotectedMobileSkipsDiskUDPPortHint verifies that mobile targets never
// read or write dir/tailscale/udp-port even if constructed through the Go API
// without a KeyProtector, while still reporting the bound port via onPort.
func TestUnprotectedMobileSkipsDiskUDPPortHint(t *testing.T) {
	control := startTestControl(t)
	for _, goos := range []string{"ios", "android"} {
		t.Run(goos, func(t *testing.T) {
			// Fresh state directory: unprotected mobile must report onPort
			// without writing udp-port to disk.
			dir := privateTemp(t)
			b := newTailscaleBackend(dir, "mobile-unprot-"+goos).(*tailscaleBackend)
			b.targetGOOS = goos
			b.server.ControlURL = control.HTTPTestServer.URL
			var reported uint16
			b.onPort = func(p uint16) { reported = p }
			ctx, cancel := context.WithCancel(context.Background())
			defer func() {
				cancel()
				b.close()
			}()
			if err := b.start(ctx, false, func(string, string) {}); err != nil {
				t.Fatalf("unprotected %s start failed: %v", goos, err)
			}
			if reported == 0 {
				t.Fatalf("unprotected %s start did not report bound port via onPort", goos)
			}
			if _, err := os.Lstat(filepath.Join(b.server.Dir, udpPortHintFile)); !os.IsNotExist(err) {
				t.Fatalf("unprotected %s wrote udp-port to disk: %v", goos, err)
			}
			cancel()
			b.close()

			// Pre-existing udp-port file on disk must be ignored on mobile
			// (not read into server.Port and not overwritten).
			preDir := privateTemp(t)
			preTSDir := filepath.Join(preDir, "tailscale")
			if err := privateDir(preTSDir); err != nil {
				t.Fatal(err)
			}
			if err := writeUDPPortHint(preTSDir, 41239, nil); err != nil {
				t.Fatal(err)
			}
			b2 := newTailscaleBackend(preDir, "mobile-unprot-read-"+goos).(*tailscaleBackend)
			b2.targetGOOS = goos
			b2.server.ControlURL = control.HTTPTestServer.URL
			var seenPort uint16 = 1
			b2.startServer = func(s *tsnet.Server) error {
				seenPort = s.Port
				return s.Start()
			}
			ctx2, cancel2 := context.WithCancel(context.Background())
			defer func() {
				cancel2()
				b2.close()
			}()
			if err := b2.start(ctx2, false, func(string, string) {}); err != nil {
				t.Fatalf("unprotected %s start with pre-existing hint failed: %v", goos, err)
			}
			if seenPort != 0 {
				t.Fatalf("unprotected %s read disk udp-port hint into server.Port = %d, want 0", goos, seenPort)
			}
			if got := readUDPPortHint(preTSDir); got != 41239 {
				t.Fatalf("unprotected %s overwrote pre-existing disk hint: got %d, want 41239", goos, got)
			}
		})
	}
}

// TestProtectedModeCachesUDPPortInMemoryOnly verifies that protected nodes
// cache the bound UDP port in memory across Suspend/Resume without writing
// dir/tailscale/udp-port, clear h.udpPort on Logout(), and both clear
// h.udpPort and still deliver provider logout to control when Logout() races
// an in-flight start().
func TestProtectedModeCachesUDPPortInMemoryOnly(t *testing.T) {
	restoreCachedNetmapEnv(t)
	control := startTestControl(t)
	dir := privateTemp(t)
	keys := newTestProtector()

	h, err := OpenController(dir, "mobile-port", WithKeyProtector(keys))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	var mu sync.Mutex
	var requestedPorts []uint16
	var startHook func(*tsnet.Server) error
	var racedBackend *tailscaleBackend
	var logoutCalled bool
	var backendLogoutErr error
	var sawClientLogout bool
	var captureLogs bool
	origNewBackend := h.newBackend
	h.newBackend = func() networkBackend {
		b := origNewBackend().(*tailscaleBackend)
		b.server.ControlURL = control.HTTPTestServer.URL
		mu.Lock()
		requestedPorts = append(requestedPorts, b.server.Port)
		hook := startHook
		recordLogs := captureLogs
		mu.Unlock()
		if hook != nil {
			b.startServer = hook
		}
		if recordLogs {
			b.server.Logf = func(format string, args ...any) {
				if strings.Contains(fmt.Sprintf(format, args...), "client.Logout()") {
					mu.Lock()
					sawClientLogout = true
					mu.Unlock()
				}
			}
			b.onLogout = func(err error) {
				mu.Lock()
				logoutCalled = true
				backendLogoutErr = err
				mu.Unlock()
			}
			mu.Lock()
			racedBackend = b
			mu.Unlock()
		}
		return b
	}

	if err := h.Enable(false); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return h.Status().State == "online" })

	h.mu.Lock()
	firstPort := h.udpPort
	h.mu.Unlock()
	if firstPort == 0 {
		t.Fatal("protected node did not cache bound UDP port in memory")
	}
	if _, err := os.Lstat(filepath.Join(dir, "tailscale", udpPortHintFile)); !os.IsNotExist(err) {
		t.Fatalf("protected node wrote plaintext udp-port file: %v", err)
	}

	// Suspend and Resume must reuse the in-memory UDP port without writing disk hint.
	if err := h.Suspend(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := h.Resume(); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return h.Status().State == "online" })
	mu.Lock()
	ports := slices.Clone(requestedPorts)
	mu.Unlock()
	if len(ports) < 2 || ports[1] != firstPort {
		t.Fatalf("resumed backend requested ports %v, want second run to request %d", ports, firstPort)
	}
	if _, err := os.Lstat(filepath.Join(dir, "tailscale", udpPortHintFile)); !os.IsNotExist(err) {
		t.Fatalf("protected Resume wrote plaintext udp-port file: %v", err)
	}

	// Now race Logout() against an in-flight start() on this already-enrolled node.
	if err := h.Suspend(context.Background()); err != nil {
		t.Fatal(err)
	}
	inStart := make(chan struct{})
	releaseStart := make(chan struct{})
	mu.Lock()
	captureLogs = true
	startHook = func(s *tsnet.Server) error {
		if err := s.Start(); err != nil {
			return err
		}
		close(inStart)
		<-releaseStart
		return nil
	}
	mu.Unlock()

	if err := h.Resume(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-inStart:
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for resumed Start() to complete")
	}

	mu.Lock()
	rb := racedBackend
	mu.Unlock()
	if rb == nil || rb.onPort == nil {
		t.Fatal("startRun did not wire onPort on the raced *tailscaleBackend")
	}
	wiredOnPort := rb.onPort

	h.mu.Lock()
	run := h.run
	h.mu.Unlock()

	logoutErr := make(chan error, 1)
	go func() { logoutErr <- h.Logout() }()

	// Wait until Logout() has cancelled the in-flight run before letting start() proceed.
	select {
	case <-run.ctx.Done():
	case <-time.After(10 * time.Second):
		close(releaseStart)
		t.Fatal("Logout() did not cancel the in-flight run")
	}
	close(releaseStart)

	select {
	case err := <-logoutErr:
		if err != nil {
			t.Fatalf("Logout() failed: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Logout() timed out")
	}

	h.mu.Lock()
	afterPort := h.udpPort
	h.mu.Unlock()
	if afterPort != 0 {
		t.Fatalf("in-flight start() repopulated h.udpPort = %d after Logout()", afterPort)
	}
	// Also exercise the h.run == r guard directly: a stale callback after Logout
	// must leave h.udpPort cleared.
	wiredOnPort(firstPort)
	h.mu.Lock()
	afterStaleCallback := h.udpPort
	h.mu.Unlock()
	if afterStaleCallback != 0 {
		t.Fatalf("stale onPort callback repopulated h.udpPort = %d after Logout()", afterStaleCallback)
	}
	mu.Lock()
	called, logoutResult, clientLogoutLogged := logoutCalled, backendLogoutErr, sawClientLogout
	mu.Unlock()
	if !called {
		t.Fatal("Node.Logout() did not invoke backend.logout()")
	}
	if logoutResult != nil {
		t.Fatalf("provider backend.logout() failed after mid-Start cancellation: %v", logoutResult)
	}
	if !clientLogoutLogged {
		t.Fatal("controlclient Auto.Logout() was not executed during mid-Start Logout() (LocalBackend may have had no enrolled node key or closed client)")
	}
}

// TestProtectedStartFailsClosedWhileUnprotectedServerActive verifies that
// protected start() never mutates TS_USE_CACHED_NETMAP while another tsnet
// server is active, handles post-Start failure/idempotent close cleanly, and
// succeeds once the unprotected server closes.
func TestProtectedStartFailsClosedWhileUnprotectedServerActive(t *testing.T) {
	restoreCachedNetmapEnv(t)
	envknob.Setenv("TS_USE_CACHED_NETMAP", "true")

	before := activeTsnetCount()
	control := startTestControl(t)
	unprotected := startPolicyRun(t, privateTemp(t), control.HTTPTestServer.URL)
	unprotected.await("online")
	if got := activeTsnetCount(); got != before+1 {
		t.Fatalf("activeTsnetServers = %d, want %d", got, before+1)
	}

	protDir := privateTemp(t)
	keys := newTestProtector()
	h, err := OpenController(protDir, "prot-conflict", WithKeyProtector(keys))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Concurrent protected starts while an unprotected server is active must fail
	// closed without mutating TS_USE_CACHED_NETMAP or leaking activeTsnetServers.
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			b := h.store.newBackend("prot-conflict").(*tailscaleBackend)
			b.server.ControlURL = control.HTTPTestServer.URL
			errs[idx] = b.start(context.Background(), false, func(string, string) {})
			b.close()
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err == nil {
			t.Fatalf("protected start %d succeeded while unprotected server was active", i)
		}
	}
	if !envknob.BoolDefaultTrue("TS_USE_CACHED_NETMAP") {
		t.Fatal("failed protected start mutated TS_USE_CACHED_NETMAP while unprotected server was active")
	}
	if got := activeTsnetCount(); got != before+1 {
		t.Fatalf("activeTsnetServers = %d after failed protected starts, want %d", got, before+1)
	}

	// Close unprotected server (repeated close must be idempotent).
	unprotected.stop()
	unprotected.backend.close()
	if got := activeTsnetCount(); got != before {
		t.Fatalf("activeTsnetServers = %d after closing unprotected server, want %d", got, before)
	}

	// Now protected start succeeds and disables TS_USE_CACHED_NETMAP; a
	// post-Start cancellation returns an error and releases the slot on close().
	prot := h.store.newBackend("prot-ok").(*tailscaleBackend)
	prot.server.ControlURL = control.HTTPTestServer.URL
	ctx, cancel := context.WithCancel(context.Background())
	prot.startServer = func(s *tsnet.Server) error {
		if err := s.Start(); err != nil {
			return err
		}
		cancel()
		return nil
	}
	defer prot.close()
	if err := prot.start(ctx, false, func(string, string) {}); !errors.Is(err, context.Canceled) {
		t.Fatalf("post-Start cancelled start returned %v, want context.Canceled", err)
	}
	if envknob.BoolDefaultTrue("TS_USE_CACHED_NETMAP") {
		t.Fatal("protected start did not disable TS_USE_CACHED_NETMAP")
	}
	if got := activeTsnetCount(); got != before+1 {
		t.Fatalf("activeTsnetServers = %d before close(), want %d", got, before+1)
	}
	prot.close()
	prot.close()
	if got := activeTsnetCount(); got != before {
		t.Fatalf("activeTsnetServers = %d after close(), want %d", got, before)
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
			Transport: tailscaleRoundTripFunc(func(req *http.Request) (*http.Response, error) {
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
		if err := b.startWatcher(context.Background(), client, false, func(string, string) {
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
			Transport: tailscaleRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				return nil, errors.New("watch refused")
			}),
		}
		if err := b.startWatcher(context.Background(), client, false, func(string, string) {}); err == nil {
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
		if err != nil || who.Node == nil || !who.Node.UnsignedPeerAPIOnly {
			return false
		}
		peers, err := obsBackend.peers(context.Background())
		if err != nil {
			return false
		}
		for _, p := range peers {
			if p.ID == string(relayNode.StableID) {
				return len(p.Addresses) == 0 && p.funnelRelay
			}
		}
		return false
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
		if ps == nil || len(ps.TailscaleIPs) == 0 || len(meshIPv4Addresses(ps.TailscaleIPs)) != 0 || !ps.ShareeNode || ps.HostName != "funnel-ingress-lab" {
			return false
		}
		peers, err := obsBackend.peers(context.Background())
		if err != nil {
			return false
		}
		for _, p := range peers {
			if p.ID == string(shareeNode.StableID) {
				return len(p.Addresses) == 0 && !p.funnelRelay
			}
		}
		return false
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
