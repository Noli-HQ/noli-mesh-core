//go:build unix

package mesh

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"
)

// boundedLockedBuffer retains up to headLimit leading bytes and the last
// tailLimit trailing bytes so verbose child output stays bounded in memory
// while preserving both startup logs and trailing GOTRACEBACK=all stack dumps.
type boundedLockedBuffer struct {
	mu        sync.Mutex
	headLimit int
	tailLimit int
	head      []byte
	tail      []byte
	dropped   int
}

func newBoundedLockedBuffer(headLimit, tailLimit int) *boundedLockedBuffer {
	return &boundedLockedBuffer{headLimit: headLimit, tailLimit: tailLimit}
}

func (b *boundedLockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	origLen := len(p)
	if len(b.head) < b.headLimit {
		take := min(len(p), b.headLimit-len(b.head))
		b.head = append(b.head, p[:take]...)
		p = p[take:]
	}
	if len(p) > 0 {
		if len(p) >= b.tailLimit {
			b.dropped += len(b.tail) + (len(p) - b.tailLimit)
			b.tail = append(b.tail[:0], p[len(p)-b.tailLimit:]...)
		} else {
			b.tail = append(b.tail, p...)
			if overflow := len(b.tail) - b.tailLimit; overflow > 0 {
				b.dropped += overflow
				copy(b.tail, b.tail[overflow:])
				b.tail = b.tail[:b.tailLimit]
			}
		}
	}
	return origLen, nil
}

func (b *boundedLockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.dropped == 0 && len(b.tail) == 0 {
		return string(b.head)
	}
	var sb strings.Builder
	sb.Write(b.head)
	if b.dropped > 0 {
		fmt.Fprintf(&sb, "\n... [truncated %d bytes] ...\n", b.dropped)
	}
	sb.Write(b.tail)
	return sb.String()
}

func runShutdownChild(t *testing.T, caseName string, timeout time.Duration) {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	readyR, readyW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer readyR.Close()

	cmd := exec.Command(binary, "-test.run=^TestTailscaleShutdownChild$", "-test.v")
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = append(
		envWithout("NOLI_TEST_SHUTDOWN_CASE", "GOTRACEBACK"),
		"NOLI_TEST_SHUTDOWN_CASE="+caseName,
		"GOTRACEBACK=all",
	)
	cmd.ExtraFiles = []*os.File{readyW}
	out := newBoundedLockedBuffer(64<<10, 256<<10)
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Start(); err != nil {
		readyW.Close()
		t.Fatal(err)
	}
	// Close parent duplicate of write end so early child exit produces EOF.
	readyW.Close()

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	var reaped atomic.Bool
	t.Cleanup(func() {
		if reaped.Load() {
			return
		}
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-waitCh
		reaped.Store(true)
	})

	readyLine := make(chan string, 1)
	readyErr := make(chan error, 1)
	go func() {
		line, rErr := bufio.NewReader(readyR).ReadString('\n')
		if rErr != nil {
			readyErr <- rErr
			return
		}
		readyLine <- strings.TrimSpace(line)
	}()

	readyTimer := time.NewTimer(15 * time.Second)
	defer readyTimer.Stop()
	select {
	case line := <-readyLine:
		if line != "READY" {
			t.Fatalf("shutdown child %q sent unexpected readiness line %q\n%s", caseName, line, out.String())
		}
	case rErr := <-readyErr:
		select {
		case <-waitCh:
			reaped.Store(true)
		case <-time.After(3 * time.Second):
		}
		t.Fatalf("shutdown child %q exited before readiness handshake: %v\n%s", caseName, rErr, out.String())
	case wErr := <-waitCh:
		reaped.Store(true)
		t.Fatalf("shutdown child %q exited before readiness handshake: %v\n%s", caseName, wErr, out.String())
	case <-readyTimer.C:
		_ = cmd.Process.Signal(syscall.SIGQUIT)
		select {
		case <-waitCh:
			reaped.Store(true)
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
			<-waitCh
			reaped.Store(true)
		}
		t.Fatalf("shutdown child %q timed out waiting for readiness handshake\n%s", caseName, out.String())
	}
	readyR.Close()

	watchdog := time.NewTimer(timeout)
	defer watchdog.Stop()
	select {
	case err := <-waitCh:
		reaped.Store(true)
		if err != nil {
			t.Fatalf("shutdown child %q failed: %v\n%s", caseName, err, out.String())
		}
		t.Logf("shutdown child %q passed:\n%s", caseName, out.String())
	case <-watchdog.C:
		// Send SIGQUIT first so Go dumps all goroutine stacks before SIGKILL.
		_ = cmd.Process.Signal(syscall.SIGQUIT)
		dumpTimer := time.NewTimer(5 * time.Second)
		defer dumpTimer.Stop()
		select {
		case <-waitCh:
			reaped.Store(true)
		case <-dumpTimer.C:
			_ = cmd.Process.Kill()
			<-waitCh
			reaped.Store(true)
		}
		t.Fatalf("shutdown child %q timed out after %v (sent SIGQUIT for goroutine stacks):\n%s", caseName, timeout, out.String())
	}
}

// TestTailscaleShutdown isolates deadlock-sensitive shutdown and active-load
// regressions in watchdog-controlled child processes (SIGQUIT on timeout so a
// wedged closeMu/h.mu dumps all goroutine stacks without hanging t.Cleanup).
//
// Note: NodeLifecycleUnderBackpressure exercises active-writer backpressure
// teardown and postconditions across mux and HTTP/1.1 transports (Go 1.27
// (*tls.Conn).Close already skips close_notify when Write is in flight).
// The deterministic proof of the idle-after-fill 5 s/conn close_notify stall
// fixed by forceCloseConn lives in mesh/force_close_test.go.
func TestTailscaleShutdown(t *testing.T) {
	t.Run("NodeLifecycleUnderBackpressure", func(t *testing.T) {
		runShutdownChild(t, "node_lifecycle_backpressure", 2*time.Minute)
	})
	t.Run("RawBackendUnderLoad", func(t *testing.T) {
		runShutdownChild(t, "raw_backend_load", 2*time.Minute)
	})
}

func TestTailscaleShutdownChild(t *testing.T) {
	caseName := os.Getenv("NOLI_TEST_SHUTDOWN_CASE")
	if caseName == "" {
		t.Skip("watchdog-isolated helper subprocess for TestTailscaleShutdown")
	}
	readyPipe := os.NewFile(3, "ready")
	if readyPipe == nil {
		t.Fatal("missing readiness pipe fd 3")
	}
	if _, err := fmt.Fprintln(readyPipe, "READY"); err != nil {
		readyPipe.Close()
		t.Fatal(err)
	}
	if err := readyPipe.Close(); err != nil {
		t.Fatal(err)
	}

	switch caseName {
	case "node_lifecycle_backpressure":
		runShutdownNodeLifecycleBackpressure(t)
	case "raw_backend_load":
		runShutdownRawBackendUnderLoad(t)
	default:
		t.Fatalf("unknown shutdown test case %q", caseName)
	}
}

// startOnlineTestControl constructs a local testcontrol server with AllOnline
// enabled for production Node lifecycle/discovery integration tests without
// altering startTestControl globally.
func startOnlineTestControl(t *testing.T) *testcontrol.Server {
	t.Helper()
	control := &testcontrol.Server{
		DERPMap:   localDERPMap(t),
		AllOnline: true,
		Logf:      logger.Discard,
	}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Start()
	t.Cleanup(control.HTTPTestServer.Close)
	return control
}

type writerTracker struct {
	label         string
	written       atomic.Int64
	lastWriteNano atomic.Int64
	done          chan struct{}
	errMu         sync.Mutex
	err           error
}

func newWriterTracker(label string) *writerTracker {
	return &writerTracker{
		label: label,
		done:  make(chan struct{}),
	}
}

func (w *writerTracker) setErr(err error) {
	w.errMu.Lock()
	w.err = err
	w.errMu.Unlock()
}

func (w *writerTracker) getErr() error {
	w.errMu.Lock()
	defer w.errMu.Unlock()
	return w.err
}

func (w *writerTracker) runWriteLoop(conn net.Conn, wg *sync.WaitGroup) {
	defer wg.Done()
	defer close(w.done)
	chunk := bytes.Repeat([]byte("S"), 32<<10)
	for {
		n, err := conn.Write(chunk)
		if n > 0 {
			w.written.Add(int64(n))
			w.lastWriteNano.Store(time.Now().UnixNano())
		}
		if err != nil {
			w.setErr(err)
			return
		}
	}
}

func waitWriterStalled(t *testing.T, w *writerTracker, minBytes int64) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-w.done:
			t.Fatalf("writer %q exited prematurely before stalling (written=%d err=%v)", w.label, w.written.Load(), w.getErr())
		default:
		}
		last := w.lastWriteNano.Load()
		if w.written.Load() >= minBytes && last > 0 && time.Since(time.Unix(0, last)) >= 150*time.Millisecond {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for writer %q to stall under backpressure (written=%d)", w.label, w.written.Load())
}

func waitGroupWithin(t *testing.T, wg *sync.WaitGroup, limit time.Duration, label string) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatalf("timed out after %v waiting for %s goroutines to exit", limit, label)
	}
}

const (
	ingressModeStalledReader int32 = 0
	ingressModeBlastWriter   int32 = 1
)

type shutdownIngressHost struct {
	mode atomic.Int32

	mu      sync.Mutex
	stopCh  chan struct{}
	conns   []net.Conn
	writers []*writerTracker
	wg      sync.WaitGroup
}

func newShutdownIngressHost() *shutdownIngressHost {
	return &shutdownIngressHost{stopCh: make(chan struct{})}
}

func (h *shutdownIngressHost) ReserveSSH() (func(), bool)                            { return nil, false }
func (h *shutdownIngressHost) ServeSSH(context.Context, net.Conn, crypto.PrivateKey) {}

func (h *shutdownIngressHost) DialIngress(_ context.Context) (net.Conn, error) {
	nodeSide, hostSide := net.Pipe()
	h.mu.Lock()
	stopCh := h.stopCh
	h.conns = append(h.conns, hostSide)
	mode := h.mode.Load()
	var tracker *writerTracker
	if mode == ingressModeBlastWriter {
		tracker = newWriterTracker(fmt.Sprintf("server-ingress-%d", len(h.writers)+1))
		h.writers = append(h.writers, tracker)
	}
	h.wg.Add(1)
	h.mu.Unlock()

	go func() {
		defer hostSide.Close()
		reader := bufio.NewReader(hostSide)
		if _, err := readLine(reader, maxWireLine); err != nil {
			if tracker != nil {
				tracker.setErr(err)
				close(tracker.done)
			}
			h.wg.Done()
			return
		}
		if tracker != nil {
			tracker.runWriteLoop(hostSide, &h.wg)
			return
		}
		defer h.wg.Done()
		// Stalled reader mode: read nothing beyond the preface so server bridge
		// backpressures the client's TCP send buffer and 128 KiB mux window.
		<-stopCh
	}()
	return nodeSide, nil
}

func (h *shutdownIngressHost) takeWriters(t *testing.T, want int) []*writerTracker {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		h.mu.Lock()
		n := len(h.writers)
		if n >= want {
			out := append([]*writerTracker(nil), h.writers[:want]...)
			h.mu.Unlock()
			return out
		}
		h.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	h.mu.Lock()
	got := len(h.writers)
	h.mu.Unlock()
	t.Fatalf("expected %d server ingress writers, got %d", want, got)
	return nil
}

func (h *shutdownIngressHost) waitWritersJoined(t *testing.T, limit time.Duration) {
	t.Helper()
	waitGroupWithin(t, &h.wg, limit, "server ingress")
	h.mu.Lock()
	for _, c := range h.conns {
		_ = c.Close()
	}
	h.conns = nil
	h.writers = nil
	h.mu.Unlock()
}

func (h *shutdownIngressHost) closeAllAndReset(t *testing.T) {
	t.Helper()
	h.mu.Lock()
	close(h.stopCh)
	conns := h.conns
	h.conns = nil
	h.writers = nil
	h.stopCh = make(chan struct{})
	h.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	waitGroupWithin(t, &h.wg, 5*time.Second, "server ingress reset")
}

func attachTestControlURL(h *Node, controlURL string) {
	orig := h.newBackend
	h.newBackend = func() networkBackend {
		b := orig()
		if tb, ok := b.(*tailscaleBackend); ok {
			tb.server.ControlURL = controlURL
		}
		return b
	}
}

func waitNodeOnline(t *testing.T, h *Node, label string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		st := h.Status()
		if st.State == "online" {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("node %q did not reach online (status=%+v)", label, h.Status())
}

func pairRealTailscaleNodes(t *testing.T, client, server *Node) {
	t.Helper()
	// Discover server from client in a bounded loop until netmap + listener are ready.
	var serverPeerID string
	discDeadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(discDeadline) {
		_ = client.Discover()
		for _, p := range client.Status().Peers {
			if p.InstanceID == server.id && p.Online {
				serverPeerID = p.PeerID
				break
			}
		}
		if serverPeerID != "" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if serverPeerID == "" {
		t.Fatalf("client never discovered online server %s (client peers=%+v)", server.id, client.Status().Peers)
	}

	p, err := client.StartPair(serverPeerID)
	if err != nil {
		t.Fatalf("StartPair: %v", err)
	}
	waitPairState := func(h *Node, reqID, want string) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			if findPair(h, reqID).State == want {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("pair %s never reached %q on %s (got %+v)", reqID, want, h.name, findPair(h, reqID))
	}
	waitPairState(server, p.RequestID, "pending")
	if err := server.ApprovePair(p.RequestID, RoleControl); err != nil {
		t.Fatalf("ApprovePair: %v", err)
	}
	waitPairState(client, p.RequestID, "approved")
	if err := client.DecidePair(p.RequestID, "confirm"); err != nil {
		t.Fatalf("DecidePair confirm: %v", err)
	}
	waitPairState(client, p.RequestID, "complete")
	waitPairState(server, p.RequestID, "complete")
}

type stalledClientBundle struct {
	conns    []net.Conn
	trackers []*writerTracker
	wg       sync.WaitGroup
}

func assertTunnelTransport(t *testing.T, label string, c net.Conn, wantMux bool) {
	t.Helper()
	tc, ok := c.(*tunnelConn)
	if !ok {
		t.Fatalf("%s: expected *tunnelConn, got %T", label, c)
	}
	_, isMux := tc.raw.(*muxStream)
	if isMux != wantMux {
		t.Fatalf("%s: tunnel raw transport = %T (isMux=%v), want isMux=%v", label, tc.raw, isMux, wantMux)
	}
}

func openStalledClientWriters(t *testing.T, client *Node, serverID string, host *shutdownIngressHost) *stalledClientBundle {
	t.Helper()
	host.mode.Store(ingressModeStalledReader)

	waitCtx, waitCancel := context.WithTimeout(context.Background(), 15*time.Second)
	err := client.WaitServer(waitCtx, serverID)
	waitCancel()
	if err != nil {
		t.Fatalf("WaitServer(%s): %v", serverID, err)
	}

	dialSpecs := []struct {
		label   string
		dial    func(string) (net.Conn, error)
		wantMux bool
	}{
		{"mux-control", client.Dial, true},
		{"http-bulk", client.DialBulk, false},
		{"http-forwarded", client.DialForwarded, false},
	}

	b := &stalledClientBundle{}
	for _, spec := range dialSpecs {
		c, err := spec.dial(serverID)
		if err != nil {
			for _, open := range b.conns {
				_ = open.Close()
			}
			t.Fatalf("%s dial failed: %v", spec.label, err)
		}
		assertTunnelTransport(t, spec.label, c, spec.wantMux)
		b.conns = append(b.conns, c)
		tr := newWriterTracker(spec.label)
		b.trackers = append(b.trackers, tr)
		b.wg.Add(1)
		go tr.runWriteLoop(c, &b.wg)
	}
	for _, tr := range b.trackers {
		waitWriterStalled(t, tr, 128<<10)
	}
	return b
}

func (b *stalledClientBundle) joinAndAssertErrors(t *testing.T, label string) {
	t.Helper()
	waitGroupWithin(t, &b.wg, 3*time.Second, label)
	for _, tr := range b.trackers {
		if tr.getErr() == nil {
			t.Fatalf("%s: blocked writer %q returned nil error", label, tr.label)
		}
	}
	for _, c := range b.conns {
		_ = c.Close()
	}
}

func runShutdownNodeLifecycleBackpressure(t *testing.T) {
	control := startOnlineTestControl(t)
	host := newShutdownIngressHost()
	t.Cleanup(func() { host.closeAllAndReset(t) })

	serverDir := privateTemp(t)
	server, err := Open(serverDir, "server", host)
	if err != nil {
		t.Fatal(err)
	}
	attachTestControlURL(server, control.HTTPTestServer.URL)
	t.Cleanup(server.Close)
	if err := server.Enable(false); err != nil {
		t.Fatal(err)
	}
	waitNodeOnline(t, server, "server")

	clientDir := privateTemp(t)
	client, err := OpenController(clientDir, "client")
	if err != nil {
		t.Fatal(err)
	}
	attachTestControlURL(client, control.HTTPTestServer.URL)
	t.Cleanup(client.Close)
	if err := client.Enable(false); err != nil {
		t.Fatal(err)
	}
	waitNodeOnline(t, client, "client")

	pairRealTailscaleNodes(t, client, server)

	// 1. Node.Disconnect() under TCP backpressure & mux window saturation.
	{
		bundle := openStalledClientWriters(t, client, server.id, host)
		start := time.Now()
		err := client.Disconnect()
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("Node.Disconnect failed: %v", err)
		}
		t.Logf("Node.Disconnect under backpressure completed in %v", elapsed)
		if elapsed > 5*time.Second {
			t.Fatalf("Node.Disconnect stalled: %v (limit 5s)", elapsed)
		}
		bundle.joinAndAssertErrors(t, "Node.Disconnect")
		host.closeAllAndReset(t)

		if st := client.Status(); st.State != "disabled" || len(st.Servers) != 1 {
			t.Fatalf("post-Disconnect status unexpected: state=%q servers=%d", st.State, len(st.Servers))
		}
		if err := client.Enable(false); err != nil {
			t.Fatalf("Enable after Disconnect failed: %v", err)
		}
		waitNodeOnline(t, client, "client-after-disconnect")
		if len(client.Status().Servers) != 1 {
			t.Fatalf("pairings lost across Disconnect/Enable: %+v", client.Status().Servers)
		}
	}

	// 2. Node.Suspend(5s ctx) under TCP backpressure & mux window saturation.
	{
		bundle := openStalledClientWriters(t, client, server.id, host)
		sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
		start := time.Now()
		err := client.Suspend(sctx)
		elapsed := time.Since(start)
		scancel()
		if err != nil {
			t.Fatalf("Node.Suspend failed after %v: %v", elapsed, err)
		}
		t.Logf("Node.Suspend under backpressure completed in %v", elapsed)
		bundle.joinAndAssertErrors(t, "Node.Suspend")
		host.closeAllAndReset(t)

		if st := client.Status(); st.State != "suspended" || len(st.Servers) != 1 {
			t.Fatalf("post-Suspend status unexpected: state=%q servers=%d", st.State, len(st.Servers))
		}
		if err := client.Resume(); err != nil {
			t.Fatalf("Resume after Suspend failed: %v", err)
		}
		waitNodeOnline(t, client, "client-after-resume")
		if len(client.Status().Servers) != 1 {
			t.Fatalf("pairings lost across Suspend/Resume: %+v", client.Status().Servers)
		}
	}

	// 3. Node.SetRole() and 4. Node.Revoke() on SERVER with stalled client
	// readers while server ingress actively writes into both HTTP/1.1 & mux tunnels.
	runServerBackpressureOp := func(name string, op func() error) {
		t.Helper()
		host.mode.Store(ingressModeBlastWriter)
		waitCtx, waitCancel := context.WithTimeout(context.Background(), 15*time.Second)
		err := client.WaitServer(waitCtx, server.id)
		waitCancel()
		if err != nil {
			t.Fatalf("%s WaitServer: %v", name, err)
		}
		cMux, err := client.Dial(server.id)
		if err != nil {
			t.Fatalf("%s Dial: %v", name, err)
		}
		assertTunnelTransport(t, name+"/mux-control", cMux, true)
		cBulk, err := client.DialBulk(server.id)
		if err != nil {
			cMux.Close()
			t.Fatalf("%s DialBulk: %v", name, err)
		}
		assertTunnelTransport(t, name+"/http-bulk", cBulk, false)
		cFwd, err := client.DialForwarded(server.id)
		if err != nil {
			cMux.Close()
			cBulk.Close()
			t.Fatalf("%s DialForwarded: %v", name, err)
		}
		assertTunnelTransport(t, name+"/http-forwarded", cFwd, false)
		// Client intentionally does not read from cMux/cBulk/cFwd so server
		// ingress writers fill gVisor TCP send buffers and the 128 KiB mux window.
		writers := host.takeWriters(t, 3)
		for _, w := range writers {
			waitWriterStalled(t, w, 128<<10)
		}

		start := time.Now()
		err = op()
		elapsed := time.Since(start)
		if err != nil {
			cMux.Close()
			cBulk.Close()
			cFwd.Close()
			t.Fatalf("%s failed: %v", name, err)
		}
		t.Logf("%s under server->client backpressure completed in %v", name, elapsed)
		if elapsed > 2*time.Second {
			cMux.Close()
			cBulk.Close()
			cFwd.Close()
			t.Fatalf("%s stalled: %v (limit 2s)", name, elapsed)
		}

		// Server teardown must unblock all 3 server ingress writers without
		// touching host.closeAllAndReset first.
		host.waitWritersJoined(t, 3*time.Second)
		for _, w := range writers {
			if w.getErr() == nil {
				t.Fatalf("%s: blocked server ingress writer %q returned nil error", name, w.label)
			}
		}
		cMux.Close()
		cBulk.Close()
		cFwd.Close()
	}

	runServerBackpressureOp("server.SetRole", func() error {
		return server.SetRole(client.id, RoleControlNoSSH)
	})
	if ctrls := server.Status().Controllers; len(ctrls) != 1 || ctrls[0].Role != RoleControlNoSSH {
		t.Fatalf("post-SetRole controllers = %+v, want role %q", ctrls, RoleControlNoSSH)
	}

	runServerBackpressureOp("server.Revoke", func() error {
		return server.Revoke(client.id)
	})
	if ctrls := server.Status().Controllers; len(ctrls) != 0 {
		t.Fatalf("post-Revoke controllers = %+v, want empty", ctrls)
	}

	// Clean up stale outgoing grant and re-pair for Forget test.
	if err := client.Forget(server.id); err != nil {
		t.Fatalf("cleanup client.Forget after Revoke: %v", err)
	}
	pairRealTailscaleNodes(t, client, server)

	// 5. Node.Forget() on client with blocked outbound writers.
	{
		bundle := openStalledClientWriters(t, client, server.id, host)
		start := time.Now()
		err := client.Forget(server.id)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("Node.Forget failed: %v", err)
		}
		t.Logf("Node.Forget under backpressure completed in %v", elapsed)
		if elapsed > 2*time.Second {
			t.Fatalf("Node.Forget stalled: %v (limit 2s)", elapsed)
		}
		bundle.joinAndAssertErrors(t, "Node.Forget")
		host.closeAllAndReset(t)

		if len(client.Status().Servers) != 0 {
			t.Fatalf("post-Forget servers not cleared: %+v", client.Status().Servers)
		}
	}

	// Clean up old incoming grant and re-pair for Logout test.
	if err := server.Revoke(client.id); err != nil {
		t.Fatalf("cleanup server.Revoke after Forget: %v", err)
	}
	pairRealTailscaleNodes(t, client, server)

	// 6. Node.Logout() under backpressure.
	{
		oldClientID := client.id
		bundle := openStalledClientWriters(t, client, server.id, host)
		start := time.Now()
		err := client.Logout()
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("Node.Logout failed: %v", err)
		}
		t.Logf("Node.Logout under backpressure completed in %v", elapsed)
		if elapsed > 12*time.Second {
			t.Fatalf("Node.Logout stalled: %v (limit 12s)", elapsed)
		}
		bundle.joinAndAssertErrors(t, "Node.Logout")
		host.closeAllAndReset(t)

		if st := client.Status(); st.State != "disabled" || len(st.Servers) != 0 || st.InstanceID == oldClientID {
			t.Fatalf("post-Logout status unexpected: state=%q servers=%d sameID=%v", st.State, len(st.Servers), st.InstanceID == oldClientID)
		}
		if err := client.Enable(false); err != nil {
			t.Fatalf("Enable after Logout failed: %v", err)
		}
		waitNodeOnline(t, client, "client-after-logout")
		if len(client.Status().Servers) != 0 {
			t.Fatalf("pairings resurrected after Logout/Enable: %+v", client.Status().Servers)
		}
		if err := server.Revoke(oldClientID); err != nil {
			t.Fatalf("cleanup server.Revoke(oldClientID): %v", err)
		}
	}

	// Re-pair so Node.Close() also runs under active backpressure.
	pairRealTailscaleNodes(t, client, server)

	// 7. Node.Close() under backpressure + postconditions + fresh reopen.
	{
		bundle := openStalledClientWriters(t, client, server.id, host)
		start := time.Now()
		client.Close()
		elapsed := time.Since(start)
		t.Logf("Node.Close under backpressure completed in %v", elapsed)
		if elapsed > 5*time.Second {
			t.Fatalf("Node.Close stalled: %v (limit 5s)", elapsed)
		}
		bundle.joinAndAssertErrors(t, "Node.Close")
		host.closeAllAndReset(t)

		if err := client.Enable(false); !errors.Is(err, ErrClosed) {
			t.Fatalf("Enable after Close = %v, want ErrClosed", err)
		}
		if err := client.Resume(); !errors.Is(err, ErrClosed) {
			t.Fatalf("Resume after Close = %v, want ErrClosed", err)
		}

		reopened, err := OpenController(clientDir, "client")
		if err != nil {
			t.Fatalf("reopen fresh Node on same dir after Close failed: %v", err)
		}
		attachTestControlURL(reopened, control.HTTPTestServer.URL)
		if err := reopened.Enable(false); err != nil {
			reopened.Close()
			t.Fatalf("reopened.Enable failed: %v", err)
		}
		waitNodeOnline(t, reopened, "reopened-client")
		if len(reopened.Status().Servers) != 1 {
			reopened.Close()
			t.Fatalf("reopened node lost pairing: %+v", reopened.Status().Servers)
		}
		reopened.Close()
	}

	// Explicitly tear down remote peer before returning.
	server.Close()
	host.closeAllAndReset(t)
}

func readWireGuardDropCounter(v expvar.Var) (int64, bool) {
	if v == nil {
		return 0, false
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(v.String()), &m); err != nil {
		return 0, false
	}
	raw, ok := m["counter_outbound_queue_full_dropped_packets_wireguard"]
	if !ok {
		return 0, false
	}
	num, ok := raw.(float64)
	if !ok {
		return 0, false
	}
	return int64(num), true
}

// runShutdownRawBackendUnderLoad provides integration coverage (alongside
// upstream Tailscale's TestCloseWithFullOutboundQueues) for abruptly closing
// tailscaleBackend while 8 concurrent full-duplex streams are actively
// transferring unchunked payloads across two real tsnet nodes.
func runShutdownRawBackendUnderLoad(t *testing.T) {
	const (
		cycles  = 2
		streams = 8
	)
	payload := bytes.Repeat([]byte("Noli mid-flight shutdown load payload\n"), 16384) // ~622 KiB unchunked write buffer

	for cycle := range cycles {
		control := startTestControl(t)
		a := startPolicyRun(t, privateTemp(t), control.HTTPTestServer.URL)
		b := startPolicyRun(t, privateTemp(t), control.HTTPTestServer.URL)
		a.await("online")
		b.await("online")

		aClient, err := a.backend.localClient()
		if err != nil {
			t.Fatal(err)
		}
		bClient, err := b.backend.localClient()
		if err != nil {
			t.Fatal(err)
		}
		bV4, _ := b.backend.server.TailscaleIPs()
		discoCtx, discoCancel := context.WithTimeout(context.Background(), 60*time.Second)
		awaitDirectDisco(t, discoCtx, directDiscoOpts{
			client:     aClient,
			peerClient: bClient,
			server:     a.backend.server,
			peerServer: b.backend.server,
			control:    control,
			peerIP:     bV4,
		})
		discoCancel()

		var nsExpVar expvar.Var
		if sys := a.backend.server.Sys(); sys != nil {
			if ns, ok := sys.Netstack.GetOK(); ok && ns != nil {
				if ev, ok := any(ns).(interface{ ExpVar() expvar.Var }); ok {
					nsExpVar = ev.ExpVar()
				}
			}
		}
		dropsBefore, hasCounter := readWireGuardDropCounter(nsExpVar)

		ln, err := b.backend.listen()
		if err != nil {
			t.Fatal(err)
		}
		var (
			peerMu    sync.Mutex
			peerConns []net.Conn
			peerStop  atomic.Bool
			peerWg    sync.WaitGroup
		)
		peerWg.Add(1)
		go func() {
			defer peerWg.Done()
			for {
				c, accErr := ln.Accept()
				if accErr != nil {
					return
				}
				peerMu.Lock()
				if peerStop.Load() {
					peerMu.Unlock()
					_ = c.Close()
					return
				}
				peerConns = append(peerConns, c)
				peerMu.Unlock()

				peerWg.Add(2)
				go func(conn net.Conn) {
					defer peerWg.Done()
					_, _ = io.Copy(io.Discard, conn)
					_ = conn.Close()
				}(c)
				go func(conn net.Conn) {
					defer peerWg.Done()
					for !peerStop.Load() {
						if _, wErr := conn.Write(payload); wErr != nil {
							return
						}
					}
				}(c)
			}
		}()

		var (
			localWg    sync.WaitGroup
			localConns = make([]net.Conn, 0, streams)
			wroteFlags = make([]atomic.Int64, streams)
			readFlags  = make([]atomic.Int64, streams)
			writeErrs  = make([]atomic.Pointer[error], streams)
			readErrs   = make([]atomic.Pointer[error], streams)
		)
		dialAddr := net.JoinHostPort(bV4.String(), meshPort)
		for i := range streams {
			dialCtx, dialCancel := context.WithTimeout(context.Background(), 15*time.Second)
			c, dErr := a.backend.dial(dialCtx, dialAddr)
			dialCancel()
			if dErr != nil {
				t.Fatalf("cycle %d stream %d dial failed: %v", cycle+1, i, dErr)
			}
			localConns = append(localConns, c)

			idx := i
			localWg.Add(2)
			go func(conn net.Conn) {
				defer localWg.Done()
				for {
					n, wErr := conn.Write(payload)
					if n > 0 {
						wroteFlags[idx].Add(int64(n))
					}
					if wErr != nil {
						e := wErr
						writeErrs[idx].Store(&e)
						return
					}
				}
			}(c)
			go func(conn net.Conn) {
				defer localWg.Done()
				buf := make([]byte, 64<<10)
				for {
					n, rErr := conn.Read(buf)
					if n > 0 {
						readFlags[idx].Add(int64(n))
					}
					if rErr != nil {
						e := rErr
						readErrs[idx].Store(&e)
						return
					}
				}
			}(c)
		}

		errVal := func(p *atomic.Pointer[error]) error {
			if ep := p.Load(); ep != nil {
				return *ep
			}
			return nil
		}

		// Wait until all 8 streams have active bidirectional flow, then verify
		// continued progress with zero premature exits right before teardown.
		flowDeadline := time.Now().Add(15 * time.Second)
		for {
			allActive := true
			for i := range streams {
				if writeErrs[i].Load() != nil || readErrs[i].Load() != nil {
					t.Fatalf("cycle %d stream %d terminated before active flow (wErr=%v rErr=%v)",
						cycle+1, i, errVal(&writeErrs[i]), errVal(&readErrs[i]))
				}
				if wroteFlags[i].Load() == 0 || readFlags[i].Load() == 0 {
					allActive = false
					break
				}
			}
			if allActive {
				break
			}
			if time.Now().After(flowDeadline) {
				t.Fatalf("cycle %d timed out waiting for all %d streams to establish bidirectional flow", cycle+1, streams)
			}
			time.Sleep(10 * time.Millisecond)
		}
		var totalBefore int64
		for i := range streams {
			totalBefore += wroteFlags[i].Load() + readFlags[i].Load()
		}
		time.Sleep(150 * time.Millisecond)
		var totalAfter int64
		for i := range streams {
			if writeErrs[i].Load() != nil || readErrs[i].Load() != nil {
				t.Fatalf("cycle %d stream %d exited prematurely before a.stop() (wErr=%v rErr=%v)",
					cycle+1, i, errVal(&writeErrs[i]), errVal(&readErrs[i]))
			}
			totalAfter += wroteFlags[i].Load() + readFlags[i].Load()
		}
		if totalAfter <= totalBefore {
			t.Fatalf("cycle %d made no byte progress during 150ms active-load window (before=%d after=%d)",
				cycle+1, totalBefore, totalAfter)
		}

		closeStart := time.Now()
		a.stop()
		closeElapsed := time.Since(closeStart)

		dropsAfter, _ := readWireGuardDropCounter(nsExpVar)
		dropDelta := dropsAfter - dropsBefore
		t.Logf("cycle %d/%d: raw tailscaleBackend.close() under %d full-duplex streams completed in %v; counter_outbound_queue_full_dropped_packets_wireguard before=%d after=%d delta=%d (hasCounter=%v)",
			cycle+1, cycles, streams, closeElapsed, dropsBefore, dropsAfter, dropDelta, hasCounter)

		if closeElapsed > 4*time.Second {
			t.Fatalf("cycle %d: tailscaleBackend.close() stalled: %v (limit 4s)", cycle+1, closeElapsed)
		}

		// Explicitly join every local stream goroutine after close().
		waitGroupWithin(t, &localWg, 3*time.Second, fmt.Sprintf("cycle %d local stream", cycle+1))
		for i := range streams {
			if writeErrs[i].Load() == nil || readErrs[i].Load() == nil {
				t.Fatalf("cycle %d stream %d exited without error (wErr=%v rErr=%v)",
					cycle+1, i, errVal(&writeErrs[i]), errVal(&readErrs[i]))
			}
		}
		for _, c := range localConns {
			_ = c.Close()
		}

		// Explicitly clean up remote peer before next cycle.
		peerStop.Store(true)
		_ = ln.Close()
		peerMu.Lock()
		for _, c := range peerConns {
			_ = c.Close()
		}
		peerConns = nil
		peerMu.Unlock()
		waitGroupWithin(t, &peerWg, 5*time.Second, fmt.Sprintf("cycle %d remote peer", cycle+1))
		b.stop()
		control.HTTPTestServer.Close()
	}
}
