package desktop

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Noli-HQ/noli-mesh-core/mesh"
)

type fakeControlNode struct {
	mu           sync.Mutex
	status       mesh.Status
	seq          uint64
	wake         chan struct{}
	closed       bool
	dialCalled   atomic.Int64
	dialFwdCalls atomic.Int64
	dialFwdFn    func(instanceID string) (net.Conn, error)
	dialSSHFn    func(instanceID string) (net.Conn, error)
	forgetFn     func(instanceID string) error
	disconnectFn func() error
	logoutFn     func() error
	waitHook     func(seq uint64)
}

func newFakeControlNode(servers ...string) *fakeControlNode {
	s := mesh.Status{
		Enabled:     true,
		State:       "online",
		InstanceID:  strings.Repeat("a", 64),
		Name:        "FakeDesktop",
		Peers:       []mesh.Peer{},
		Servers:     []mesh.PairedServer{},
		Controllers: []mesh.Controller{},
		Pairings:    []mesh.Pairing{},
	}
	for i, id := range servers {
		s.Servers = append(s.Servers, mesh.PairedServer{
			InstanceID: id,
			PeerID:     fmt.Sprintf("peer-%d", i),
			Name:       fmt.Sprintf("server-%d", i),
		})
	}
	return &fakeControlNode{status: s, seq: 1}
}

func (f *fakeControlNode) notifyLocked() {
	f.seq++
	if f.wake != nil {
		close(f.wake)
		f.wake = nil
	}
}

func (f *fakeControlNode) mutate(fn func(*mesh.Status)) {
	f.mu.Lock()
	fn(&f.status)
	f.notifyLocked()
	f.mu.Unlock()
}

func (f *fakeControlNode) closeNode() {
	f.mu.Lock()
	f.closed = true
	f.notifyLocked()
	f.mu.Unlock()
}

func (f *fakeControlNode) Status() mesh.Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := f.status
	cp.Servers = append([]mesh.PairedServer{}, f.status.Servers...)
	return cp
}

func (f *fakeControlNode) WaitStatus(ctx context.Context, after uint64) (mesh.Status, uint64, error) {
	for {
		f.mu.Lock()
		if f.closed {
			f.mu.Unlock()
			return mesh.Status{}, 0, mesh.ErrClosed
		}
		if f.seq != after {
			cp := f.status
			cp.Servers = append([]mesh.PairedServer{}, f.status.Servers...)
			seq := f.seq
			hook := f.waitHook
			f.mu.Unlock()
			if hook != nil {
				hook(seq)
			}
			return cp, seq, nil
		}
		if f.wake == nil {
			f.wake = make(chan struct{})
		}
		ch := f.wake
		f.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return mesh.Status{}, 0, ctx.Err()
		}
	}
}

func (f *fakeControlNode) SetFriends(bool, *string) error                 { return nil }
func (f *fakeControlNode) Enable(bool) error                              { return nil }
func (f *fakeControlNode) SetControlServer(string) error                  { return nil }
func (f *fakeControlNode) TailscaleSignOut() error                        { return nil }
func (f *fakeControlNode) EnableWithAuthKey(string) error                 { return nil }
func (f *fakeControlNode) SetLANEnabled(bool) error                       { return nil }
func (f *fakeControlNode) TrustLANNetwork(string, string) error           { return nil }
func (f *fakeControlNode) ForgetLANNetwork(string) error                  { return nil }
func (f *fakeControlNode) OpenPairingWindow(time.Duration) (int64, error) { return 0, nil }
func (f *fakeControlNode) ClosePairingWindow() error                      { return nil }
func (f *fakeControlNode) DiscoverLAN() error                             { return nil }
func (f *fakeControlNode) Discover() error                                { return nil }
func (f *fakeControlNode) StartPair(string) (mesh.Pairing, error)         { return mesh.Pairing{}, nil }
func (f *fakeControlNode) DecidePair(string, string) error                { return nil }
func (f *fakeControlNode) ApprovePair(string, string) error               { return nil }
func (f *fakeControlNode) SetRole(string, string) error                   { return nil }
func (f *fakeControlNode) Revoke(string) error                            { return nil }
func (f *fakeControlNode) SSHInfo(string) (mesh.SSHInfo, error)           { return mesh.SSHInfo{}, nil }
func (f *fakeControlNode) DialShare(string) (net.Conn, error)             { return nil, errors.New("unused") }
func (f *fakeControlNode) ContextRequest(context.Context, string, json.RawMessage) (json.RawMessage, error) {
	return nil, errors.New("unused")
}

func (f *fakeControlNode) setDialFwd(fn func(string) (net.Conn, error)) {
	f.mu.Lock()
	f.dialFwdFn = fn
	f.mu.Unlock()
}

func (f *fakeControlNode) setDialSSH(fn func(string) (net.Conn, error)) {
	f.mu.Lock()
	f.dialSSHFn = fn
	f.mu.Unlock()
}

func (f *fakeControlNode) setForget(fn func(string) error) {
	f.mu.Lock()
	f.forgetFn = fn
	f.mu.Unlock()
}

func (f *fakeControlNode) setLogout(fn func() error) {
	f.mu.Lock()
	f.logoutFn = fn
	f.mu.Unlock()
}

func (f *fakeControlNode) setWaitHook(fn func(uint64)) {
	f.mu.Lock()
	f.waitHook = fn
	f.mu.Unlock()
}

func (f *fakeControlNode) Disconnect() error {
	f.mu.Lock()
	fn := f.disconnectFn
	f.mu.Unlock()
	if fn != nil {
		return fn()
	}
	f.mutate(func(s *mesh.Status) {
		s.Enabled = false
		s.State = "disabled"
	})
	return nil
}

func (f *fakeControlNode) Logout() error {
	f.mu.Lock()
	fn := f.logoutFn
	f.mu.Unlock()
	if fn != nil {
		return fn()
	}
	f.mutate(func(s *mesh.Status) {
		s.Enabled = false
		s.State = "disabled"
		s.InstanceID = strings.Repeat("9", 64)
		s.Servers = []mesh.PairedServer{}
	})
	return nil
}

func (f *fakeControlNode) Forget(id string) error {
	f.mu.Lock()
	fn := f.forgetFn
	f.mu.Unlock()
	if fn != nil {
		return fn(id)
	}
	f.mutate(func(s *mesh.Status) {
		kept := s.Servers[:0]
		for _, srv := range s.Servers {
			if srv.InstanceID != id {
				kept = append(kept, srv)
			}
		}
		s.Servers = kept
	})
	return nil
}

func (f *fakeControlNode) DialSSH(instanceID string) (net.Conn, error) {
	f.mu.Lock()
	fn := f.dialSSHFn
	f.mu.Unlock()
	if fn != nil {
		return fn(instanceID)
	}
	return nil, errors.New("ssh unused")
}

func (f *fakeControlNode) DialForwarded(instanceID string) (net.Conn, error) {
	f.dialFwdCalls.Add(1)
	f.mu.Lock()
	fn := f.dialFwdFn
	f.mu.Unlock()
	if fn != nil {
		return fn(instanceID)
	}
	return nil, errors.New("no forward dial hook")
}

func (f *fakeControlNode) DialBulk(string) (net.Conn, error) {
	f.dialCalled.Add(1)
	return nil, errors.New("DialBulk must never be called by loopback forwarder")
}

func (f *fakeControlNode) Dial(string) (net.Conn, error) {
	f.dialCalled.Add(1)
	return nil, errors.New("Dial must never be called by loopback forwarder")
}

func startFakeControlServer(t *testing.T, node *fakeControlNode) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		_ = serveControl(node, ln)
		close(done)
	}()
	stop := func() {
		ln.Close()
		<-done
	}
	t.Cleanup(stop)
	return ln.Addr().String(), stop
}

func rawControlRPC(t *testing.T, addr string, rawJSON string) (bool, json.RawMessage, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(rawJSON + "\n")); err != nil {
		t.Fatal(err)
	}
	line, err := readLine(bufio.NewReader(conn), maxControlLine)
	if err != nil {
		t.Fatal(err)
	}
	var resp struct {
		OK    bool            `json:"ok"`
		Value json.RawMessage `json:"value"`
		Error string          `json:"error"`
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		t.Fatalf("decode reply %q: %v", line, err)
	}
	return resp.OK, resp.Value, resp.Error
}

func hexID(b byte) string { return strings.Repeat(string(b), 64) }

func hexIDN(n int) string { return fmt.Sprintf("%064x", n+1) }

func waitPortClosed(t *testing.T, port int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 50*time.Millisecond)
		if err != nil {
			return
		}
		c.Close()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("port %d still accepting connections", port)
}

func TestForwardRequestStrictJSONValidation(t *testing.T) {
	srv := hexID('1')
	node := newFakeControlNode(srv)
	addr, _ := startFakeControlServer(t, node)

	invalid := []string{
		`{"op":"forward_open"}`,
		`{"op":"forward_open","instance_id":""}`,
		`{"op":"forward_open","instance_id":null}`,
		`{"op":"forward_open","instance_id":"short"}`,
		`{"op":"forward_open","instance_id":"` + strings.Repeat("A", 64) + `"}`,
		`{"op":"forward_open","instance_id":"` + strings.Repeat("g", 64) + `"}`,
		`{"op":"forward_open","instance_id":"` + srv + `","peer_id":""}`,
		`{"op":"forward_open","instance_id":"` + srv + `","peer_id":null}`,
		`{"op":"forward_open","instance_id":"` + srv + `","role":""}`,
		`{"op":"forward_open","instance_id":"` + srv + `","forwarded":true}`,
		`{"op":"forward_open","instance_id":"` + srv + `","instance_id":"` + srv + `"}`,
		`{"OP":"forward_open","instance_id":"` + srv + `"}`,
		`{"op":"forward_open","Instance_ID":"` + srv + `"}`,
		`{"op":"forward_close"}`,
		`{"op":"forward_close","instance_id":""}`,
		`{"op":"forward_close","instance_id":null}`,
		`{"op":"forward_close","instance_id":"` + srv + `","peer_id":""}`,
		`{"op":"forward_list","instance_id":""}`,
		`{"op":"forward_list","instance_id":null}`,
		`{"op":"forward_list","peer_id":""}`,
		`{"OP":"forward_list"}`,
	}
	for _, req := range invalid {
		ok, _, errMsg := rawControlRPC(t, addr, req)
		if ok || errMsg != "invalid control request" {
			t.Fatalf("req %s: got ok=%v err=%q, want invalid control request", req, ok, errMsg)
		}
	}

	// v6 compatibility: status and forward_list work cleanly.
	ok, val, errMsg := rawControlRPC(t, addr, `{"op":"status"}`)
	if !ok || errMsg != "" {
		t.Fatalf("v6 status failed: ok=%v err=%q", ok, errMsg)
	}
	if !strings.Contains(string(val), `"FakeDesktop"`) {
		t.Fatalf("unexpected status value: %s", val)
	}
	ok, val, errMsg = rawControlRPC(t, addr, `{"op":"forward_list"}`)
	if !ok || string(val) != "[]" {
		t.Fatalf("empty forward_list = ok=%v val=%s err=%q, want []", ok, val, errMsg)
	}
}

func TestForwardOpenIdempotentListCapAndDialForwardedOnly(t *testing.T) {
	servers := make([]string, maxForwardListeners+1)
	for i := range servers {
		servers[i] = hexIDN(i)
	}
	node := newFakeControlNode(servers...)
	node.dialFwdFn = func(id string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			buf := make([]byte, 64)
			n, err := c2.Read(buf)
			if err == nil {
				_, _ = c2.Write([]byte("FWD:" + id[:8] + ":" + string(buf[:n])))
			}
		}()
		return c1, nil
	}
	addr, _ := startFakeControlServer(t, node)

	// Unpaired server refused.
	ok, _, errMsg := rawControlRPC(t, addr, fmt.Sprintf(`{"op":"forward_open","instance_id":%q}`, hexID('f')))
	if ok || errMsg != mesh.ErrNotPaired.Error() {
		t.Fatalf("unpaired forward_open: ok=%v err=%q", ok, errMsg)
	}

	// Open first server and verify idempotency + data transfer through DialForwarded only.
	ok, val, errMsg := rawControlRPC(t, addr, fmt.Sprintf(`{"op":"forward_open","instance_id":%q}`, servers[0]))
	if !ok {
		t.Fatalf("forward_open[0] failed: %s", errMsg)
	}
	var r1 forwardReply
	if err := json.Unmarshal(val, &r1); err != nil || r1.InstanceID != servers[0] || r1.Port <= 0 {
		t.Fatalf("unexpected reply: %s (%v)", val, err)
	}
	ok, val, _ = rawControlRPC(t, addr, fmt.Sprintf(`{"op":"forward_open","instance_id":%q}`, servers[0]))
	var r1Again forwardReply
	if !ok || json.Unmarshal(val, &r1Again) != nil || r1Again.Port != r1.Port {
		t.Fatalf("idempotent forward_open mismatch: %+v vs %+v", r1Again, r1)
	}

	tcpConn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", r1.Port), 2*time.Second)
	if err != nil {
		t.Fatalf("dial loopback forward: %v", err)
	}
	_, _ = tcpConn.Write([]byte("hello"))
	got, _ := io.ReadAll(tcpConn)
	tcpConn.Close()
	if want := "FWD:" + servers[0][:8] + ":hello"; string(got) != want {
		t.Fatalf("forwarded reply=%q, want %q", got, want)
	}
	if node.dialCalled.Load() != 0 || node.dialFwdCalls.Load() != 1 {
		t.Fatalf("Dial=%d DialForwarded=%d, want 0 and 1", node.dialCalled.Load(), node.dialFwdCalls.Load())
	}

	// Fill up to maxForwardListeners (64).
	for i := 1; i < maxForwardListeners; i++ {
		ok, _, errMsg := rawControlRPC(t, addr, fmt.Sprintf(`{"op":"forward_open","instance_id":%q}`, servers[i]))
		if !ok {
			t.Fatalf("forward_open[%d] failed: %s", i, errMsg)
		}
	}
	// Duplicate open AT capacity 64 MUST succeed and return existing port.
	ok, val, errMsg = rawControlRPC(t, addr, fmt.Sprintf(`{"op":"forward_open","instance_id":%q}`, servers[0]))
	var atCap forwardReply
	if !ok || json.Unmarshal(val, &atCap) != nil || atCap.Port != r1.Port {
		t.Fatalf("duplicate open at cap 64 failed: ok=%v val=%s err=%q", ok, val, errMsg)
	}
	// 65th distinct server MUST fail with cap error.
	ok, _, errMsg = rawControlRPC(t, addr, fmt.Sprintf(`{"op":"forward_open","instance_id":%q}`, servers[maxForwardListeners]))
	if ok || errMsg != "active forward listener limit reached" {
		t.Fatalf("65th forward_open: ok=%v err=%q", ok, errMsg)
	}
	// forward_list returns sorted 64 entries.
	ok, val, _ = rawControlRPC(t, addr, `{"op":"forward_list"}`)
	var listed []forwardReply
	if !ok || json.Unmarshal(val, &listed) != nil || len(listed) != maxForwardListeners {
		t.Fatalf("forward_list len=%d err=%v", len(listed), err)
	}
	for i := 1; i < len(listed); i++ {
		if listed[i-1].InstanceID >= listed[i].InstanceID {
			t.Fatal("forward_list not sorted")
		}
	}
}

func TestForwardErrDeniedHTTP403TeardownAndConcurrentReopen(t *testing.T) {
	srv := hexID('2')
	node := newFakeControlNode(srv)
	var deny atomic.Bool
	activeTunnelClosed := make(chan struct{}, 1)
	tunnelReady := make(chan struct{}, 1)

	node.dialFwdFn = func(string) (net.Conn, error) {
		if deny.Load() {
			return nil, mesh.ErrDenied
		}
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			tunnelReady <- struct{}{}
			_, _ = io.Copy(io.Discard, c2)
			activeTunnelClosed <- struct{}{}
		}()
		return c1, nil
	}
	addr, _ := startFakeControlServer(t, node)

	ok, val, errMsg := rawControlRPC(t, addr, fmt.Sprintf(`{"op":"forward_open","instance_id":%q}`, srv))
	if !ok {
		t.Fatalf("forward_open: %s", errMsg)
	}
	var opened forwardReply
	_ = json.Unmarshal(val, &opened)

	// Open an active bridged stream first.
	activeClient, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", opened.Port), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer activeClient.Close()
	<-tunnelReady

	// Now trigger ErrDenied with a large (>8 KiB cookies) HTTP request to verify
	// clean 403 delivery without TCP RST + teardown of listener & active stream.
	deny.Store(true)
	c2, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", opened.Port), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	largeReq := "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: " + strings.Repeat("c", 12<<10) + "\r\n\r\n"
	_, _ = c2.Write([]byte(largeReq))
	_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
	got, err := io.ReadAll(c2)
	if err != nil {
		t.Fatalf("reading 403 reply failed (possible TCP RST): %v", err)
	}
	if !bytes.Equal(got, forwardedDeniedReply) {
		t.Fatalf("403 reply mismatch:\ngot:  %q\nwant: %q", got, forwardedDeniedReply)
	}

	// Pre-existing active stream and listener must both be closed.
	select {
	case <-activeTunnelClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("active forwarded stream was not closed on ErrDenied")
	}
	waitPortClosed(t, opened.Port)

	ok, val, _ = rawControlRPC(t, addr, `{"op":"forward_list"}`)
	if !ok || string(val) != "[]" {
		t.Fatalf("forward_list after ErrDenied = %s, want []", val)
	}

	// Reopening after re-pair succeeds cleanly with a new port.
	deny.Store(false)
	ok, val, errMsg = rawControlRPC(t, addr, fmt.Sprintf(`{"op":"forward_open","instance_id":%q}`, srv))
	if !ok {
		t.Fatalf("reopen after ErrDenied failed: %s", errMsg)
	}
	var reopened forwardReply
	_ = json.Unmarshal(val, &reopened)
	if reopened.Port <= 0 {
		t.Fatalf("invalid reopened port: %+v", reopened)
	}

	// Concurrent reopen protection: an in-flight ErrDenied on entry1 MUST NOT
	// close a freshly opened entry2.
	denyStarted := make(chan struct{})
	releaseDeny := make(chan struct{})
	node.setDialFwd(func(string) (net.Conn, error) {
		close(denyStarted)
		<-releaseDeny
		return nil, mesh.ErrDenied
	})
	inFlight, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", reopened.Port), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer inFlight.Close()
	<-denyStarted

	// Close entry1 and immediately reopen entry2 before entry1's ErrDenied returns.
	ok, _, _ = rawControlRPC(t, addr, fmt.Sprintf(`{"op":"forward_close","instance_id":%q}`, srv))
	if !ok {
		t.Fatal("forward_close failed")
	}
	ok, val, _ = rawControlRPC(t, addr, fmt.Sprintf(`{"op":"forward_open","instance_id":%q}`, srv))
	if !ok {
		t.Fatal("second forward_open failed")
	}
	var entry2 forwardReply
	_ = json.Unmarshal(val, &entry2)

	// Release entry1's ErrDenied and verify entry2 stays open and listed!
	close(releaseDeny)
	_ = inFlight.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.ReadAll(inFlight)

	ok, val, _ = rawControlRPC(t, addr, `{"op":"forward_list"}`)
	var listAfter []forwardReply
	if !ok || json.Unmarshal(val, &listAfter) != nil || len(listAfter) != 1 || listAfter[0].Port != entry2.Port {
		t.Fatalf("entry1 ErrDenied retired replacement entry2: %s", val)
	}
}

func TestForwardSharesMaxControlTunnelsCap(t *testing.T) {
	srv := hexID('3')
	node := newFakeControlNode(srv)
	var active atomic.Int64
	releaseAll := make(chan struct{})
	dialed := make(chan struct{}, maxControlTunnels+4)
	node.dialFwdFn = func(string) (net.Conn, error) {
		active.Add(1)
		dialed <- struct{}{}
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			<-releaseAll
		}()
		return c1, nil
	}
	addr, _ := startFakeControlServer(t, node)

	ok, val, _ := rawControlRPC(t, addr, fmt.Sprintf(`{"op":"forward_open","instance_id":%q}`, srv))
	if !ok {
		t.Fatal("forward_open failed")
	}
	var opened forwardReply
	_ = json.Unmarshal(val, &opened)

	conns := make([]net.Conn, 0, maxControlTunnels)
	for range maxControlTunnels {
		c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", opened.Port), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		<-dialed
	}
	// 65th connection must be closed immediately without calling DialForwarded.
	extra, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", opened.Port), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = extra.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1)
	if _, err := extra.Read(buf); err == nil {
		t.Fatal("65th connection was not closed at tunnel cap")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("65th connection timed out instead of being closed immediately at tunnel cap: %v", err)
	}
	extra.Close()
	if got := active.Load(); got != maxControlTunnels {
		t.Fatalf("DialForwarded called %d times, want %d", got, maxControlTunnels)
	}

	close(releaseAll)
	for _, c := range conns {
		c.Close()
	}
}

func TestForwardTeardownLifecycleWatcherAndRaces(t *testing.T) {
	srvA := hexID('4')
	srvB := hexID('5')

	t.Run("forget_disconnect_logout_relogin_and_transient_states", func(t *testing.T) {
		node := newFakeControlNode(srvA, srvB)
		addr, _ := startFakeControlServer(t, node)

		openPort := func(id string) int {
			ok, val, errMsg := rawControlRPC(t, addr, fmt.Sprintf(`{"op":"forward_open","instance_id":%q}`, id))
			if !ok {
				t.Fatalf("forward_open(%s): %s", id, errMsg)
			}
			var r forwardReply
			_ = json.Unmarshal(val, &r)
			return r.Port
		}

		portA := openPort(srvA)
		portB := openPort(srvB)

		// Transient "starting" and "error" states with Enabled=true keep listeners open.
		node.mutate(func(s *mesh.Status) { s.State = "starting" })
		node.mutate(func(s *mesh.Status) { s.State = "error" })
		node.mutate(func(s *mesh.Status) { s.State = "online" })
		ok, val, _ := rawControlRPC(t, addr, `{"op":"forward_list"}`)
		var listed []forwardReply
		if !ok || json.Unmarshal(val, &listed) != nil || len(listed) != 2 {
			t.Fatalf("transient state closed listeners: %s", val)
		}

		// Forget srvA synchronously closes portA while keeping portB.
		ok, _, errMsg := rawControlRPC(t, addr, fmt.Sprintf(`{"op":"forget","instance_id":%q}`, srvA))
		if !ok {
			t.Fatalf("forget: %s", errMsg)
		}
		waitPortClosed(t, portA)
		ok, val, _ = rawControlRPC(t, addr, `{"op":"forward_list"}`)
		if !ok || json.Unmarshal(val, &listed) != nil || len(listed) != 1 || listed[0].InstanceID != srvB {
			t.Fatalf("after forget srvA: %s", val)
		}

		// Disconnect closes remaining listeners, then re-enabling allows forward_open again.
		ok, _, errMsg = rawControlRPC(t, addr, `{"op":"disconnect"}`)
		if !ok {
			t.Fatalf("disconnect: %s", errMsg)
		}
		waitPortClosed(t, portB)
		ok, _, errMsg = rawControlRPC(t, addr, fmt.Sprintf(`{"op":"forward_open","instance_id":%q}`, srvB))
		if ok || errMsg != mesh.ErrOffline.Error() {
			t.Fatalf("forward_open while disabled: ok=%v err=%q", ok, errMsg)
		}

		node.mutate(func(s *mesh.Status) { s.Enabled = true; s.State = "online" })
		portB2 := openPort(srvB)

		// Logout with post-commit plain error (e.g. clearTailscale failure after
		// InstanceID rotated) still synchronously closes portB2 before reply!
		node.setLogout(func() error {
			node.mutate(func(s *mesh.Status) {
				s.Enabled = false
				s.State = "disabled"
				s.InstanceID = strings.Repeat("e", 64)
				s.Servers = []mesh.PairedServer{}
			})
			return errors.New("clearTailscale failed")
		})
		ok, _, _ = rawControlRPC(t, addr, `{"op":"logout"}`)
		if ok {
			t.Fatal("expected logout error")
		}
		waitPortClosed(t, portB2)
	})

	t.Run("stale_waitstatus_snapshot_never_closes_reopened_listener", func(t *testing.T) {
		node := newFakeControlNode(srvA)
		staleWakePaused := make(chan struct{})
		releaseWatcher := make(chan struct{})
		reconciledAfterResume := make(chan struct{})
		var trapState atomic.Int32
		node.setWaitHook(func(seq uint64) {
			if trapState.CompareAndSwap(1, 2) {
				close(staleWakePaused)
				<-releaseWatcher
				return
			}
			if trapState.CompareAndSwap(3, 4) {
				close(reconciledAfterResume)
			}
		})
		addr, _ := startFakeControlServer(t, node)

		ok, val, _ := rawControlRPC(t, addr, fmt.Sprintf(`{"op":"forward_open","instance_id":%q}`, srvA))
		if !ok {
			t.Fatal("initial forward_open failed")
		}
		var r1 forwardReply
		_ = json.Unmarshal(val, &r1)

		// Arm watcher pause, then transition to disabled (waking watcher with a disabled snapshot).
		trapState.Store(1)
		node.mutate(func(s *mesh.Status) { s.Enabled = false; s.State = "disabled" })
		<-staleWakePaused

		// While watcher is paused holding the stale disabled snapshot, re-enable and reopen!
		node.mutate(func(s *mesh.Status) { s.Enabled = true; s.State = "online" })
		ok, val, _ = rawControlRPC(t, addr, fmt.Sprintf(`{"op":"forward_open","instance_id":%q}`, srvA))
		if !ok {
			t.Fatal("reopen while watcher paused failed")
		}
		var r2 forwardReply
		_ = json.Unmarshal(val, &r2)

		// Resume watcher and wait for the next WaitStatus call (proving reconcile()
		// finished running for the stale disabled wake).
		trapState.Store(3)
		close(releaseWatcher)
		select {
		case <-reconciledAfterResume:
		case <-time.After(2 * time.Second):
			t.Fatal("watcher did not advance past stale reconcile")
		}

		ok, val, _ = rawControlRPC(t, addr, `{"op":"forward_list"}`)
		var listed []forwardReply
		if !ok || json.Unmarshal(val, &listed) != nil || len(listed) != 1 || listed[0].Port != r2.Port {
			t.Fatalf("stale watcher snapshot closed reopened listener: %s", val)
		}
	})

	t.Run("committed_storage_error_with_concurrent_recovery_and_forward_open_serialization", func(t *testing.T) {
		origStorageErr := isStorageError
		fakeStorageErr := errors.New("simulated committed storage error")
		isStorageError = func(err error) bool {
			return errors.Is(err, fakeStorageErr) || origStorageErr(err)
		}
		t.Cleanup(func() { isStorageError = origStorageErr })

		node := newFakeControlNode(srvA)
		forgetEntered := make(chan struct{})
		allowForgetFinish := make(chan struct{})
		node.setForget(func(id string) error {
			// Commit forget, then immediately recover pairing before returning
			// a committed storage error!
			node.mutate(func(s *mesh.Status) { s.Servers = []mesh.PairedServer{} })
			close(forgetEntered)
			<-allowForgetFinish
			node.mutate(func(s *mesh.Status) {
				s.Servers = []mesh.PairedServer{{InstanceID: srvA, PeerID: "peer-0", Name: "server-0"}}
			})
			return fakeStorageErr
		})

		tunnels := make(chan struct{}, maxControlTunnels)
		fm := newForwardManager(node, tunnels)
		defer fm.closePermanent()

		if _, err := fm.open(srvA); err != nil {
			t.Fatalf("forward_open failed: %v", err)
		}
		fm.mu.Lock()
		entry1 := fm.entries[srvA]
		fm.mu.Unlock()

		forgetDone := make(chan struct{})
		go func() {
			defer close(forgetDone)
			_ = fm.runDestructive(srvA, false, func() error { return node.Forget(srvA) })
		}()
		<-forgetEntered

		// Start a concurrent forward_open while forget holds opMu: it MUST wait
		// until forget retires entry1, then register a brand-new post-recovery entry2!
		openStarted := make(chan struct{})
		openDone := make(chan error, 1)
		go func() {
			close(openStarted)
			_, err := fm.open(srvA)
			openDone <- err
		}()
		<-openStarted
		// Verify open() has not completed while forget still holds opMu.
		select {
		case err := <-openDone:
			t.Fatalf("forward_open completed before destructive op released opMu (err=%v)", err)
		default:
		}
		close(allowForgetFinish)

		<-forgetDone
		if err := <-openDone; err != nil {
			t.Fatalf("serialized forward_open failed: %v", err)
		}

		fm.mu.Lock()
		entry2 := fm.entries[srvA]
		entry1Closed := entry1.closed
		entry2Closed := entry2 == nil || entry2.closed
		fm.mu.Unlock()

		if !entry1Closed {
			t.Fatal("pre-existing entry1 was not retired after committed storage error + concurrent recovery")
		}
		if entry2 == nil || entry2 == entry1 || entry2Closed {
			t.Fatalf("expected distinct live replacement entry2, got entry1=%p entry2=%p closed=%v", entry1, entry2, entry2Closed)
		}
	})

	t.Run("node_close_and_shutdown_cleanly_exit_watcher", func(t *testing.T) {
		node := newFakeControlNode(srvA)
		addr, stop := startFakeControlServer(t, node)

		ok, val, _ := rawControlRPC(t, addr, fmt.Sprintf(`{"op":"forward_open","instance_id":%q}`, srvA))
		if !ok {
			t.Fatal("forward_open failed")
		}
		var r forwardReply
		_ = json.Unmarshal(val, &r)

		// Closing the node makes WaitStatus return ErrClosed -> watcher calls
		// closePermanent() (no self-deadlock!).
		node.closeNode()
		waitPortClosed(t, r.Port)

		ok, _, errMsg := rawControlRPC(t, addr, fmt.Sprintf(`{"op":"forward_open","instance_id":%q}`, srvA))
		if ok || errMsg != mesh.ErrClosed.Error() {
			t.Fatalf("forward_open after ErrClosed: ok=%v err=%q", ok, errMsg)
		}
		stop()
	})
}

func TestForwardPermanentAcceptErrorAndLateDialClose(t *testing.T) {
	srv := hexID('6')
	node := newFakeControlNode(srv)

	dialStarted := make(chan struct{})
	releaseDial := make(chan struct{})
	lateClosed := make(chan struct{})
	node.dialFwdFn = func(string) (net.Conn, error) {
		close(dialStarted)
		<-releaseDial
		c1, c2 := net.Pipe()
		go func() {
			_, _ = io.Copy(io.Discard, c2)
			close(lateClosed)
		}()
		return c1, nil
	}

	tunnels := make(chan struct{}, maxControlTunnels)
	fm := newForwardManager(node, tunnels)
	defer fm.closePermanent()

	r, err := fm.open(srv)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", r.Port), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	<-dialStarted

	// Close forward while DialForwarded is in flight; late returned tunnel must close immediately.
	fm.closeInstance(srv)
	close(releaseDial)
	select {
	case <-lateClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("late dial result was not closed after forward_close")
	}

	// Permanent accept error removes the dead listener from forward_list.
	if _, err := fm.open(srv); err != nil {
		t.Fatal(err)
	}
	fm.mu.Lock()
	deadEntry := fm.entries[srv]
	ln := deadEntry.listener
	fm.mu.Unlock()
	_ = ln.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(fm.list()) == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := fm.list(); len(got) != 0 {
		t.Fatalf("dead listener remained in forward_list after permanent Accept error: %+v", got)
	}
	r3, err := fm.open(srv)
	fm.mu.Lock()
	liveEntry := fm.entries[srv]
	fm.mu.Unlock()
	if err != nil || r3.Port <= 0 || liveEntry == nil || liveEntry == deadEntry || liveEntry.closed {
		t.Fatalf("reopen after dead listener: r3=%+v err=%v liveEntry=%p deadEntry=%p", r3, err, liveEntry, deadEntry)
	}
}
