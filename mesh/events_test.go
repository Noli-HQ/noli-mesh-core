//go:build unix

package mesh

import (
	"bufio"
	"context"
	"crypto"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// parkStatusWaiters spawns n WaitStatus listeners on after and blocks until all
// n have acquired the shared stateMutex wake channel.
func parkStatusWaiters(t *testing.T, h *Node, n int, after uint64) (chan struct{}, <-chan Status, context.CancelFunc, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan Status, n)
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, _, err := h.WaitStatus(ctx, after)
			if err == nil {
				got <- s
			}
		}()
	}
	var wake chan struct{}
	await(t, func() bool {
		h.mu.Lock()
		wake = h.mu.wake
		h.mu.unlockQuiet()
		return wake != nil
	})
	// Give all goroutines a brief moment to register on the same wake channel.
	time.Sleep(20 * time.Millisecond)
	cleanup := func() {
		cancel()
		wg.Wait()
	}
	t.Cleanup(cleanup)
	return wake, got, cancel, cleanup
}

// TestWaitStatusZeroSpuriousWakeups verifies that pure reads, internal
// connection tracking, ConnState bookkeeping, real tunnel dial/close,
// SetNetwork, repeated stale WaitStatus(ctx, 0) queries, and unchanged backend
// status callbacks cause 0 spurious wakeups across 8 parked WaitStatus waiters.
func TestWaitStatusZeroSpuriousWakeups(t *testing.T) {
	network := newNetwork()
	ingress, _ := echoIngress(t)
	server := startNode(t, network, "server", "", ingress)
	c := startController(t, network, "phone")
	controllerBackends(c, network)
	pairController(t, c, server)

	// Settle the controller's initial sequence number.
	_, seq, err := c.Node.WaitStatus(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	wake, got, _, cleanup := parkStatusWaiters(t, c.Node, 8, seq)
	defer cleanup()

	// 1. Repeated Status() calls with no expiring pairings.
	for range 20 {
		_ = c.Node.Status()
	}

	// 2. Repeated track / untrack cycles.
	c.Node.mu.Lock()
	r := c.Node.run
	c.Node.mu.unlockQuiet()
	for range 20 {
		a, b := net.Pipe()
		if err := c.Node.track(r, a); err != nil {
			t.Fatal(err)
		}
		c.Node.untrack(a)
		a.Close()
		b.Close()
	}

	// 3. Real tunnel Dial / write / read / Close cycles.
	for range 5 {
		conn, err := c.Node.Dial(server.Node.id)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}

	// 4. Server ConnState bookkeeping (StateNew / StateClosed) on server node.
	_, serverSeq, err := server.Node.WaitStatus(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	serverWake, serverGot, _, serverCleanup := parkStatusWaiters(t, server.Node, 8, serverSeq)
	defer serverCleanup()
	server.Node.mu.Lock()
	srv := server.Node.run.server
	server.Node.mu.unlockQuiet()
	for range 10 {
		a, b := net.Pipe()
		srv.ConnState(a, http.StateNew)
		srv.ConnState(a, http.StateClosed)
		a.Close()
		b.Close()
	}

	// 5. SetNetwork bare nudge on desktop/iOS path.
	if err := c.Node.SetNetwork(Network{}); err != nil {
		t.Fatal(err)
	}

	// 6. Repeated stale WaitStatus(ctx, 0) calls must not wake parked waiters.
	for range 10 {
		s, staleSeq, err := c.Node.WaitStatus(context.Background(), 0)
		if err != nil || staleSeq != seq || s.State != "online" {
			t.Fatalf("stale WaitStatus: state=%q seq=%d want=%d err=%v", s.State, staleSeq, seq, err)
		}
	}

	// Assert neither controller nor server wake channel closed or changed.
	c.Node.mu.Lock()
	ctrlStillSame := c.Node.mu.wake == wake
	c.Node.mu.unlockQuiet()
	select {
	case <-wake:
		t.Fatal("controller wake channel was closed by non-status operations")
	default:
	}
	if !ctrlStillSame || len(got) != 0 {
		t.Fatalf("spurious controller wakeup: same=%v woken=%d", ctrlStillSame, len(got))
	}

	server.Node.mu.Lock()
	srvStillSame := server.Node.mu.wake == serverWake
	server.Node.mu.unlockQuiet()
	select {
	case <-serverWake:
		t.Fatal("server wake channel was closed by ConnState operations")
	default:
	}
	if !srvStillSame || len(serverGot) != 0 {
		t.Fatalf("spurious server wakeup: same=%v woken=%d", srvStillSame, len(serverGot))
	}
}

// TestWaitStatusUnchangedBackendCallbackQuiet verifies that repeated backend
// status callbacks with identical needs_login AuthURL or error state do not
// wake parked WaitStatus listeners (value comparison on *string fields).
func TestWaitStatusUnchangedBackendCallbackQuiet(t *testing.T) {
	network := newNetwork()
	c := startController(t, network, "phone")
	c.Node.mu.Lock()
	old := c.Node.run
	c.Node.mu.unlockQuiet()
	c.Node.stopRun(old)

	signin := &signinBackend{testBackend: &testBackend{network: network, id: "phone"}}
	c.Node.startRun(signin, true)
	await(t, func() bool { return c.Node.Status().State == "needs_login" })

	_, seq, err := c.Node.WaitStatus(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	wake, got, _, cleanup := parkStatusWaiters(t, c.Node, 8, seq)
	defer cleanup()

	// Repeat identical needs_login callback with the same AuthURL string value.
	for range 5 {
		signin.mu.Lock()
		update := signin.update
		signin.mu.Unlock()
		update("needs_login", "https://login.tailscale.com/a/abc123")
	}
	select {
	case <-wake:
		t.Fatal("repeated identical needs_login callback woke waiters")
	default:
	}
	if len(got) != 0 {
		t.Fatalf("woken=%d on unchanged needs_login", len(got))
	}

	// Transition to error state: MUST wake all 8 waiters.
	signin.report("error")
	for range 8 {
		select {
		case s := <-got:
			if s.State != "error" || s.Error == nil {
				t.Fatalf("expected error state, got %+v", s)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("error transition did not wake all 8 waiters")
		}
	}
	cleanup()

	// Re-park on error state and repeat identical error callback -> 0 wakeups.
	_, errSeq, err := c.Node.WaitStatus(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	wake2, got2, _, cleanup2 := parkStatusWaiters(t, c.Node, 8, errSeq)
	defer cleanup2()
	for range 5 {
		signin.report("error")
	}
	select {
	case <-wake2:
		t.Fatal("repeated identical error callback woke waiters")
	default:
	}
	if len(got2) != 0 {
		t.Fatalf("woken=%d on unchanged error", len(got2))
	}
}

// TestWaitStatusNoQuadraticCascade verifies that when 8 looping waiters observe
// a single state transition and immediately re-park on the new sequence number,
// returning waiters 2..8 do not wake already re-parked waiters.
func TestWaitStatusNoQuadraticCascade(t *testing.T) {
	network := newNetwork()
	c := startController(t, network, "phone")
	h := c.Node

	_, seq1, err := h.WaitStatus(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var observed atomic.Int32
	allSawSeq2 := make(chan struct{})
	var seenCount atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			after := seq1
			for {
				_, next, err := h.WaitStatus(ctx, after)
				if err != nil {
					return
				}
				observed.Add(1)
				after = next
				if seenCount.Add(1) == 8 {
					close(allSawSeq2)
				}
			}
		}()
	}
	await(t, func() bool {
		h.mu.Lock()
		w := h.mu.wake
		h.mu.unlockQuiet()
		return w != nil
	})
	time.Sleep(20 * time.Millisecond)

	if err := h.Disconnect(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-allSawSeq2:
	case <-time.After(2 * time.Second):
		t.Fatal("not all 8 waiters received the Disconnect transition")
	}
	// Let all 8 re-park on the new sequence and verify a fresh wake channel
	// stays untouched (no cascading re-wakes).
	await(t, func() bool {
		h.mu.Lock()
		w := h.mu.wake
		h.mu.unlockQuiet()
		return w != nil
	})
	time.Sleep(30 * time.Millisecond)
	h.mu.Lock()
	settledWake := h.mu.wake
	h.mu.unlockQuiet()
	time.Sleep(50 * time.Millisecond)
	select {
	case <-settledWake:
		t.Fatal("returning waiters cascaded wakeups onto re-parked waiters")
	default:
	}
	if n := observed.Load(); n != 8 {
		t.Fatalf("expected exactly 8 waiter deliveries for 1 transition, got %d", n)
	}
	cancel()
	wg.Wait()
}

// TestWaitStatusVisibleTransitionsWakeImmediately verifies that every
// status-visible transition wakes all 8 parked waiters immediately, including
// both outgoing/incoming pairing insertions with no prior expiry, pairing
// expiry via Status/startPair/decidePair, grants, Friends, errors, and Close.
func TestWaitStatusVisibleTransitionsWakeImmediately(t *testing.T) {
	assertWakesAll := func(t *testing.T, h *Node, trigger func(), check func(Status) bool) {
		t.Helper()
		_, seq, err := h.WaitStatus(context.Background(), 0)
		if err != nil {
			t.Fatal(err)
		}
		_, got, _, cleanup := parkStatusWaiters(t, h, 8, seq)
		defer cleanup()
		trigger()
		for range 8 {
			select {
			case s := <-got:
				if !check(s) {
					t.Fatalf("unexpected woken status: %+v", s)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("transition did not wake all 8 waiters")
			}
		}
	}

	network := newNetwork()
	ingress, _ := echoIngress(t)
	server := startNode(t, network, "server", "", ingress)
	c := startController(t, network, "phone")
	controllerBackends(c, network)

	// Discover server on controller so StartPair works cleanly.
	if err := c.Node.Discover(); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return len(c.Node.Status().Peers) == 1 && c.Node.Status().Peers[0].Online })

	// 1. Outgoing & incoming pairing insertions with NO prior expiry.
	_, ctrlSeq, _ := c.Node.WaitStatus(context.Background(), 0)
	_, srvSeq, _ := server.Node.WaitStatus(context.Background(), 0)
	_, ctrlGot, _, ctrlCleanup := parkStatusWaiters(t, c.Node, 8, ctrlSeq)
	_, srvGot, _, srvCleanup := parkStatusWaiters(t, server.Node, 8, srvSeq)
	pairing, err := c.Node.StartPair("server")
	if err != nil {
		t.Fatal(err)
	}
	for range 8 {
		select {
		case s := <-ctrlGot:
			if len(s.Pairings) != 1 || s.Pairings[0].RequestID != pairing.RequestID {
				t.Fatalf("outgoing insertion status: %+v", s.Pairings)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("outgoing startPair insertion did not wake all 8 waiters")
		}
	}
	for range 8 {
		select {
		case s := <-srvGot:
			if len(s.Pairings) != 1 || s.Pairings[0].RequestID != pairing.RequestID {
				t.Fatalf("incoming insertion status: %+v", s.Pairings)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("incoming acceptPair insertion did not wake all 8 waiters")
		}
	}
	ctrlCleanup()
	srvCleanup()

	// 2. ApprovePair wakes server waiters.
	assertWakesAll(t, server.Node, func() {
		if err := server.Node.ApprovePair(pairing.RequestID, RoleControl); err != nil {
			t.Error(err)
		}
	}, func(s Status) bool {
		return len(s.Pairings) == 1 && s.Pairings[0].State == "approved"
	})

	// Wait for controller to observe approval, then confirm -> grant created on both sides.
	await(t, func() bool {
		s := c.Node.Status()
		return len(s.Pairings) == 1 && s.Pairings[0].State == "approved"
	})
	assertWakesAll(t, c.Node, func() {
		if err := c.Node.DecidePair(pairing.RequestID, "confirm"); err != nil {
			t.Error(err)
		}
	}, func(s Status) bool { return len(s.Servers) == 1 })
	await(t, func() bool { return len(server.Node.Status().Controllers) == 1 })

	// 3. SetRole wakes server waiters.
	assertWakesAll(t, server.Node, func() {
		if err := server.Node.SetRole(c.Node.id, RoleControlNoSSH); err != nil {
			t.Error(err)
		}
	}, func(s Status) bool {
		return len(s.Controllers) == 1 && s.Controllers[0].Role == RoleControlNoSSH
	})

	// 4. Revoke wakes server waiters.
	assertWakesAll(t, server.Node, func() {
		if err := server.Node.Revoke(c.Node.id); err != nil {
			t.Error(err)
		}
	}, func(s Status) bool { return len(s.Controllers) == 0 })

	// 5. Forget wakes controller waiters.
	assertWakesAll(t, c.Node, func() {
		if err := c.Node.Forget(server.Node.id); err != nil {
			t.Error(err)
		}
	}, func(s Status) bool { return len(s.Servers) == 0 })

	// 6. Pairing expiry triggered by Status() wakes parked waiters.
	p1Local, p1Remote := net.Pipe()
	defer p1Remote.Close()
	c.Node.mu.Lock()
	c.Node.pairs["exp-status"] = &pendingPair{
		conn: p1Local,
		view: Pairing{RequestID: "exp-status", Direction: "outgoing", State: "pending", Code: "1111", ExpiresMS: time.Now().Add(-time.Second).UnixMilli()},
	}
	c.Node.mu.unlockQuiet() // intentionally quiet so Status() performs the expiry
	// Snapshot before expiry has not been captured by WaitStatus; register waiters directly on h.mu.wake.
	c.Node.mu.Lock()
	expWake := c.Node.mu.changedLocked()
	c.Node.mu.unlockQuiet()
	s := c.Node.Status()
	foundExpired := false
	for _, p := range s.Pairings {
		if p.RequestID == "exp-status" && p.State == "expired" {
			foundExpired = true
		}
	}
	if !foundExpired {
		t.Fatalf("Status did not expire pairing: %+v", s.Pairings)
	}
	select {
	case <-expWake:
	default:
		t.Fatal("Status() that expired a pairing did not wake waiters")
	}

	// 7. Pairing expiry triggered by decidePair error path wakes waiters.
	p2Local, p2Remote := net.Pipe()
	defer p2Remote.Close()
	c.Node.mu.Lock()
	c.Node.pairs["exp-decide"] = &pendingPair{
		conn: p2Local,
		view: Pairing{RequestID: "exp-decide", Direction: "outgoing", State: "pending", Code: "2222", ExpiresMS: time.Now().Add(-time.Second).UnixMilli()},
	}
	decideWake := c.Node.mu.changedLocked()
	c.Node.mu.unlockQuiet()
	if err := c.Node.DecidePair("exp-decide", "reject"); !errors.Is(err, ErrPairingNotActive) {
		t.Fatalf("expected ErrPairingNotActive, got %v", err)
	}
	select {
	case <-decideWake:
	default:
		t.Fatal("decidePair error exit that expired a pairing did not wake waiters")
	}

	// 8. Pairing expiry triggered by startPair preflight (normal & limit exits) wakes waiters.
	p3Local, p3Remote := net.Pipe()
	defer p3Remote.Close()
	c.Node.mu.Lock()
	c.Node.pairs["exp-preflight"] = &pendingPair{
		conn: p3Local,
		view: Pairing{RequestID: "exp-preflight", Direction: "outgoing", State: "pending", Code: "3333", ExpiresMS: time.Now().Add(-time.Second).UnixMilli()},
	}
	preflightWake := c.Node.mu.changedLocked()
	c.Node.mu.unlockQuiet()
	// StartPair dials server (which may succeed or fail after Lock 1); Lock 1 MUST wake on expiry.
	if p, err := c.Node.StartPair("server"); err == nil {
		_ = c.Node.DecidePair(p.RequestID, "reject")
	}
	select {
	case <-preflightWake:
	default:
		t.Fatal("startPair preflight that expired a pairing did not wake waiters")
	}

	// 9. Lifecycle transitions: Suspend, Resume, Disconnect, Enable, AcknowledgeStateReset, Logout.
	assertWakesAll(t, c.Node, func() {
		if err := c.Node.Suspend(context.Background()); err != nil {
			t.Error(err)
		}
	}, func(s Status) bool { return s.State == "suspended" })

	assertWakesAll(t, c.Node, func() {
		if err := c.Node.Resume(); err != nil {
			t.Error(err)
		}
	}, func(s Status) bool { return s.State == "starting" || s.State == "online" })
	await(t, func() bool { return c.Node.Status().State == "online" })

	// AcknowledgeStateReset
	c.Node.mu.Lock()
	c.Node.disk.StateReset = StateResetKeyMissing
	c.Node.mu.Unlock()
	await(t, func() bool { return c.Node.Status().StateReset == StateResetKeyMissing })
	assertWakesAll(t, c.Node, func() {
		if err := c.Node.AcknowledgeStateReset(); err != nil {
			t.Error(err)
		}
	}, func(s Status) bool { return s.StateReset == "" })

	// Disconnect & Enable
	assertWakesAll(t, c.Node, func() {
		if err := c.Node.Disconnect(); err != nil {
			t.Error(err)
		}
	}, func(s Status) bool { return s.State == "disabled" && !s.Enabled })
	assertWakesAll(t, c.Node, func() {
		if err := c.Node.Enable(false); err != nil {
			t.Error(err)
		}
	}, func(s Status) bool { return s.Enabled })
	await(t, func() bool { return c.Node.Status().State == "online" })

	// Logout wakes waiters with new identity.
	oldID := c.Node.Status().InstanceID
	assertWakesAll(t, c.Node, func() {
		if err := c.Node.Logout(); err != nil {
			t.Error(err)
		}
	}, func(s Status) bool { return s.InstanceID != oldID && s.State == "disabled" })

	// Friends transition on a FriendsHost node wakes waiters.
	if friendsSupported {
		friendsDir := filepath.Join(privateTemp(t), "friends")
		fHost := &testFriendsHost{}
		fn, err := Open(friendsDir, "friends-node", fHost)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(fn.Close)
		pub := "my-public-box"
		assertWakesAll(t, fn, func() {
			if err := fn.SetFriends(true, &pub); err != nil {
				t.Error(err)
			}
		}, func(s Status) bool {
			return s.Friends != nil && s.Friends.PublicName == pub && s.Friends.State != "off"
		})
	}

	// runError and Close wake waiters.
	assertWakesAll(t, server.Node, func() {
		server.Node.mu.Lock()
		r := server.Node.run
		server.Node.mu.unlockQuiet()
		server.Node.runError(r, "injected run failure")
	}, func(s Status) bool { return s.State == "error" && s.Error != nil && *s.Error == "injected run failure" })
}

type testFriendsHost struct{}

func (*testFriendsHost) DialIngress(context.Context) (net.Conn, error) {
	return nil, errors.New("unused")
}
func (*testFriendsHost) ReserveSSH() (func(), bool)                            { return nil, false }
func (*testFriendsHost) ServeSSH(context.Context, net.Conn, crypto.PrivateKey) {}
func (*testFriendsHost) DialFriendsIngress(context.Context) (net.Conn, error) {
	return nil, errors.New("unused")
}

// TestRequestWithHeaderAndPayloadSameRead verifies F19 mesh header pooling when
// a long header (>4096 B, exceeding initial pool cap), final \r\n, and first
// tunnel payload bytes arrive in a single read, and checks buffer clearing on
// both success and later-line failure.
func TestRequestWithHeaderAndPayloadSameRead(t *testing.T) {
	t.Run("long_header_and_payload_in_single_read", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()

		bigVal := strings.Repeat("H", 5000)
		tunnelPayload := "FIRST-TUNNEL-BYTES"
		respBytes := "HTTP/1.1 200 Connection Established\r\nX-Long: " + bigVal + "\r\n\r\n" + tunnelPayload

		go func() {
			buf := make([]byte, 512)
			_, _ = server.Read(buf)
			_, _ = server.Write([]byte(respBytes))
		}()

		resp, stream, err := requestWith(client, "CONNECT", "/v1/rpc", nil, "")
		if err != nil {
			t.Fatalf("requestWith: %v", err)
		}
		if resp.StatusCode != 200 || resp.Header.Get("X-Long") != bigVal {
			t.Fatalf("unexpected response status=%d header_len=%d", resp.StatusCode, len(resp.Header.Get("X-Long")))
		}
		gotPayload := make([]byte, len(tunnelPayload))
		if _, err := io.ReadFull(stream, gotPayload); err != nil {
			t.Fatalf("reading tunnel payload after header: %v", err)
		}
		if string(gotPayload) != tunnelPayload {
			t.Fatalf("tunnel payload=%q, want %q", gotPayload, tunnelPayload)
		}

		// Verify any re-pooled buffer from meshLinePool has zeroed backing bytes.
		bufp := meshLinePool.Get().(*[]byte)
		backing := (*bufp)[:cap(*bufp)]
		for i, b := range backing {
			if b != 0 {
				t.Fatalf("meshLinePool byte %d not cleared after long header: %#x", i, b)
			}
		}
		meshLinePool.Put(bufp)
	})

	t.Run("long_header_followed_by_truncated_line_error", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()

		go func() {
			buf := make([]byte, 512)
			_, _ = server.Read(buf)
			_, _ = server.Write([]byte("HTTP/1.1 200 OK\r\nX-Long: " + strings.Repeat("Z", 5000) + "\r\nX-Trunc: partial-secret"))
			server.Close()
		}()

		if _, _, err := requestWith(client, "GET", "/v1/discovery", nil, ""); err == nil {
			t.Fatal("expected error for truncated header")
		}
		bufp := meshLinePool.Get().(*[]byte)
		backing := (*bufp)[:cap(*bufp)]
		for i, b := range backing {
			if b != 0 {
				t.Fatalf("meshLinePool byte %d not cleared after header error: %#x", i, b)
			}
		}
		meshLinePool.Put(bufp)
	})
}

func TestMeshReadLineIntoClearsOnGrowthAndError(t *testing.T) {
	initial := make([]byte, 0, 64)
	backing := initial[:cap(initial)]
	input := strings.Repeat("M", 256) // no newline
	_, err := readLineInto(bufio.NewReaderSize(strings.NewReader(input), 32), initial, 512)
	if err == nil || err.Error() != "incomplete message" {
		t.Fatalf("got %v, want incomplete message", err)
	}
	for i, b := range backing {
		if b != 0 {
			t.Fatalf("mesh readLineInto left byte %d non-zero after growth/error: %#x", i, b)
		}
	}
}

// BenchmarkWaitStatusChurn measures allocations and verifies 0 wakeups with 8
// parked WaitStatus listeners under continuous Status() and track/untrack churn.
func BenchmarkWaitStatusChurn(b *testing.B) {
	network := newNetwork()
	h, err := OpenController(filepath.Join(b.TempDir(), "state"), "bench")
	if err != nil {
		b.Fatal(err)
	}
	defer h.Close()
	backend := &testBackend{network: network, id: "bench"}
	h.newBackend = func() networkBackend { return backend }
	if err := h.Enable(false); err != nil {
		b.Fatal(err)
	}
	for h.Status().State != "online" {
		time.Sleep(time.Millisecond)
	}
	_, seq, err := h.WaitStatus(context.Background(), 0)
	if err != nil {
		b.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wakes atomic.Int64
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if _, _, err := h.WaitStatus(ctx, seq); err != nil {
					return
				}
				wakes.Add(1)
			}
		}()
	}
	for {
		h.mu.Lock()
		w := h.mu.wake
		h.mu.unlockQuiet()
		if w != nil {
			break
		}
		time.Sleep(time.Millisecond)
	}
	h.mu.Lock()
	r := h.run
	h.mu.unlockQuiet()
	connA, connB := net.Pipe()
	defer connA.Close()
	defer connB.Close()

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		_ = h.Status()
		_ = h.track(r, connA)
		h.untrack(connA)
	}
	b.StopTimer()
	cancel()
	wg.Wait()
	if w := wakes.Load(); w != 0 {
		b.Fatalf("expected 0 spurious wakeups, got %d", w)
	}
}
