//go:build unix

package mesh

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// g4TestBackend is a deterministic in-memory notifying backend implementing
// networkBackend, peerNotifierBackend, peerLookupBackend, and peerPeeker.
type g4TestBackend struct {
	network *testNetwork
	id      string

	mu            sync.RWMutex
	peersList     map[string]networkPeer
	onPeerChange  func(peerChangeEvent)
	peersFn       func(context.Context) ([]networkPeer, error)
	peerByIDFn    func(context.Context, string) (networkPeer, bool, error)
	dialFn        func(context.Context, string) (net.Conn, error)
	sameTailnetFn func(context.Context, string) (networkPeer, bool, error)
	seeded        bool

	peersCalls atomic.Int64
	dialCalls  atomic.Int64
	inFlight   atomic.Int64
	peakFlight atomic.Int64

	listener net.Listener
}

func newG4Backend(network *testNetwork, id string) *g4TestBackend {
	return &g4TestBackend{
		network:   network,
		id:        id,
		peersList: make(map[string]networkPeer),
		seeded:    true,
	}
}

func (b *g4TestBackend) setOnPeerChange(fn func(peerChangeEvent)) {
	b.mu.Lock()
	b.onPeerChange = fn
	b.mu.Unlock()
}

func (b *g4TestBackend) emit(ev peerChangeEvent) {
	b.mu.RLock()
	fn := b.onPeerChange
	b.mu.RUnlock()
	if fn != nil {
		fn(ev)
	}
}

func (b *g4TestBackend) setPeer(p networkPeer) {
	b.mu.Lock()
	b.peersList[p.ID] = p
	b.mu.Unlock()
}

func (b *g4TestBackend) removePeer(id string) {
	b.mu.Lock()
	delete(b.peersList, id)
	b.mu.Unlock()
}

func (b *g4TestBackend) snapshotPeers() []networkPeer {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]networkPeer, 0, len(b.peersList))
	for _, p := range b.peersList {
		cp := p
		cp.Addresses = slices.Clone(p.Addresses)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (b *g4TestBackend) start(_ context.Context, _ bool, update func(string, string)) error {
	update("online", "")
	return nil
}

func (b *g4TestBackend) listen() (net.Listener, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	b.listener = ln
	b.mu.Unlock()
	if b.network != nil {
		b.network.mu.Lock()
		b.network.addresses[b.id] = ln.Addr().String()
		b.network.mu.Unlock()
	}
	return ln, nil
}

func (b *g4TestBackend) dial(ctx context.Context, address string) (net.Conn, error) {
	b.dialCalls.Add(1)
	cur := b.inFlight.Add(1)
	for {
		prev := b.peakFlight.Load()
		if cur <= prev || b.peakFlight.CompareAndSwap(prev, cur) {
			break
		}
	}
	defer b.inFlight.Add(-1)

	b.mu.RLock()
	fn := b.dialFn
	b.mu.RUnlock()
	if fn != nil {
		return fn(ctx, address)
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	if b.network != nil {
		b.network.mu.Lock()
		b.network.callers[conn.LocalAddr().String()] = b.id
		b.network.mu.Unlock()
	}
	return conn, nil
}

func (b *g4TestBackend) peers(ctx context.Context) ([]networkPeer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b.peersCalls.Add(1)
	b.mu.RLock()
	fn := b.peersFn
	b.mu.RUnlock()
	if fn != nil {
		return fn(ctx)
	}
	return b.snapshotPeers(), nil
}

func (b *g4TestBackend) peerByID(ctx context.Context, id string) (networkPeer, bool, error) {
	if err := ctx.Err(); err != nil {
		return networkPeer{}, false, err
	}
	b.mu.RLock()
	fn := b.peerByIDFn
	b.mu.RUnlock()
	if fn != nil {
		return fn(ctx, id)
	}
	b.mu.RLock()
	p, ok := b.peersList[id]
	b.mu.RUnlock()
	if !ok {
		return networkPeer{}, false, nil
	}
	p.Addresses = slices.Clone(p.Addresses)
	return p, true, nil
}

func (b *g4TestBackend) peekPeer(id string) (bool, bool, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if !b.seeded {
		return false, false, false
	}
	p, ok := b.peersList[id]
	return ok, p.Online, true
}

func (b *g4TestBackend) countWithoutIPv4() (int, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if !b.seeded {
		return 0, false
	}
	count := 0
	for _, p := range b.peersList {
		if len(p.Addresses) == 0 && !p.funnelRelay {
			count++
		}
	}
	return count, true
}

func (b *g4TestBackend) sameTailnetPeer(ctx context.Context, peerID string) (networkPeer, bool, error) {
	b.mu.RLock()
	fn := b.sameTailnetFn
	b.mu.RUnlock()
	if fn != nil {
		return fn(ctx, peerID)
	}
	return b.peerByID(ctx, peerID)
}

func (b *g4TestBackend) peerID(_ context.Context, address string, _ bool) (string, error) {
	if b.network != nil {
		b.network.mu.Lock()
		id := b.network.callers[address]
		b.network.mu.Unlock()
		if id != "" {
			return id, nil
		}
	}
	return "", errors.New("unknown peer")
}

func (b *g4TestBackend) networkChanged() error { return nil }

func (b *g4TestBackend) logout(context.Context) error { return nil }

func (b *g4TestBackend) close() {
	b.mu.Lock()
	ln := b.listener
	b.listener = nil
	b.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
}

func openG4Node(t *testing.T, name string, controller bool, b *g4TestBackend, configure func(*Node)) *Node {
	t.Helper()
	var (
		h   *Node
		err error
	)
	if controller {
		h, err = OpenController(privateTemp(t), name)
	} else {
		h, err = Open(privateTemp(t), name, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	h.newBackend = func() networkBackend { return b }
	if configure != nil {
		configure(h)
	}
	if err := h.Enable(false); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return h.Status().State == "online" })
	return h
}

func peerAddrFor(network *testNetwork, id string) string {
	network.mu.Lock()
	defer network.mu.Unlock()
	return network.addresses[id]
}

func findStatusPeer(st Status, peerID string) (Peer, bool) {
	for _, p := range st.Peers {
		if p.PeerID == peerID {
			return p, true
		}
	}
	return Peer{}, false
}

// startClosedPort returns an immediately-refusing loopback address.
func startClosedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestDiscoveryIdleQuiescenceAndSafetySweep(t *testing.T) {
	t.Run("idle_zero_fsyncs_probes_and_status_wakeups_with_duplicate_reconcile", func(t *testing.T) {
		network := newNetwork()
		server := startNode(t, network, "server-1", "", "")
		closedAddr := startClosedPort(t)

		b := newG4Backend(network, "client-1")
		b.setPeer(networkPeer{ID: "server-1", Online: true, sameTailnet: true, Addresses: []string{peerAddrFor(network, "server-1")}})
		b.setPeer(networkPeer{ID: "stranger-closed", Online: true, sameTailnet: true, Addresses: []string{closedAddr}})

		var syncCalls atomic.Int64
		h := openG4Node(t, "client-1", false, b, func(n *Node) {
			n.discoveryRetryDelays = []time.Duration{10 * time.Millisecond}
			origSync := n.store.syncFile
			n.store.syncFile = func(f *os.File) error {
				syncCalls.Add(1)
				if origSync != nil {
					return origSync(f)
				}
				return f.Sync()
			}
		})

		// Wait for startup discovery and the single short arrival retry on stranger-closed.
		await(t, func() bool {
			p, ok := findStatusPeer(h.Status(), "server-1")
			if !ok || !p.Online {
				return false
			}
			r, err := h.currentRun()
			if err != nil {
				return false
			}
			h.mu.Lock()
			_, inNeg := r.negCache["stranger-closed"]
			retries := len(r.targetRetries)
			h.mu.Unlock()
			return inNeg && retries == 0
		})

		// Emit a duplicate reconcile event with unchanged peers; unchanged-save skip
		// must perform zero fsyncs and zero WaitStatus wakeups.
		syncBeforeDup := syncCalls.Load()
		_, seqBeforeDup, err := h.WaitStatus(context.Background(), 0)
		if err != nil {
			t.Fatal(err)
		}
		b.emit(peerChangeEvent{reconcile: true})
		time.Sleep(80 * time.Millisecond)
		if got := syncCalls.Load(); got != syncBeforeDup {
			t.Fatalf("duplicate unchanged reconcile triggered %d fsyncs, want 0", got-syncBeforeDup)
		}

		// Now assert strict idle quiescence: 0 fsyncs, 0 dials, 0 WaitStatus wakeups.
		dialsIdleStart := b.dialCalls.Load()
		syncIdleStart := syncCalls.Load()
		idleCtx, cancelIdle := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancelIdle()
		_, seq, err := h.WaitStatus(idleCtx, seqBeforeDup)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("idle WaitStatus unexpectedly woke: seq=%d->%d err=%v", seqBeforeDup, seq, err)
		}
		if got := b.dialCalls.Load() - dialsIdleStart; got != 0 {
			t.Fatalf("idle period performed %d probes, want 0", got)
		}
		if got := syncCalls.Load() - syncIdleStart; got != 0 {
			t.Fatalf("idle period performed %d fsyncs, want 0", got)
		}
		_ = server
	})

	t.Run("safety_sweep_refreshes_display_name_and_share_api", func(t *testing.T) {
		network := newNetwork()
		srvBackend := &testBackend{network: network, id: "server-meta"}
		server, err := Open(privateTemp(t), "server-meta", nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(server.Close)
		server.newBackend = func() networkBackend { return srvBackend }
		if err := server.Enable(false); err != nil {
			t.Fatal(err)
		}
		await(t, func() bool {
			return peerAddrFor(network, "server-meta") != "" && server.Status().State == "online"
		})

		b := newG4Backend(network, "client-meta")
		b.setPeer(networkPeer{ID: "server-meta", Online: true, sameTailnet: true, Addresses: []string{peerAddrFor(network, "server-meta")}})

		h := openG4Node(t, "client-meta", false, b, func(n *Node) {
			n.discoverySweep = 80 * time.Millisecond
		})

		await(t, func() bool {
			p, ok := findStatusPeer(h.Status(), "server-meta")
			if !ok || !p.Online || p.Name != "server-meta" {
				return false
			}
			r, _ := h.currentRun()
			h.mu.Lock()
			_, hasShare := r.sharePeers["server-meta"]
			h.mu.Unlock()
			return !hasShare
		})

		// Mutate server's advertised name and ShareAPI with ZERO tailnet peer events.
		server.mu.Lock()
		server.name = "renamed-server"
		server.host = &testShareHost{}
		server.mu.Unlock()

		await(t, func() bool {
			p, ok := findStatusPeer(h.Status(), "server-meta")
			if !ok || !p.Online || p.Name != "renamed-server" {
				return false
			}
			r, _ := h.currentRun()
			h.mu.Lock()
			_, hasShare := r.sharePeers["server-meta"]
			h.mu.Unlock()
			return hasShare
		})
	})

	t.Run("controller_ignores_peer_events_but_refreshes_warning_only", func(t *testing.T) {
		network := newNetwork()
		server := startNode(t, network, "ctrl-srv", "", "")
		b := newG4Backend(network, "controller")
		b.setPeer(networkPeer{ID: "ctrl-srv", Online: true, sameTailnet: true, Addresses: []string{peerAddrFor(network, "ctrl-srv")}})
		b.setPeer(networkPeer{ID: "ipv6-peer", Online: true, sameTailnet: true, Addresses: nil, funnelRelay: false})

		h := openG4Node(t, "controller", true, b, nil)

		// Peer events must trigger ZERO probes on controller-only nodes.
		b.emit(peerChangeEvent{reconcile: true, changed: []string{"ctrl-srv"}, cameOnline: []string{"ctrl-srv"}})
		time.Sleep(80 * time.Millisecond)
		if got := b.dialCalls.Load(); got != 0 {
			t.Fatalf("controller dialled %d times on peer events, want 0", got)
		}

		// Manual Discover() runs once and exposes the IPv4 warning.
		if err := h.Discover(); err != nil {
			t.Fatal(err)
		}
		if st := h.Status(); st.Error == nil {
			t.Fatal("expected IPv4 warning after manual controller Discover()")
		}
		dialsAfterDiscover := b.dialCalls.Load()

		// Async relay resolution marks ipv6-peer as funnelRelay=true and emits warningOnly.
		// Controller must clear discoveryWarning with ZERO probes.
		b.setPeer(networkPeer{ID: "ipv6-peer", Online: true, sameTailnet: true, Addresses: nil, funnelRelay: true})
		b.emit(peerChangeEvent{changed: []string{"ipv6-peer"}, warningOnly: true})
		await(t, func() bool { return h.Status().Error == nil })
		if got := b.dialCalls.Load(); got != dialsAfterDiscover {
			t.Fatalf("warningOnly refresh on controller triggered %d probes, want 0", got-dialsAfterDiscover)
		}
		_ = server
	})
}

type testShareHost struct{}

func (*testShareHost) DialIngress(context.Context) (net.Conn, error) {
	return nil, errors.New("unused")
}

func (*testShareHost) ReserveSSH() (func(), bool) { return nil, false }

func (*testShareHost) ServeSSH(context.Context, net.Conn, crypto.PrivateKey) {}

func (*testShareHost) DialShareIngress(context.Context) (net.Conn, error) {
	return nil, errors.New("unused")
}

func TestDiscoveryManualDeadlinePreemptionAndRecovery(t *testing.T) {
	t.Run("overlapping_manual_callers_share_leader_without_dropping_peers", func(t *testing.T) {
		network := newNetwork()
		server := startNode(t, network, "fast-srv", "", "")
		fastAddr := peerAddrFor(network, "fast-srv")

		leaderEntered := make(chan struct{})
		releaseLeader := make(chan struct{})
		var leaderOnce, releaseOnce sync.Once

		b := newG4Backend(network, "client-overlap")
		b.setPeer(networkPeer{ID: "fast-srv", Online: true, sameTailnet: true, Addresses: []string{fastAddr}})
		b.setPeer(networkPeer{ID: "hang-srv", Online: true, sameTailnet: true, Addresses: []string{"hang:7443"}})
		b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			if addr == "hang:7443" {
				leaderOnce.Do(func() { close(leaderEntered) })
				select {
				case <-releaseLeader:
					return nil, errors.New("released")
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}

		h := openG4Node(t, "client-overlap", true, b, func(n *Node) {
			n.discoveryDeadline = 2 * time.Second
			n.discoveryProbeTimeout = 2 * time.Second
		})
		r, err := h.currentRun()
		if err != nil {
			t.Fatal(err)
		}
		joined := make(chan struct{})
		r.passMu.Lock()
		r.onManualJoin = func() {
			releaseOnce.Do(func() {
				close(joined)
				close(releaseLeader)
			})
		}
		r.passMu.Unlock()
		t.Cleanup(func() {
			r.passMu.Lock()
			r.onManualJoin = nil
			r.passMu.Unlock()
			releaseOnce.Do(func() { close(releaseLeader) })
		})

		peersCallsBefore := b.peersCalls.Load()
		errA := make(chan error, 1)
		errB := make(chan error, 1)
		go func() { errA <- h.Discover() }()
		select {
		case <-leaderEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("leader Discover() did not enter probe")
		}
		go func() { errB <- h.Discover() }()
		select {
		case <-joined:
		case <-time.After(2 * time.Second):
			t.Fatal("second Discover() did not enter join path while leader held flight")
		}

		if err := <-errA; err != nil {
			t.Fatalf("leader Discover() failed: %v", err)
		}
		if err := <-errB; err != nil {
			t.Fatalf("joining Discover() failed: %v", err)
		}
		if got := b.peersCalls.Load() - peersCallsBefore; got != 1 {
			t.Fatalf("overlapping manual calls ran %d passes, want 1 shared flight", got)
		}
		if p, ok := findStatusPeer(h.Status(), "fast-srv"); !ok || !p.Online {
			t.Fatalf("overlapping manual call dropped fast-srv: %+v", h.Status().Peers)
		}
		_ = server
	})

	t.Run("manual_preempts_stalled_auto_pass_within_budget", func(t *testing.T) {
		network := newNetwork()
		server := startNode(t, network, "good-srv", "", "")
		goodAddr := peerAddrFor(network, "good-srv")

		inAutoHang := make(chan struct{})
		var allowGood atomic.Bool

		b := newG4Backend(network, "client-preempt")
		b.setPeer(networkPeer{ID: "auto-hang", Online: true, sameTailnet: true, Addresses: []string{"hang-auto:7443"}})
		b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			if addr == "hang-auto:7443" {
				if !allowGood.Load() {
					select {
					case <-inAutoHang:
					default:
						close(inAutoHang)
					}
					<-ctx.Done()
					return nil, ctx.Err()
				}
				return nil, errors.New("refused")
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}

		h := openG4Node(t, "client-preempt", false, b, func(n *Node) {
			n.discoveryProbeTimeout = 4 * time.Second
			n.discoveryDeadline = 5 * time.Second
		})

		select {
		case <-inAutoHang:
		case <-time.After(2 * time.Second):
			t.Fatal("auto startup pass did not start hanging dial")
		}

		// Now add good-srv and make manual Discover() preempt the stalled auto pass.
		allowGood.Store(true)
		b.setPeer(networkPeer{ID: "good-srv", Online: true, sameTailnet: true, Addresses: []string{goodAddr}})
		start := time.Now()
		if err := h.Discover(); err != nil {
			t.Fatalf("manual Discover() failed: %v", err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("manual Discover() took %v to preempt stalled auto pass, want <1s", elapsed)
		}
		if p, ok := findStatusPeer(h.Status(), "good-srv"); !ok || !p.Online {
			t.Fatalf("good-srv missing after preempting manual Discover(): %+v", h.Status().Peers)
		}
		_ = server
	})

	t.Run("admission_timeout_clears_manualActive_and_restored_work_runs", func(t *testing.T) {
		network := newNetwork()
		server := startNode(t, network, "recover-srv", "", "")
		srvAddr := peerAddrFor(network, "recover-srv")

		b := newG4Backend(network, "client-timeout")
		h := openG4Node(t, "client-timeout", false, b, func(n *Node) {
			n.discoveryDeadline = 60 * time.Millisecond
		})
		// Wait for empty startup pass to finish.
		await(t, func() bool { return b.peersCalls.Load() >= 1 })

		// Hold h.discovery while queuing a peer arrival; call Discover() with a tight
		// entry deadline so admission times out, then release h.discovery.
		h.discovery.Lock()
		b.setPeer(networkPeer{ID: "recover-srv", Online: true, sameTailnet: true, Addresses: []string{srvAddr}})
		b.emit(peerChangeEvent{changed: []string{"recover-srv"}, cameOnline: []string{"recover-srv"}})
		r, err := h.currentRun()
		if err != nil {
			h.discovery.Unlock()
			t.Fatal(err)
		}
		err = h.discoverWithAdmission(r, 40*time.Millisecond)
		h.discovery.Unlock()
		if err == nil {
			t.Fatal("expected manual admission timeout error while h.discovery held")
		}
		// Verify r.manualActive was cleared so a subsequent manual Discover() works.
		r.passMu.Lock()
		active := r.manualActive
		r.passMu.Unlock()
		if active != nil {
			t.Fatal("r.manualActive leaked after admission timeout")
		}
		// Restored/pending work must still run automatically via discoveryLoop.
		await(t, func() bool {
			p, ok := findStatusPeer(h.Status(), "recover-srv")
			return ok && p.Online
		})

		// Also exercise the spent-budget exit (lock acquired AFTER discoveryDeadline):
		// verify it returns timeout, clears r.manualActive, and does not drop peers.
		h.discovery.Lock()
		h.discoveryDeadline = 30 * time.Millisecond
		spentDone := make(chan error, 1)
		go func() {
			spentDone <- h.discoverWithAdmission(r, 500*time.Millisecond)
		}()
		// Synchronize on r.manualActive becoming non-nil before waiting past the
		// 30 ms discoveryDeadline so scheduling delay cannot let the pass succeed.
		await(t, func() bool {
			r.passMu.Lock()
			ok := r.manualActive != nil
			r.passMu.Unlock()
			return ok
		})
		time.Sleep(55 * time.Millisecond)
		h.discovery.Unlock()
		if err := <-spentDone; err == nil {
			t.Fatal("expected spent-budget timeout error")
		}
		r.passMu.Lock()
		active = r.manualActive
		r.passMu.Unlock()
		if active != nil {
			t.Fatal("r.manualActive leaked after spent-budget exit")
		}
		if p, ok := findStatusPeer(h.Status(), "recover-srv"); !ok || !p.Online {
			t.Fatalf("spent-budget exit dropped recover-srv: %+v", h.Status().Peers)
		}
		h.discovery.Lock()
		h.discoveryDeadline = time.Second
		h.discovery.Unlock()
		if err := h.Discover(); err != nil {
			t.Fatalf("subsequent manual Discover() failed: %v", err)
		}
		_ = server
	})

	t.Run("preempted_startup_peer_503_recovers_on_manual_success_and_failure", func(t *testing.T) {
		for _, failManual := range []bool{false, true} {
			name := "manual_success"
			if failManual {
				name = "manual_failure"
			}
			t.Run(name, func(t *testing.T) {
				network := newNetwork()
				server := startNode(t, network, "late-bind", "", "")
				srvAddr := peerAddrFor(network, "late-bind")

				inStartup := make(chan struct{})
				var started atomic.Bool
				var ready atomic.Bool
				var manualFailOnce atomic.Bool
				manualFailOnce.Store(failManual)

				b := newG4Backend(network, "client-503")
				b.setPeer(networkPeer{ID: "late-bind", Online: true, sameTailnet: true, Addresses: []string{srvAddr}})
				b.peersFn = func(ctx context.Context) ([]networkPeer, error) {
					if started.Load() && manualFailOnce.CompareAndSwap(true, false) {
						return nil, errors.New("transient manual peers error")
					}
					return b.snapshotPeers(), nil
				}
				b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
					if started.CompareAndSwap(false, true) {
						close(inStartup)
						<-ctx.Done()
						return nil, ctx.Err()
					}
					if !ready.Load() {
						// Simulate peer listener not bound yet / 503 during startup race.
						return nil, errors.New("connection refused")
					}
					var d net.Dialer
					return d.DialContext(ctx, "tcp", addr)
				}

				h := openG4Node(t, "client-503", false, b, func(n *Node) {
					n.discoveryRetryDelays = []time.Duration{25 * time.Millisecond, 25 * time.Millisecond, 50 * time.Millisecond}
					n.discoveryLoopRetryMin = 25 * time.Millisecond
					n.discoveryLoopRetryMax = 100 * time.Millisecond
				})

				select {
				case <-inStartup:
				case <-time.After(2 * time.Second):
					t.Fatal("startup pass did not begin probing")
				}

				// Preempt startup with manual Discover(); late-bind is still refusing.
				err := h.Discover()
				if failManual && err == nil {
					t.Fatal("expected manual Discover() to fail when peers() injected fault")
				}
				if !failManual && err != nil {
					t.Fatalf("unexpected manual Discover() error: %v", err)
				}

				// Now bind the peer listener WITHOUT emitting any new tailnet event.
				ready.Store(true)
				await(t, func() bool {
					p, ok := findStatusPeer(h.Status(), "late-bind")
					return ok && p.Online
				})
				_ = server
			})
		}
	})

	t.Run("removal_only_mailbox_absorbed_by_failing_manual_pass_recovers", func(t *testing.T) {
		network := newNetwork()
		server := startNode(t, network, "departing-srv", "", "")
		srvAddr := peerAddrFor(network, "departing-srv")

		b := newG4Backend(network, "client-rem-only")
		b.setPeer(networkPeer{ID: "departing-srv", Online: true, sameTailnet: true, Addresses: []string{srvAddr}})
		var failNextPeers atomic.Bool
		b.peersFn = func(ctx context.Context) ([]networkPeer, error) {
			if failNextPeers.CompareAndSwap(true, false) {
				return nil, errors.New("transient peers read error")
			}
			return b.snapshotPeers(), nil
		}

		h := openG4Node(t, "client-rem-only", false, b, func(n *Node) {
			n.discoveryLoopRetryMin = 20 * time.Millisecond
			n.discoveryLoopRetryMax = 80 * time.Millisecond
		})
		await(t, func() bool {
			p, ok := findStatusPeer(h.Status(), "departing-srv")
			return ok && p.Online
		})

		// Queue a removal-only mailbox entry while holding h.discovery briefly so the
		// manual pass is guaranteed to drain it and then fail on peers().
		r, err := h.currentRun()
		if err != nil {
			t.Fatal(err)
		}
		b.removePeer("departing-srv")
		failNextPeers.Store(true)
		h.mu.Lock()
		r.recordRemovalSeqLocked("departing-srv", r.nextProbeSeq())
		h.mu.unlockQuiet()
		r.restorePeerEventsQuiet(false, map[string]peerEvKind{"departing-srv": peerEvRemoved})

		if err := h.Discover(); err == nil {
			t.Fatal("expected manual Discover() to fail on injected peers() error")
		}
		// Without any new event or 15m sweep, discoveryLoop must recover and evict departing-srv.
		await(t, func() bool {
			_, ok := findStatusPeer(h.Status(), "departing-srv")
			return !ok
		})
		_ = server
	})

	t.Run("startup_peers_error_and_prerename_save_fault_recover_automatically", func(t *testing.T) {
		network := newNetwork()
		server := startNode(t, network, "retry-srv", "", "")
		srvAddr := peerAddrFor(network, "retry-srv")

		var failPeersOnce atomic.Bool
		failPeersOnce.Store(true)
		var peersSucceeded atomic.Bool
		var failSyncOnce atomic.Bool
		failSyncOnce.Store(true)

		b := newG4Backend(network, "client-startup-rec")
		b.setPeer(networkPeer{ID: "retry-srv", Online: true, sameTailnet: true, Addresses: []string{srvAddr}})
		b.peersFn = func(ctx context.Context) ([]networkPeer, error) {
			if failPeersOnce.CompareAndSwap(true, false) {
				return nil, errors.New("initial cold-miss error")
			}
			peersSucceeded.Store(true)
			return b.snapshotPeers(), nil
		}

		h := openG4Node(t, "client-startup-rec", false, b, func(n *Node) {
			n.discoveryLoopRetryMin = 20 * time.Millisecond
			n.discoveryLoopRetryMax = 80 * time.Millisecond
			origSync := n.store.syncFile
			n.store.syncFile = func(f *os.File) error {
				if peersSucceeded.Load() && failSyncOnce.CompareAndSwap(true, false) {
					return persistenceSyncFault(false)(f)
				}
				if origSync != nil {
					return origSync(f)
				}
				return f.Sync()
			}
		})

		// Both the startup peers() error AND the subsequent pre-rename save fault must
		// recover automatically without waiting for the 15-minute sweep.
		await(t, func() bool {
			p, ok := findStatusPeer(h.Status(), "retry-srv")
			return ok && p.Online
		})
		_ = server
	})

	t.Run("online_paired_server_recovers_via_paired_recovery_backoff", func(t *testing.T) {
		network := newNetwork()
		server := startNode(t, network, "paired-rec-srv", "", "")
		srvAddr := peerAddrFor(network, "paired-rec-srv")

		var allowDial atomic.Bool
		b := newG4Backend(network, "client-paired-rec")
		b.setPeer(networkPeer{ID: "paired-rec-srv", Online: true, sameTailnet: true, Addresses: []string{srvAddr}})
		b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			if !allowDial.Load() {
				return nil, errors.New("temporary NAT drop")
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}

		h := openG4Node(t, "client-paired-rec", false, b, func(n *Node) {
			n.discoveryRetryDelays = []time.Duration{10 * time.Millisecond}
			n.discoveryPairedMin = 30 * time.Millisecond
			n.discoveryPairedMax = 100 * time.Millisecond
			// Seed an outgoing grant for paired-rec-srv so it is a paired server.
			n.mu.Lock()
			n.disk.Outgoing[server.Node.id] = outgoingGrant{
				PairedServer: PairedServer{
					InstanceID: server.Node.id,
					PeerID:     "paired-rec-srv",
					Name:       "paired-rec-srv",
				},
				SPKI: server.Node.identity.Leaf.RawSubjectPublicKeyInfo,
			}
			n.disk.Peers["paired-rec-srv"] = Peer{
				PeerID:     "paired-rec-srv",
				InstanceID: server.Node.id,
				Name:       "paired-rec-srv",
				Online:     false,
				Paired:     true,
			}
			_ = n.store.save(n.disk)
			n.mu.Unlock()
		})

		// Wait until startup pass records controlOnlinePaired["paired-rec-srv"] = true while offline.
		await(t, func() bool {
			r, err := h.currentRun()
			if err != nil {
				return false
			}
			h.mu.Lock()
			tracked := r.controlOnlinePaired["paired-rec-srv"]
			h.mu.Unlock()
			return tracked
		})

		// Now restore connectivity without any tailnet event; paired-recovery backoff must bring it online.
		allowDial.Store(true)
		await(t, func() bool {
			p, ok := findStatusPeer(h.Status(), "paired-rec-srv")
			return ok && p.Online
		})
	})
}

func TestDiscoveryStaleOfflineRecallDepartureAndPriority(t *testing.T) {
	t.Run("stale_offline_16_of_16_among_150_sleeping_and_concurrency_cap_32", func(t *testing.T) {
		network := newNetwork()
		const staleCount = 16
		const sleepCount = 150

		servers := make([]*testNode, staleCount)
		b := newG4Backend(network, "client-f02")
		for i := range sleepCount {
			id := fmt.Sprintf("a-sleep-%03d", i)
			b.setPeer(networkPeer{ID: id, Online: false, sameTailnet: true, Addresses: []string{fmt.Sprintf("sleep-%03d:7443", i)}})
		}
		// Give each target server its own isolated testNetwork so the 17 servers do
		// not run 17x16 cross-discovery TLS handshakes and concurrent fsyncs against
		// each other while client-f02 measures its foreground Discover() budget.
		for i := range staleCount {
			id := fmt.Sprintf("z-stale-%02d", i)
			srvNet := newNetwork()
			servers[i] = startNode(t, srvNet, id, "", "")
			b.setPeer(networkPeer{ID: id, Online: false, sameTailnet: true, Addresses: []string{peerAddrFor(srvNet, id)}})
		}
		onlineNet := newNetwork()
		onlineSrv := startNode(t, onlineNet, "online-fast", "", "")
		b.setPeer(networkPeer{ID: "online-fast", Online: true, sameTailnet: true, Addresses: []string{peerAddrFor(onlineNet, "online-fast")}})

		b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			if len(addr) >= 6 && addr[:6] == "sleep-" {
				// Simulate sleeping device timing out after 80ms (5+ waves = ~400-480ms,
				// well past the 250ms foreground deadline) while leaving real TLS
				// probes a generous 1s timeout under -race CPU load.
				timer := time.NewTimer(80 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-timer.C:
					return nil, context.DeadlineExceeded
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}

		// Foreground deadline (250ms) is shorter than 5+ background waves
		// (~400-480ms+), proving background uses its own wave deadline while
		// giving the single localhost TLS 1.3 probe plenty of room under -race!
		h := openG4Node(t, "client-f02", true, b, func(n *Node) {
			n.discoveryDeadline = 250 * time.Millisecond
			n.discoveryProbeTimeout = time.Second
			n.discoveryFallbackBudget = 10 * time.Second
		})

		fgStart := time.Now()
		if err := h.Discover(); err != nil {
			t.Fatal(err)
		}
		fgElapsed := time.Since(fgStart)
		if fgElapsed > 400*time.Millisecond {
			t.Fatalf("foreground Discover() took %v, expected quick return unaffected by 150 sleeping peers", fgElapsed)
		}
		if p, ok := findStatusPeer(h.Status(), "online-fast"); !ok || !p.Online {
			t.Fatalf("online-fast missing immediately after foreground Discover()")
		}

		// Background fallback must discover ALL 16/16 stale-offline servers!
		await(t, func() bool {
			st := h.Status()
			found := 0
			for i := range staleCount {
				if p, ok := findStatusPeer(st, fmt.Sprintf("z-stale-%02d", i)); ok && p.Online {
					found++
				}
			}
			return found == staleCount
		})

		if peak := b.peakFlight.Load(); peak > maxOfflineFallbackConcurrency {
			t.Fatalf("peak concurrent probes = %d, exceeded cap %d", peak, maxOfflineFallbackConcurrency)
		}
		_ = onlineSrv
		_ = servers
	})

	t.Run("immediate_departure_eviction_and_deadline_evicted_paired_stale_peer", func(t *testing.T) {
		network := newNetwork()
		unpairedSrv := startNode(t, network, "stale-unpaired", "", "")
		pairedSrv := startNode(t, network, "stale-paired", "", "")

		var stallUnpaired atomic.Bool
		var stallPaired atomic.Bool

		b := newG4Backend(network, "client-d13")
		uAddr := peerAddrFor(network, "stale-unpaired")
		pAddr := peerAddrFor(network, "stale-paired")
		b.setPeer(networkPeer{ID: "stale-unpaired", Online: false, sameTailnet: true, Addresses: []string{uAddr}})
		b.setPeer(networkPeer{ID: "stale-paired", Online: false, sameTailnet: true, Addresses: []string{pAddr}})
		b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			if addr == uAddr && stallUnpaired.Load() {
				return nil, errors.New("connection refused")
			}
			if addr == pAddr && stallPaired.Load() {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}

		h := openG4Node(t, "client-d13", true, b, func(n *Node) {
			n.discoveryDeadline = 80 * time.Millisecond
			n.discoveryProbeTimeout = time.Second
			n.discoveryFallbackBudget = 5 * time.Second
			n.discoveryOfflineBackoff = 5 * time.Minute
			n.mu.Lock()
			n.disk.Outgoing[pairedSrv.Node.id] = outgoingGrant{
				PairedServer: PairedServer{
					InstanceID: pairedSrv.Node.id,
					PeerID:     "stale-paired",
					Name:       "stale-paired",
				},
				SPKI: pairedSrv.Node.identity.Leaf.RawSubjectPublicKeyInfo,
			}
			n.disk.Peers["stale-paired"] = Peer{
				PeerID:     "stale-paired",
				InstanceID: pairedSrv.Node.id,
				Name:       "stale-paired",
				Online:     false,
				Paired:     true,
			}
			_ = n.store.save(n.disk)
			n.mu.Unlock()
		})

		if err := h.Discover(); err != nil {
			t.Fatal(err)
		}
		await(t, func() bool {
			st := h.Status()
			u, uok := findStatusPeer(st, "stale-unpaired")
			p, pok := findStatusPeer(st, "stale-paired")
			return uok && u.Online && pok && p.Online
		})

		// Both stale-offline peers depart: unpaired fails cleanly, paired hangs to deadline.
		stallUnpaired.Store(true)
		stallPaired.Store(true)
		if err := h.Discover(); err != nil {
			t.Fatal(err)
		}
		// Immediately after pass: unpaired must be dropped AND deadline-evicted paired
		// stale peer must be marked Online:false (NOT preserved by Branch 1!).
		st := h.Status()
		if _, ok := findStatusPeer(st, "stale-unpaired"); ok {
			t.Fatalf("departed stale-unpaired was not evicted immediately: %+v", st.Peers)
		}
		if p, ok := findStatusPeer(st, "stale-paired"); !ok || p.Online {
			t.Fatalf("deadline-evicted paired stale peer must be Online:false (not preserved by Branch 1): %+v", p)
		}

		// Next foreground pass must skip both departed sleeping peers and finish <100ms!
		start := time.Now()
		if err := h.Discover(); err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(start); elapsed >= 100*time.Millisecond {
			t.Fatalf("post-eviction foreground pass took %v, want <100ms", elapsed)
		}
		_ = unpairedSrv
	})

	t.Run("peer_departing_during_active_background_wave_queued_and_evicted", func(t *testing.T) {
		network := newNetwork()
		srv := startNode(t, network, "wave-peer", "", "")
		srvAddr := peerAddrFor(network, "wave-peer")

		inWave := make(chan struct{})
		releaseWave := make(chan struct{})
		var srvDown atomic.Bool

		b := newG4Backend(network, "client-wave-q")
		b.setPeer(networkPeer{ID: "wave-peer", Online: true, sameTailnet: true, Addresses: []string{srvAddr}})
		b.setPeer(networkPeer{ID: "slow-bg", Online: false, sameTailnet: true, Addresses: []string{"slow-bg:7443"}})
		b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			if addr == "slow-bg:7443" {
				select {
				case <-inWave:
				default:
					close(inWave)
				}
				select {
				case <-releaseWave:
				case <-ctx.Done():
				}
				return nil, errors.New("sleeping")
			}
			if addr == srvAddr && srvDown.Load() {
				return nil, errors.New("refused")
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}

		h := openG4Node(t, "client-wave-q", false, b, func(n *Node) {
			n.discoveryProbeTimeout = 2 * time.Second
			n.discoveryFallbackBudget = 5 * time.Second
		})

		await(t, func() bool {
			p, ok := findStatusPeer(h.Status(), "wave-peer")
			return ok && p.Online
		})
		select {
		case <-inWave:
		case <-time.After(2 * time.Second):
			t.Fatal("background wave did not start")
		}

		// While slow-bg holds the active background wave, wave-peer goes Online:false and stops answering.
		srvDown.Store(true)
		b.setPeer(networkPeer{ID: "wave-peer", Online: false, sameTailnet: true, Addresses: []string{srvAddr}})
		b.emit(peerChangeEvent{changed: []string{"wave-peer"}})
		time.Sleep(40 * time.Millisecond)
		close(releaseWave)

		// Queued bgPendingTargets wave must run and evict wave-peer promptly.
		await(t, func() bool {
			_, ok := findStatusPeer(h.Status(), "wave-peer")
			return !ok
		})
		_ = srv
	})

	t.Run("round_robin_fairness_past_512_sleeping_peers", func(t *testing.T) {
		network := newNetwork()
		tailSrv := startNode(t, network, "p-0540", "", "")
		tailAddr := peerAddrFor(network, "p-0540")

		b := newG4Backend(network, "client-rr")
		for i := range 550 {
			id := fmt.Sprintf("p-%04d", i)
			addr := fmt.Sprintf("dead-%04d:7443", i)
			if id == "p-0540" {
				addr = tailAddr
			}
			b.setPeer(networkPeer{ID: id, Online: false, sameTailnet: true, Addresses: []string{addr}})
		}
		b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			if len(addr) >= 5 && addr[:5] == "dead-" {
				return nil, errors.New("refused")
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}

		h := openG4Node(t, "client-rr", true, b, func(n *Node) {
			n.discoveryOfflineBackoff = 5 * time.Minute
			n.discoveryFallbackBudget = 5 * time.Second
		})

		// Wave 1 probes 512 sleeping peers (p-0000..p-0511) and advances bgCursor.
		if err := h.Discover(); err != nil {
			t.Fatal(err)
		}
		r, err := h.currentRun()
		if err != nil {
			t.Fatal(err)
		}
		await(t, func() bool {
			r.bgMu.Lock()
			done := !r.bgRunning && r.bgCursor != ""
			r.bgMu.Unlock()
			return done
		})
		// Wave 2 starts at bgCursor (past 512) and reaches p-0540!
		if err := h.Discover(); err != nil {
			t.Fatal(err)
		}
		await(t, func() bool {
			p, ok := findStatusPeer(h.Status(), "p-0540")
			return ok && p.Online
		})
		_ = tailSrv
	})

	t.Run("priority_ordering_and_bounded_undispatched_grace", func(t *testing.T) {
		network := newNetwork()
		aliveSrv := startNode(t, network, "z-alive", "", "")
		deadSrv := startNode(t, network, "z-dead", "", "")
		aliveAddr := peerAddrFor(network, "z-alive")
		deadAddr := peerAddrFor(network, "z-dead")

		var killDead atomic.Bool
		var hangStrangers atomic.Bool

		b := newG4Backend(network, "client-prio")
		b.setPeer(networkPeer{ID: "z-alive", Online: true, sameTailnet: true, Addresses: []string{aliveAddr}})
		b.setPeer(networkPeer{ID: "z-dead", Online: true, sameTailnet: true, Addresses: []string{deadAddr}})
		b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			if len(addr) >= 8 && addr[:8] == "stranger" && hangStrangers.Load() {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			if addr == deadAddr && killDead.Load() {
				return nil, errors.New("refused")
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}

		h := openG4Node(t, "client-prio", true, b, func(n *Node) {
			n.discoveryDeadline = 120 * time.Millisecond
			n.discoveryProbeTimeout = 100 * time.Millisecond
		})

		// First pass discovers z-alive and z-dead cleanly.
		if err := h.Discover(); err != nil {
			t.Fatal(err)
		}
		if _, ok := findStatusPeer(h.Status(), "z-alive"); !ok {
			t.Fatal("z-alive not discovered")
		}
		if _, ok := findStatusPeer(h.Status(), "z-dead"); !ok {
			t.Fatal("z-dead not discovered")
		}

		// Now add 80 hanging online strangers sorting BEFORE z-alive and z-dead,
		// and stop z-dead from answering.
		for i := range 80 {
			id := fmt.Sprintf("a-stranger-%03d", i)
			b.setPeer(networkPeer{ID: id, Online: true, sameTailnet: true, Addresses: []string{fmt.Sprintf("stranger-%03d:7443", i)}})
		}
		hangStrangers.Store(true)
		killDead.Store(true)

		if err := h.Discover(); err != nil {
			t.Fatal(err)
		}
		// Priority ordering puts listed peers ahead of strangers: z-alive stays listed,
		// z-dead is probed and dropped promptly!
		if p, ok := findStatusPeer(h.Status(), "z-alive"); !ok || !p.Online {
			t.Fatalf("listed z-alive was starved by hanging strangers: %+v", h.Status().Peers)
		}
		if _, ok := findStatusPeer(h.Status(), "z-dead"); ok {
			t.Fatalf("listed z-dead was not probed and dropped despite priority ordering")
		}

		// Now test bounded undispatched grace: put 16 paired hanging servers (Tier 0,
		// so they stay prioritized ahead of Tier 1 across all 3 passes) ahead of one
		// listed online peer "zz-undispatched" and one stale-offline peer "zz-stale"
		// so neither gets dispatched within the tight deadline. Both must survive 2
		// undispatched passes and drop on the 3rd consecutive one!
		r, err := h.currentRun()
		if err != nil {
			t.Fatal(err)
		}
		b2 := newG4Backend(network, "client-grace")
		for i := range 20 {
			id := fmt.Sprintf("m-paired-%02d", i)
			b2.setPeer(networkPeer{ID: id, Online: true, sameTailnet: true, Addresses: []string{fmt.Sprintf("hang-%02d:7443", i)}})
		}
		b2.setPeer(networkPeer{ID: "zz-undispatched", Online: true, sameTailnet: true, Addresses: []string{"hang-zz:7443"}})
		b2.setPeer(networkPeer{ID: "zz-stale", Online: false, sameTailnet: true, Addresses: []string{"hang-stale:7443"}})
		b2.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		h2 := openG4Node(t, "client-grace", true, b2, func(n *Node) {
			n.discoveryDeadline = 40 * time.Millisecond
			n.discoveryProbeTimeout = 100 * time.Millisecond
		})
		r2, err := h2.currentRun()
		if err != nil {
			t.Fatal(err)
		}
		h2.mu.Lock()
		for i := range 20 {
			id := fmt.Sprintf("m-paired-%02d", i)
			spki := []byte(fmt.Sprintf("spki-%02d", i))
			inst := fingerprint(spki)
			h2.disk.Outgoing[inst] = outgoingGrant{
				PairedServer: PairedServer{InstanceID: inst, PeerID: id, Name: id},
				SPKI:         spki,
			}
			p := Peer{PeerID: id, InstanceID: inst, Name: id, Online: true, Paired: true}
			h2.disk.Peers[inst] = p
			r2.tsPeers[id] = p
		}
		zzu := Peer{PeerID: "zz-undispatched", InstanceID: fingerprint([]byte("zz-u")), Name: "zz-u", Online: true}
		zzs := Peer{PeerID: "zz-stale", InstanceID: fingerprint([]byte("zz-s")), Name: "zz-s", Online: true}
		h2.disk.Peers[zzu.InstanceID] = zzu
		h2.disk.Peers[zzs.InstanceID] = zzs
		r2.tsPeers["zz-undispatched"] = zzu
		r2.tsPeers["zz-stale"] = zzs
		r2.setStaleReachableLocked("zz-stale")
		_ = h2.store.save(h2.disk)
		h2.mu.Unlock()

		// Passes 1 and 2: undispatched peers (past 16 workers) preserved within maxUndispatchedGrace=2.
		for pass := 1; pass <= 2; pass++ {
			if err := h2.Discover(); err != nil {
				t.Fatal(err)
			}
			if _, ok := findStatusPeer(h2.Status(), "zz-undispatched"); !ok {
				t.Fatalf("zz-undispatched dropped prematurely on pass %d", pass)
			}
			if _, ok := findStatusPeer(h2.Status(), "zz-stale"); !ok {
				t.Fatalf("zz-stale dropped prematurely on pass %d", pass)
			}
		}
		// Pass 3: grace exhausted, both drop cleanly (never stuck online forever).
		if err := h2.Discover(); err != nil {
			t.Fatal(err)
		}
		if _, ok := findStatusPeer(h2.Status(), "zz-undispatched"); ok {
			t.Fatal("zz-undispatched stayed online past maxUndispatchedGrace")
		}
		if _, ok := findStatusPeer(h2.Status(), "zz-stale"); ok {
			t.Fatal("zz-stale stayed online past maxUndispatchedGrace")
		}
		_ = r
		_ = aliveSrv
		_ = deadSrv
	})

	t.Run("offline_flap_on_reachable_listed_peer_stays_online", func(t *testing.T) {
		network := newNetwork()
		srv := startNode(t, network, "flap-srv", "", "")
		srvAddr := peerAddrFor(network, "flap-srv")

		b := newG4Backend(network, "client-flap")
		b.setPeer(networkPeer{ID: "flap-srv", Online: true, sameTailnet: true, Addresses: []string{srvAddr}})
		h := openG4Node(t, "client-flap", true, b, nil)
		if err := h.Discover(); err != nil {
			t.Fatal(err)
		}
		if p, ok := findStatusPeer(h.Status(), "flap-srv"); !ok || !p.Online {
			t.Fatal("flap-srv not online initially")
		}

		// Control flaps flap-srv to Online:false while its Noli listener still answers.
		b.setPeer(networkPeer{ID: "flap-srv", Online: false, sameTailnet: true, Addresses: []string{srvAddr}})
		if err := h.Discover(); err != nil {
			t.Fatal(err)
		}
		if p, ok := findStatusPeer(h.Status(), "flap-srv"); !ok || !p.Online {
			t.Fatalf("reachable listed peer flickered offline on control Online:false flap: %+v", h.Status().Peers)
		}
		r, _ := h.currentRun()
		h.mu.Lock()
		_, inStale := r.staleReachable["flap-srv"]
		h.mu.Unlock()
		if !inStale {
			t.Fatal("offline-flapping reachable peer not recorded in staleReachable")
		}
		_ = srv
	})
}

func TestDiscoveryMonotonicSequenceMergeAndRemovalOrdering(t *testing.T) {
	t.Run("delayed_fg_success_cannot_overwrite_newer_bg_success_or_failure", func(t *testing.T) {
		network := newNetwork()
		srv := startNode(t, network, "seq-srv", "", "")
		srvAddr := peerAddrFor(network, "seq-srv")

		inSlow := make(chan struct{})
		releaseSlow := make(chan struct{})

		b := newG4Backend(network, "client-seq")
		b.setPeer(networkPeer{ID: "seq-srv", Online: true, sameTailnet: true, Addresses: []string{srvAddr}})
		b.setPeer(networkPeer{ID: "hold-peer", Online: true, sameTailnet: true, Addresses: []string{"hold:7443"}})
		b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			if addr == "hold:7443" {
				select {
				case <-inSlow:
				default:
					close(inSlow)
				}
				<-releaseSlow
				return nil, errors.New("done")
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}

		h := openG4Node(t, "client-seq", true, b, nil)
		r, err := h.currentRun()
		if err != nil {
			t.Fatal(err)
		}

		// Subcase A: newer background success (updated name + ShareAPI) wins over older fg result.
		done := make(chan error, 1)
		go func() { done <- h.Discover() }()
		<-inSlow
		// Wait briefly for seq-srv's fg probe to finish while hold-peer keeps pass open.
		time.Sleep(40 * time.Millisecond)
		newerSeq := r.nextProbeSeq()
		snapSeq := newerSeq
		_ = h.applyTargetedProbeResult(r, "seq-srv", true, []string{srvAddr}, discoveredPeer{
			Peer:     Peer{PeerID: "seq-srv", InstanceID: srv.Node.id, Name: "newer-bg-name", Online: true},
			shareAPI: true,
		}, true, snapSeq, newerSeq, false, false)
		close(releaseSlow)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		h.mu.Lock()
		_, hasShare := r.sharePeers["seq-srv"]
		h.mu.Unlock()
		if p, ok := findStatusPeer(h.Status(), "seq-srv"); !ok || p.Name != "newer-bg-name" || !hasShare {
			t.Fatalf("delayed fg success overwrote newer bg success: peer=%+v hasShare=%v", p, hasShare)
		}

		// Subcase B: newer background departure failure blocks delayed fg resurrection!
		inSlow2 := make(chan struct{})
		releaseSlow2 := make(chan struct{})
		b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			if addr == "hold:7443" {
				select {
				case <-inSlow2:
				default:
					close(inSlow2)
				}
				<-releaseSlow2
				return nil, errors.New("done")
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}
		done2 := make(chan error, 1)
		go func() { done2 <- h.Discover() }()
		<-inSlow2
		time.Sleep(40 * time.Millisecond)
		failSeq := r.nextProbeSeq()
		_ = h.applyTargetedProbeResult(r, "seq-srv", false, []string{srvAddr}, discoveredPeer{}, false, failSeq, failSeq, false, false)
		close(releaseSlow2)
		if err := <-done2; err != nil {
			t.Fatal(err)
		}
		if _, ok := findStatusPeer(h.Status(), "seq-srv"); ok {
			t.Fatalf("delayed fg success resurrected peer after newer departure failure: %+v", h.Status().Peers)
		}
	})

	t.Run("delayed_fg_failure_cannot_clobber_recovered_peer", func(t *testing.T) {
		network := newNetwork()
		srv := startNode(t, network, "rec-srv", "", "")
		srvAddr := peerAddrFor(network, "rec-srv")

		inHold := make(chan struct{})
		releaseHold := make(chan struct{})
		b := newG4Backend(network, "client-rec-seq")
		b.setPeer(networkPeer{ID: "rec-srv", Online: true, sameTailnet: true, Addresses: []string{srvAddr}})
		b.setPeer(networkPeer{ID: "hold-peer", Online: true, sameTailnet: true, Addresses: []string{"hold:7443"}})
		b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			if addr == "hold:7443" {
				select {
				case <-inHold:
				default:
					close(inHold)
				}
				<-releaseHold
				return nil, errors.New("done")
			}
			// Foreground probe fails immediately with early refusal.
			return nil, errors.New("early refusal")
		}

		h := openG4Node(t, "client-rec-seq", true, b, nil)
		r, _ := h.currentRun()

		done := make(chan error, 1)
		go func() { done <- h.Discover() }()
		<-inHold
		time.Sleep(40 * time.Millisecond)
		// Newer concurrent probe recovers rec-srv while fg pass is still open.
		recSeq := r.nextProbeSeq()
		_ = h.applyTargetedProbeResult(r, "rec-srv", true, []string{srvAddr}, discoveredPeer{
			Peer: Peer{PeerID: "rec-srv", InstanceID: srv.Node.id, Name: "rec-srv", Online: true},
		}, true, recSeq, recSeq, false, false)
		close(releaseHold)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if p, ok := findStatusPeer(h.Status(), "rec-srv"); !ok || !p.Online {
			t.Fatalf("delayed fg failure clobbered recovered peer: %+v", h.Status().Peers)
		}
	})

	t.Run("targeted_update_never_drops_unrelated_peers", func(t *testing.T) {
		network := newNetwork()
		s1 := startNode(t, network, "t-srv-1", "", "")
		s2 := startNode(t, network, "t-srv-2", "", "")
		b := newG4Backend(network, "client-targeted")
		b.setPeer(networkPeer{ID: "t-srv-1", Online: true, sameTailnet: true, Addresses: []string{peerAddrFor(network, "t-srv-1")}})
		b.setPeer(networkPeer{ID: "t-srv-2", Online: true, sameTailnet: true, Addresses: []string{peerAddrFor(network, "t-srv-2")}})

		h := openG4Node(t, "client-targeted", false, b, nil)
		await(t, func() bool {
			p1, ok1 := findStatusPeer(h.Status(), "t-srv-1")
			p2, ok2 := findStatusPeer(h.Status(), "t-srv-2")
			return ok1 && p1.Online && ok2 && p2.Online
		})

		// Emit a targeted change ONLY for t-srv-1; t-srv-2 must stay listed untouched.
		b.emit(peerChangeEvent{changed: []string{"t-srv-1"}})
		time.Sleep(80 * time.Millisecond)
		if p2, ok2 := findStatusPeer(h.Status(), "t-srv-2"); !ok2 || !p2.Online {
			t.Fatalf("targeted update dropped unrelated peer t-srv-2: %+v", h.Status().Peers)
		}
		_ = s1
		_ = s2
	})

	t.Run("mid_pass_removal_of_listed_paired_and_unpaired_peer_never_resurrects", func(t *testing.T) {
		network := newNetwork()
		pairedSrv := startNode(t, network, "rm-paired", "", "")
		unpairedSrv := startNode(t, network, "rm-unpaired", "", "")
		pAddr := peerAddrFor(network, "rm-paired")
		uAddr := peerAddrFor(network, "rm-unpaired")

		b := newG4Backend(network, "client-mid-rm")
		b.setPeer(networkPeer{ID: "rm-paired", Online: true, sameTailnet: true, Addresses: []string{pAddr}})
		b.setPeer(networkPeer{ID: "rm-unpaired", Online: true, sameTailnet: true, Addresses: []string{uAddr}})

		h := openG4Node(t, "client-mid-rm", true, b, func(n *Node) {
			n.mu.Lock()
			n.disk.Outgoing[pairedSrv.Node.id] = outgoingGrant{
				PairedServer: PairedServer{
					InstanceID: pairedSrv.Node.id,
					PeerID:     "rm-paired",
					Name:       "rm-paired",
				},
				SPKI: pairedSrv.Node.identity.Leaf.RawSubjectPublicKeyInfo,
			}
			n.disk.Peers["rm-paired"] = Peer{PeerID: "rm-paired", InstanceID: pairedSrv.Node.id, Name: "rm-paired", Online: true, Paired: true}
			n.disk.Peers["rm-unpaired"] = Peer{PeerID: "rm-unpaired", InstanceID: unpairedSrv.Node.id, Name: "rm-unpaired", Online: true}
			_ = n.store.save(n.disk)
			n.mu.Unlock()
		})

		inHold := make(chan struct{})
		releaseHold := make(chan struct{})
		b.setPeer(networkPeer{ID: "hold-peer", Online: true, sameTailnet: true, Addresses: []string{"hold:7443"}})
		b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			if addr == "hold:7443" {
				select {
				case <-inHold:
				default:
					close(inHold)
				}
				<-releaseHold
				return nil, errors.New("done")
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}

		done := make(chan error, 1)
		go func() { done <- h.Discover() }()
		<-inHold
		time.Sleep(40 * time.Millisecond)

		// Mid-pass: BOTH rm-paired (already answered via listPairedOnline!) and rm-unpaired
		// are removed from the tailnet.
		b.removePeer("rm-paired")
		b.removePeer("rm-unpaired")
		b.emit(peerChangeEvent{removed: []string{"rm-paired", "rm-unpaired"}})
		close(releaseHold)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if _, ok := findStatusPeer(h.Status(), "rm-unpaired"); ok {
			t.Fatalf("mid-pass removed unpaired peer resurrected via carry-over: %+v", h.Status().Peers)
		}
		if p, ok := findStatusPeer(h.Status(), "rm-paired"); !ok || p.Online {
			t.Fatalf("mid-pass removed paired peer stayed Online:true via listPairedOnline: %+v", p)
		}
	})

	t.Run("remove_then_readd_same_stable_id_ignores_pre_removal_probe", func(t *testing.T) {
		network := newNetwork()
		srv := startNode(t, network, "readd-srv", "", "")
		srvAddr := peerAddrFor(network, "readd-srv")

		b := newG4Backend(network, "client-readd")
		b.setPeer(networkPeer{ID: "readd-srv", Online: true, sameTailnet: true, Addresses: []string{srvAddr}})
		h := openG4Node(t, "client-readd", true, b, nil)
		r, _ := h.currentRun()

		// Simulate an old snapshot taken before removal.
		oldSnapSeq := r.nextProbeSeq()

		// Removal happens (recorded immediately on peer-change event).
		b.removePeer("readd-srv")
		b.emit(peerChangeEvent{removed: []string{"readd-srv"}})

		// Replacement peer re-adds with the SAME StableID and is discovered online.
		b.setPeer(networkPeer{ID: "readd-srv", Online: true, sameTailnet: true, Addresses: []string{srvAddr}})
		if err := h.Discover(); err != nil {
			t.Fatal(err)
		}
		if p, ok := findStatusPeer(h.Status(), "readd-srv"); !ok || !p.Online {
			t.Fatalf("re-added peer not online: %+v", h.Status().Peers)
		}

		// Now a delayed worker from the pre-removal snapshot allocates a NEW probeSeq
		// AFTER removal and fails cleanly (and another succeeds with stale name).
		lateFailSeq := r.nextProbeSeq()
		_ = h.applyTargetedProbeResult(r, "readd-srv", false, []string{srvAddr}, discoveredPeer{}, false, oldSnapSeq, lateFailSeq, false, false)
		lateSuccSeq := r.nextProbeSeq()
		_ = h.applyTargetedProbeResult(r, "readd-srv", true, []string{srvAddr}, discoveredPeer{
			Peer: Peer{PeerID: "readd-srv", InstanceID: srv.Node.id, Name: "stale-old-name", Online: true},
		}, true, oldSnapSeq, lateSuccSeq, false, false)

		if p, ok := findStatusPeer(h.Status(), "readd-srv"); !ok || !p.Online || p.Name == "stale-old-name" {
			t.Fatalf("pre-removal probe affected replacement peer: %+v", p)
		}
		h.mu.Lock()
		_, inBackoff := r.offlineBackoff["readd-srv"]
		h.mu.Unlock()
		if inBackoff {
			t.Fatal("pre-removal delayed failure put replacement peer into offlineBackoff")
		}
	})

	t.Run("peer_seq_cap_eviction_and_floor_blocks_older_inflight_probe", func(t *testing.T) {
		network := newNetwork()
		b := newG4Backend(network, "client-cap")
		h := openG4Node(t, "client-cap", true, b, nil)
		r, _ := h.currentRun()

		// Fill r.peerSeq to maxPeerSeqEntries (4096) with seq 10..4105.
		h.mu.Lock()
		r.peerSeq = make(map[string]uint64, maxPeerSeqEntries)
		present := make(map[string]bool, maxPeerSeqEntries)
		for i := range maxPeerSeqEntries {
			id := fmt.Sprintf("p-%04d", i)
			r.peerSeq[id] = uint64(10 + i)
			if i > 0 {
				present[id] = true
			}
		}
		// Tier 1 eviction: p-0000 (absent from present and diskPeers, seq=10) evicted -> floor becomes 10.
		r.commitPeerSeqLocked("new-1", 5000, present, h.disk.Peers)
		floor1 := r.seqEvictionFloor
		// Tier 2 eviction: all entries now present (absent from diskPeers), lowest seq=11 evicted -> floor becomes 11.
		present["new-1"] = true
		r.commitPeerSeqLocked("new-2", 5001, present, h.disk.Peers)
		floor2 := r.seqEvictionFloor
		eff := r.effectivePeerSeqLocked("p-0000")
		h.mu.unlockQuiet()

		if floor1 != 10 || floor2 != 11 {
			t.Fatalf("seqEvictionFloor progression = (%d, %d), want (10, 11)", floor1, floor2)
		}
		if eff != 11 {
			t.Fatalf("evicted peer effectivePeerSeq = %d, want 11", eff)
		}

		// Older in-flight probe with seq=9 (< floor=11) must be rejected by applyTargetedProbeResult.
		_ = h.applyTargetedProbeResult(r, "p-0000", true, []string{"127.0.0.1:1"}, discoveredPeer{
			Peer: Peer{PeerID: "p-0000", InstanceID: "old", Name: "old", Online: true},
		}, true, 5002, 9, false, false)
		if _, ok := findStatusPeer(h.Status(), "p-0000"); ok {
			t.Fatal("older in-flight probe bypassed seqEvictionFloor")
		}
	})
}

func TestDiscoveryDurabilityRollbackFullAndTargeted(t *testing.T) {
	for _, afterRename := range []bool{false, true} {
		modeName := "before_rename"
		if afterRename {
			modeName = "after_rename"
		}
		t.Run("full_pass_"+modeName, func(t *testing.T) {
			network := newNetwork()
			srv := startNode(t, network, "dur-full-srv", "", "")
			b := newG4Backend(network, "client-dur-full")
			b.setPeer(networkPeer{ID: "dur-full-srv", Online: true, sameTailnet: true, Addresses: []string{peerAddrFor(network, "dur-full-srv")}})

			h := openG4Node(t, "client-dur-full", true, b, nil)
			r, _ := h.currentRun()

			h.mu.Lock()
			h.store.syncFile = persistenceSyncFault(afterRename)
			h.mu.Unlock()
			err := h.Discover()
			h.mu.Lock()
			h.store.syncFile = nil
			h.mu.Unlock()
			assertPersistenceError(t, err, afterRename)

			h.mu.Lock()
			_, hasPeer := h.disk.Peers[srv.Node.id]
			_, hasSeq := r.peerSeq["dur-full-srv"]
			h.mu.Unlock()
			if !afterRename {
				if hasPeer || hasSeq {
					t.Fatalf("before_rename failure leaked state/metadata: hasPeer=%v hasSeq=%v", hasPeer, hasSeq)
				}
			} else {
				if !hasPeer || !hasSeq {
					t.Fatalf("after_rename committed write rolled back state/metadata: hasPeer=%v hasSeq=%v", hasPeer, hasSeq)
				}
			}
			// Retry succeeds cleanly in both cases and restores durability on disk.
			var retryDirSyncs atomic.Int64
			h.mu.Lock()
			h.store.syncFile = func(f *os.File) error {
				if err := f.Sync(); err != nil {
					return err
				}
				if info, statErr := f.Stat(); statErr == nil && info.IsDir() {
					retryDirSyncs.Add(1)
				}
				return nil
			}
			h.mu.Unlock()
			if err := h.Discover(); err != nil {
				t.Fatalf("retry Discover() failed: %v", err)
			}
			h.mu.Lock()
			h.store.syncFile = nil
			durableAfter := h.store.hasDurableDigest
			h.mu.Unlock()
			if !durableAfter {
				t.Fatal("retry Discover() left hasDurableDigest=false")
			}
			if got := retryDirSyncs.Load(); got < 1 {
				t.Fatalf("retry Discover() dir syncs = %d, want >= 1 to restore durability", got)
			}
			if p, ok := findStatusPeer(h.Status(), "dur-full-srv"); !ok || !p.Online {
				t.Fatalf("dur-full-srv missing after retry: %+v", h.Status().Peers)
			}
			_ = srv
		})

		t.Run("targeted_merge_"+modeName, func(t *testing.T) {
			network := newNetwork()
			srv := startNode(t, network, "dur-tgt-srv", "", "")
			srvAddr := peerAddrFor(network, "dur-tgt-srv")
			b := newG4Backend(network, "client-dur-tgt")
			b.setPeer(networkPeer{ID: "dur-tgt-srv", Online: false, sameTailnet: true, Addresses: []string{srvAddr}})

			h := openG4Node(t, "client-dur-tgt", true, b, nil)
			r, _ := h.currentRun()

			h.mu.Lock()
			h.store.syncFile = persistenceSyncFault(afterRename)
			h.mu.Unlock()
			seq := r.nextProbeSeq()
			err := h.applyTargetedProbeResult(r, "dur-tgt-srv", false, []string{srvAddr}, discoveredPeer{
				Peer: Peer{PeerID: "dur-tgt-srv", InstanceID: srv.Node.id, Name: "dur-tgt-srv", Online: true},
			}, true, seq, seq, false, false)
			h.mu.Lock()
			h.store.syncFile = nil
			h.mu.Unlock()
			assertPersistenceError(t, err, afterRename)

			h.mu.Lock()
			_, hasPeer := h.disk.Peers[srv.Node.id]
			_, hasSeq := r.peerSeq["dur-tgt-srv"]
			_, inStale := r.staleReachable["dur-tgt-srv"]
			h.mu.Unlock()
			if !afterRename {
				if hasPeer || hasSeq || inStale {
					t.Fatalf("targeted before_rename leaked metadata: hasPeer=%v hasSeq=%v inStale=%v", hasPeer, hasSeq, inStale)
				}
				// Re-applying with the SAME seq must succeed because rollback restored peerSeq!
				if err := h.applyTargetedProbeResult(r, "dur-tgt-srv", false, []string{srvAddr}, discoveredPeer{
					Peer: Peer{PeerID: "dur-tgt-srv", InstanceID: srv.Node.id, Name: "dur-tgt-srv", Online: true},
				}, true, seq, seq, false, false); err != nil {
					t.Fatalf("retry targeted merge failed: %v", err)
				}
			} else {
				if !hasPeer || !hasSeq || !inStale {
					t.Fatalf("targeted after_rename rolled back committed metadata: hasPeer=%v hasSeq=%v inStale=%v", hasPeer, hasSeq, inStale)
				}
				// Identical targeted retry must still call saveIfChanged to restore
				// uncertain durability (hasDurableDigest == false) even though diskChanged is false.
				var retryDirSyncs atomic.Int64
				h.mu.Lock()
				if h.store.hasDurableDigest {
					h.mu.Unlock()
					t.Fatal("expected hasDurableDigest=false after post-rename dir sync failure")
				}
				h.store.syncFile = func(f *os.File) error {
					if err := f.Sync(); err != nil {
						return err
					}
					if info, statErr := f.Stat(); statErr == nil && info.IsDir() {
						retryDirSyncs.Add(1)
					}
					return nil
				}
				h.mu.Unlock()
				retrySeq := r.nextProbeSeq()
				if err := h.applyTargetedProbeResult(r, "dur-tgt-srv", false, []string{srvAddr}, discoveredPeer{
					Peer: Peer{PeerID: "dur-tgt-srv", InstanceID: srv.Node.id, Name: "dur-tgt-srv", Online: true},
				}, true, retrySeq, retrySeq, false, false); err != nil {
					t.Fatalf("identical targeted retry after_rename failed: %v", err)
				}
				h.mu.Lock()
				h.store.syncFile = nil
				durableAfter := h.store.hasDurableDigest
				h.mu.Unlock()
				if !durableAfter {
					t.Fatal("identical targeted retry left hasDurableDigest=false")
				}
				if got := retryDirSyncs.Load(); got < 1 {
					t.Fatalf("identical targeted retry dir syncs = %d, want >= 1", got)
				}

				// Also cover applyTargetDropsAndWarning post-rename retry with identical empty drop.
				h.mu.Lock()
				h.store.syncFile = persistenceSyncFault(true)
				h.mu.Unlock()
				dropSeq := r.nextProbeSeq()
				dropErr := h.applyTargetDropsAndWarning(r, []string{"dur-tgt-srv"}, 0, dropSeq, map[string]networkPeer{})
				h.mu.Lock()
				h.store.syncFile = nil
				durableAfterDropErr := h.store.hasDurableDigest
				h.mu.Unlock()
				assertPersistenceError(t, dropErr, true)
				if durableAfterDropErr {
					t.Fatal("expected hasDurableDigest=false after post-rename drop dir sync failure")
				}
				var dropRetryDirSyncs atomic.Int64
				h.mu.Lock()
				h.store.syncFile = func(f *os.File) error {
					if err := f.Sync(); err != nil {
						return err
					}
					if info, statErr := f.Stat(); statErr == nil && info.IsDir() {
						dropRetryDirSyncs.Add(1)
					}
					return nil
				}
				h.mu.Unlock()
				dropRetrySeq := r.nextProbeSeq()
				if err := h.applyTargetDropsAndWarning(r, []string{"dur-tgt-srv"}, 0, dropRetrySeq, map[string]networkPeer{}); err != nil {
					t.Fatalf("identical drop retry after_rename failed: %v", err)
				}
				h.mu.Lock()
				h.store.syncFile = nil
				durableAfterDropRetry := h.store.hasDurableDigest
				h.mu.Unlock()
				if !durableAfterDropRetry {
					t.Fatal("identical drop retry left hasDurableDigest=false")
				}
				if got := dropRetryDirSyncs.Load(); got < 1 {
					t.Fatalf("identical drop retry dir syncs = %d, want >= 1", got)
				}
			}
		})
	}
}

func TestWaitServerRemotePeerWakeupF20(t *testing.T) {
	setupPaired := func(t *testing.T, notifying bool) (*Node, *g4TestBackend, *testBackend, string) {
		t.Helper()
		network := newNetwork()
		srv := startNode(t, network, "ws-srv", "", "")
		srvAddr := peerAddrFor(network, "ws-srv")

		var g4b *g4TestBackend
		var tb *testBackend
		h, err := OpenController(privateTemp(t), "ws-ctrl")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(h.Close)
		if notifying {
			g4b = newG4Backend(network, "ws-ctrl")
			g4b.setPeer(networkPeer{ID: "ws-srv", Online: false, sameTailnet: true, Addresses: []string{srvAddr}})
			h.newBackend = func() networkBackend { return g4b }
		} else {
			tb = &testBackend{network: network, id: "ws-ctrl"}
			h.newBackend = func() networkBackend { return tb }
		}
		h.mu.Lock()
		h.disk.Outgoing[srv.Node.id] = outgoingGrant{
			PairedServer: PairedServer{
				InstanceID: srv.Node.id,
				PeerID:     "ws-srv",
				Name:       "ws-srv",
			},
			SPKI: srv.Node.identity.Leaf.RawSubjectPublicKeyInfo,
		}
		_ = h.store.save(h.disk)
		h.mu.Unlock()
		if err := h.Enable(false); err != nil {
			t.Fatal(err)
		}
		await(t, func() bool { return h.Status().State == "online" })
		return h, g4b, tb, srv.Node.id
	}

	t.Run("immediate_remote_wakeup_with_deterministic_sync", func(t *testing.T) {
		h, b, _, instanceID := setupPaired(t, true)
		h.mu.Lock()
		h.waitServerPoll = 5 * time.Second
		h.mu.Unlock()

		r, _ := h.currentRun()
		done := make(chan error, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			done <- h.WaitServer(ctx, instanceID)
		}()

		// Deterministically wait until waitServer has registered its waiter channel.
		await(t, func() bool {
			h.mu.Lock()
			defer h.mu.unlockQuiet()
			return r.peerWaiters[instanceID] != nil
		})

		start := time.Now()
		b.setPeer(networkPeer{ID: "ws-srv", Online: true, sameTailnet: true, Addresses: []string{"127.0.0.1:7443"}})
		b.emit(peerChangeEvent{changed: []string{"ws-srv"}, cameOnline: []string{"ws-srv"}})

		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("WaitServer failed: %v", err)
			}
			latency := time.Since(start)
			t.Logf("WaitServer remote peer wakeup latency = %v", latency)
			if latency >= 250*time.Millisecond {
				t.Fatalf("WaitServer wakeup took %v, want <250ms (5s fallback poll)", latency)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("WaitServer did not wake on remote peer-online event")
		}
	})

	t.Run("simultaneous_local_and_remote_wakeup_never_lost", func(t *testing.T) {
		h, b, _, instanceID := setupPaired(t, true)
		h.mu.Lock()
		h.waitServerPoll = 5 * time.Second
		h.mu.Unlock()

		inFirstLookup := make(chan struct{})
		releaseFirstLookup := make(chan struct{})
		var first atomic.Bool
		b.peerByIDFn = func(ctx context.Context, id string) (networkPeer, bool, error) {
			if first.CompareAndSwap(false, true) {
				close(inFirstLookup)
				<-releaseFirstLookup
				return networkPeer{ID: id, Online: false}, true, nil
			}
			b.mu.RLock()
			p, ok := b.peersList[id]
			b.mu.RUnlock()
			return p, ok, nil
		}

		done := make(chan error, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			done <- h.WaitServer(ctx, instanceID)
		}()

		<-inFirstLookup
		// While first lookup is returning Online:false, flip peer online AND trigger
		// both a remote peer event AND a local h.mu status broadcast simultaneously!
		b.setPeer(networkPeer{ID: "ws-srv", Online: true, sameTailnet: true, Addresses: []string{"127.0.0.1:7443"}})
		b.emit(peerChangeEvent{changed: []string{"ws-srv"}, cameOnline: []string{"ws-srv"}})
		h.mu.Lock()
		h.mu.Unlock() // local status wakeup!
		start := time.Now()
		close(releaseFirstLookup)

		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("WaitServer failed: %v", err)
			}
			if elapsed := time.Since(start); elapsed >= 500*time.Millisecond {
				t.Fatalf("simultaneous local+remote wakeup fell back to 5s poll (%v)", elapsed)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("WaitServer missed simultaneous local+remote wakeup")
		}
	})

	t.Run("transient_lookup_error_uses_short_250ms_retry", func(t *testing.T) {
		h, b, _, instanceID := setupPaired(t, true)
		h.mu.Lock()
		h.waitServerPoll = 5 * time.Second
		h.mu.Unlock()

		var calls atomic.Int32
		b.peerByIDFn = func(ctx context.Context, id string) (networkPeer, bool, error) {
			if calls.Add(1) == 1 {
				return networkPeer{}, false, errors.New("transient localapi error")
			}
			return networkPeer{ID: id, Online: true, Addresses: []string{"127.0.0.1:7443"}}, true, nil
		}

		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := h.WaitServer(ctx, instanceID); err != nil {
			t.Fatalf("WaitServer failed after transient lookup error: %v", err)
		}
		if elapsed := time.Since(start); elapsed >= 1500*time.Millisecond {
			t.Fatalf("transient lookup error waited %v instead of 250ms short retry", elapsed)
		}
	})

	t.Run("non_notifying_fallback_and_expired_ctx_single_check", func(t *testing.T) {
		h, b, _, instanceID := setupPaired(t, true)
		b.setPeer(networkPeer{ID: "ws-srv", Online: true, sameTailnet: true, Addresses: []string{"127.0.0.1:7443"}})

		// Already-expired context still performs one complete check and returns nil when online.
		expired, cancel := context.WithCancel(context.Background())
		cancel()
		if err := h.WaitServer(expired, instanceID); err != nil {
			t.Fatalf("WaitServer(expiredCtx) failed for already-online server: %v", err)
		}

		// Non-notifying testBackend wakes via fallback ticker (250ms / override).
		h2, _, _, instanceID2 := setupPaired(t, false)
		h2.mu.Lock()
		h2.waitServerPoll = 25 * time.Millisecond
		h2.mu.Unlock()
		ctx, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel2()
		if err := h2.WaitServer(ctx, instanceID2); err != nil {
			t.Fatalf("non-notifying WaitServer failed: %v", err)
		}
	})
}

func TestDiscoveryCouncilRound1Regressions(t *testing.T) {
	t.Run("overdue_target_retry_respects_lock_contention_and_error_backoff", func(t *testing.T) {
		network := newNetwork()
		b := newG4Backend(network, "client-overdue-backoff")
		var failPeers atomic.Bool
		b.peersFn = func(ctx context.Context) ([]networkPeer, error) {
			if failPeers.Load() {
				return nil, errors.New("persistent backend error")
			}
			return b.snapshotPeers(), nil
		}

		h := openG4Node(t, "client-overdue-backoff", false, b, func(n *Node) {
			n.discoveryLoopRetryMin = 40 * time.Millisecond
			n.discoveryLoopRetryMax = 160 * time.Millisecond
		})
		await(t, func() bool { return b.peersCalls.Load() >= 1 })
		r, err := h.currentRun()
		if err != nil {
			t.Fatal(err)
		}

		// Subcase A: lock contention with an already-overdue target retry + pending mailbox event.
		h.discovery.Lock()
		h.mu.Lock()
		r.targetRetries = map[string]targetRetryEntry{
			"overdue-peer": {attempt: 1, nextAt: time.Now().Add(-time.Second)},
		}
		h.mu.unlockQuiet()
		attemptsBefore := r.autoPassAttempts.Load()
		b.emit(peerChangeEvent{changed: []string{"pending-peer"}})
		time.Sleep(220 * time.Millisecond)
		attemptsDuringContention := r.autoPassAttempts.Load() - attemptsBefore
		h.discovery.Unlock()
		// With discoveryLockContentionRetry=25ms over 220ms, expect <= 14 attempts (NOT a tight spin!).
		if attemptsDuringContention > 15 {
			t.Fatalf("overdue retry caused lock-contention spin: %d autoPassAttempts in 220ms", attemptsDuringContention)
		}

		// Subcase B: persistent backend failure with an already-overdue target retry + pending mailbox event.
		failPeers.Store(true)
		h.mu.Lock()
		r.targetRetries = map[string]targetRetryEntry{
			"overdue-peer": {attempt: 1, nextAt: time.Now().Add(-time.Second)},
		}
		h.mu.unlockQuiet()
		peersBefore := b.peersCalls.Load()
		b.emit(peerChangeEvent{changed: []string{"pending-peer"}})
		time.Sleep(240 * time.Millisecond)
		callsDuringError := b.peersCalls.Load() - peersBefore
		failPeers.Store(false)
		// Exponential backoff 40ms -> 80ms -> 160ms over 240ms must allow <= 5 calls (NOT spinning!).
		if callsDuringError > 6 {
			t.Fatalf("overdue retry bypassed error backoff: %d peers() calls in 240ms", callsDuringError)
		}
	})

	t.Run("targeted_discovery_deadline_cutoff_70_hanging_peers_finds_last_reachable", func(t *testing.T) {
		network := newNetwork()
		srv := startNode(t, network, "z-reachable", "", "")
		srvAddr := peerAddrFor(network, "z-reachable")

		b := newG4Backend(network, "client-tgt-70")
		b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			if len(addr) >= 5 && addr[:5] == "hang-" {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}

		h := openG4Node(t, "client-tgt-70", false, b, func(n *Node) {
			n.discoveryDeadline = 70 * time.Millisecond
			n.discoveryProbeTimeout = 50 * time.Millisecond
			n.discoveryLoopRetryMin = 15 * time.Millisecond
			n.discoveryLoopRetryMax = 40 * time.Millisecond
		})
		await(t, func() bool { return b.peersCalls.Load() >= 1 })

		// Emit a targeted batch of 70 hanging peers + 1 reachable peer sorted last.
		// With 16 workers and 70ms deadline / 50ms probe timeout, pass 1 cannot reach z-reachable.
		// Unfinished restoration + targetCursor rotation must discover z-reachable without sweep or new event!
		changed := make([]string, 0, 71)
		for i := range 70 {
			id := fmt.Sprintf("a-hang-%03d", i)
			b.setPeer(networkPeer{ID: id, Online: true, sameTailnet: true, Addresses: []string{fmt.Sprintf("hang-%03d:7443", i)}})
			changed = append(changed, id)
		}
		b.setPeer(networkPeer{ID: "z-reachable", Online: true, sameTailnet: true, Addresses: []string{srvAddr}})
		changed = append(changed, "z-reachable")
		b.emit(peerChangeEvent{changed: changed})

		await(t, func() bool {
			p, ok := findStatusPeer(h.Status(), "z-reachable")
			return ok && p.Online
		})
		_ = srv
	})

	t.Run("targeted_discovery_513_peer_batch_restores_peer_513", func(t *testing.T) {
		network := newNetwork()
		srv := startNode(t, network, "z-513", "", "")
		srvAddr := peerAddrFor(network, "z-513")

		b := newG4Backend(network, "client-tgt-513")
		b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			if len(addr) >= 5 && addr[:5] == "dead-" {
				return nil, errors.New("refused")
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}

		h := openG4Node(t, "client-tgt-513", false, b, func(n *Node) {
			n.discoveryLoopRetryMin = 15 * time.Millisecond
			n.discoveryLoopRetryMax = 50 * time.Millisecond
		})
		await(t, func() bool { return b.peersCalls.Load() >= 1 })

		// Build a 513-peer targeted batch directly via discoverTargetsLocked and verify
		// peer #513 (truncated past maxForegroundPeers=512) is returned in unfinished!
		r, _ := h.currentRun()
		pending := make(map[string]peerEvKind, 513)
		for i := range 512 {
			id := fmt.Sprintf("a-dead-%03d", i)
			b.setPeer(networkPeer{ID: id, Online: true, sameTailnet: true, Addresses: []string{fmt.Sprintf("dead-%03d:7443", i)}})
			pending[id] = peerEvChanged
		}
		b.setPeer(networkPeer{ID: "z-513", Online: true, sameTailnet: true, Addresses: []string{srvAddr}})
		pending["z-513"] = peerEvChanged

		h.discovery.Lock()
		unfinished, err := h.discoverTargetsLocked(r.ctx, r, pending, nil)
		h.discovery.Unlock()
		if err != nil {
			t.Fatalf("discoverTargetsLocked(513) failed: %v", err)
		}
		if _, ok := unfinished["z-513"]; !ok {
			t.Fatalf("peer #513 was dropped instead of returned in unfinished: len(unfinished)=%d", len(unfinished))
		}
		// Restoring unfinished via mailbox must discover z-513 automatically!
		r.restorePeerEvents(false, unfinished)
		await(t, func() bool {
			p, ok := findStatusPeer(h.Status(), "z-513")
			return ok && p.Online
		})
		_ = srv
	})

	t.Run("due_retry_peer_flips_offline_and_never_strands_1h_sentinel", func(t *testing.T) {
		network := newNetwork()
		b := newG4Backend(network, "client-retry-off")
		b.setPeer(networkPeer{ID: "flip-peer", Online: false, sameTailnet: true, Addresses: []string{"127.0.0.1:1"}})

		h := openG4Node(t, "client-retry-off", false, b, nil)
		await(t, func() bool { return b.peersCalls.Load() >= 1 })
		r, _ := h.currentRun()

		// Seed both a due targetRetries entry and active offlineBackoff for flip-peer.
		h.mu.Lock()
		r.targetRetries = map[string]targetRetryEntry{
			"flip-peer": {attempt: 1, nextAt: time.Now().Add(-10 * time.Millisecond)},
		}
		r.setOfflineBackoffLocked("flip-peer", time.Now().Add(5*time.Minute), time.Now())
		h.mu.unlockQuiet()

		due, sentinel := h.takeDueTargetRetries(r, time.Now())
		h.discovery.Lock()
		unfinished, err := h.discoverTargetsLocked(r.ctx, r, due, nil)
		h.discovery.Unlock()
		if err != nil {
			t.Fatalf("discoverTargetsLocked failed: %v", err)
		}
		h.reconcileDueTargetRetries(r, due, unfinished, sentinel, time.Now().Add(time.Second))

		h.mu.Lock()
		remaining := len(r.targetRetries)
		h.mu.unlockQuiet()
		if remaining != 0 {
			t.Fatalf("flip-peer targetRetries entry leaked/stranded: len=%d", remaining)
		}
	})

	t.Run("background_fallback_probes_undispatched_stale_reachable_peer", func(t *testing.T) {
		network := newNetwork()
		staleSrv := startNode(t, network, "z-stale-reach", "", "")
		staleAddr := peerAddrFor(network, "z-stale-reach")

		b := newG4Backend(network, "client-bg-stale")
		for i := range 20 {
			id := fmt.Sprintf("a-paired-%02d", i)
			b.setPeer(networkPeer{ID: id, Online: true, sameTailnet: true, Addresses: []string{fmt.Sprintf("hang-%02d:7443", i)}})
		}
		b.setPeer(networkPeer{ID: "z-stale-reach", Online: false, sameTailnet: true, Addresses: []string{staleAddr}})
		b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			if len(addr) >= 5 && addr[:5] == "hang-" {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}

		h := openG4Node(t, "client-bg-stale", true, b, func(n *Node) {
			n.discoveryDeadline = 40 * time.Millisecond
			n.discoveryProbeTimeout = 100 * time.Millisecond
			n.discoveryFallbackBudget = 5 * time.Second
		})
		r, _ := h.currentRun()

		// Seed 20 paired hanging peers (Tier 0) ahead of staleReachable z-stale-reach
		// (with an old name) so foreground cannot dispatch z-stale-reach.
		h.mu.Lock()
		for i := range 20 {
			id := fmt.Sprintf("a-paired-%02d", i)
			spki := []byte(fmt.Sprintf("spki-bg-%02d", i))
			inst := fingerprint(spki)
			h.disk.Outgoing[inst] = outgoingGrant{
				PairedServer: PairedServer{InstanceID: inst, PeerID: id, Name: id},
				SPKI:         spki,
			}
			h.disk.Peers[id] = Peer{PeerID: id, InstanceID: inst, Name: id, Online: true, Paired: true}
		}
		h.disk.Peers["z-stale-reach"] = Peer{PeerID: "z-stale-reach", InstanceID: staleSrv.Node.id, Name: "old-stale-name", Online: true}
		r.setStaleReachableLocked("z-stale-reach")
		_ = h.store.save(h.disk)
		h.mu.Unlock()

		// Update server name so we can prove the background wave actually probed z-stale-reach!
		staleSrv.Node.mu.Lock()
		staleSrv.Node.name = "refreshed-by-bg"
		staleSrv.Node.mu.Unlock()

		if err := h.Discover(); err != nil {
			t.Fatal(err)
		}
		await(t, func() bool {
			p, ok := findStatusPeer(h.Status(), "z-stale-reach")
			return ok && p.Online && p.Name == "refreshed-by-bg"
		})
	})

	t.Run("discoverTargetsLocked_prerename_failure_rolls_back_caches", func(t *testing.T) {
		network := newNetwork()
		srv := startNode(t, network, "p-cache", "", "")
		srvAddr := peerAddrFor(network, "p-cache")

		b := newG4Backend(network, "client-tgt-rb")
		b.setPeer(networkPeer{ID: "p-cache", Online: true, sameTailnet: true, Addresses: []string{srvAddr}})
		h := openG4Node(t, "client-tgt-rb", true, b, nil)
		r, _ := h.currentRun()

		// Pre-populate negCache and offlineBackoff for p-cache.
		h.mu.Lock()
		now := time.Now()
		r.setNegCacheLocked("p-cache", []string{srvAddr}, now.Add(5*time.Minute), now)
		r.setOfflineBackoffLocked("p-cache", now.Add(5*time.Minute), now)
		h.store.syncFile = persistenceSyncFault(false)
		h.mu.Unlock()

		h.discovery.Lock()
		_, err := h.discoverTargetsLocked(r.ctx, r, map[string]peerEvKind{"p-cache": peerEvChanged}, nil)
		h.discovery.Unlock()

		h.mu.Lock()
		h.store.syncFile = nil
		_, hasNeg := r.negCache["p-cache"]
		_, hasBackoff := r.offlineBackoff["p-cache"]
		_, hasPeer := h.disk.Peers[srv.Node.id]
		h.mu.Unlock()

		assertPersistenceError(t, err, false)
		if !hasNeg || !hasBackoff || hasPeer {
			t.Fatalf("discoverTargetsLocked pre-rename rollback leaked cache invalidation: hasNeg=%v hasBackoff=%v hasPeer=%v", hasNeg, hasBackoff, hasPeer)
		}

		// Retry after fault clears must commit peer AND clear both caches!
		h.discovery.Lock()
		_, err = h.discoverTargetsLocked(r.ctx, r, map[string]peerEvKind{"p-cache": peerEvChanged}, nil)
		h.discovery.Unlock()
		if err != nil {
			t.Fatalf("retry discoverTargetsLocked failed: %v", err)
		}
		h.mu.Lock()
		_, hasNeg = r.negCache["p-cache"]
		_, hasBackoff = r.offlineBackoff["p-cache"]
		_, hasPeer = h.disk.Peers[srv.Node.id]
		h.mu.Unlock()
		if hasNeg || hasBackoff || !hasPeer {
			t.Fatalf("post-retry state wrong: hasNeg=%v hasBackoff=%v hasPeer=%v", hasNeg, hasBackoff, hasPeer)
		}
		_ = srv
	})

	t.Run("manual_discover_preserves_active_retries_and_excludes_negcached_on_reconcile", func(t *testing.T) {
		network := newNetwork()
		srv := startNode(t, network, "p-binding", "", "")
		bindAddr := peerAddrFor(network, "p-binding")

		var ready atomic.Bool
		b := newG4Backend(network, "client-manual-retry")
		b.setPeer(networkPeer{ID: "p-binding", Online: true, sameTailnet: true, Addresses: []string{bindAddr}})
		b.setPeer(networkPeer{ID: "p-cached", Online: true, sameTailnet: true, Addresses: []string{"dead-cached:7443"}})
		b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			if addr == "dead-cached:7443" || (addr == bindAddr && !ready.Load()) {
				return nil, errors.New("connection refused")
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}

		h := openG4Node(t, "client-manual-retry", false, b, func(n *Node) {
			n.discoveryRetryDelays = []time.Duration{20 * time.Millisecond, 30 * time.Millisecond, 50 * time.Millisecond}
		})
		await(t, func() bool { return b.peersCalls.Load() >= 1 })
		r, _ := h.currentRun()

		// Seed p-binding with an active retry entry (attempt 1 of 3) and p-cached in negCache.
		h.mu.Lock()
		now := time.Now()
		r.targetRetries = map[string]targetRetryEntry{
			"p-binding": {attempt: 1, nextAt: now.Add(200 * time.Millisecond)},
		}
		r.setNegCacheLocked("p-cached", []string{"dead-cached:7443"}, now.Add(5*time.Minute), now)
		h.mu.unlockQuiet()
		// Also queue a pending reconcile so manual Discover() runs with absorbReconcile=true.
		r.restorePeerEventsQuiet(true, nil)

		if err := h.Discover(); err != nil {
			t.Fatal(err)
		}
		h.mu.Lock()
		_, bindHasRetry := r.targetRetries["p-binding"]
		_, bindInNeg := r.negCache["p-binding"]
		_, cachedHasRetry := r.targetRetries["p-cached"]
		h.mu.unlockQuiet()
		if !bindHasRetry || bindInNeg {
			t.Fatalf("manual Discover() cancelled active retry or wrote negCache early: hasRetry=%v inNeg=%v", bindHasRetry, bindInNeg)
		}
		if cachedHasRetry {
			t.Fatal("manual Discover() with absorbReconcile erroneously scheduled arrival retries for already-neg-cached p-cached")
		}

		// Now bind p-binding; preserved arrival retry must discover it automatically!
		ready.Store(true)
		await(t, func() bool {
			p, ok := findStatusPeer(h.Status(), "p-binding")
			return ok && p.Online
		})
		_ = srv
	})

	t.Run("controller_branch1_checks_peeker_closing_midpass_removal_window", func(t *testing.T) {
		network := newNetwork()
		pairedSrv := startNode(t, network, "p-ctrl", "", "")
		pAddr := peerAddrFor(network, "p-ctrl")

		inHold := make(chan struct{})
		releaseHold := make(chan struct{})
		b := newG4Backend(network, "controller-branch1")
		b.setPeer(networkPeer{ID: "p-ctrl", Online: true, sameTailnet: true, Addresses: []string{pAddr}})
		b.setPeer(networkPeer{ID: "hold-peer", Online: true, sameTailnet: true, Addresses: []string{"hold:7443"}})
		b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			if addr == "hold:7443" {
				select {
				case <-inHold:
				default:
					close(inHold)
				}
				<-releaseHold
				return nil, errors.New("done")
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}

		h := openG4Node(t, "controller-branch1", true, b, func(n *Node) {
			n.mu.Lock()
			n.disk.Outgoing[pairedSrv.Node.id] = outgoingGrant{
				PairedServer: PairedServer{InstanceID: pairedSrv.Node.id, PeerID: "p-ctrl", Name: "p-ctrl"},
				SPKI:         pairedSrv.Node.identity.Leaf.RawSubjectPublicKeyInfo,
			}
			n.disk.Peers["p-ctrl"] = Peer{PeerID: "p-ctrl", InstanceID: pairedSrv.Node.id, Name: "p-ctrl", Online: false, Paired: true}
			_ = n.store.save(n.disk)
			n.mu.Unlock()
		})

		done := make(chan error, 1)
		go func() { done <- h.Discover() }()
		<-inHold
		// Wait until listPairedOnline has listed p-ctrl online mid-pass.
		await(t, func() bool {
			p, ok := findStatusPeer(h.Status(), "p-ctrl")
			return ok && p.Online
		})

		// Remove p-ctrl from peeker WITHOUT emitting handlePeerChange(removed) yet
		// (simulating handlePeerChange blocked waiting on h.mu during Step 3!).
		b.removePeer("p-ctrl")
		close(releaseHold)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		// Branch 1 must see !peeker.peekPeer("p-ctrl") and mark p-ctrl Online:false!
		if p, ok := findStatusPeer(h.Status(), "p-ctrl"); !ok || p.Online {
			t.Fatalf("controller Branch 1 resurrected peer absent from peeker: %+v", p)
		}
	})
}

func TestDiscoveryCouncilRound2Regressions(t *testing.T) {
	t.Run("background_save_failure_uses_exponential_backoff_and_recovers", func(t *testing.T) {
		network := newNetwork()
		srv := startNode(t, network, "bg-persist-srv", "", "")
		srvAddr := peerAddrFor(network, "bg-persist-srv")

		b := newG4Backend(network, "client-bg-backoff")
		var failSync atomic.Bool
		var syncAttempts atomic.Int64
		h := openG4Node(t, "client-bg-backoff", false, b, func(n *Node) {
			n.discoveryLoopRetryMin = 40 * time.Millisecond
			n.discoveryLoopRetryMax = 160 * time.Millisecond
			n.discoveryFallbackBudget = 5 * time.Second
			origSync := n.store.syncFile
			n.store.syncFile = func(f *os.File) error {
				if failSync.Load() {
					syncAttempts.Add(1)
					return persistenceSyncFault(false)(f)
				}
				if origSync != nil {
					return origSync(f)
				}
				return f.Sync()
			}
		})
		await(t, func() bool { return b.peersCalls.Load() >= 1 })

		// Arm persistent pre-rename failure and emit a reachable !Online peer.
		failSync.Store(true)
		dialsBefore := b.dialCalls.Load()
		b.setPeer(networkPeer{ID: "bg-persist-srv", Online: false, sameTailnet: true, Addresses: []string{srvAddr}})
		b.emit(peerChangeEvent{changed: []string{"bg-persist-srv"}})

		// Wait until at least one failed save occurs, then observe over 260ms.
		await(t, func() bool { return syncAttempts.Load() >= 1 })
		time.Sleep(260 * time.Millisecond)
		dialsDuringFault := b.dialCalls.Load() - dialsBefore
		savesDuringFault := syncAttempts.Load()
		// With exponential backoff 40ms -> 80ms -> 160ms over ~260ms, expect <= 7
		// probes/saves (NOT an unbounded spin loop!).
		if dialsDuringFault > 7 || savesDuringFault > 7 {
			t.Fatalf("background pre-rename failure spun without backoff: dials=%d saves=%d in 260ms", dialsDuringFault, savesDuringFault)
		}

		// Clear persistence fault: background retry must recover automatically
		// without waiting for the 15-minute sweep or a manual Discover()!
		failSync.Store(false)
		await(t, func() bool {
			p, ok := findStatusPeer(h.Status(), "bg-persist-srv")
			return ok && p.Online
		})
		_ = srv
	})

	t.Run("full_and_manual_pass_cutoff_70_hanging_peers_finds_last_reachable", func(t *testing.T) {
		for _, viaManual := range []bool{false, true} {
			name := "startup_full_pass"
			if viaManual {
				name = "manual_discover_absorbs_drainedChanged"
			}
			t.Run(name, func(t *testing.T) {
				network := newNetwork()
				srv := startNode(t, network, "z-reachable", "", "")
				srvAddr := peerAddrFor(network, "z-reachable")

				b := newG4Backend(network, "client-full-70")
				b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
					if len(addr) >= 5 && addr[:5] == "hang-" {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					var d net.Dialer
					return d.DialContext(ctx, "tcp", addr)
				}

				if !viaManual {
					for i := range 70 {
						id := fmt.Sprintf("a-hang-%03d", i)
						b.setPeer(networkPeer{ID: id, Online: true, sameTailnet: true, Addresses: []string{fmt.Sprintf("hang-%03d:7443", i)}})
					}
					b.setPeer(networkPeer{ID: "z-reachable", Online: true, sameTailnet: true, Addresses: []string{srvAddr}})
				}

				h := openG4Node(t, "client-full-70", false, b, func(n *Node) {
					n.discoveryDeadline = 70 * time.Millisecond
					n.discoveryProbeTimeout = 50 * time.Millisecond
					n.discoveryLoopRetryMin = 15 * time.Millisecond
					n.discoveryLoopRetryMax = 40 * time.Millisecond
				})

				if viaManual {
					await(t, func() bool { return b.peersCalls.Load() >= 1 })
					r, _ := h.currentRun()
					pending := make(map[string]peerEvKind, 71)
					for i := range 70 {
						id := fmt.Sprintf("a-hang-%03d", i)
						b.setPeer(networkPeer{ID: id, Online: true, sameTailnet: true, Addresses: []string{fmt.Sprintf("hang-%03d:7443", i)}})
						pending[id] = peerEvChanged
					}
					b.setPeer(networkPeer{ID: "z-reachable", Online: true, sameTailnet: true, Addresses: []string{srvAddr}})
					pending["z-reachable"] = peerEvChanged
					// Place directly into mailbox without waking discoveryLoop so manual Discover() drains all 71 events.
					r.restorePeerEventsQuiet(false, pending)
					if err := h.Discover(); err != nil {
						t.Fatalf("manual Discover() failed: %v", err)
					}
				}

				// Unfinished online unlisted peers must be requeued and discovered via
				// targeted cursor rotation without waiting for the 15-minute sweep!
				await(t, func() bool {
					p, ok := findStatusPeer(h.Status(), "z-reachable")
					return ok && p.Online
				})
				_ = srv
			})
		}
	})

	t.Run("repeated_manual_refreshes_do_not_exhaust_active_arrival_retries", func(t *testing.T) {
		network := newNetwork()
		b := newG4Backend(network, "client-manual-attempt")
		b.setPeer(networkPeer{ID: "p-binding", Online: true, sameTailnet: true, Addresses: []string{"127.0.0.1:1"}})
		b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			return nil, errors.New("connection refused")
		}
		h := openG4Node(t, "client-manual-attempt", false, b, func(n *Node) {
			n.discoveryRetryDelays = []time.Duration{5 * time.Second, 5 * time.Second, 5 * time.Second}
		})
		await(t, func() bool { return b.peersCalls.Load() >= 1 })
		r, _ := h.currentRun()

		h.mu.Lock()
		r.targetRetries = map[string]targetRetryEntry{
			"p-binding": {attempt: 1, nextAt: time.Now().Add(5 * time.Second)},
		}
		delete(r.negCache, "p-binding")
		h.mu.unlockQuiet()

		// 4 rapid manual Discover() calls must NOT increment attempt or populate negCache,
		// both for early attempts (attempt=1) and for the final pending attempt (attempt=len(delays)).
		for _, initialAttempt := range []int{1, 3} {
			h.mu.Lock()
			r.targetRetries = map[string]targetRetryEntry{
				"p-binding": {attempt: initialAttempt, nextAt: time.Now().Add(5 * time.Second)},
			}
			delete(r.negCache, "p-binding")
			h.mu.unlockQuiet()

			for range 4 {
				if err := h.Discover(); err != nil {
					t.Fatal(err)
				}
			}
			h.mu.Lock()
			entry, ok := r.targetRetries["p-binding"]
			_, inNeg := r.negCache["p-binding"]
			h.mu.unlockQuiet()
			if !ok || entry.attempt != initialAttempt || inNeg {
				t.Fatalf("attempt=%d: repeated manual Discover() mutated active arrival retry: ok=%v entry=%+v inNeg=%v", initialAttempt, ok, entry, inNeg)
			}
		}
	})
}

func TestDiscoveryCouncilRound3Regressions(t *testing.T) {
	t.Run("large_tailnet_1100_hanging_peers_converges_and_stops_probing", func(t *testing.T) {
		for _, viaManual := range []bool{false, true} {
			name := "startup_full_pass"
			if viaManual {
				name = "manual_discover"
			}
			t.Run(name, func(t *testing.T) {
				network := newNetwork()
				srv := startNode(t, network, "z-reachable", "", "")
				srvAddr := peerAddrFor(network, "z-reachable")

				b := newG4Backend(network, "client-1100")
				b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
					if len(addr) >= 5 && addr[:5] == "hang-" {
						// Simulate a hanging probe timing out after 10ms while leaving
						// real TLS 1.3 probes (z-reachable) a full 1s timeout under -race.
						timer := time.NewTimer(10 * time.Millisecond)
						defer timer.Stop()
						select {
						case <-timer.C:
							return nil, context.DeadlineExceeded
						case <-ctx.Done():
							return nil, ctx.Err()
						}
					}
					var d net.Dialer
					return d.DialContext(ctx, "tcp", addr)
				}

				const hangingCount = 1100
				populate := func() {
					for i := range hangingCount {
						id := fmt.Sprintf("a-hang-%04d", i)
						b.setPeer(networkPeer{ID: id, Online: true, sameTailnet: true, Addresses: []string{fmt.Sprintf("hang-%04d:7443", i)}})
					}
					b.setPeer(networkPeer{ID: "z-reachable", Online: true, sameTailnet: true, Addresses: []string{srvAddr}})
				}
				if !viaManual {
					populate()
				}

				h := openG4Node(t, "client-1100", false, b, func(n *Node) {
					n.discoveryDeadline = 60 * time.Millisecond
					n.discoveryProbeTimeout = time.Second
					n.discoveryLoopRetryMin = 5 * time.Millisecond
					n.discoveryLoopRetryMax = 20 * time.Millisecond
					n.discoveryRetryDelays = []time.Duration{5 * time.Millisecond}
				})

				if viaManual {
					await(t, func() bool { return b.peersCalls.Load() >= 1 })
					populate()
					if err := h.Discover(); err != nil {
						t.Fatalf("manual Discover() failed: %v", err)
					}
				}

				r, _ := h.currentRun()
				// 1. z-reachable (sorted #1101 behind 1100 hanging peers) must be found!
				// 2. All 1100 hanging peers must drain out of continuationQueue and targetRetries
				//    into negCache without ever livelocking peerEvReconcile!
				deadline := time.Now().Add(15 * time.Second)
				for time.Now().Before(deadline) {
					p, ok := findStatusPeer(h.Status(), "z-reachable")
					h.mu.Lock()
					retries := len(r.targetRetries)
					negLen := len(r.negCache)
					h.mu.unlockQuiet()
					r.peerEvMu.Lock()
					contLen := len(r.continuationQueue)
					rec := r.peerEvReconcile
					r.peerEvMu.Unlock()
					if ok && p.Online && retries == 0 && contLen == 0 && !rec && negLen >= hangingCount {
						break
					}
					time.Sleep(15 * time.Millisecond)
				}
				if p, ok := findStatusPeer(h.Status(), "z-reachable"); !ok || !p.Online {
					t.Fatalf("z-reachable (#1101) was not discovered: %+v", h.Status().Peers)
				}
				h.mu.Lock()
				retries := len(r.targetRetries)
				negLen := len(r.negCache)
				h.mu.unlockQuiet()
				r.peerEvMu.Lock()
				contLen := len(r.continuationQueue)
				rec := r.peerEvReconcile
				r.peerEvMu.Unlock()
				if retries != 0 || contLen != 0 || rec || negLen < hangingCount {
					t.Fatalf("1100-peer convergence incomplete: retries=%d contLen=%d reconcile=%v negLen=%d", retries, contLen, rec, negLen)
				}

				// 3. Once converged, probing must stop completely (idle quiescence!).
				dialsSettled := b.dialCalls.Load()
				time.Sleep(150 * time.Millisecond)
				if extra := b.dialCalls.Load() - dialsSettled; extra != 0 {
					t.Fatalf("probing did not stop after 1100-peer convergence: %d extra dials in 150ms", extra)
				}
				_ = srv
			})
		}
	})

	t.Run("background_transient_peers_error_preserves_targets_and_recovers", func(t *testing.T) {
		network := newNetwork()
		srv := startNode(t, network, "bg-snap-srv", "", "")
		srvAddr := peerAddrFor(network, "bg-snap-srv")

		var failBgPeers atomic.Int32
		b := newG4Backend(network, "client-bg-snap-err")
		b.peersFn = func(ctx context.Context) ([]networkPeer, error) {
			if rem := failBgPeers.Load(); rem > 0 {
				if failBgPeers.CompareAndSwap(rem, rem-1) {
					return nil, errors.New("transient background peers error")
				}
			}
			return b.snapshotPeers(), nil
		}

		h := openG4Node(t, "client-bg-snap-err", false, b, func(n *Node) {
			n.discoveryLoopRetryMin = 25 * time.Millisecond
			n.discoveryLoopRetryMax = 100 * time.Millisecond
			n.discoveryFallbackBudget = 5 * time.Second
		})
		await(t, func() bool { return b.peersCalls.Load() >= 1 })
		r, _ := h.currentRun()

		// Add reachable !Online peer and inject 2 transient peers() errors directly on
		// the background fallback wave (without emitting any follow-up events).
		b.setPeer(networkPeer{ID: "bg-snap-srv", Online: false, sameTailnet: true, Addresses: []string{srvAddr}})
		failBgPeers.Store(2)
		h.startOfflineFallback(r, false, false, []string{"bg-snap-srv"})

		// Background fallback must preserve bg-snap-srv across both transient peers()
		// failures under backoff and discover it automatically on attempt 3!
		await(t, func() bool {
			p, ok := findStatusPeer(h.Status(), "bg-snap-srv")
			return ok && p.Online
		})
		if rem := failBgPeers.Load(); rem != 0 {
			t.Fatalf("expected both injected errors to be consumed, remaining=%d", rem)
		}
		_ = srv
	})

	t.Run("full_retry_table_256_falls_back_to_neg_cache", func(t *testing.T) {
		network := newNetwork()
		b := newG4Backend(network, "client-retry-cap")
		b.setPeer(networkPeer{ID: "overflow-full", Online: true, sameTailnet: true, Addresses: []string{"127.0.0.1:1"}})
		b.setPeer(networkPeer{ID: "overflow-targeted", Online: true, sameTailnet: true, Addresses: []string{"127.0.0.1:2"}})
		b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			return nil, errors.New("connection refused")
		}

		h := openG4Node(t, "client-retry-cap", false, b, func(n *Node) {
			n.discoveryRetryDelays = []time.Duration{5 * time.Second}
		})
		await(t, func() bool { return b.peersCalls.Load() >= 1 })
		r, _ := h.currentRun()

		// Fill r.targetRetries to maxTargetRetryEntries (256).
		h.mu.Lock()
		r.targetRetries = make(map[string]targetRetryEntry, maxTargetRetryEntries)
		for i := range maxTargetRetryEntries {
			r.targetRetries[fmt.Sprintf("filled-%03d", i)] = targetRetryEntry{attempt: 1, nextAt: time.Now().Add(time.Hour)}
		}
		delete(r.negCache, "overflow-full")
		delete(r.negCache, "overflow-targeted")
		h.mu.unlockQuiet()

		// 1. Targeted failure when retry table full must fall back to negCache.
		seq := r.nextProbeSeq()
		if err := h.applyTargetedProbeResult(r, "overflow-targeted", true, []string{"127.0.0.1:2"}, discoveredPeer{}, false, seq, seq, false, true); err != nil {
			t.Fatal(err)
		}
		// 2. Full pass failure when retry table full must fall back to negCache.
		h.discovery.Lock()
		_, err := h.discoverPassLocked(r.ctx, r, passReconnectReconcile, time.Second, true, nil, nil)
		h.discovery.Unlock()
		if err != nil {
			t.Fatal(err)
		}

		h.mu.Lock()
		_, inNegTgt := r.negCache["overflow-targeted"]
		_, inNegFull := r.negCache["overflow-full"]
		h.mu.unlockQuiet()
		if !inNegTgt || !inNegFull {
			t.Fatalf("full retry table skipped negCache fallback: inNegTgt=%v inNegFull=%v", inNegTgt, inNegFull)
		}
	})
}

func TestDiscoveryCouncilRound4Regressions(t *testing.T) {
	t.Run("neg_cache_invalidated_on_peer_change_during_sweep_reconcile_and_overflow", func(t *testing.T) {
		for _, scenario := range []string{"sweep_with_stale_neg_entry", "pending_reconcile", "mailbox_overflow"} {
			t.Run(scenario, func(t *testing.T) {
				network := newNetwork()
				srv := startNode(t, network, "neg-laptop", "", "")
				srvAddr := peerAddrFor(network, "neg-laptop")

				var blockSrv atomic.Bool
				blockSrv.Store(true)
				b := newG4Backend(network, "client-neg-"+scenario)
				b.setPeer(networkPeer{ID: "neg-laptop", Online: true, sameTailnet: true, Addresses: []string{srvAddr}})
				b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
					if addr == srvAddr && blockSrv.Load() {
						return nil, errors.New("connection refused")
					}
					if addr != srvAddr {
						return nil, errors.New("connection refused")
					}
					var d net.Dialer
					return d.DialContext(ctx, "tcp", addr)
				}

				h := openG4Node(t, "client-neg-"+scenario, false, b, func(n *Node) {
					n.discoveryRetryDelays = []time.Duration{5 * time.Millisecond}
					n.discoveryLoopRetryMin = 5 * time.Millisecond
					n.discoveryLoopRetryMax = 20 * time.Millisecond
				})
				r, _ := h.currentRun()

				// Wait until neg-laptop exhausts arrival retries and enters negCache.
				await(t, func() bool {
					h.mu.Lock()
					defer h.mu.unlockQuiet()
					_, inNeg := r.negCache["neg-laptop"]
					return inNeg && len(r.targetRetries) == 0
				})

				// Laptop now starts Noli at the exact same Tailscale IPv4 address.
				blockSrv.Store(false)

				switch scenario {
				case "sweep_with_stale_neg_entry":
					// Even if an older in-flight probe re-populates negCache right before
					// discoverPassLocked runs, drainedChanged must exempt neg-laptop from negHit.
					h.discovery.Lock()
					h.mu.Lock()
					r.setNegCacheLocked("neg-laptop", []string{srvAddr}, time.Now().Add(5*time.Minute), time.Now())
					h.mu.unlockQuiet()
					_, err := h.discoverPassLocked(r.ctx, r, passSafetySweep, time.Second, false, []string{"neg-laptop"}, nil)
					h.discovery.Unlock()
					if err != nil {
						t.Fatalf("sweep discoverPassLocked failed: %v", err)
					}
				case "pending_reconcile":
					// Hold h.discovery while peerEvReconcile is already pending, then deliver
					// a peer-change event for neg-laptop. handlePeerChange must delete
					// negCache["neg-laptop"] before enqueuePeerEvents absorbs it into reconcile.
					h.discovery.Lock()
					r.peerEvMu.Lock()
					r.peerEvReconcile = true
					r.peerEvMu.Unlock()
					b.emit(peerChangeEvent{changed: []string{"neg-laptop"}, cameOnline: []string{"neg-laptop"}})
					h.discovery.Unlock()
				case "mailbox_overflow":
					// Deliver >512 changed events in a burst including neg-laptop so
					// enqueuePeerEvents overflows peerEvPending into peerEvReconcile = true.
					h.discovery.Lock()
					changed := make([]string, 0, maxMailboxPendingEntries+8)
					for i := range maxMailboxPendingEntries + 5 {
						id := fmt.Sprintf("burst-%04d", i)
						b.setPeer(networkPeer{ID: id, Online: true, sameTailnet: true, Addresses: []string{"127.0.0.1:1"}})
						changed = append(changed, id)
					}
					changed = append(changed, "neg-laptop")
					b.emit(peerChangeEvent{changed: changed, cameOnline: []string{"neg-laptop"}})
					h.discovery.Unlock()
				}

				await(t, func() bool {
					p, ok := findStatusPeer(h.Status(), "neg-laptop")
					return ok && p.Online
				})
				_ = srv
			})
		}
	})

	t.Run("manual_discover_queues_cutoff_neg_cached_peer", func(t *testing.T) {
		network := newNetwork()
		srv := startNode(t, network, "z-cached-srv", "", "")
		srvAddr := peerAddrFor(network, "z-cached-srv")

		b := newG4Backend(network, "client-manual-neg")
		b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			if len(addr) >= 5 && addr[:5] == "hang-" {
				timer := time.NewTimer(15 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-timer.C:
					return nil, context.DeadlineExceeded
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}
		for i := range 70 {
			id := fmt.Sprintf("a-hang-%03d", i)
			b.setPeer(networkPeer{ID: id, Online: true, sameTailnet: true, Addresses: []string{fmt.Sprintf("hang-%03d:7443", i)}})
		}
		b.setPeer(networkPeer{ID: "z-cached-srv", Online: true, sameTailnet: true, Addresses: []string{srvAddr}})

		h := openG4Node(t, "client-manual-neg", false, b, func(n *Node) {
			n.discoveryDeadline = 40 * time.Millisecond
			n.discoveryProbeTimeout = time.Second
			n.discoveryLoopRetryMin = 5 * time.Millisecond
			n.discoveryLoopRetryMax = 20 * time.Millisecond
			n.discoveryRetryDelays = []time.Duration{5 * time.Millisecond}
		})
		await(t, func() bool { return b.peersCalls.Load() >= 1 })
		r, _ := h.currentRun()

		// Wait for startup to settle, then put all 70 hanging strangers AND z-cached-srv
		// into negCache and remove z-cached-srv from h.disk.Peers so only manual Discover()
		// bypasses negCache.
		await(t, func() bool {
			r.peerEvMu.Lock()
			contEmpty := len(r.continuationQueue) == 0
			r.peerEvMu.Unlock()
			h.mu.Lock()
			retriesEmpty := len(r.targetRetries) == 0
			h.mu.unlockQuiet()
			return contEmpty && retriesEmpty
		})
		h.mu.Lock()
		delete(h.disk.Peers, "z-cached-srv")
		now := time.Now()
		for i := range 70 {
			id := fmt.Sprintf("a-hang-%03d", i)
			r.setNegCacheLocked(id, []string{fmt.Sprintf("hang-%03d:7443", i)}, now.Add(5*time.Minute), now)
		}
		r.setNegCacheLocked("z-cached-srv", []string{srvAddr}, now.Add(5*time.Minute), now)
		h.mu.unlockQuiet()

		// Manual Discover() gets cut off by the 70 hanging peers before reaching
		// z-cached-srv, yet MUST still queue z-cached-srv into continuationQueue so
		// it is discovered without needing another manual pass.
		if err := h.Discover(); err != nil {
			t.Fatalf("manual Discover() failed: %v", err)
		}
		await(t, func() bool {
			p, ok := findStatusPeer(h.Status(), "z-cached-srv")
			return ok && p.Online
		})
		_ = srv
	})

	t.Run("large_tailnet_5000_strangers_rotates_past_continuation_cap", func(t *testing.T) {
		network := newNetwork()
		srv := startNode(t, network, "z-tail-5001", "", "")
		srvAddr := peerAddrFor(network, "z-tail-5001")

		b := newG4Backend(network, "client-5000")
		b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			if addr == srvAddr {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", addr)
			}
			return nil, errors.New("connection refused")
		}

		// 5,000 online strangers + 1 reachable peer sorted #5001, exceeding
		// maxForegroundPeers (512) + maxContinuationEntries (4096) = 4,608.
		const strangerCount = 5000
		for i := range strangerCount {
			id := fmt.Sprintf("a-stranger-%04d", i)
			b.setPeer(networkPeer{ID: id, Online: true, sameTailnet: true, Addresses: []string{"127.0.0.1:1"}})
		}
		b.setPeer(networkPeer{ID: "z-tail-5001", Online: true, sameTailnet: true, Addresses: []string{srvAddr}})

		h := openG4Node(t, "client-5000", false, b, func(n *Node) {
			n.discoveryDeadline = 5 * time.Second
			n.discoveryProbeTimeout = time.Second
			n.discoveryLoopRetryMin = 5 * time.Millisecond
			n.discoveryLoopRetryMax = 20 * time.Millisecond
			n.discoveryRetryDelays = []time.Duration{5 * time.Millisecond}
		})
		r, _ := h.currentRun()

		// Wait for Pass 1 (512 foreground + 4,096 continuation = 4,608 peers) to finish
		// draining cleanly and advance fullTier2Cursor past the cap.
		await(t, func() bool {
			r.peerEvMu.Lock()
			contEmpty := len(r.continuationQueue) == 0
			rec := r.peerEvReconcile
			r.peerEvMu.Unlock()
			h.mu.Lock()
			retriesEmpty := len(r.targetRetries) == 0
			negLen := len(r.negCache)
			h.mu.unlockQuiet()
			return contEmpty && !rec && retriesEmpty && negLen > 0 && b.peersCalls.Load() >= 2
		})

		// Simulate 5-minute negCache expiry before the next safety sweep / manual pass:
		// without a rotating Tier-2 cursor, Pass 2 would restart at index 0 and starve
		// z-tail-5001 forever.
		h.mu.Lock()
		clear(r.negCache)
		h.mu.unlockQuiet()

		// Pass 2 (manual Discover() or next sweep) must rotate Tier 2 from fullTier2Cursor
		// and discover z-tail-5001 immediately!
		if err := h.Discover(); err != nil {
			t.Fatalf("second Discover() failed: %v", err)
		}
		if p, ok := findStatusPeer(h.Status(), "z-tail-5001"); !ok || !p.Online {
			t.Fatalf("z-tail-5001 (#5001 beyond 512+4096 cap) was starved on Pass 2: %+v", h.Status().Peers)
		}
		_ = srv
	})

	t.Run("background_retries_preserved_when_pending_queue_saturated", func(t *testing.T) {
		network := newNetwork()
		srv1 := startNode(t, network, "zz-retry-1", "", "")
		srv2 := startNode(t, network, "zz-retry-2", "", "")
		srv1Addr := peerAddrFor(network, "zz-retry-1")
		srv2Addr := peerAddrFor(network, "zz-retry-2")

		wave1Entered := make(chan struct{})
		releaseWave1 := make(chan struct{})
		var wave1Once sync.Once
		var failFirstBg atomic.Bool

		b := newG4Backend(network, "client-bg-sat")
		b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			if addr == srv1Addr || addr == srv2Addr {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", addr)
			}
			return nil, errors.New("connection refused")
		}
		b.peersFn = func(ctx context.Context) ([]networkPeer, error) {
			if failFirstBg.Load() {
				wave1Once.Do(func() { close(wave1Entered) })
				<-releaseWave1
				if failFirstBg.Swap(false) {
					return nil, errors.New("transient background peers failure under saturation")
				}
			}
			return b.snapshotPeers(), nil
		}

		h := openG4Node(t, "client-bg-sat", false, b, func(n *Node) {
			n.discoveryLoopRetryMin = 15 * time.Millisecond
			n.discoveryLoopRetryMax = 50 * time.Millisecond
			n.discoveryFallbackBudget = 10 * time.Second
		})
		await(t, func() bool { return b.peersCalls.Load() >= 1 })
		r, _ := h.currentRun()

		// Populate 2 reachable retry targets and 512 fresh sleeping targets.
		b.setPeer(networkPeer{ID: "zz-retry-1", Online: false, sameTailnet: true, Addresses: []string{srv1Addr}})
		b.setPeer(networkPeer{ID: "zz-retry-2", Online: false, sameTailnet: true, Addresses: []string{srv2Addr}})
		freshTargets := make([]string, maxPendingBgTargets)
		for i := range maxPendingBgTargets {
			id := fmt.Sprintf("aa-fresh-%03d", i)
			b.setPeer(networkPeer{ID: id, Online: false, sameTailnet: true, Addresses: []string{"127.0.0.1:1"}})
			freshTargets[i] = id
		}

		// Launch wave 1 with [zz-retry-1, zz-retry-2] and wait until it is active inside peers().
		failFirstBg.Store(true)
		h.startOfflineFallback(r, false, false, []string{"zz-retry-1", "zz-retry-2"})
		<-wave1Entered

		// While wave 1 is active, saturate r.bgPendingTargets to 512/512 with fresh targets!
		h.startOfflineFallback(r, false, false, freshTargets)
		r.bgMu.Lock()
		pendingLen := len(r.bgPendingTargets)
		r.bgMu.Unlock()
		if pendingLen != maxPendingBgTargets {
			t.Fatalf("expected bgPendingTargets to be saturated at %d, got %d", maxPendingBgTargets, pendingLen)
		}

		// Release wave 1 so it fails with transient peers() error. Previously, saturated
		// bgPendingTargets dropped zz-retry-1 and zz-retry-2 forever; now bgRetryTargets
		// must preserve them and fair scheduling must probe and discover both!
		close(releaseWave1)

		await(t, func() bool {
			st := h.Status()
			p1, ok1 := findStatusPeer(st, "zz-retry-1")
			p2, ok2 := findStatusPeer(st, "zz-retry-2")
			return ok1 && p1.Online && ok2 && p2.Online
		})
		_ = srv1
		_ = srv2
	})

	t.Run("background_full_wave_transient_peers_error_recovers_with_backoff", func(t *testing.T) {
		network := newNetwork()
		srv := startNode(t, network, "bg-full-srv", "", "")
		srvAddr := peerAddrFor(network, "bg-full-srv")

		var failBgFull atomic.Int32
		b := newG4Backend(network, "client-bg-full-err")
		b.peersFn = func(ctx context.Context) ([]networkPeer, error) {
			if rem := failBgFull.Load(); rem > 0 {
				if failBgFull.CompareAndSwap(rem, rem-1) {
					return nil, errors.New("transient full background peers error")
				}
			}
			return b.snapshotPeers(), nil
		}

		h := openG4Node(t, "client-bg-full-err", false, b, func(n *Node) {
			n.discoveryLoopRetryMin = 20 * time.Millisecond
			n.discoveryLoopRetryMax = 80 * time.Millisecond
			n.discoveryFallbackBudget = 5 * time.Second
		})
		await(t, func() bool { return b.peersCalls.Load() >= 1 })
		r, _ := h.currentRun()

		b.setPeer(networkPeer{ID: "bg-full-srv", Online: false, sameTailnet: true, Addresses: []string{srvAddr}})
		failBgFull.Store(2)
		h.startOfflineFallback(r, true, false, nil)

		await(t, func() bool {
			p, ok := findStatusPeer(h.Status(), "bg-full-srv")
			return ok && p.Online
		})
		if rem := failBgFull.Load(); rem != 0 {
			t.Fatalf("expected both full-wave errors to be consumed, remaining=%d", rem)
		}
		_ = srv
	})

	t.Run("probe_missing_paired_respects_offline_backoff", func(t *testing.T) {
		network := newNetwork()
		var sleepingDials atomic.Int32
		var onlineDials atomic.Int32
		b := newG4Backend(network, "client-paired-bo")
		b.setPeer(networkPeer{ID: "paired-sleeping", Online: false, sameTailnet: true, Addresses: []string{"100.64.0.10:7443"}})
		b.setPeer(networkPeer{ID: "paired-online-down", Online: true, sameTailnet: true, Addresses: []string{"100.64.0.11:7443"}})
		b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			switch addr {
			case "100.64.0.10:7443":
				sleepingDials.Add(1)
			case "100.64.0.11:7443":
				onlineDials.Add(1)
			}
			return nil, errors.New("connection refused")
		}

		h := openG4Node(t, "client-paired-bo", false, b, nil)
		await(t, func() bool { return b.peersCalls.Load() >= 1 })
		r, _ := h.currentRun()

		// Seed outgoing grants for both servers and place paired-sleeping into active
		// 10-minute offlineBackoff (not staleReachable).
		h.mu.Lock()
		h.disk.Outgoing["inst-sleep"] = outgoingGrant{
			PairedServer: PairedServer{InstanceID: "inst-sleep", PeerID: "paired-sleeping", Name: "paired-sleeping"},
			SPKI:         []byte("spki-sleep"),
		}
		h.disk.Outgoing["inst-online"] = outgoingGrant{
			PairedServer: PairedServer{InstanceID: "inst-online", PeerID: "paired-online-down", Name: "paired-online-down"},
			SPKI:         []byte("spki-online"),
		}
		r.setOfflineBackoffLocked("paired-sleeping", time.Now().Add(10*time.Minute), time.Now())
		delete(r.staleReachable, "paired-sleeping")
		h.mu.unlockQuiet()

		// Wait for any startup background wave to exit, then reset counters.
		await(t, func() bool {
			r.bgMu.Lock()
			defer r.bgMu.Unlock()
			return !r.bgRunning
		})
		sleepingDials.Store(0)
		onlineDials.Store(0)

		h.probeMissingPaired(r)
		time.Sleep(50 * time.Millisecond)

		if onlineDials.Load() == 0 {
			t.Fatalf("expected probeMissingPaired to probe control-online missing paired server")
		}
		if got := sleepingDials.Load(); got != 0 {
			t.Fatalf("probeMissingPaired bypassed offlineBackoff for control-offline paired server: %d dials", got)
		}
	})
}

func TestDiscoveryCouncilRound5Regressions(t *testing.T) {
	t.Run("inflight_pre_event_probe_cannot_restore_neg_cache_before_reconcile", func(t *testing.T) {
		network := newNetwork()
		srv := startNode(t, network, "a-race-laptop", "", "")
		srvAddr := peerAddrFor(network, "a-race-laptop")

		var blockSrv atomic.Bool
		blockSrv.Store(true)
		refusedSrv := make(chan struct{})
		var refusedOnce sync.Once
		holdEntered := make(chan struct{})
		releaseHold := make(chan struct{})
		var holdOnce sync.Once
		var holdSlow atomic.Bool
		holdSlow.Store(true)

		b := newG4Backend(network, "client-r5-neg")
		b.setPeer(networkPeer{ID: "a-race-laptop", Online: true, sameTailnet: true, Addresses: []string{srvAddr}})
		b.setPeer(networkPeer{ID: "z-hold", Online: true, sameTailnet: true, Addresses: []string{"hold:7443"}})
		b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			if addr == "hold:7443" {
				if holdSlow.Load() {
					holdOnce.Do(func() { close(holdEntered) })
					select {
					case <-releaseHold:
					case <-ctx.Done():
					}
				}
				return nil, errors.New("connection refused")
			}
			if addr == srvAddr && blockSrv.Load() {
				refusedOnce.Do(func() { close(refusedSrv) })
				return nil, errors.New("connection refused")
			}
			if addr != srvAddr {
				return nil, errors.New("connection refused")
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}

		// Open node with no arrival retries so a single failed probe writes negCache directly.
		h := openG4Node(t, "client-r5-neg", false, b, func(n *Node) {
			n.discoveryRetryDelays = []time.Duration{}
			n.discoveryLoopRetryMin = 5 * time.Millisecond
			n.discoveryLoopRetryMax = 20 * time.Millisecond
		})

		// Wait until startup pass has BOTH refused a-race-laptop AND paused on z-hold.
		<-refusedSrv
		<-holdEntered

		// While the older pass (snapSeq S1) is still in flight, a-race-laptop starts Noli
		// at the exact same address and a >512-event mailbox overflow absorbs its PeersChanged
		// event into peerEvReconcile = true (leaving drainedChanged empty on the reconcile pass).
		blockSrv.Store(false)
		changed := make([]string, 0, maxMailboxPendingEntries+8)
		for i := range maxMailboxPendingEntries + 5 {
			id := fmt.Sprintf("m-burst-%04d", i)
			b.setPeer(networkPeer{ID: id, Online: true, sameTailnet: true, Addresses: []string{"127.0.0.1:1"}})
			changed = append(changed, id)
		}
		changed = append(changed, "a-race-laptop")
		b.emit(peerChangeEvent{changed: changed, cameOnline: []string{"a-race-laptop"}})

		// Release the older in-flight pass so it commits its stale S1 failure for a-race-laptop.
		// peerChangedSeq MUST block S1 from restoring negCache["a-race-laptop"], allowing the
		// following reconcile pass to probe and discover a-race-laptop immediately!
		holdSlow.Store(false)
		close(releaseHold)

		await(t, func() bool {
			p, ok := findStatusPeer(h.Status(), "a-race-laptop")
			return ok && p.Online
		})
		_ = srv
	})

	t.Run("background_both_queues_saturated_still_covers_displaced_retry", func(t *testing.T) {
		network := newNetwork()
		srv := startNode(t, network, "zz-displaced", "", "")
		srvAddr := peerAddrFor(network, "zz-displaced")
		prioSrv := startNode(t, network, "aa-priority-recurring", "", "")
		prioAddr := peerAddrFor(network, "aa-priority-recurring")

		wave1Entered := make(chan struct{})
		releaseWave1 := make(chan struct{})
		var wave1Once sync.Once
		var failWave1 atomic.Bool

		b := newG4Backend(network, "client-r5-bgsat")
		b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			if addr == srvAddr || addr == prioAddr {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", addr)
			}
			return nil, errors.New("connection refused")
		}
		b.peersFn = func(ctx context.Context) ([]networkPeer, error) {
			if failWave1.Load() {
				wave1Once.Do(func() { close(wave1Entered) })
				<-releaseWave1
				if failWave1.Swap(false) {
					return nil, errors.New("transient background peers error with both queues full")
				}
			}
			return b.snapshotPeers(), nil
		}

		h := openG4Node(t, "client-r5-bgsat", false, b, func(n *Node) {
			n.discoveryLoopRetryMin = 10 * time.Millisecond
			n.discoveryLoopRetryMax = 40 * time.Millisecond
			n.discoveryFallbackBudget = 15 * time.Second
		})
		await(t, func() bool { return b.peersCalls.Load() >= 1 })
		r, _ := h.currentRun()

		// Populate zz-displaced, 1 recurring reachable listed-online sleeping priority
		// peer (occupying 1 slot on EVERY overflow wave), 1,024 explicit sleeping targets
		// (512 retry + 512 pending), AND 1,022 additional eligible sleeping peers sorted
		// ahead of zz-displaced (1,023 regular peers total: 511 + 511 + 1 = 3 overflow
		// waves required, proving recurring priority slots do not starve zz-displaced).
		b.setPeer(networkPeer{ID: "aa-priority-recurring", Online: false, sameTailnet: true, Addresses: []string{prioAddr}})
		h.mu.Lock()
		if h.disk.Peers == nil {
			h.disk.Peers = map[string]Peer{}
		}
		h.disk.Peers["aa-priority-recurring"] = Peer{PeerID: "aa-priority-recurring", InstanceID: prioSrv.Node.id, Name: "aa-priority-recurring", Online: true}
		h.mu.unlockQuiet()

		b.setPeer(networkPeer{ID: "zz-displaced", Online: false, sameTailnet: true, Addresses: []string{srvAddr}})
		retrySet := make(map[string]struct{}, maxPendingBgTargets)
		freshTargets := make([]string, maxPendingBgTargets)
		for i := range maxPendingBgTargets {
			rid := fmt.Sprintf("aa-retry-%03d", i)
			fid := fmt.Sprintf("bb-fresh-%03d", i)
			b.setPeer(networkPeer{ID: rid, Online: false, sameTailnet: true, Addresses: []string{"127.0.0.1:1"}})
			b.setPeer(networkPeer{ID: fid, Online: false, sameTailnet: true, Addresses: []string{"127.0.0.1:1"}})
			retrySet[rid] = struct{}{}
			freshTargets[i] = fid
		}
		for i := range 2*maxOfflineFallbackPeers - 2 {
			eid := fmt.Sprintf("cc-extra-%04d", i)
			b.setPeer(networkPeer{ID: eid, Online: false, sameTailnet: true, Addresses: []string{"127.0.0.1:1"}})
		}

		// Launch wave 1 targeting zz-displaced, pause it inside peers(), and saturate BOTH
		// bgRetryTargets (512/512) AND bgPendingTargets (512/512) while wave 1 is active!
		failWave1.Store(true)
		h.startOfflineFallback(r, false, false, []string{"zz-displaced"})
		<-wave1Entered

		r.bgMu.Lock()
		r.bgRetryTargets = retrySet
		r.bgMu.Unlock()
		h.startOfflineFallback(r, false, false, freshTargets)

		// Release wave 1 to fail: zz-displaced overflows BOTH 512-entry lanes into
		// bgPendingFull + bgProbeStaleOnFull + bgOverflowSweep. Even with the recurring
		// priority peer consuming 1 slot on every overflow wave (511 + 511 + 1), the
		// overflow sweep continues up to maxOverflowSweepWaves while remainingEligible > 0
		// and discovers zz-displaced!
		close(releaseWave1)

		await(t, func() bool {
			p, ok := findStatusPeer(h.Status(), "zz-displaced")
			return ok && p.Online
		})
		_ = srv
		_ = prioSrv
	})

	t.Run("manual_discover_preserves_backoff_bypass_when_bg_targets_saturated", func(t *testing.T) {
		network := newNetwork()
		srv := startNode(t, network, "zz-backedoff", "", "")
		srvAddr := peerAddrFor(network, "zz-backedoff")

		b := newG4Backend(network, "client-r5-manual-bg")
		b.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			if addr == srvAddr {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", addr)
			}
			return nil, errors.New("connection refused")
		}

		h := openG4Node(t, "client-r5-manual-bg", false, b, func(n *Node) {
			n.discoveryLoopRetryMin = 10 * time.Millisecond
			n.discoveryLoopRetryMax = 40 * time.Millisecond
			n.discoveryFallbackBudget = 10 * time.Second
		})
		await(t, func() bool { return b.peersCalls.Load() >= 1 })
		r, _ := h.currentRun()

		// Place zz-backedoff in active 10-minute offlineBackoff (not staleReachable)
		// alongside 512 fresh queued background targets.
		b.setPeer(networkPeer{ID: "zz-backedoff", Online: false, sameTailnet: true, Addresses: []string{srvAddr}})
		freshTargets := make([]string, maxPendingBgTargets)
		for i := range maxPendingBgTargets {
			id := fmt.Sprintf("aa-bg-%03d", i)
			b.setPeer(networkPeer{ID: id, Online: false, sameTailnet: true, Addresses: []string{"127.0.0.1:1"}})
			freshTargets[i] = id
		}
		h.mu.Lock()
		r.setOfflineBackoffLocked("zz-backedoff", time.Now().Add(10*time.Minute), time.Now())
		delete(r.staleReachable, "zz-backedoff")
		h.mu.unlockQuiet()

		// Pre-saturate bgPendingTargets to 512/512 before calling manual Discover().
		r.bgMu.Lock()
		r.bgPendingTargets = make(map[string]struct{}, maxPendingBgTargets)
		for _, id := range freshTargets {
			r.bgPendingTargets[id] = struct{}{}
		}
		r.bgMu.Unlock()

		// Manual Discover() must preserve bgPendingManual across the saturated 512-target
		// wave so the deferred full wave still runs with manual=true and bypasses
		// offlineBackoff to discover zz-backedoff!
		if err := h.Discover(); err != nil {
			t.Fatalf("manual Discover() failed: %v", err)
		}
		await(t, func() bool {
			p, ok := findStatusPeer(h.Status(), "zz-backedoff")
			return ok && p.Online
		})
		_ = srv
	})
}

// lateTimerContext is a context whose deadline has passed but whose timer has not fired yet.
type lateTimerContext struct{ context.Context }

func (lateTimerContext) Deadline() (time.Time, bool) { return time.Now().Add(-time.Millisecond), true }

func TestPassOverBeforeContextTimerFires(t *testing.T) {
	if !passOver(lateTimerContext{context.Background()}) {
		t.Fatal("a pass past its deadline must count as over before its context reports it")
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if !passOver(cancelled) {
		t.Fatal("a cancelled pass must count as over")
	}
	running, stop := context.WithTimeout(context.Background(), time.Hour)
	defer stop()
	if passOver(running) || passOver(context.Background()) {
		t.Fatal("a running pass must not count as over")
	}
}
