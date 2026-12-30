package mesh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

type tailscaleRoundTripFunc func(*http.Request) (*http.Response, error)

func (f tailscaleRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func jsonResponse(status int, v any) (*http.Response, error) {
	body, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
	}, nil
}

func makeStableNode(id tailcfg.NodeID, stable string, pk key.NodePublic, online bool, ips []netip.Addr, unsignedRelay bool) *tailcfg.Node {
	addrs := make([]netip.Prefix, 0, len(ips))
	for _, ip := range ips {
		addrs = append(addrs, netip.PrefixFrom(ip, ip.BitLen()))
	}
	return &tailcfg.Node{
		ID:                  id,
		StableID:            tailcfg.StableNodeID(stable),
		Key:                 pk,
		Name:                stable + ".example.ts.net.",
		Online:              &online,
		Addresses:           addrs,
		UnsignedPeerAPIOnly: unsignedRelay,
	}
}

func TestTailscaleWatchSlimIndexAndDeltaEvents(t *testing.T) {
	selfKey := key.NewNode().Public()
	p1Key := key.NewNode().Public()
	p2Key := key.NewNode().Public()
	relayKey := key.NewNode().Public()
	v4Self := netip.MustParseAddr("100.64.0.1")
	v4P1 := netip.MustParseAddr("100.64.0.10")
	v4P1New := netip.MustParseAddr("100.64.0.11")
	v4P2 := netip.MustParseAddr("100.64.0.20")
	v6Relay := netip.MustParseAddr("fd7a:115c:a1e0::99")

	var gotMask ipn.NotifyWatchOpt
	var statusCalls atomic.Int32
	var watchMu sync.Mutex
	var watchWriter *io.PipeWriter
	watchReady := make(chan struct{})

	client := &local.Client{
		OmitAuth: true,
		Transport: tailscaleRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch req.URL.Path {
			case "/localapi/v0/watch-ipn-bus":
				if raw := req.URL.Query().Get("mask"); raw != "" {
					if m, err := strconv.ParseUint(raw, 10, 64); err == nil {
						gotMask = ipn.NotifyWatchOpt(m)
					}
				}
				pr, pw := io.Pipe()
				watchMu.Lock()
				watchWriter = pw
				watchMu.Unlock()
				select {
				case <-watchReady:
				default:
					close(watchReady)
				}
				go func() {
					<-req.Context().Done()
					_ = pw.CloseWithError(req.Context().Err())
				}()
				return &http.Response{StatusCode: http.StatusOK, Body: pr}, nil
			case "/localapi/v0/status":
				statusCalls.Add(1)
				return jsonResponse(http.StatusOK, &ipnstate.Status{
					BackendState:   "Running",
					MagicDNSSuffix: "example.ts.net",
					Self: &ipnstate.PeerStatus{
						ID:           "self-stable",
						NodeID:       1,
						PublicKey:    selfKey,
						DNSName:      "self.example.ts.net.",
						TailscaleIPs: []netip.Addr{v4Self},
					},
				})
			default:
				return nil, fmt.Errorf("unexpected path: %s", req.URL.Path)
			}
		}),
	}

	b := &tailscaleBackend{client: client}
	t.Cleanup(b.close)

	events := make(chan peerChangeEvent, 32)
	b.setOnPeerChange(func(ev peerChangeEvent) {
		events <- ev
	})
	var updateCalls atomic.Int32
	updates := make(chan string, 16)
	if err := b.startWatcher(context.Background(), client, false, func(state, _ string) {
		updateCalls.Add(1)
		updates <- state
	}); err != nil {
		t.Fatal(err)
	}
	<-watchReady

	wantMask := ipn.NotifyInitialState | ipn.NotifyInitialPrefs | ipn.NotifyInitialStatus | ipn.NotifyPeerChanges
	if gotMask != wantMask {
		t.Fatalf("WatchIPNBus mask = %v, want %v", gotMask, wantMask)
	}
	if gotMask&ipn.NotifyPeerPatches != 0 {
		t.Fatal("WatchIPNBus must not request NotifyPeerPatches")
	}

	send := func(n ipn.Notify) {
		t.Helper()
		raw, err := json.Marshal(n)
		if err != nil {
			t.Fatal(err)
		}
		watchMu.Lock()
		pw := watchWriter
		watchMu.Unlock()
		if _, err := pw.Write(append(raw, '\n')); err != nil {
			t.Fatal(err)
		}
	}

	// InitialStatus seeds the slim peer index with zero extra Status RPCs.
	running := ipn.Running
	send(ipn.Notify{
		State: &running,
		InitialStatus: &ipnstate.Status{
			BackendState:   "Running",
			MagicDNSSuffix: "example.ts.net",
			Self: &ipnstate.PeerStatus{
				ID:           "self-stable",
				NodeID:       1,
				PublicKey:    selfKey,
				DNSName:      "self.example.ts.net.",
				TailscaleIPs: []netip.Addr{v4Self},
			},
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				p1Key: {
					ID:           "peer-1",
					NodeID:       10,
					PublicKey:    p1Key,
					DNSName:      "peer1.example.ts.net.",
					Online:       true,
					TailscaleIPs: []netip.Addr{v4P1},
				},
			},
		},
	})

	select {
	case ev := <-events:
		if !ev.reconcile {
			t.Fatalf("initial event reconcile=false: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial reconcile event")
	}
	select {
	case st := <-updates:
		if st != "online" {
			t.Fatalf("initial state update = %q, want online", st)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial state update")
	}
	if statusCalls.Load() != 0 {
		t.Fatalf("InitialStatus triggered %d extra Status RPCs, want 0", statusCalls.Load())
	}
	if got := updateCalls.Load(); got != 1 {
		t.Fatalf("initial state updateCalls = %d, want 1", got)
	}

	// Endpoint/DERP churn with identical ID, Online, IPv4, funnelRelay must be silent
	// and must not invoke update().
	p1Churn := makeStableNode(10, "peer-1", p1Key, true, []netip.Addr{v4P1}, false)
	p1Churn.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("198.51.100.2:41641")}
	p1Churn.HomeDERP = 12
	send(ipn.Notify{PeersChanged: []*tailcfg.Node{p1Churn}})

	// Self node in PeersChanged must be ignored; NodeID==0 must not collide.
	selfUpdate := makeStableNode(1, "self-stable", selfKey, true, []netip.Addr{v4Self}, false)
	send(ipn.Notify{PeersChanged: []*tailcfg.Node{selfUpdate}})

	// Send an actual new peer + relay to flush the previous silent notifications in order.
	p2 := makeStableNode(20, "peer-2", p2Key, true, []netip.Addr{v4P2}, false)
	relay := makeStableNode(30, "relay-1", relayKey, true, []netip.Addr{v6Relay}, true)
	send(ipn.Notify{PeersChanged: []*tailcfg.Node{p2, relay}})

	select {
	case ev := <-events:
		if len(ev.changed) != 1 || ev.changed[0] != "peer-2" {
			t.Fatalf("expected only peer-2 changed (no churn, self, or brand-new relay), got %+v", ev)
		}
		if len(ev.cameOnline) != 1 || ev.cameOnline[0] != "peer-2" {
			t.Fatalf("cameOnline = %v, want [peer-2] (excluding funnelRelay)", ev.cameOnline)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for peer-2 delta")
	}
	// Pure peer delta must NOT invoke update().
	if got := updateCalls.Load(); got != 1 {
		t.Fatalf("pure peer delta triggered updateCalls=%d, want 1", got)
	}

	// Verify peerByID sees relay as funnelRelay=true and sameTailnet=false in cache.
	if rp, ok, err := b.peerByID(context.Background(), "relay-1"); err != nil || !ok || !rp.funnelRelay || len(rp.Addresses) != 0 || rp.sameTailnet {
		t.Fatalf("relay peerByID = (%+v, %v, %v), want funnelRelay=true empty addrs sameTailnet=false", rp, ok, err)
	}

	// IPv4 address change triggers changed event; removing via empty IPs triggers removed.
	p1NewIP := makeStableNode(10, "peer-1", p1Key, true, []netip.Addr{v4P1New}, false)
	send(ipn.Notify{PeersChanged: []*tailcfg.Node{p1NewIP}})
	select {
	case ev := <-events:
		if len(ev.changed) != 1 || ev.changed[0] != "peer-1" {
			t.Fatalf("IPv4 change event = %+v, want changed=[peer-1]", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for IPv4 change")
	}

	// StableID reassignment on same NodeID removes old StableID and adds new StableID.
	p1Renamed := makeStableNode(10, "peer-1-reassigned", p1Key, true, []netip.Addr{v4P1New}, false)
	send(ipn.Notify{PeersChanged: []*tailcfg.Node{p1Renamed}})
	select {
	case ev := <-events:
		if len(ev.removed) != 1 || ev.removed[0] != "peer-1" || len(ev.changed) != 1 || ev.changed[0] != "peer-1-reassigned" {
			t.Fatalf("StableID reassignment event = %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for reassignment")
	}

	// PeersRemoved for an unknown NodeID must not emit a bogus removal; known NodeID does.
	send(ipn.Notify{PeersRemoved: []tailcfg.NodeID{999, 20}})
	select {
	case ev := <-events:
		if len(ev.removed) != 1 || ev.removed[0] != "peer-2" {
			t.Fatalf("PeersRemoved event = %+v, want removed=[peer-2]", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for PeersRemoved")
	}

	// SelfChange node swap processed BEFORE PeersChanged in the same Notify
	// clears stale peers & unsignedPeers and populates the new profile's peers.
	b.mu.Lock()
	b.unsignedPeers = map[peerLookupKey]bool{{id: "old", key: relayKey}: true}
	b.mu.Unlock()
	newSelfKey := key.NewNode().Public()
	p3Key := key.NewNode().Public()
	p3 := makeStableNode(40, "peer-3", p3Key, true, []netip.Addr{netip.MustParseAddr("100.64.0.30")}, false)
	send(ipn.Notify{
		SelfChange:   makeStableNode(2, "self-new", newSelfKey, true, []netip.Addr{v4Self}, false),
		PeersChanged: []*tailcfg.Node{p3},
	})
	select {
	case ev := <-events:
		if !ev.reconcile {
			t.Fatalf("SelfChange node swap should emit reconcile, got %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SelfChange swap")
	}
	peers, err := b.peers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 1 || peers[0].ID != "peer-3" {
		t.Fatalf("after self swap peers = %+v, want only peer-3", peers)
	}
	b.mu.RLock()
	unsignedLen := len(b.unsignedPeers)
	b.mu.RUnlock()
	if unsignedLen != 0 {
		t.Fatalf("unsignedPeers not cleared on self swap: len=%d", unsignedLen)
	}
}

func TestTailscaleWatchResubscribeBackoffAndFatalEscape(t *testing.T) {
	selfKey := key.NewNode().Public()
	p1Key := key.NewNode().Public()
	v4Self := netip.MustParseAddr("100.64.0.1")
	v4P1 := netip.MustParseAddr("100.64.0.10")

	t.Run("fell_behind_grows_backoff_and_sustained_health_resets", func(t *testing.T) {
		var attempts atomic.Int32
		var timesMu sync.Mutex
		var attemptTimes []time.Time
		var errUpdates atomic.Int32
		healthyRelease := make(chan struct{})

		client := &local.Client{
			OmitAuth: true,
			Transport: tailscaleRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Path != "/localapi/v0/watch-ipn-bus" {
					return nil, fmt.Errorf("unexpected path: %s", req.URL.Path)
				}
				n := attempts.Add(1)
				timesMu.Lock()
				attemptTimes = append(attemptTimes, time.Now())
				timesMu.Unlock()
				pr, pw := io.Pipe()
				go func() {
					defer pw.Close()
					running := ipn.Running
					initMsg, _ := json.Marshal(ipn.Notify{
						State: &running,
						InitialStatus: &ipnstate.Status{
							BackendState:   "Running",
							MagicDNSSuffix: "example.ts.net",
							Self: &ipnstate.PeerStatus{
								ID: "self", NodeID: 1, PublicKey: selfKey, TailscaleIPs: []netip.Addr{v4Self},
							},
							Peer: map[key.NodePublic]*ipnstate.PeerStatus{
								p1Key: {ID: tailcfg.StableNodeID(fmt.Sprintf("peer-v%d", n)), NodeID: tailcfg.NodeID(10 + n), PublicKey: p1Key, Online: true, TailscaleIPs: []netip.Addr{v4P1}},
							},
						},
					})
					_, _ = pw.Write(append(initMsg, '\n'))
					if n <= 3 {
						// Immediately drop with upstream "fell behind" ErrMessage.
						fell := "IPN bus consumer fell behind; closing watch"
						errMsg, _ := json.Marshal(ipn.Notify{ErrMessage: &fell})
						_, _ = pw.Write(append(errMsg, '\n'))
						return
					}
					if n == 4 {
						// Stay healthy past watchHealthyAfter, then drop so backoff resets.
						select {
						case <-healthyRelease:
						case <-req.Context().Done():
						}
						return
					}
					<-req.Context().Done()
				}()
				return &http.Response{StatusCode: http.StatusOK, Body: pr}, nil
			}),
		}

		b := &tailscaleBackend{
			client:            client,
			watchBackoffMin:   20 * time.Millisecond,
			watchBackoffMax:   200 * time.Millisecond,
			watchHealthyAfter: 80 * time.Millisecond,
			watchFatalAfter:   2 * time.Second,
		}
		t.Cleanup(b.close)
		var reconciles atomic.Int32
		b.setOnPeerChange(func(ev peerChangeEvent) {
			if ev.reconcile {
				reconciles.Add(1)
			}
		})
		if err := b.startWatcher(context.Background(), client, false, func(state, _ string) {
			if state == "error" {
				errUpdates.Add(1)
			}
		}); err != nil {
			t.Fatal(err)
		}

		// Wait for attempt 4 (after 3 fell-behind drops with growing backoff: 20ms, 40ms, 80ms).
		await(t, func() bool { return attempts.Load() >= 4 })
		if errUpdates.Load() != 0 {
			t.Fatalf("fell-behind resubscribes erroneously triggered %d error updates", errUpdates.Load())
		}
		// Stay healthy > watchHealthyAfter so backoff resets to min (20ms).
		time.Sleep(110 * time.Millisecond)
		close(healthyRelease)
		await(t, func() bool { return attempts.Load() >= 5 && reconciles.Load() >= 5 })

		timesMu.Lock()
		ts := append([]time.Time(nil), attemptTimes...)
		timesMu.Unlock()
		if len(ts) < 5 {
			t.Fatalf("expected >=5 watch attempts, got %d", len(ts))
		}
		gap1 := ts[1].Sub(ts[0]) // ~20ms
		gap2 := ts[2].Sub(ts[1]) // ~40ms
		gap3 := ts[3].Sub(ts[2]) // ~80ms
		if gap3 <= gap1 {
			t.Fatalf("expected backoff to grow across fell-behind drops (not reset on InitialStatus): gap1=%v gap2=%v gap3=%v", gap1, gap2, gap3)
		}
		// Index must reflect the rebuilt 5th subscription (old peer-v1..v4 cleared).
		peers, err := b.peers(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(peers) != 1 || peers[0].ID != "peer-v5" {
			t.Fatalf("rebuilt peers = %+v, want only peer-v5", peers)
		}
		if errUpdates.Load() != 0 {
			t.Fatalf("resubscribe path triggered %d error updates, want 0", errUpdates.Load())
		}
	})

	t.Run("permanent_outage_triggers_watchFatalAfter", func(t *testing.T) {
		var attempts atomic.Int32
		errCh := make(chan struct{}, 1)
		client := &local.Client{
			OmitAuth: true,
			Transport: tailscaleRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Path != "/localapi/v0/watch-ipn-bus" {
					return nil, fmt.Errorf("unexpected path: %s", req.URL.Path)
				}
				if attempts.Add(1) == 1 {
					pr, pw := io.Pipe()
					go func() {
						running := ipn.Running
						initMsg, _ := json.Marshal(ipn.Notify{
							State: &running,
							InitialStatus: &ipnstate.Status{
								BackendState:   "Running",
								MagicDNSSuffix: "example.ts.net",
								Self:           &ipnstate.PeerStatus{ID: "self", NodeID: 1, PublicKey: selfKey, TailscaleIPs: []netip.Addr{v4Self}},
							},
						})
						_, _ = pw.Write(append(initMsg, '\n'))
						_ = pw.Close()
					}()
					return &http.Response{StatusCode: http.StatusOK, Body: pr}, nil
				}
				return nil, errors.New("backend permanently dead")
			}),
		}
		b := &tailscaleBackend{
			client:            client,
			watchBackoffMin:   30 * time.Millisecond,
			watchBackoffMax:   500 * time.Millisecond,
			watchHealthyAfter: 200 * time.Millisecond,
			watchFatalAfter:   120 * time.Millisecond,
		}
		t.Cleanup(b.close)
		start := time.Now()
		if err := b.startWatcher(context.Background(), client, false, func(state, _ string) {
			if state == "error" {
				select {
				case errCh <- struct{}{}:
				default:
				}
			}
		}); err != nil {
			t.Fatal(err)
		}
		select {
		case <-errCh:
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Fatalf("watchFatalAfter took %v, expected prompt failure near 120ms", elapsed)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("permanent watch outage did not report error state after watchFatalAfter")
		}
	})
}

func TestTailscaleColdMissAntiStaleAndOutageSafety(t *testing.T) {
	selfKey := key.NewNode().Public()
	removedKey := key.NewNode().Public()
	aliveKey := key.NewNode().Public()
	v4Self := netip.MustParseAddr("100.64.0.1")
	v4Removed := netip.MustParseAddr("100.64.0.10")
	v4Alive := netip.MustParseAddr("100.64.0.20")

	t.Run("outage_started_flight_completing_after_reconnect_and_removal_never_resurrects", func(t *testing.T) {
		var watchAttempt atomic.Int32
		allowSecondWatch := make(chan struct{})
		secondWatchOpen := make(chan struct{})
		inColdStatus := make(chan struct{})
		releaseColdStatus := make(chan struct{})
		var secondWriterMu sync.Mutex
		var secondWriter *io.PipeWriter

		client := &local.Client{
			OmitAuth: true,
			Transport: tailscaleRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				switch req.URL.Path {
				case "/localapi/v0/watch-ipn-bus":
					n := watchAttempt.Add(1)
					if n == 1 {
						// Drop immediately so watcher enters outage backoff (!watchConnected).
						pr, pw := io.Pipe()
						go func() {
							_ = pw.Close()
						}()
						return &http.Response{StatusCode: http.StatusOK, Body: pr}, nil
					}
					select {
					case <-allowSecondWatch:
					case <-req.Context().Done():
						return nil, req.Context().Err()
					}
					pr, pw := io.Pipe()
					secondWriterMu.Lock()
					secondWriter = pw
					secondWriterMu.Unlock()
					select {
					case <-secondWatchOpen:
					default:
						close(secondWatchOpen)
					}
					go func() {
						<-req.Context().Done()
						_ = pw.CloseWithError(req.Context().Err())
					}()
					return &http.Response{StatusCode: http.StatusOK, Body: pr}, nil
				case "/localapi/v0/status":
					close(inColdStatus)
					<-releaseColdStatus
					// Stale pre-removal snapshot still contains removedKey.
					return jsonResponse(http.StatusOK, &ipnstate.Status{
						BackendState:   "Running",
						MagicDNSSuffix: "example.ts.net",
						Self:           &ipnstate.PeerStatus{ID: "self", NodeID: 1, PublicKey: selfKey, TailscaleIPs: []netip.Addr{v4Self}},
						Peer: map[key.NodePublic]*ipnstate.PeerStatus{
							removedKey: {ID: "peer-removed", NodeID: 10, PublicKey: removedKey, Online: true, TailscaleIPs: []netip.Addr{v4Removed}},
							aliveKey:   {ID: "peer-alive", NodeID: 20, PublicKey: aliveKey, Online: true, TailscaleIPs: []netip.Addr{v4Alive}},
						},
					})
				default:
					return nil, fmt.Errorf("unexpected path: %s", req.URL.Path)
				}
			}),
		}

		b := &tailscaleBackend{
			client:            client,
			watchBackoffMin:   5 * time.Millisecond,
			watchBackoffMax:   20 * time.Millisecond,
			watchHealthyAfter: time.Second,
			watchFatalAfter:   5 * time.Second,
		}
		t.Cleanup(b.close)
		if err := b.startWatcher(context.Background(), client, false, func(string, string) {}); err != nil {
			t.Fatal(err)
		}
		// Wait until first watch drops so !watchConnected.
		await(t, func() bool {
			b.peerMu.RLock()
			defer b.peerMu.RUnlock()
			return !b.watchConnected
		})

		type peersResult struct {
			peers []networkPeer
			err   error
		}
		flightRes := make(chan peersResult, 1)
		go func() {
			ps, err := b.peers(context.Background())
			flightRes <- peersResult{ps, err}
		}()
		<-inColdStatus

		// Reconnect watch, seed InitialStatus with both peers, then remove peer-removed.
		close(allowSecondWatch)
		<-secondWatchOpen
		send2 := func(n ipn.Notify) {
			raw, _ := json.Marshal(n)
			secondWriterMu.Lock()
			pw := secondWriter
			secondWriterMu.Unlock()
			_, _ = pw.Write(append(raw, '\n'))
		}
		running := ipn.Running
		send2(ipn.Notify{
			State: &running,
			InitialStatus: &ipnstate.Status{
				BackendState:   "Running",
				MagicDNSSuffix: "example.ts.net",
				Self:           &ipnstate.PeerStatus{ID: "self", NodeID: 1, PublicKey: selfKey, TailscaleIPs: []netip.Addr{v4Self}},
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					removedKey: {ID: "peer-removed", NodeID: 10, PublicKey: removedKey, Online: true, TailscaleIPs: []netip.Addr{v4Removed}},
					aliveKey:   {ID: "peer-alive", NodeID: 20, PublicKey: aliveKey, Online: true, TailscaleIPs: []netip.Addr{v4Alive}},
				},
			},
		})
		send2(ipn.Notify{PeersRemoved: []tailcfg.NodeID{10}})
		await(t, func() bool {
			present, _, seeded := b.peekPeer("peer-removed")
			alivePresent, _, _ := b.peekPeer("peer-alive")
			return seeded && !present && alivePresent
		})

		// Now let the stale outage-started Status RPC finish.
		close(releaseColdStatus)
		res := <-flightRes
		if res.err != nil {
			t.Fatalf("peers() failed: %v", res.err)
		}
		if len(res.peers) != 1 || res.peers[0].ID != "peer-alive" {
			t.Fatalf("outage-started cold flight resurrected removed peer: %+v", res.peers)
		}
	})

	t.Run("disconnected_cold_miss_never_caches_unmonitored_index", func(t *testing.T) {
		var statusCall atomic.Int32
		client := &local.Client{
			OmitAuth: true,
			Transport: tailscaleRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Path != "/localapi/v0/status" {
					return nil, fmt.Errorf("unexpected path: %s", req.URL.Path)
				}
				peers := map[key.NodePublic]*ipnstate.PeerStatus{
					aliveKey: {ID: "peer-alive", NodeID: 20, PublicKey: aliveKey, Online: true, TailscaleIPs: []netip.Addr{v4Alive}},
				}
				if statusCall.Add(1) == 1 {
					peers[removedKey] = &ipnstate.PeerStatus{ID: "peer-removed", NodeID: 10, PublicKey: removedKey, Online: true, TailscaleIPs: []netip.Addr{v4Removed}}
				}
				return jsonResponse(http.StatusOK, &ipnstate.Status{
					BackendState:   "Running",
					MagicDNSSuffix: "example.ts.net",
					Self:           &ipnstate.PeerStatus{ID: "self", NodeID: 1, PublicKey: selfKey, TailscaleIPs: []netip.Addr{v4Self}},
					Peer:           peers,
				})
			}),
		}
		b := &tailscaleBackend{client: client} // watchConnected == false
		p1, err := b.peers(context.Background())
		if err != nil || len(p1) != 2 {
			t.Fatalf("first unseeded peers() = (%+v, %v), want 2 peers", p1, err)
		}
		b.peerMu.RLock()
		seeded := b.peerIndexSeeded
		b.peerMu.RUnlock()
		if seeded {
			t.Fatal("cold-miss Status cached peerIndexSeeded=true while !watchConnected")
		}
		p2, err := b.peers(context.Background())
		if err != nil || len(p2) != 1 || p2[0].ID != "peer-alive" {
			t.Fatalf("second unseeded peers() = (%+v, %v), want 1 live peer (removal observed)", p2, err)
		}
	})

	t.Run("repeated_discard_returns_error_never_empty_nil", func(t *testing.T) {
		var calls atomic.Int32
		var b *tailscaleBackend
		client := &local.Client{
			OmitAuth: true,
			Transport: tailscaleRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Path != "/localapi/v0/status" {
					return nil, fmt.Errorf("unexpected path: %s", req.URL.Path)
				}
				calls.Add(1)
				// Mutate peerIndexGen mid-flight on every attempt while keeping !peerIndexSeeded.
				b.peerMu.Lock()
				b.peerIndexGen++
				b.peerMu.Unlock()
				return jsonResponse(http.StatusOK, &ipnstate.Status{
					BackendState:   "Running",
					MagicDNSSuffix: "example.ts.net",
					Peer: map[key.NodePublic]*ipnstate.PeerStatus{
						aliveKey: {ID: "peer-alive", NodeID: 20, PublicKey: aliveKey, Online: true, TailscaleIPs: []netip.Addr{v4Alive}},
					},
				})
			}),
		}
		b = &tailscaleBackend{client: client}
		b.peerMu.Lock()
		b.watchConnected = true
		b.watchEpoch = 1
		b.peerMu.Unlock()

		ps, err := b.peers(context.Background())
		if err == nil {
			t.Fatalf("expected error on repeated cold-miss discard, got peers=%+v err=nil", ps)
		}
		if calls.Load() != 2 {
			t.Fatalf("expected exactly 2 cold-miss attempts before error, got %d", calls.Load())
		}
	})

	t.Run("expired_ctx_on_seeded_peers_and_peerByID_returns_ctx_err", func(t *testing.T) {
		b := &tailscaleBackend{
			peersByStable: map[string]slimPeer{
				"peer-alive": {peer: networkPeer{ID: "peer-alive", Online: true, Addresses: []string{"100.64.0.20:7443"}}},
			},
			watchConnected:  true,
			peerIndexSeeded: true,
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := b.peers(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("seeded peers(canceled) err = %v, want context.Canceled", err)
		}
		if _, _, err := b.peerByID(ctx, "peer-alive"); !errors.Is(err, context.Canceled) {
			t.Fatalf("seeded peerByID(canceled) err = %v, want context.Canceled", err)
		}
	})
}

func TestTailscaleInitialStatusFunnelRelayConvergence(t *testing.T) {
	selfKey := key.NewNode().Public()
	v4Self := netip.MustParseAddr("100.64.0.1")
	v6 := netip.MustParseAddr("fd7a:115c:a1e0::1234")

	const totalIPv6 = maxFunnelRelayLookupsPerRun + 40
	relays := make(map[key.NodePublic]bool, totalIPv6)
	statusPeers := make(map[key.NodePublic]*ipnstate.PeerStatus, totalIPv6+1)
	var flakyRelayKey key.NodePublic
	wantNonRelay := 0
	for i := range totalIPv6 {
		k := key.NewNode().Public()
		isRelay := i%2 == 0
		if isRelay && flakyRelayKey.IsZero() {
			flakyRelayKey = k
		}
		if !isRelay {
			wantNonRelay++
		}
		relays[k] = isRelay
		statusPeers[k] = &ipnstate.PeerStatus{
			ID:           tailcfg.StableNodeID(fmt.Sprintf("ipv6-%04d", i)),
			NodeID:       tailcfg.NodeID(100 + i),
			PublicKey:    k,
			Online:       true,
			TailscaleIPs: []netip.Addr{v6},
		}
	}
	// Also include one zero-key IPv6-only peer to confirm zero keys are skipped
	// without looping forever and still count as non-relay.
	zeroLookupKey := key.NewNode().Public()
	statusPeers[zeroLookupKey] = &ipnstate.PeerStatus{
		ID:           "ipv6-zero-key",
		NodeID:       9999,
		Online:       true,
		TailscaleIPs: []netip.Addr{v6},
	}
	wantNonRelay++

	var whoisCalls atomic.Int32
	var flakyFailedOnce atomic.Bool
	watchOpen := make(chan struct{})
	var watchMu sync.Mutex
	var watchWriter *io.PipeWriter

	client := &local.Client{
		OmitAuth: true,
		Transport: tailscaleRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch req.URL.Path {
			case "/localapi/v0/watch-ipn-bus":
				pr, pw := io.Pipe()
				watchMu.Lock()
				watchWriter = pw
				watchMu.Unlock()
				close(watchOpen)
				go func() {
					<-req.Context().Done()
					_ = pw.CloseWithError(req.Context().Err())
				}()
				return &http.Response{StatusCode: http.StatusOK, Body: pr}, nil
			case "/localapi/v0/whois":
				whoisCalls.Add(1)
				addr := req.URL.Query().Get("addr")
				var k key.NodePublic
				if err := k.UnmarshalText([]byte(addr)); err != nil {
					return nil, err
				}
				if k == flakyRelayKey && flakyFailedOnce.CompareAndSwap(false, true) {
					return nil, errors.New("transient whois failure")
				}
				isRelay, known := relays[k]
				if !known {
					return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("not found"))}, nil
				}
				return jsonResponse(http.StatusOK, &apitypeWhoIsNode{
					Node: &tailcfg.Node{Key: k, UnsignedPeerAPIOnly: isRelay},
				})
			default:
				return nil, fmt.Errorf("unexpected path: %s", req.URL.Path)
			}
		}),
	}

	b := &tailscaleBackend{
		client:        client,
		relayRetryMin: 15 * time.Millisecond,
		relayRetryMax: 50 * time.Millisecond,
	}
	t.Cleanup(b.close)
	var warningEvents atomic.Int32
	reconcileCh := make(chan struct{}, 1)
	b.setOnPeerChange(func(ev peerChangeEvent) {
		if ev.reconcile {
			select {
			case reconcileCh <- struct{}{}:
			default:
			}
		}
		if ev.warningOnly {
			warningEvents.Add(1)
		}
	})
	if err := b.startWatcher(context.Background(), client, false, func(string, string) {}); err != nil {
		t.Fatal(err)
	}
	<-watchOpen

	// Note: IPv6 zero-key peer has PublicKey zero; clear its map key lookup by setting
	// NodeKey to zero in map? Wait: Go maps allow zero key.NodePublic!
	delete(statusPeers, zeroLookupKey)
	statusPeers[key.NodePublic{}] = &ipnstate.PeerStatus{
		ID:           "ipv6-zero-key",
		NodeID:       9999,
		Online:       true,
		TailscaleIPs: []netip.Addr{v6},
	}

	running := ipn.Running
	raw, err := json.Marshal(ipn.Notify{
		State: &running,
		InitialStatus: &ipnstate.Status{
			BackendState:   "Running",
			MagicDNSSuffix: "example.ts.net",
			Self:           &ipnstate.PeerStatus{ID: "self", NodeID: 1, PublicKey: selfKey, TailscaleIPs: []netip.Addr{v4Self}},
			Peer:           statusPeers,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	watchMu.Lock()
	_, err = watchWriter.Write(append(raw, '\n'))
	watchMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	// Reconcile must fire immediately without waiting for WhoIs lookups.
	select {
	case <-reconcileCh:
	case <-time.After(2 * time.Second):
		t.Fatal("InitialStatus did not emit reconcile promptly")
	}

	// Off-loop relay resolver must converge across >128 peers + 1 transient failure.
	await(t, func() bool {
		c, seeded := b.countWithoutIPv4()
		return seeded && c == wantNonRelay && warningEvents.Load() > 0
	})
	// Confirm the flaky relay specifically converged to funnelRelay=true.
	flakyPeer, found, err := b.peerByID(context.Background(), "ipv6-0000")
	if err != nil || !found || !flakyPeer.funnelRelay {
		t.Fatalf("flaky relay did not converge: (%+v, %v, %v)", flakyPeer, found, err)
	}
	// Confirm zero-key peer does not spin WhoIs forever after convergence.
	callsAfterConverge := whoisCalls.Load()
	time.Sleep(80 * time.Millisecond)
	if got := whoisCalls.Load(); got != callsAfterConverge {
		t.Fatalf("relay resolver kept spinning after convergence: %d -> %d", callsAfterConverge, got)
	}
}

type apitypeWhoIsNode struct {
	Node *tailcfg.Node `json:"Node"`
}

func TestTailscaleSameTailnetPeerLiveAuthAndSelfExclusion(t *testing.T) {
	selfKey := key.NewNode().Public()
	peerKey := key.NewNode().Public()
	otherKey := key.NewNode().Public()
	v4Self := netip.MustParseAddr("100.64.0.1")
	v4Peer := netip.MustParseAddr("100.64.0.10")
	v4Other := netip.MustParseAddr("100.64.0.20")

	t.Run("peer_by_id_live_auth_ignores_poisoned_cache_and_excludes_self", func(t *testing.T) {
		var fullStatusCalls atomic.Int32
		client := &local.Client{
			OmitAuth: true,
			Transport: tailscaleRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				switch req.URL.Path {
				case "/localapi/v0/status":
					if req.URL.Query().Get("peers") != "false" {
						fullStatusCalls.Add(1)
					}
					return jsonResponse(http.StatusOK, &ipnstate.Status{
						BackendState:   "Running",
						MagicDNSSuffix: "my.ts.net",
						Self:           &ipnstate.PeerStatus{ID: "self-id", NodeID: 1, PublicKey: selfKey, DNSName: "self.my.ts.net.", TailscaleIPs: []netip.Addr{v4Self}},
					})
				case "/localapi/v0/peer-by-id":
					switch req.URL.Query().Get("id") {
					case "1":
						// LocalBackend.PeerByID delegates to NodeByID, which can return Self!
						return jsonResponse(http.StatusOK, &tailcfg.Node{
							ID: 1, StableID: "self-id", Name: "self.my.ts.net.",
							Addresses: []netip.Prefix{netip.PrefixFrom(v4Self, 32)},
						})
					case "10":
						return jsonResponse(http.StatusOK, &tailcfg.Node{
							ID: 10, StableID: "same-peer", Name: "server.my.ts.net.",
							Addresses: []netip.Prefix{netip.PrefixFrom(v4Peer, 32)},
						})
					case "20":
						return jsonResponse(http.StatusOK, &tailcfg.Node{
							ID: 20, StableID: "foreign-peer", Name: "server.other.ts.net.",
							Addresses: []netip.Prefix{netip.PrefixFrom(v4Other, 32)},
						})
					default:
						return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("not found"))}, nil
					}
				default:
					return nil, fmt.Errorf("unexpected path: %s", req.URL.Path)
				}
			}),
		}

		// Populate slim cache including poisoned/foreign/self-aliasing/ghost entries.
		b := &tailscaleBackend{
			client:          client,
			watchConnected:  true,
			peerIndexSeeded: true,
			peersByStable: map[string]slimPeer{
				"same-peer":       {nodeID: 10, peer: networkPeer{ID: "same-peer", Online: true, Addresses: []string{"100.64.0.10:7443"}}},
				"self-alias-node": {nodeID: 1, peer: networkPeer{ID: "self-alias-node", Online: true, Addresses: []string{"100.64.0.1:7443"}}},
				"foreign-peer":    {nodeID: 20, peer: networkPeer{ID: "foreign-peer", Online: true, Addresses: []string{"100.64.0.20:7443"}}},
				"ghost-peer":      {nodeID: 99, peer: networkPeer{ID: "ghost-peer", Online: true, Addresses: []string{"100.64.0.99:7443"}}},
			},
		}

		if p, found, err := b.sameTailnetPeer(context.Background(), "same-peer"); err != nil || !found || !p.sameTailnet {
			t.Fatalf("same-peer = (%+v, %v, %v), want found && sameTailnet", p, found, err)
		}
		if p, found, err := b.sameTailnetPeer(context.Background(), "self-id"); err != nil || found {
			t.Fatalf("self-id must be excluded without falling back to Status: (%+v, %v, %v)", p, found, err)
		}
		if p, found, err := b.sameTailnetPeer(context.Background(), "self-alias-node"); err != nil || found {
			t.Fatalf("self-alias-node pointing to Self NodeID must be excluded without falling back to Status: (%+v, %v, %v)", p, found, err)
		}
		if p, found, err := b.sameTailnetPeer(context.Background(), "foreign-peer"); err != nil || (found && p.sameTailnet) {
			t.Fatalf("foreign-peer must not be sameTailnet live: (%+v, %v, %v)", p, found, err)
		}
		if fullStatusCalls.Load() != 0 {
			t.Fatalf("PeerByID hits and self-exclusions fell back to full Status %d times, want 0", fullStatusCalls.Load())
		}
		// Ghost peer returns 404 from PeerByID and falls back to live Status where it is absent.
		if p, found, err := b.sameTailnetPeer(context.Background(), "ghost-peer"); err != nil || found {
			t.Fatalf("ghost-peer must be rejected live: (%+v, %v, %v)", p, found, err)
		}
	})

	t.Run("status_fallback_excludes_self_and_fails_closed", func(t *testing.T) {
		client := &local.Client{
			OmitAuth: true,
			Transport: tailscaleRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				switch req.URL.Path {
				case "/localapi/v0/peer-by-id":
					return &http.Response{StatusCode: http.StatusNotImplemented, Body: io.NopCloser(strings.NewReader("not implemented"))}, nil
				case "/localapi/v0/status":
					st := &ipnstate.Status{
						BackendState:   "Running",
						MagicDNSSuffix: "my.ts.net",
						Self:           &ipnstate.PeerStatus{ID: "self-id", NodeID: 1, PublicKey: selfKey, DNSName: "self.my.ts.net.", TailscaleIPs: []netip.Addr{v4Self}},
					}
					if req.URL.Query().Get("peers") != "false" {
						st.Peer = map[key.NodePublic]*ipnstate.PeerStatus{
							selfKey:  {ID: "self-id", NodeID: 1, PublicKey: selfKey, DNSName: "self.my.ts.net.", TailscaleIPs: []netip.Addr{v4Self}},
							peerKey:  {ID: "same-peer", NodeID: 10, PublicKey: peerKey, DNSName: "server.my.ts.net.", TailscaleIPs: []netip.Addr{v4Peer}},
							otherKey: {ID: "foreign-peer", NodeID: 20, PublicKey: otherKey, DNSName: "server.other.ts.net.", TailscaleIPs: []netip.Addr{v4Other}},
						}
					}
					return jsonResponse(http.StatusOK, st)
				default:
					return nil, fmt.Errorf("unexpected path: %s", req.URL.Path)
				}
			}),
		}
		b := &tailscaleBackend{client: client}
		if p, found, err := b.sameTailnetPeer(context.Background(), "same-peer"); err != nil || !found || !p.sameTailnet {
			t.Fatalf("fallback same-peer = (%+v, %v, %v), want found && sameTailnet", p, found, err)
		}
		if p, found, err := b.sameTailnetPeer(context.Background(), "self-id"); err != nil || found {
			t.Fatalf("fallback self-id must be excluded: (%+v, %v, %v)", p, found, err)
		}
		if p, found, err := b.sameTailnetPeer(context.Background(), "foreign-peer"); err != nil || (found && p.sameTailnet) {
			t.Fatalf("fallback foreign-peer = (%+v, %v, %v), want !sameTailnet", p, found, err)
		}
	})
}

func TestTailscaleInteractiveLoginUsesStatusWithoutPeers(t *testing.T) {
	var sawPeersFalse atomic.Bool
	var sawFullStatus atomic.Bool
	var loginCalls atomic.Int32
	var backendState atomic.Value
	backendState.Store("NeedsLogin")

	client := &local.Client{
		OmitAuth: true,
		Transport: tailscaleRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch req.URL.Path {
			case "/localapi/v0/login-interactive":
				loginCalls.Add(1)
				return &http.Response{StatusCode: http.StatusNoContent, Body: io.NopCloser(strings.NewReader(""))}, nil
			case "/localapi/v0/status":
				if req.URL.Query().Get("peers") == "false" {
					sawPeersFalse.Store(true)
				} else {
					sawFullStatus.Store(true)
				}
				return jsonResponse(http.StatusOK, &ipnstate.Status{
					BackendState: backendState.Load().(string),
					AuthURL:      "https://login.tailscale.com/a/test",
				})
			default:
				return nil, fmt.Errorf("unexpected path: %s", req.URL.Path)
			}
		}),
	}

	// Exercise the actual production startInteractiveLoginIfNeeded helper:
	// NeedsLogin triggers StartLoginInteractive using StatusWithoutPeers.
	if err := startInteractiveLoginIfNeeded(context.Background(), client); err != nil {
		t.Fatalf("startInteractiveLoginIfNeeded(NeedsLogin) failed: %v", err)
	}
	if !sawPeersFalse.Load() || sawFullStatus.Load() || loginCalls.Load() != 1 {
		t.Fatalf("sawPeersFalse=%v sawFullStatus=%v loginCalls=%d, want true/false/1", sawPeersFalse.Load(), sawFullStatus.Load(), loginCalls.Load())
	}

	// Running must NOT trigger StartLoginInteractive.
	backendState.Store("Running")
	if err := startInteractiveLoginIfNeeded(context.Background(), client); err != nil {
		t.Fatalf("startInteractiveLoginIfNeeded(Running) failed: %v", err)
	}
	if sawFullStatus.Load() || loginCalls.Load() != 1 {
		t.Fatalf("Running unexpectedly triggered login or full status: sawFull=%v loginCalls=%d", sawFullStatus.Load(), loginCalls.Load())
	}
}

func TestTailscaleRelayCursorFairnessAndHungWatchOpen(t *testing.T) {
	t.Run("relay_cursor_rotates_past_128_failing_prefix", func(t *testing.T) {
		selfKey := key.NewNode().Public()
		v4Self := netip.MustParseAddr("100.64.0.1")
		v6 := netip.MustParseAddr("fd7a:115c:a1e0::5555")

		const total = maxFunnelRelayLookupsPerRun + 10
		statusPeers := make(map[key.NodePublic]*ipnstate.PeerStatus, total)
		failKeys := make(map[key.NodePublic]bool, maxFunnelRelayLookupsPerRun)
		var tailRelayKey key.NodePublic
		for i := range total {
			k := key.NewNode().Public()
			id := tailcfg.StableNodeID(fmt.Sprintf("r-%04d", i))
			if i < maxFunnelRelayLookupsPerRun {
				failKeys[k] = true
			} else if i == total-1 {
				tailRelayKey = k
			}
			statusPeers[k] = &ipnstate.PeerStatus{
				ID:           id,
				NodeID:       tailcfg.NodeID(200 + i),
				PublicKey:    k,
				Online:       true,
				TailscaleIPs: []netip.Addr{v6},
			}
		}

		watchOpen := make(chan struct{})
		var watchMu sync.Mutex
		var watchWriter *io.PipeWriter
		client := &local.Client{
			OmitAuth: true,
			Transport: tailscaleRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				switch req.URL.Path {
				case "/localapi/v0/watch-ipn-bus":
					pr, pw := io.Pipe()
					watchMu.Lock()
					watchWriter = pw
					watchMu.Unlock()
					close(watchOpen)
					go func() {
						<-req.Context().Done()
						_ = pw.CloseWithError(req.Context().Err())
					}()
					return &http.Response{StatusCode: http.StatusOK, Body: pr}, nil
				case "/localapi/v0/whois":
					var k key.NodePublic
					if err := k.UnmarshalText([]byte(req.URL.Query().Get("addr"))); err != nil {
						return nil, err
					}
					if failKeys[k] {
						return nil, errors.New("persistent prefix failure")
					}
					return jsonResponse(http.StatusOK, &apitypeWhoIsNode{
						Node: &tailcfg.Node{Key: k, UnsignedPeerAPIOnly: k == tailRelayKey},
					})
				default:
					return nil, fmt.Errorf("unexpected path: %s", req.URL.Path)
				}
			}),
		}
		b := &tailscaleBackend{
			client:        client,
			relayRetryMin: 15 * time.Millisecond,
			relayRetryMax: 40 * time.Millisecond,
		}
		t.Cleanup(b.close)
		if err := b.startWatcher(context.Background(), client, false, func(string, string) {}); err != nil {
			t.Fatal(err)
		}
		<-watchOpen
		running := ipn.Running
		raw, _ := json.Marshal(ipn.Notify{
			State: &running,
			InitialStatus: &ipnstate.Status{
				BackendState:   "Running",
				MagicDNSSuffix: "example.ts.net",
				Self:           &ipnstate.PeerStatus{ID: "self", NodeID: 1, PublicKey: selfKey, TailscaleIPs: []netip.Addr{v4Self}},
				Peer:           statusPeers,
			},
		})
		watchMu.Lock()
		_, _ = watchWriter.Write(append(raw, '\n'))
		watchMu.Unlock()

		// Despite 128 permanently failing entries sorted ahead of r-0137, relayCursor
		// rotation must resolve r-0137 as funnelRelay=true on the next batch!
		tailID := fmt.Sprintf("r-%04d", total-1)
		await(t, func() bool {
			p, ok, err := b.peerByID(context.Background(), tailID)
			return err == nil && ok && p.funnelRelay
		})
	})

	t.Run("hung_watch_resubscribe_open_bounded_by_watchFatalAfter", func(t *testing.T) {
		selfKey := key.NewNode().Public()
		v4Self := netip.MustParseAddr("100.64.0.1")
		var attempts atomic.Int32
		errCh := make(chan struct{}, 1)
		client := &local.Client{
			OmitAuth: true,
			Transport: tailscaleRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Path != "/localapi/v0/watch-ipn-bus" {
					return nil, fmt.Errorf("unexpected path: %s", req.URL.Path)
				}
				if attempts.Add(1) == 1 {
					pr, pw := io.Pipe()
					go func() {
						running := ipn.Running
						raw, _ := json.Marshal(ipn.Notify{
							State: &running,
							InitialStatus: &ipnstate.Status{
								BackendState:   "Running",
								MagicDNSSuffix: "example.ts.net",
								Self:           &ipnstate.PeerStatus{ID: "self", NodeID: 1, PublicKey: selfKey, TailscaleIPs: []netip.Addr{v4Self}},
							},
						})
						_, _ = pw.Write(append(raw, '\n'))
						_ = pw.Close()
					}()
					return &http.Response{StatusCode: http.StatusOK, Body: pr}, nil
				}
				// Hang indefinitely on reconnect open until subCtx is cancelled!
				<-req.Context().Done()
				return nil, req.Context().Err()
			}),
		}
		b := &tailscaleBackend{
			client:            client,
			watchBackoffMin:   15 * time.Millisecond,
			watchBackoffMax:   30 * time.Millisecond,
			watchHealthyAfter: time.Second,
			watchFatalAfter:   120 * time.Millisecond,
		}
		t.Cleanup(b.close)
		start := time.Now()
		if err := b.startWatcher(context.Background(), client, false, func(state, _ string) {
			if state == "error" {
				select {
				case errCh <- struct{}{}:
				default:
				}
			}
		}); err != nil {
			t.Fatal(err)
		}
		select {
		case <-errCh:
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Fatalf("hung WatchIPNBus open took %v, expected <= watchFatalAfter (~120ms)", elapsed)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("hung WatchIPNBus open exceeded watchFatalAfter without reporting error")
		}
	})
}
