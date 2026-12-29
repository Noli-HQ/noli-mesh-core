package mesh

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const pairLifetime = 120 * time.Second

type Pairing struct {
	RequestID  string  `json:"request_id"`
	PeerID     string  `json:"peer_id"`
	InstanceID string  `json:"instance_id"`
	Name       string  `json:"name"`
	Direction  string  `json:"direction"`
	Code       string  `json:"code"`
	State      string  `json:"state"`
	ExpiresMS  int64   `json:"expires_ms"`
	Error      *string `json:"error"`
}

type pendingPair struct {
	view      Pairing
	spki      []byte
	conn      net.Conn
	decision  chan string
	confirmed bool
	// role is the host's choice, set only by approval of this request.
	role string
	// The earliest moment the other side's window can end. A target starts its
	// window when it receives the offer, after the controller sent it but before
	// the controller learns its own ExpiresMS, so a target closing at its window
	// end is an expiry from the controller's point of view too.
	peerExpiresMS int64
}

type Status struct {
	ShareAPI    uint32         `json:"share_api,omitempty"`
	Tailnet     string         `json:"tailnet,omitempty"`
	Friends     *FriendsStatus `json:"friends,omitempty"`
	Enabled     bool           `json:"enabled"`
	State       string         `json:"state"`
	AuthURL     *string        `json:"auth_url"`
	Error       *string        `json:"error"`
	InstanceID  string         `json:"instance_id"`
	Name        string         `json:"name"`
	Peers       []Peer         `json:"peers"`
	Servers     []PairedServer `json:"servers"`
	Controllers []Controller   `json:"controllers"`
	Pairings    []Pairing      `json:"pairings"`
	ContextAPI  uint32         `json:"context_api"`
	// StateReset names why protected state was replaced by a new identity
	// (StateReset* constants). Empty for desktop state and after acknowledgement.
	StateReset string `json:"state_reset,omitempty"`
}

type networkRun struct {
	tailnet        string
	mtu            string
	friendsChanged chan struct{}
	friendsDone    chan struct{}
	backend        networkBackend
	identity       tls.Certificate
	id             string
	ctx            context.Context
	cancel         context.CancelFunc
	started        chan struct{}
	// Signalled each time the run comes online, so discovery runs then rather than waiting
	// for its next interval. Before the first netmap a pass would find nobody.
	online chan struct{}
	server *http.Server
	// Set under Node.mu once protected tsnet state failed to persist; the run
	// stays unavailable until replaced.
	storageFailed bool
	// Under Node.mu: peer ID to the instance that advertised sharing this run.
	sharePeers map[string]string
	// Under Node.mu: remote peer-arrival wakeup channels for WaitServer.
	peerWaiters  map[string]chan struct{}
	peerNotifies bool
	// Monotonic sequence generator for snapshots, probe dials, and removals.
	probeSeq atomic.Uint64
	// Under Node.mu: per-peer monotonic sequence tracking, removal tombstones,
	// discovery caches, arrival retries, and paired recovery tracking.
	peerSeq             map[string]uint64
	seqEvictionFloor    uint64
	peerRemovedSeq      map[string]uint64
	tombstoneFloor      uint64
	peerChangedSeq      map[string]uint64
	changedSeqFloor     uint64
	staleReachable      map[string]struct{}
	negCache            map[string]negCacheEntry
	offlineBackoff      map[string]time.Time
	targetRetries       map[string]targetRetryEntry
	restartFollowUps    bool
	controlOnlinePaired map[string]bool
	// Ordered coalescing peer-event mailbox and bounded continuation backlog for
	// discoveryLoop (both guarded by peerEvMu).
	peerEvMu          sync.Mutex
	peerEvReconcile   bool
	peerEvPending     map[string]peerEvKind
	continuationQueue []string
	continuationSet   map[string]struct{}
	peerEvWake        chan struct{}
	// Rotating cursors for targeted and full Tier-2 fairness across large tailnets (guarded by Node.discovery).
	targetCursor    string
	fullTier2Cursor string
	// Count of auto-pass lock attempts (diagnostics & backoff regression tests).
	autoPassAttempts atomic.Int64
	// Foreground pass coordination & manual preemption (guarded by passMu).
	passMu         sync.Mutex
	manualWaiting  int
	manualActive   *manualDiscoveryFlight
	onManualJoin   func() // test hook invoked when a manual caller joins an active flight
	autoPassCancel context.CancelFunc
	autoPreempted  *atomic.Bool
	passDone       chan struct{}
	// Coordinated bounded background fallback for !peer.Online peers (guarded by bgMu).
	bgMu                sync.Mutex
	bgRunning           bool
	bgStopped           bool
	bgPendingFull       bool
	bgPendingManual     bool
	bgManualWake        bool
	bgManualSeq         uint64
	bgProbeStaleOnFull  bool
	bgOverflowSweep     bool
	bgOverflowWavesLeft int
	bgPendingTargets    map[string]struct{}
	bgRetryTargets      map[string]struct{}
	bgActiveCancel      context.CancelFunc
	bgCursor            string
	bgRetryCursor       string
	bgPendingCursor     string
	bgWg                sync.WaitGroup
	// Android SetNetwork deduplication: networkMu serializes backend
	// networkChanged() kicks outside Node.mu; notifiedGen and networkEpoch are
	// guarded by Node.mu.
	networkMu    sync.Mutex
	notifiedGen  uint64
	networkEpoch uint64
	// Dedicated persistent noli-mux/1 registry (lock order: Node.mu -> muxMu -> sess.mu -> stream.mu -> ctrlMu).
	muxMu                    sync.Mutex
	muxClosed                bool
	muxEpoch                 uint64
	muxPeerEpoch             map[string]uint64
	outboundMux              map[string]*muxSession
	outboundMuxDraining      map[string]map[*muxSession]struct{}
	outboundMuxTotal         int
	outboundMuxDialing       map[string]*muxDialFlight
	muxUnsupported           map[string]muxUnsupportedEntry
	inboundMux               map[string]map[*muxSession]struct{}
	inboundMuxTotal          int
	inboundMuxStreamsTotal   int
	inboundMuxStreamsPerPeer map[string]int
}

type Node struct {
	shareDevices    map[string]int
	shareIngress    map[net.Conn]struct{}
	shareCount      int
	friends         FriendsStatus
	friendsEnabled  bool
	friendsRevision uint64
	friendsCancel   context.CancelFunc
	// mu wakes status and WaitServer waiters on status-relevant mutations via
	// Unlock(); read-only and internal-bookkeeping critical sections release
	// via unlockQuiet() (events.go).
	mu        stateMutex
	lifecycle lifecycleLock
	discovery sync.Mutex
	store     *stateStore
	disk      diskState
	identity  tls.Certificate
	id        string
	name      string
	host      Host
	state     string
	authURL   *string
	lastError *string
	// discoveryWarning is runtime-only and never replaces lastError.
	discoveryWarning *string
	// carried holds the peers the last discovery pass kept without finishing
	// their probes; each is kept that way for one pass at most. Guarded by discovery.
	carried map[string]bool
	// undispatched tracks consecutive passes where an eligible foreground peer
	// was not dispatched (bounded by maxUndispatchedGrace). Guarded by discovery.
	undispatched map[string]int
	// discoveryDeadline replaces the 8 s pass bound when set (tests). Guarded by discovery.
	discoveryDeadline time.Duration
	// Test overrides for discovery intervals/timeouts (0 uses production defaults).
	discoverySweep          time.Duration
	discoveryNegTTL         time.Duration
	discoveryOfflineBackoff time.Duration
	discoveryFallbackBudget time.Duration
	discoveryProbeTimeout   time.Duration
	discoveryRetryDelays    []time.Duration
	discoveryLoopRetryMin   time.Duration
	discoveryLoopRetryMax   time.Duration
	discoveryPairedMin      time.Duration
	discoveryPairedMax      time.Duration
	run                     *networkRun
	pairs                   map[string]*pendingPair
	connections             map[net.Conn]struct{}
	inbound                 map[string]map[net.Conn]struct{}
	outbound                map[string]map[net.Conn]struct{}
	contextActive           int
	closed                  bool
	controller              bool
	// udpPort caches the last locally bound Tailscale UDP port in memory across
	// Suspend/Resume (cleared on Logout). Guarded by mu.
	udpPort uint16
	// newBackend builds each run's network backend from this node's store.
	newBackend func() networkBackend
	// suspended is set by Suspend until Resume, Enable, Disconnect or Logout.
	// stopping is closed once every run stopped for suspension has fully
	// stopped. Both are guarded by mu.
	suspended bool
	stopping  chan struct{}
	// eventSeq numbers distinct status snapshots for WaitStatus; eventKey is
	// the encoding of the last numbered one. Guarded by mu.
	eventSeq uint64
	eventKey []byte
	// replacing is set while Enable or SetFriends swaps an old run for a new
	// one under lifecycle, so WaitServer does not report a false ErrOffline.
	// Guarded by mu.
	replacing bool
	// waitServerPoll overrides WaitServer's 250 ms fallback interval in tests.
	// Guarded by mu.
	waitServerPoll time.Duration
	// onSuspendReclaim overrides debug.FreeOSMemory after a suspended run stops
	// (tests only). Guarded by mu.
	onSuspendReclaim func()
	// Test overrides for noli-mux/1 timers and hooks (0/nil uses production defaults).
	// Guarded by mu.
	muxKeepaliveInterval   time.Duration
	muxKeepaliveTimeout    time.Duration
	muxClientIdleTimeout   time.Duration
	muxServerIdleTimeout   time.Duration
	muxWriteTimeout        time.Duration
	muxFlushInactivity     time.Duration
	muxFlushMaxDuration    time.Duration
	muxFinDrainTimeout     time.Duration
	muxLivenessWindow      time.Duration
	muxLivenessStaleAge    time.Duration
	muxUnsupportedTTL      time.Duration
	muxMaxInboundSessions  int
	muxMaxOutboundSessions int
	muxForceLegacyDial     bool
	muxOnAcceptDelay       func()
}

// Option configures Open and OpenController.
type Option func(*openOptions)

type openOptions struct {
	protector    KeyProtector
	protectorSet bool
}

// WithKeyProtector seals the identity, grants and tsnet state under data keys
// wrapped by protector instead of the desktop plaintext files. A nil protector
// makes opening fail rather than fall back to plaintext.
func WithKeyProtector(protector KeyProtector) Option {
	return func(o *openOptions) { o.protector, o.protectorSet = protector, true }
}

func openNode(dir, name string, host Host, controller bool, options []Option) (*Node, error) {
	var opts openOptions
	for _, option := range options {
		option(&opts)
	}
	if opts.protectorSet && opts.protector == nil {
		return nil, &protectedError{kind: ErrKeyUnavailable, cause: errors.New("nil key protector")}
	}
	store, state, err := openStore(dir, opts.protector)
	if err != nil {
		return nil, err
	}
	// Finish an interrupted reset before any backend can reuse old credentials.
	resetCleared := false
	if state.ResetPending {
		if err := store.clearTailscale(); err != nil {
			store.close()
			return nil, err
		}
		state.ResetPending = false
		resetCleared = true
	}
	identity, id, err := loadIdentity(&state)
	if err != nil {
		store.close()
		return nil, err
	}
	if controller && len(state.Incoming) != 0 {
		store.close()
		return nil, fmt.Errorf("mesh state holds incoming controller grants: %w", ErrControllerOnly)
	}
	if err := store.finalizeOpen(state, resetCleared); err != nil {
		store.close()
		return nil, err
	}
	h := &Node{store: store, disk: state, identity: identity, id: id, name: cleanName(name), host: host,
		state: "disabled", pairs: map[string]*pendingPair{}, connections: map[net.Conn]struct{}{},
		inbound: map[string]map[net.Conn]struct{}{}, outbound: map[string]map[net.Conn]struct{}{}, controller: controller}
	if friendsSupported {
		if _, ok := host.(FriendsHost); ok && !controller && opts.protector == nil {
			public, _, err := readPrivateFile(filepath.Join(dir, "public-name"), 63)
			if err != nil || len(public) > 0 && !validPublicName(string(public)) {
				store.close()
				return nil, ErrStateUnreadable
			}
			h.friends = FriendsStatus{State: "off", PublicName: string(public)}
		}
	}
	h.newBackend = func() networkBackend {
		b := store.newBackend(h.name)
		h.mu.Lock()
		publicName := h.friends.PublicName
		udpPort := h.udpPort
		h.mu.unlockQuiet()
		if tb, ok := b.(*tailscaleBackend); ok {
			if publicName != "" {
				tb.server.Hostname = publicName
			}
			if udpPort != 0 {
				tb.server.Port = udpPort
			}
		}
		return b
	}
	return h, nil
}

func (h *Node) status() Status {
	h.mu.Lock()
	s, changed := h.statusLocked()
	if changed {
		h.mu.Unlock()
	} else {
		h.mu.unlockQuiet()
	}
	return s
}

func (h *Node) statusLocked() (Status, bool) {
	expired := h.expireLocked()
	s := Status{Enabled: h.disk.Enabled, State: h.state, AuthURL: h.authURL, Error: h.lastError,
		InstanceID: h.id, Name: h.name, Peers: []Peer{}, Servers: []PairedServer{}, Controllers: []Controller{}, Pairings: []Pairing{},
		StateReset: h.disk.StateReset}
	if h.friends.State != "" {
		f := h.friends
		s.Friends = &f
	}
	if s.Error == nil && h.state == "online" {
		s.Error = h.discoveryWarning
	}
	if _, ok := h.host.(ShareHost); ok && !h.controller {
		s.ShareAPI = 1
		if h.run != nil && h.state == "online" {
			s.Tailnet = h.run.tailnet
		}
	}
	if _, supported := h.host.(ContextHost); supported {
		s.ContextAPI = 1
	}
	for _, peer := range h.disk.Peers {
		_, paired := h.disk.Outgoing[peer.InstanceID]
		peer.Paired = paired
		s.Peers = append(s.Peers, peer)
	}
	for _, grant := range h.disk.Outgoing {
		s.Servers = append(s.Servers, grant.PairedServer)
	}
	for _, grant := range h.disk.Incoming {
		controller := grant.Controller
		s.Controllers = append(s.Controllers, controller)
	}
	for _, p := range h.pairs {
		s.Pairings = append(s.Pairings, p.view)
	}
	sort.Slice(s.Peers, func(i, j int) bool { return s.Peers[i].PeerID < s.Peers[j].PeerID })
	sort.Slice(s.Servers, func(i, j int) bool { return s.Servers[i].InstanceID < s.Servers[j].InstanceID })
	sort.Slice(s.Controllers, func(i, j int) bool { return s.Controllers[i].ControllerID < s.Controllers[j].ControllerID })
	sort.Slice(s.Pairings, func(i, j int) bool { return s.Pairings[i].RequestID < s.Pairings[j].RequestID })
	return s, expired
}

func (h *Node) expireLocked() bool {
	now := time.Now().UnixMilli()
	changed := false
	for id, p := range h.pairs {
		if now >= p.view.ExpiresMS && (p.view.State == "pending" || p.view.State == "approved") {
			p.view.State, p.view.Code = "expired", ""
			_ = forceCloseConn(p.conn)
			changed = true
		}
		if now >= p.view.ExpiresMS+int64(pairLifetime/time.Millisecond) {
			delete(h.pairs, id)
			changed = true
		}
	}
	return changed
}

func sameOptString(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func (h *Node) enable(interactive bool) error {
	h.lifecycle.Lock()
	defer h.lifecycle.Unlock()
	h.settle()
	h.mu.Lock()
	if h.closed {
		h.mu.unlockQuiet()
		return ErrClosed
	}
	if h.disk.ResetPending {
		h.mu.unlockQuiet()
		return errors.New("local Tailscale reset is incomplete; retry Log out and reset before signing in")
	}
	if h.run != nil && h.state != "error" && !(interactive && h.state == "needs_login") {
		h.suspended = false
		h.mu.unlockQuiet()
		return nil
	}
	if err := networkReady(); err != nil {
		h.mu.unlockQuiet()
		return err
	}
	old := h.run
	changed := false
	if !h.disk.Enabled {
		h.disk.Enabled = true
		if err := h.store.save(h.disk); err != nil {
			if stateSaveCommitted(err) {
				message := err.Error()
				h.state, h.lastError = "error", &message
				h.mu.Unlock()
			} else {
				h.disk.Enabled = false
				h.mu.unlockQuiet()
			}
			return err
		}
		changed = true
	}
	if old != nil {
		h.run = nil
		h.replacing = true
		old.closeAllMux(true)
		changed = true
	}
	h.suspended = false
	if changed {
		h.mu.Unlock()
	} else {
		h.mu.unlockQuiet()
	}
	if old != nil {
		h.stopRun(old)
	}
	h.startRun(h.newBackend(), interactive)
	return nil
}

func (h *Node) startRun(backend networkBackend, interactive bool) {
	h.startRunWithReservation(backend, interactive, nil)
}

func (h *Node) startRunWithReservation(backend networkBackend, interactive bool, reservation *tsnetMTUReservation) {
	ctx, cancel := context.WithCancel(context.Background())
	h.mu.Lock()
	mtu := desiredTunnelMTU(h.friendsEnabled)
	r := &networkRun{backend: backend, mtu: mtu, identity: h.identity, id: h.id, ctx: ctx, cancel: cancel, started: make(chan struct{}), online: make(chan struct{}, 1), peerEvWake: make(chan struct{}, 1)}
	controller := h.controller
	if notifier, ok := backend.(peerNotifierBackend); ok {
		r.peerNotifies = true
		notifier.setOnPeerChange(func(ev peerChangeEvent) {
			h.handlePeerChange(r, ev)
		})
	}
	if b, ok := backend.(*tailscaleBackend); ok {
		b.mtu = mtu
		b.setReservation(reservation)
		reservation = nil
		if h.friends.State != "" {
			r.friendsChanged = make(chan struct{}, 1)
			r.friendsDone = make(chan struct{})
			b.onSelf = r.wakeFriends
			go h.watchFriends(r, b)
		}
	} else {
		reservation.release()
		reservation = nil
	}
	_, shares := h.host.(ShareHost)
	if b, ok := backend.(*tailscaleBackend); ok && shares && !controller {
		b.onTailnet = func(suffix string) {
			h.mu.Lock()
			changed := r.tailnet != suffix
			r.tailnet = suffix
			if changed && h.run == r && h.state == "online" {
				h.mu.Unlock()
			} else {
				h.mu.unlockQuiet()
			}
		}
	}
	if b, ok := backend.(*tailscaleBackend); ok {
		b.onPort = func(port uint16) {
			h.mu.Lock()
			if h.run == r {
				h.udpPort = port
			}
			h.mu.unlockQuiet()
		}
	}

	h.mu.unlockQuiet()
	if !controller {
		h.newMeshServer(r)
	}
	h.mu.Lock()
	h.run, h.replacing, h.state, h.authURL, h.lastError = r, false, "starting", nil, nil
	h.discoveryWarning = nil
	h.mu.Unlock()
	go func() {
		err := backend.start(ctx, interactive, func(state, auth string) {
			h.mu.Lock()
			changed := false
			defer func() {
				if changed {
					h.mu.Unlock()
				} else {
					h.mu.unlockQuiet()
				}
			}()
			if h.run != r || r.storageFailed {
				return
			}
			if state == stateStorageFailed {
				// Fail closed: tsnet keeps only unsaved keys in memory, so no
				// Noli traffic may use this run until it is replaced.
				r.storageFailed = true
				message := "cannot persist protected Tailscale state; disconnect and reconnect to retry"
				h.state, h.authURL, h.lastError = "error", nil, &message
				h.closeConnectionsLocked()
				changed = true
				return
			}
			if h.onUpdateWhileSuspendedLocked(r, state) {
				changed = true
				return
			}
			var nextAuth *string
			if auth != "" && safeAuthURL(auth) {
				nextAuth = &auth
			}
			var nextErr *string
			switch state {
			case "error":
				message := "embedded Tailscale is unavailable"
				nextErr = &message
			case statePolicyRequiresLogs:
				message := policyRequiresLogsMessage
				nextErr = &message
			}
			if state != "online" && h.state == "online" {
				h.closeConnectionsLocked()
				changed = true
			}
			if state == "online" && h.state != "online" {
				select {
				case r.online <- struct{}{}:
				default:
				}
			}
			if state != h.state {
				r.wakeFriends()
				changed = true
			}
			if !sameOptString(h.authURL, nextAuth) || !sameOptString(h.lastError, nextErr) {
				changed = true
			}
			h.state, h.authURL, h.lastError = state, nextAuth, nextErr
		})
		close(r.started)
		if err != nil {
			message := "cannot start embedded Tailscale"
			if errors.Is(err, errConflictingTunnelMTU) {
				message = errConflictingTunnelMTU.Error()
			}
			h.runError(r, message)
			return
		}
		// A controller-only node never calls listen: no socket exists on the mesh
		// port, so peers' connections are refused by the userspace stack, and
		// discovery runs only when the caller asks.
		if ctx.Err() != nil || controller {
			return
		}
		listener, err := backend.listen()
		if err != nil {
			h.runError(r, "cannot listen on Tailscale")
			return
		}
		go h.discoveryLoop(r)
		if err := r.server.Serve(tls.NewListener(listener, r.serverTLS())); err != nil && ctx.Err() == nil && !errors.Is(err, http.ErrServerClosed) {
			h.runError(r, "Tailscale listener stopped")
		}
	}()
}

func (h *Node) newMeshServer(r *networkRun) {
	r.server = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { h.serveMesh(r, w, req) }),
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second,
		IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0),
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){
			muxALPN: func(_ *http.Server, conn *tls.Conn, _ http.Handler) {
				h.serveMux(r, conn)
			},
		},
		ConnState: func(c net.Conn, state http.ConnState) {
			h.mu.Lock()
			defer h.mu.unlockQuiet()
			switch state {
			case http.StateNew:
				if h.run != r || len(h.connections) >= 512 {
					_ = forceCloseConn(c)
				} else {
					h.connections[c] = struct{}{}
				}
			case http.StateClosed:
				delete(h.connections, c)
			}
		},
	}
}

func (h *Node) runError(r *networkRun, message string) {
	h.mu.Lock()
	if h.run == r && !r.storageFailed {
		h.state = "error"
		h.lastError = &message
		h.closeConnectionsLocked()
		r.wakeFriends()
		h.mu.Unlock()
		return
	}
	h.mu.unlockQuiet()
}
func (h *Node) closeConnectionsLocked() {
	if h.friendsEnabled {
		h.resetFriendsLocked("needs_login")
	}
	if h.run != nil {
		h.run.closeAllMux(false)
	}
	for conn := range h.connections {
		_ = forceCloseConn(conn)
	}
	for conn := range h.shareIngress {
		_ = forceCloseConn(conn)
	}
	for _, p := range h.pairs {
		if p.view.State == "pending" || p.view.State == "approved" {
			p.view.State, p.view.Code = "rejected", ""
			_ = forceCloseConn(p.conn)
		}
	}
	h.disk.Peers = offlinePeers(h.disk.Peers, h.remembersPeerLocked)
}

// remembersPeerLocked reports whether peer stays listed while it is not
// available: it holds a grant in either direction or has a pairing in status.
// Discovery lists every other peer only while it answers.
func (h *Node) remembersPeerLocked(peer Peer) bool {
	if h.disk.pairedWith(peer.InstanceID) {
		return true
	}
	for _, p := range h.pairs {
		if p.view.InstanceID == peer.InstanceID {
			return true
		}
	}
	return false
}

// offlinePeers is peers marked offline, keeping only those remember accepts.
func offlinePeers(peers map[string]Peer, remember func(Peer) bool) map[string]Peer {
	result := make(map[string]Peer, len(peers))
	for id, peer := range peers {
		if remember(peer) {
			peer.Online = false
			result[id] = peer
		}
	}
	return result
}
func (h *Node) stopRun(r *networkRun) {
	r.cancel()
	r.stopBgFallback()
	r.closeAllMux(true)
	h.mu.Lock()
	h.closeConnectionsLocked()
	h.mu.Unlock()
	<-r.started
	if r.server != nil {
		r.server.Close()
	}
	// ListenFunnel waits for Running on tsnet's own context. Close the backend
	// to release that wait before joining the worker.
	r.backend.close()
	if r.friendsDone != nil {
		<-r.friendsDone
	}
	r.bgWg.Wait()
}
func (h *Node) disconnect() error {
	h.lifecycle.Lock()
	defer h.lifecycle.Unlock()
	h.mu.Lock()
	oldEnabled := h.disk.Enabled
	h.disk.Enabled = false
	oldPeers := h.disk.Peers
	h.disk.Peers = offlinePeers(oldPeers, h.remembersPeerLocked)
	err := h.store.save(h.disk)
	if err != nil && !stateSaveCommitted(err) {
		h.disk.Enabled = oldEnabled
		h.disk.Peers = oldPeers
		h.mu.unlockQuiet()
		return err
	}
	r := h.run
	h.run, h.state, h.authURL, h.lastError = nil, "disabled", nil, nil
	h.suspended = false
	if err != nil {
		message := err.Error()
		h.lastError = &message
	}
	if r != nil {
		r.closeAllMux(true)
	}
	h.closeConnectionsLocked()
	h.mu.Unlock()
	if r != nil {
		h.stopRun(r)
	}
	return err
}

func (h *Node) logout() error {
	h.lifecycle.Lock()
	defer h.lifecycle.Unlock()
	// A run Suspend left stopping must be gone before its state is removed.
	h.settle()
	state := diskState{Version: 1, ResetPending: true, Outgoing: map[string]outgoingGrant{}, Incoming: map[string]incomingGrant{}, Peers: map[string]Peer{}}
	var err error
	state.Key, state.Certificate, err = makeIdentity()
	if err != nil {
		return err
	}
	identity, id, err := loadIdentity(&state)
	if err != nil {
		return err
	}
	// Protected stores seal the new identity under a new key generation, so
	// that pruning the old platform key makes every earlier sealed copy,
	// including flash remnants, unreadable.
	next, err := h.store.newKey()
	if err != nil {
		return err
	}
	h.mu.Lock()
	if h.closed {
		h.mu.unlockQuiet()
		return ErrClosed
	}
	err = h.store.rotate(state, next)
	if err != nil && !stateSaveCommitted(err) {
		h.mu.unlockQuiet()
		// The unused generation encrypts nothing; Open prunes it once the
		// current document is known durable.
		return err
	}
	r := h.run
	h.run, h.state, h.authURL, h.lastError = nil, "disabled", nil, nil
	h.udpPort = 0
	h.suspended = false
	if r != nil {
		r.closeAllMux(true)
	}
	h.closeConnectionsLocked()
	h.disk, h.identity, h.id = state, identity, id
	h.pairs = map[string]*pendingPair{}
	h.mu.Unlock()
	if r != nil {
		// Revoke locally first. Provider logout is best effort and bounded;
		// lack of internet must not retain credentials or prevent a reset.
		r.cancel()
		<-r.started
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = r.backend.logout(ctx)
		cancel()
		h.stopRun(r)
	}
	// Prune only once the new document is durable: if its directory sync
	// failed, a crash can still bring back the previous document, which then
	// needs its key. Open finishes the reset either way.
	if clearErr := h.store.clearTailscale(); clearErr != nil {
		err = errors.Join(err, clearErr)
	} else if err == nil {
		if pruneErr := h.store.prune(); pruneErr != nil {
			// The key failed after the commit point: the old identity, pairings
			// and streams are already gone, so this is not an unchanged failure.
			err = &resetIncompleteError{cause: pruneErr}
		} else {
			h.mu.Lock()
			h.disk.ResetPending = false
			err = h.store.save(h.disk)
			if err != nil && !stateSaveCommitted(err) {
				h.disk.ResetPending = true
			}
			h.mu.unlockQuiet()
		}
	}
	if err != nil {
		h.mu.Lock()
		message := err.Error()
		h.lastError = &message
		h.mu.Unlock()
	}
	return err
}

// acknowledgeStateReset clears a reported StateReset condition.
func (h *Node) acknowledgeStateReset() error {
	h.mu.Lock()
	changed := false
	defer func() {
		if changed {
			h.mu.Unlock()
		} else {
			h.mu.unlockQuiet()
		}
	}()
	if h.closed {
		return ErrClosed
	}
	if h.disk.StateReset == "" {
		return nil
	}
	old := h.disk.StateReset
	h.disk.StateReset = ""
	err := h.store.save(h.disk)
	if err != nil && !stateSaveCommitted(err) {
		h.disk.StateReset = old
		return err
	}
	changed = true
	return err
}

func (h *Node) close() {
	h.lifecycle.Lock()
	defer h.lifecycle.Unlock()
	h.mu.Lock()
	h.closed = true
	r := h.run
	h.run = nil
	if r != nil {
		r.closeAllMux(true)
	}
	h.closeConnectionsLocked()
	h.mu.Unlock()
	if r != nil {
		h.stopRun(r)
	}
	h.settle()
	// Release the lock under mu: every state write holds mu and is refused
	// once the store is closed, so a call that raced Close cannot overwrite
	// state that another node has since opened from the same directory.
	h.mu.Lock()
	h.store.close()
	h.mu.unlockQuiet()
}

func (h *Node) currentRun() (*networkRun, error) {
	h.mu.Lock()
	defer h.mu.unlockQuiet()
	if h.run == nil || h.state != "online" {
		return nil, ErrOffline
	}
	return h.run, nil
}
