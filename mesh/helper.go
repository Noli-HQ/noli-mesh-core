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
	"net/netip"
	"path/filepath"
	"slices"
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
	transport TransportKind
	slotGen   uint64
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

type TailscaleStatus struct {
	Enabled    bool    `json:"enabled"`
	State      string  `json:"state"`
	ControlURL string  `json:"control_url,omitempty"`
	Tailnet    string  `json:"tailnet,omitempty"`
	AuthURL    *string `json:"auth_url"`
	Error      *string `json:"error"`
}

type LANStatus struct {
	Enabled            bool                  `json:"enabled"`
	State              string                `json:"state"`
	Port               uint16                `json:"port,omitempty"`
	PairingWindowUntil int64                 `json:"pairing_window_until,omitempty"`
	CurrentNetworks    []LANNetworkCandidate `json:"current_networks,omitempty"`
	TrustedNetworks    []TrustedNetwork      `json:"trusted_networks,omitempty"`
	Error              *string               `json:"error"`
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
	StateReset string          `json:"state_reset,omitempty"`
	Tailscale  TailscaleStatus `json:"tailscale"`
	LAN        LANStatus       `json:"lan"`
}

type lanBoundListener struct {
	ln          net.Listener
	ifaceIndex  int
	ifaceSubnet netip.Prefix
}

type lanPeerEntry struct {
	instanceID string
	name       string
	tag        string
	addrs      []string
	ifaceIndex int
	lastSeen   time.Time
	lanGen     uint64
	unpaired   bool
}

type tsSlot struct {
	gen            uint64
	ctx            context.Context
	cancel         context.CancelFunc
	started        chan struct{}
	done           chan struct{}
	wg             sync.WaitGroup
	stopped        bool
	controlURL     string
	tailnet        string
	mtu            string
	storageFailed  bool
	backend        networkBackend
	listener       net.Listener
	friendsChanged chan struct{}
	friendsDone    chan struct{}
}

type lanCandidateEntry struct {
	tag         string
	pairingOpen bool
	addrs       []string
	ifaceIndex  int
	lanGen      uint64
	lastSeen    time.Time
}

type lanBindTuple struct {
	fingerprintID string
	ifaceIndex    int
	localIP       netip.Addr
	subnet        netip.Prefix
}

type lanSlot struct {
	gen            uint64
	ctx            context.Context
	cancel         context.CancelFunc
	done           chan struct{}
	mu             sync.Mutex
	mdnsMu         sync.Mutex
	stopped        bool
	listeners      []lanBoundListener
	mdns           mdnsService
	bindTuples     []lanBindTuple
	listenOverride bool
	wg             sync.WaitGroup
}

type networkRun struct {
	identity tls.Certificate
	id       string
	ctx      context.Context
	cancel   context.CancelFunc
	// Signalled each time Tailscale comes online, so discovery runs then rather
	// than waiting for its next interval.
	online chan struct{}
	server *http.Server

	// Independent transport slots (guarded by Node.mu when mutating/swapping).
	ts        *tsSlot
	lan       *lanSlot
	monitorWg sync.WaitGroup

	// Two-table route state (guarded by Node.mu):
	// tsPeers is keyed by Tailscale PeerID; lanPeers is keyed by InstanceID.
	// rebuildPeersLocked projects both into canonical InstanceID-keyed h.disk.Peers.
	tsPeers       map[string]Peer
	lanPeers      map[string]lanPeerEntry
	lanCandidates map[string]lanCandidateEntry // keyed by daily mDNS tag, bound to lanGen
	// Generation-scoped LAN negative cache for Happy-Eyeballs dialing.
	lanNegCache map[lanNegKey]time.Time

	// Under Node.mu: peer ID to the instance that advertised sharing this run.
	sharePeers map[string]string
	// Under Node.mu: remote peer-arrival wakeup channels keyed by InstanceID for WaitServer.
	peerWaiters  map[string]chan struct{}
	peerNotifies bool
	// Monotonic sequence generator for snapshots, probe dials, and removals.
	probeSeq atomic.Uint64
	// Under Node.mu: per-peer monotonic sequence tracking, removal tombstones,
	// discovery caches, arrival retries, and paired recovery tracking (all keyed by PeerID).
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
	tsMuxEpoch               uint64
	lanMuxEpoch              uint64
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

type lanNegKey struct {
	lanGen     uint64
	ifaceIndex int
	instanceID string
	addr       string
}

func (r *networkRun) muxEpochForLocked(t TransportKind) uint64 {
	if t == TransportLAN {
		return r.lanMuxEpoch
	}
	return r.tsMuxEpoch
}

func (r *networkRun) tsBackendLocked() networkBackend {
	if r == nil || r.ts == nil {
		return nil
	}
	return r.ts.backend
}

func (r *networkRun) tsSlotLocked() *tsSlot {
	if r == nil {
		return nil
	}
	return r.ts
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

	// Independent transport states (mechanically replacing the legacy single h.state).
	// All guarded by mu.
	tsState            string
	tsAuthURL          *string
	tsLastError        *string
	lanState           string
	lanLastError       *string
	lanPort            uint16
	lanCurrentNetworks []LANNetworkCandidate
	lanPairingWinGen   uint64
	lanPairingWinUntil time.Time
	// lastError carries node-wide persistence/reset errors independent of transport.
	lastError *string
	// discoveryWarning is runtime-only (Tailscale) and never replaces lastError.
	discoveryWarning *string
	// nonCGNATWarning is tracked separately from discoveryWarning so discovery
	// passes computing withoutIPv4 never clobber the Headscale 100.64.0.0/10 warning.
	nonCGNATWarning *string
	// Monotonic generation counters (guarded by mu).
	nextTSGen  uint64
	nextLANGen uint64
	grantGen   map[string]uint64

	// carried holds the peers the last discovery pass kept without finishing
	// their probes; each is kept that way for one pass at most. Guarded by discovery.
	carried map[string]bool
	// undispatched tracks consecutive passes where an eligible foreground peer
	// was not dispatched (bounded by maxUndispatchedGrace). Guarded by discovery.
	undispatched map[string]int
	// discoveryDeadline replaces the 8 s pass bound when set (tests). Guarded by discovery.
	discoveryDeadline time.Duration
	// Test overrides for discovery intervals/timeouts (0 uses production defaults).
	discoverySweep            time.Duration
	discoveryNegTTL           time.Duration
	discoveryOfflineBackoff   time.Duration
	discoveryFallbackBudget   time.Duration
	discoveryProbeTimeout     time.Duration
	discoveryRetryDelays      []time.Duration
	discoveryLoopRetryMin     time.Duration
	discoveryLoopRetryMax     time.Duration
	discoveryPairedMin        time.Duration
	discoveryPairedMax        time.Duration
	run                       *networkRun
	pairs                     map[string]*pendingPair
	connections               map[net.Conn]connMeta
	inbound                   map[string]map[net.Conn]struct{}
	outbound                  map[string]map[net.Conn]struct{}
	contextActive             int
	closed                    bool
	controller                bool
	localOnly                 bool
	containerBrokerConfigured bool
	containers                containerState
	// udpPort caches the last locally bound Tailscale UDP port in memory across
	// Suspend/Resume (cleared on Logout). Guarded by mu.
	udpPort uint16
	// newBackend builds each Tailscale slot's network backend from this node's store.
	newBackend func() networkBackend
	// Optional test hook overriding per-interface LAN evaluation.
	evaluateLANInterfaces func([]byte, []TrustedNetwork) []interfaceTrustDecision
	// Optional test hook overriding LAN listener port (0 uses meshPort 7443 with :0 fallback).
	lanListenAddrOverride string
	// Optional test hook overriding outbound LAN TCP dialing in unit tests.
	lanDial func(context.Context, string) (net.Conn, error)
	// Optional test hook disabling real multicast mDNS in unit tests.
	lanDisableMDNS bool
	// Optional test overrides for desktop LAN monitor and peer expiry timers.
	lanWatchInterval time.Duration
	lanPeerTTL       time.Duration
	lanExpiryTick    time.Duration
	// Optional deterministic test hook called before claimWinner locks winMu.
	onDialClaimWinner func()
	// Diagnostic counter and optional test hook for pinned LAN SPKI mismatches.
	lanSPKIMismatches atomic.Int64
	onLANSPKIMismatch func(instanceID, addr string)
	// LAN pre-auth & pairing rate limiters (guarded by lanRateMu).
	lanRateMu sync.Mutex
	lanRates  *lanRateState

	// suspended is set by Suspend until Resume, Enable, Disconnect or Logout.
	// stopping is closed once every run stopped for suspension has fully
	// stopped. Both are guarded by mu.
	suspended bool
	stopping  chan struct{}
	// eventSeq numbers distinct status snapshots for WaitStatus; eventKey is
	// the encoding of the last numbered one. Guarded by mu.
	eventSeq uint64
	eventKey []byte
	// replacing is set while Enable, SetControlServer or SetFriends swaps a run/slot
	// under lifecycle, so WaitServer does not report a false ErrOffline.
	// Guarded by mu.
	replacing bool
	// waitServerPoll overrides WaitServer's 250 ms fallback interval in tests.
	// Guarded by mu.
	waitServerPoll time.Duration
	// happyEyeballsHeadStart overrides the 200 ms LAN head start in tests.
	// Guarded by mu.
	happyEyeballsHeadStart time.Duration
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

// Named transport state predicates (mechanically replacing all legacy h.state checks).

func (h *Node) lanOnlineLocked(r *networkRun, gen uint64) bool {
	if h.run != r || r == nil || !h.disk.Enabled || h.lanState != "online" || r.lan == nil {
		return false
	}
	return gen == 0 || r.lan.gen == gen
}

func (h *Node) tsOnlineLocked(r *networkRun, gen uint64) bool {
	if h.run != r || r == nil || !h.disk.Enabled || h.tsState != "online" || r.ts == nil {
		return false
	}
	return gen == 0 || r.ts.gen == gen
}

func (h *Node) transportOnlineLocked(r *networkRun, t TransportKind, gen uint64) bool {
	switch t {
	case TransportLAN:
		return h.lanOnlineLocked(r, gen)
	case TransportTailscale:
		return h.tsOnlineLocked(r, gen)
	default:
		return false
	}
}

func (h *Node) anyOnlineLocked(r *networkRun) bool {
	return h.lanOnlineLocked(r, 0) || h.tsOnlineLocked(r, 0)
}

func (h *Node) tsNeedsLoginLocked() bool {
	return h.run != nil && h.run.ts != nil && h.tsState == "needs_login"
}

func (h *Node) tsPolicyRefusedLocked() bool {
	return h.run != nil && h.run.ts != nil && h.tsState == statePolicyRequiresLogs
}

func (h *Node) aggregateStateLocked() string {
	if h.lanState == "online" || h.tsState == "online" {
		return "online"
	}
	if h.suspended {
		if h.tsNeedsLoginLocked() || h.tsPolicyRefusedLocked() {
			return h.tsState
		}
		return "suspended"
	}
	if h.tsState != "" && h.tsState != "disabled" {
		return h.tsState
	}
	if h.lanState != "" && h.lanState != "disabled" {
		return h.lanState
	}
	return "disabled"
}

func (h *Node) grantGenLocked(instanceID string) uint64 {
	if h.grantGen == nil {
		return 0
	}
	return h.grantGen[instanceID]
}

func (h *Node) bumpGrantGenLocked(instanceID string) uint64 {
	if h.grantGen == nil {
		h.grantGen = make(map[string]uint64)
	}
	h.grantGen[instanceID]++
	return h.grantGen[instanceID]
}

// notifyPeerWaiterLocked wakes WaitServer callers waiting on instanceID.
func (h *Node) notifyPeerWaiterLocked(r *networkRun, instanceID string) {
	if r == nil || instanceID == "" || r.peerWaiters == nil {
		return
	}
	if ch := r.peerWaiters[instanceID]; ch != nil {
		close(ch)
		delete(r.peerWaiters, instanceID)
	}
}

// notifyPeerWaiterByPeerIDLocked wakes WaitServer callers for any paired server
// matching tailscale peerID, as well as grants whose PeerID is still empty
// (LAN-paired or post-SetControlServer/TailscaleSignOut) so they can resolve
// via pinned SPKI immediately on peer arrival.
func (h *Node) notifyPeerWaiterByPeerIDLocked(r *networkRun, peerID string) {
	if r == nil || peerID == "" || r.peerWaiters == nil {
		return
	}
	for instID, grant := range h.disk.Outgoing {
		if grant.PeerID == peerID || grant.PeerID == "" {
			h.notifyPeerWaiterLocked(r, instID)
		}
	}
}

// rebuildPeersLocked projects r.tsPeers (keyed by PeerID) and r.lanPeers (keyed
// by InstanceID) plus remembered entries into canonical InstanceID-keyed h.disk.Peers.
func (h *Node) rebuildPeersLocked() {
	r := h.run
	tsOnline := h.tsOnlineLocked(r, 0)
	lanOnline := h.lanOnlineLocked(r, 0)

	next := make(map[string]Peer, len(h.disk.Peers))
	// 1. Seed remembered peers as offline (preserving known PeerID and Name).
	for instID, existing := range h.disk.Peers {
		if h.remembersPeerLocked(existing) {
			p := existing
			p.InstanceID = instID
			p.Online = false
			p.Transports = nil
			next[instID] = p
		}
	}
	// 2. Overlay Tailscale peers from r.tsPeers in deterministic order
	// (Online: true before Online: false, then lexical PeerID) so multiple
	// entries for one InstanceID never flap on Go map iteration order.
	if r != nil && tsOnline {
		tsList := make([]Peer, 0, len(r.tsPeers))
		for _, tsPeer := range r.tsPeers {
			if tsPeer.InstanceID == "" {
				continue
			}
			if !tsPeer.Online && !h.remembersPeerLocked(tsPeer) {
				continue
			}
			tsList = append(tsList, tsPeer)
		}
		sort.Slice(tsList, func(i, j int) bool {
			if tsList[i].Online != tsList[j].Online {
				return tsList[i].Online
			}
			return tsList[i].PeerID < tsList[j].PeerID
		})
		for _, tsPeer := range tsList {
			instID := tsPeer.InstanceID
			cur, exists := next[instID]
			if !exists {
				cur = Peer{InstanceID: instID}
			}
			// Do not let an offline stale entry overwrite an already-online PeerID/Name.
			if !cur.Online || tsPeer.Online {
				if tsPeer.PeerID != "" {
					cur.PeerID = tsPeer.PeerID
				}
				if tsPeer.Name != "" {
					cur.Name = tsPeer.Name
				}
			} else if cur.PeerID == "" && tsPeer.PeerID != "" {
				cur.PeerID = tsPeer.PeerID
			}
			if tsPeer.Online {
				cur.Online = true
			}
			next[instID] = cur
		}
	}
	// 3. Overlay verified LAN peers from r.lanPeers (never erasing a known PeerID).
	if r != nil && lanOnline {
		for instID, lp := range r.lanPeers {
			if instID == "" || len(lp.addrs) == 0 {
				continue
			}
			cur, exists := next[instID]
			if !exists {
				cur = Peer{InstanceID: instID}
				if g, ok := h.disk.Outgoing[instID]; ok && g.PeerID != "" {
					cur.PeerID = g.PeerID
				}
			}
			if lp.name != "" {
				cur.Name = lp.name
			}
			cur.Online = true
			next[instID] = cur
		}
	}
	// Keep Transports nil on persisted h.disk.Peers (statusLocked populates it
	// dynamically from active transport tables) so h.disk matches state.json.
	for instID, p := range next {
		p.Transports = nil
		if p.PeerID == "" {
			if g, ok := h.disk.Outgoing[instID]; ok && g.PeerID != "" {
				p.PeerID = g.PeerID
			}
		}
		next[instID] = p
	}
	h.disk.Peers = next
}

// Option configures Open and OpenController.
type Option func(*openOptions)

type openOptions struct {
	protector    KeyProtector
	protectorSet bool
	localOnly    bool
}

// WithKeyProtector seals the identity, grants and tsnet state under data keys
// wrapped by protector instead of the desktop plaintext files. A nil protector
// makes opening fail rather than fall back to plaintext.
func WithKeyProtector(protector KeyProtector) Option {
	return func(o *openOptions) { o.protector, o.protectorSet = protector, true }
}

// WithLocalOnly loads the existing application identity and serves only local
// control and local container SSH without activating remote networking,
// listeners, discovery, or remote dialing. Saved remote configuration is
// preserved untouched on disk.
func WithLocalOnly() Option {
	return func(o *openOptions) { o.localOnly = true }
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
	// Finish an interrupted full reset or Tailscale-only reset before any
	// backend can reuse old credentials.
	resetCleared := false
	if state.ResetPending {
		if err := store.clearTailscale(); err != nil {
			store.close()
			return nil, err
		}
		state.ResetPending = false
		state.TailscaleResetPending = false
		resetCleared = true
	} else if state.TailscaleResetPending {
		if err := store.clearTailscale(); err != nil {
			store.close()
			return nil, err
		}
		state.TailscaleResetPending = false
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
	h := &Node{
		store:                     store,
		disk:                      state,
		identity:                  identity,
		id:                        id,
		name:                      cleanName(name),
		host:                      host,
		tsState:                   "disabled",
		lanState:                  "disabled",
		pairs:                     map[string]*pendingPair{},
		connections:               map[net.Conn]connMeta{},
		inbound:                   map[string]map[net.Conn]struct{}{},
		outbound:                  map[string]map[net.Conn]struct{}{},
		grantGen:                  map[string]uint64{},
		controller:                controller,
		localOnly:                 opts.localOnly,
		containerBrokerConfigured: initContainerHost(host),
	}
	if friendsSupported {
		if _, ok := host.(FriendsHost); ok && !controller && opts.protector == nil {
			public, _, err := readPrivateFile(filepath.Join(dir, "public-name"), 63)
			if err != nil || len(public) > 0 && !validPublicName(string(public)) {
				store.close()
				return nil, ErrStateUnreadable
			}
			initialFriendsState := "off"
			if state.ControlURL != "" {
				initialFriendsState = "unsupported"
			}
			h.friends = FriendsStatus{State: initialFriendsState, PublicName: string(public)}
		}
	}
	h.newBackend = func() networkBackend {
		b := store.newBackend(h.name)
		h.mu.Lock()
		publicName := h.friends.PublicName
		udpPort := h.udpPort
		controlURL := h.disk.ControlURL
		h.mu.unlockQuiet()
		if tb, ok := b.(*tailscaleBackend); ok {
			tb.controlURL = controlURL
			tb.server.ControlURL = effectiveControlURL(controlURL)
			if publicName != "" && controlURL == "" {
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
	aggState := h.aggregateStateLocked()
	tsOnline := h.tsOnlineLocked(h.run, 0)
	var tsTailnet string
	if h.run != nil && h.run.ts != nil && tsOnline {
		tsTailnet = h.run.ts.tailnet
	}
	effectiveWarning := h.nonCGNATWarning
	if effectiveWarning == nil {
		effectiveWarning = h.discoveryWarning
	}
	tsErr := h.tsLastError
	if tsErr == nil && tsOnline {
		tsErr = effectiveWarning
	}
	var aggErr *string
	switch {
	case h.lastError != nil:
		aggErr = h.lastError
	case h.tsLastError != nil:
		aggErr = h.tsLastError
	case h.lanLastError != nil:
		aggErr = h.lanLastError
	case tsOnline:
		aggErr = effectiveWarning
	}
	var aggAuth *string
	if h.tsAuthURL != nil {
		aggAuth = h.tsAuthURL
	}
	var pairingWinUntil int64
	if !h.lanPairingWinUntil.IsZero() && time.Now().Before(h.lanPairingWinUntil) && h.lanOnlineLocked(h.run, h.lanPairingWinGen) {
		pairingWinUntil = h.lanPairingWinUntil.UnixMilli()
	}

	s := Status{
		Enabled:     h.disk.Enabled,
		State:       aggState,
		AuthURL:     aggAuth,
		Error:       aggErr,
		InstanceID:  h.id,
		Name:        h.name,
		Peers:       []Peer{},
		Servers:     []PairedServer{},
		Controllers: []Controller{},
		Pairings:    []Pairing{},
		StateReset:  h.disk.StateReset,
		Tailscale: TailscaleStatus{
			Enabled:    h.disk.TailscaleEnabled,
			State:      h.tsState,
			ControlURL: h.disk.ControlURL,
			Tailnet:    tsTailnet,
			AuthURL:    h.tsAuthURL,
			Error:      tsErr,
		},
		LAN: LANStatus{
			Enabled:            h.disk.LAN.Enabled,
			State:              h.lanState,
			Port:               h.lanPort,
			PairingWindowUntil: pairingWinUntil,
			CurrentNetworks:    slices.Clone(h.lanCurrentNetworks),
			TrustedNetworks:    slices.Clone(h.disk.LAN.TrustedNetworks),
			Error:              h.lanLastError,
		},
	}
	if h.friends.State != "" {
		f := h.friends
		s.Friends = &f
	}
	if _, ok := h.host.(ShareHost); ok && !h.controller {
		s.ShareAPI = 1
		if tsOnline {
			s.Tailnet = tsTailnet
		}
	}
	if _, supported := h.host.(ContextHost); supported {
		s.ContextAPI = 1
	}
	lanOnline := h.lanOnlineLocked(h.run, 0)
	for _, peer := range h.disk.Peers {
		_, paired := h.disk.Outgoing[peer.InstanceID]
		peer = clonePeer(peer)
		peer.Paired = paired
		if h.run != nil {
			var transports []string
			if lanOnline {
				if lp, ok := h.run.lanPeers[peer.InstanceID]; ok && len(lp.addrs) > 0 {
					transports = append(transports, "lan")
				}
			}
			if tsOnline && peer.PeerID != "" {
				if tp, ok := h.run.tsPeers[peer.PeerID]; ok && tp.Online && tp.InstanceID == peer.InstanceID {
					transports = append(transports, "tailscale")
				}
			}
			peer.Transports = normalizeTransports(transports)
		}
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
	sort.Slice(s.Peers, func(i, j int) bool { return s.Peers[i].InstanceID < s.Peers[j].InstanceID })
	sort.Slice(s.Servers, func(i, j int) bool { return s.Servers[i].InstanceID < s.Servers[j].InstanceID })
	sort.Slice(s.Controllers, func(i, j int) bool { return s.Controllers[i].ControllerID < s.Controllers[j].ControllerID })
	sort.Slice(s.Pairings, func(i, j int) bool { return s.Pairings[i].RequestID < s.Pairings[j].RequestID })
	if h.localOnly {
		s.Enabled = false
		s.State = "disabled"
		s.AuthURL = nil
		s.Tailscale.Enabled = false
		s.Tailscale.State = "disabled"
		s.Tailscale.AuthURL = nil
		s.LAN.Enabled = false
		s.LAN.State = "disabled"
		s.LAN.Port = 0
		s.LAN.PairingWindowUntil = 0
		s.LAN.CurrentNetworks = nil
	}
	return s, expired
}

func (h *Node) expireLocked() bool {
	now := time.Now()
	nowMS := now.UnixMilli()
	changed := false
	for id, p := range h.pairs {
		if nowMS >= p.view.ExpiresMS && (p.view.State == "pending" || p.view.State == "approved") {
			p.view.State, p.view.Code = "expired", ""
			_ = forceCloseConn(p.conn)
			changed = true
		}
		if nowMS >= p.view.ExpiresMS+int64(pairLifetime/time.Millisecond) {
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

// finishPendingTailscaleResetLocked clears any lingering tailscale/ state
// while holding h.lifecycle (called outside h.mu) before tsSlot may start.
func (h *Node) finishPendingTailscaleReset() error {
	h.mu.Lock()
	pending := h.disk.TailscaleResetPending
	h.mu.unlockQuiet()
	if !pending {
		return nil
	}
	if err := h.store.clearTailscale(); err != nil {
		h.mu.Lock()
		msg := err.Error()
		h.tsState = "error"
		h.tsLastError = &msg
		h.mu.Unlock()
		return err
	}
	h.mu.Lock()
	h.disk.TailscaleResetPending = false
	err := h.store.save(h.disk)
	if err != nil && !stateSaveCommitted(err) {
		h.disk.TailscaleResetPending = true
		msg := err.Error()
		h.tsState = "error"
		h.tsLastError = &msg
		h.mu.Unlock()
		return err
	}
	h.mu.unlockQuiet()
	return nil
}

func (h *Node) enable(interactive bool) error {
	return h.enableInternal(interactive, "")
}

func (h *Node) enableInternal(interactive bool, authKey string) error {
	if h.localOnly {
		return ErrLocalOnly
	}
	h.lifecycle.Lock()
	defer h.lifecycle.Unlock()
	h.settle()
	if authKey != "" {
		if err := validateAuthKey(authKey); err != nil {
			return err
		}
	}
	h.mu.Lock()
	if h.closed {
		h.mu.unlockQuiet()
		return ErrClosed
	}
	if h.disk.ResetPending {
		h.mu.unlockQuiet()
		return errors.New("local Tailscale reset is incomplete; retry Log out and reset before signing in")
	}
	if authKey != "" && (h.tsState == "online" || h.tsState == "needs_approval" ||
		(h.tsState == "disabled" && !h.disk.TailscaleResetPending && h.store != nil && h.store.hasTailscaleState())) {
		h.mu.unlockQuiet()
		return ErrAlreadyEnrolled
	}
	// Decide which transports should run:
	// - interactive (Login) or authKey always enables Tailscale (leaving LAN untouched).
	// - non-interactive Enable(false) starts Tailscale if TailscaleEnabled is true
	//   OR if neither transport is enabled yet (preserving legacy first-run behavior).
	//   If LAN is enabled and TailscaleEnabled is false (LAN-only mode), Tailscale stays disabled.
	wantTS := h.disk.TailscaleEnabled || interactive || authKey != "" || !h.disk.LAN.Enabled
	wantLAN := h.disk.LAN.Enabled
	if wantTS {
		if err := networkReady(); err != nil {
			h.mu.unlockQuiet()
			return err
		}
	}

	// Fast no-op when every requested transport is already active in a healthy state.
	needStartTS := wantTS && (h.run == nil || h.run.ts == nil || h.tsState == "disabled" || h.tsState == "error" || h.tsState == "suspended" ||
		((interactive || authKey != "") && h.tsState == "needs_login") ||
		(authKey != "" && h.tsState == "starting"))
	needStartLAN := wantLAN && (h.run == nil || h.run.lan == nil || h.lanState == "disabled" || h.lanState == "error" || h.lanState == "suspended")
	if !needStartTS && !needStartLAN && h.disk.Enabled && (!wantTS || h.disk.TailscaleEnabled) {
		h.suspended = false
		h.mu.unlockQuiet()
		return nil
	}
	h.mu.unlockQuiet()

	// Never start tsSlot while a previous Tailscale reset wipe has not completed.
	if needStartTS {
		if err := h.finishPendingTailscaleReset(); err != nil {
			return err
		}
	}

	h.mu.Lock()
	if h.closed {
		h.mu.unlockQuiet()
		return ErrClosed
	}
	oldEnabled := h.disk.Enabled
	oldTSEnabled := h.disk.TailscaleEnabled
	diskDirty := false
	if !h.disk.Enabled {
		h.disk.Enabled = true
		diskDirty = true
	}
	if wantTS && !h.disk.TailscaleEnabled {
		h.disk.TailscaleEnabled = true
		diskDirty = true
	}
	if diskDirty {
		if err := h.store.save(h.disk); err != nil {
			if stateSaveCommitted(err) {
				message := err.Error()
				h.lastError = &message
				if wantTS {
					h.tsState = "error"
				} else if wantLAN {
					h.lanState = "error"
				}
				h.mu.Unlock()
			} else {
				h.disk.Enabled = oldEnabled
				h.disk.TailscaleEnabled = oldTSEnabled
				h.mu.unlockQuiet()
			}
			return err
		}
	}
	if wantTS && h.disk.ControlURL == "" && h.friends.State == "unsupported" {
		h.resetFriendsLocked("off")
	}
	r := h.run
	var oldTS *tsSlot
	if r != nil && needStartTS && r.ts != nil {
		oldTS = r.ts
		r.ts = nil
		h.replacing = true
		h.closeConnectionsByTransportLocked(TransportTailscale, 0)
		r.closeMuxByTransport(TransportTailscale, false)
	}
	var oldLAN *lanSlot
	if r != nil && needStartLAN && r.lan != nil {
		oldLAN = r.lan
		r.lan = nil
		h.closeConnectionsByTransportLocked(TransportLAN, 0)
		r.closeMuxByTransport(TransportLAN, false)
	}
	h.suspended = false
	h.mu.Unlock()

	if oldTS != nil {
		h.stopTailscaleSlot(r, oldTS)
	}
	if oldLAN != nil {
		h.stopLANSlot(r, oldLAN)
	}

	r = h.ensureRun()
	if needStartLAN {
		h.startLANSlot(r)
	}
	if needStartTS {
		backend := h.newBackend()
		if authKey != "" {
			if tb, ok := backend.(*tailscaleBackend); ok {
				tb.authKey = authKey
				tb.server.AuthKey = authKey
			}
		}
		h.startTailscaleSlot(r, backend, interactive && authKey == "", nil)
	}
	return nil
}

func (h *Node) ensureRun() *networkRun {
	h.mu.Lock()
	if h.run != nil && h.run.ctx.Err() == nil {
		r := h.run
		h.mu.unlockQuiet()
		return r
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &networkRun{
		identity:   h.identity,
		id:         h.id,
		ctx:        ctx,
		cancel:     cancel,
		online:     make(chan struct{}, 1),
		peerEvWake: make(chan struct{}, 1),
		tsPeers:    make(map[string]Peer, len(h.disk.Peers)),
		lanPeers:   make(map[string]lanPeerEntry),
	}
	for _, p := range h.disk.Peers {
		if p.PeerID != "" {
			cp := clonePeer(p)
			cp.Online = false
			cp.Transports = nil
			r.tsPeers[p.PeerID] = cp
		}
	}
	controller := h.controller
	h.mu.unlockQuiet()
	if !controller {
		h.newMeshServer(r)
	}
	h.mu.Lock()
	h.run = r
	if !controller {
		r.monitorWg.Add(1)
		go h.runDesktopLANNetworkMonitor(r)
	}
	h.mu.Unlock()
	return r
}

// resetTailscaleDiscoveryStateLocked clears all Tailscale PeerID-keyed caches,
// peer-event mailbox entries, and background fallback flags when tsSlot is
// replaced or torn down (preventing Headscale small-integer ID poisoning and
// permanent bgStopped death across slot restarts). Caller holds Node.mu.
func (r *networkRun) resetTailscaleDiscoveryStateLocked() {
	if r == nil {
		return
	}
	clear(r.tsPeers)
	clear(r.sharePeers)
	clear(r.peerSeq)
	r.seqEvictionFloor = 0
	clear(r.peerRemovedSeq)
	r.tombstoneFloor = 0
	clear(r.peerChangedSeq)
	r.changedSeqFloor = 0
	clear(r.staleReachable)
	clear(r.negCache)
	clear(r.offlineBackoff)
	clear(r.targetRetries)
	r.restartFollowUps = false
	clear(r.controlOnlinePaired)
	select {
	case <-r.online:
	default:
	}
	r.peerEvMu.Lock()
	r.peerEvReconcile = false
	clear(r.peerEvPending)
	r.continuationQueue = nil
	clear(r.continuationSet)
	r.peerEvMu.Unlock()
	r.bgMu.Lock()
	r.bgStopped = false
	r.bgPendingFull = false
	r.bgPendingManual = false
	r.bgManualWake = false
	r.bgManualSeq = 0
	r.bgProbeStaleOnFull = false
	r.bgOverflowSweep = false
	r.bgOverflowWavesLeft = 0
	clear(r.bgPendingTargets)
	clear(r.bgRetryTargets)
	r.bgCursor = ""
	r.bgRetryCursor = ""
	r.bgPendingCursor = ""
	r.bgMu.Unlock()
}

// startRun starts a run with the supplied Tailscale backend (used by tests and
// internal restarts). Any active LAN configuration starts alongside it.
func (h *Node) startRun(backend networkBackend, interactive bool) {
	h.startRunWithReservation(backend, interactive, nil)
}

func (h *Node) startRunWithReservation(backend networkBackend, interactive bool, reservation *tsnetMTUReservation) {
	r := h.ensureRun()
	h.mu.Lock()
	wantLAN := h.disk.LAN.Enabled && r.lan == nil
	h.mu.unlockQuiet()
	if wantLAN {
		h.startLANSlot(r)
	}
	h.startTailscaleSlot(r, backend, interactive, reservation)
}

func (h *Node) startTailscaleSlot(r *networkRun, backend networkBackend, interactive bool, reservation *tsnetMTUReservation) {
	tsCtx, tsCancel := context.WithCancel(r.ctx)
	h.mu.Lock()
	h.nextTSGen++
	gen := h.nextTSGen
	mtu := desiredTunnelMTU(h.friendsEnabled && h.disk.ControlURL == "")
	controlURL := h.disk.ControlURL
	ts := &tsSlot{
		gen:        gen,
		ctx:        tsCtx,
		cancel:     tsCancel,
		started:    make(chan struct{}),
		done:       make(chan struct{}),
		controlURL: controlURL,
		mtu:        mtu,
		backend:    backend,
	}
	// Reset all Tailscale PeerID-keyed discovery caches BEFORE seeding tsPeers
	// from h.disk.Peers so remembered PeerIDs stay intact across restarts while
	// cross-server PeerID caches never leak (setControlServer/tailscaleSignOut
	// already cleared h.disk.Peers[*].PeerID).
	r.resetTailscaleDiscoveryStateLocked()
	if r.tsPeers == nil {
		r.tsPeers = make(map[string]Peer, len(h.disk.Peers))
	}
	for _, p := range h.disk.Peers {
		if p.PeerID != "" {
			if _, exists := r.tsPeers[p.PeerID]; !exists {
				cp := clonePeer(p)
				cp.Online = false
				cp.Transports = nil
				r.tsPeers[p.PeerID] = cp
			}
		}
	}
	controller := h.controller
	if notifier, ok := backend.(peerNotifierBackend); ok {
		r.peerNotifies = true
		notifier.setOnPeerChange(func(ev peerChangeEvent) {
			h.handlePeerChange(r, ev)
		})
	}
	if b, ok := backend.(*tailscaleBackend); ok {
		b.mtu = mtu
		b.controlURL = controlURL
		if controlURL != "" || b.server.ControlURL == "" {
			b.server.ControlURL = effectiveControlURL(controlURL)
		}
		b.setReservation(reservation)
		reservation = nil
		if h.friends.State != "" && controlURL == "" {
			ts.friendsChanged = make(chan struct{}, 1)
			ts.friendsDone = make(chan struct{})
			b.onSelf = func() { ts.wakeFriends() }
			go h.watchFriends(r, ts, b)
		}
	} else {
		reservation.release()
		reservation = nil
	}
	_, shares := h.host.(ShareHost)
	if b, ok := backend.(*tailscaleBackend); ok && shares && !controller {
		b.onTailnet = func(suffix string) {
			h.mu.Lock()
			changed := ts.tailnet != suffix
			ts.tailnet = suffix
			if changed && h.tsOnlineLocked(r, gen) {
				h.mu.Unlock()
			} else {
				h.mu.unlockQuiet()
			}
		}
	}
	if b, ok := backend.(*tailscaleBackend); ok {
		b.onPort = func(port uint16) {
			h.mu.Lock()
			if h.run == r && r.ts == ts {
				h.udpPort = port
			}
			h.mu.unlockQuiet()
		}
		b.onNonCGNATWarning = func(msg string) {
			h.mu.Lock()
			if h.run == r && r.ts == ts {
				var next *string
				if msg != "" {
					m := msg
					next = &m
				}
				if !sameOptString(h.nonCGNATWarning, next) {
					h.nonCGNATWarning = next
					h.mu.Unlock()
					return
				}
			}
			h.mu.unlockQuiet()
		}
		b.onDiagnosticError = func(msg string) {
			h.mu.Lock()
			if h.run == r && r.ts == ts && !ts.storageFailed {
				var next *string
				if msg != "" {
					m := msg
					next = &m
				}
				if !sameOptString(h.tsLastError, next) {
					h.tsLastError = next
					h.mu.Unlock()
					return
				}
			}
			h.mu.unlockQuiet()
		}
	}
	r.ts = ts
	h.replacing = false
	h.tsState = "starting"
	h.tsAuthURL = nil
	h.tsLastError = nil
	h.discoveryWarning = nil
	h.nonCGNATWarning = nil
	h.mu.Unlock()

	go func() {
		defer close(ts.done)
		err := backend.start(tsCtx, interactive, func(state, auth string) {
			h.mu.Lock()
			changed := false
			defer func() {
				if changed {
					h.mu.Unlock()
				} else {
					h.mu.unlockQuiet()
				}
			}()
			if h.run != r || r.ts != ts || ts.storageFailed {
				return
			}
			if state == stateStorageFailed {
				// Isolated tsnet sealed-store failure: fail closed on tsSlot only;
				// live LAN sessions remain untouched.
				ts.storageFailed = true
				message := "cannot persist protected Tailscale state; disconnect and reconnect to retry"
				h.tsState, h.tsAuthURL, h.tsLastError = "error", nil, &message
				h.closeConnectionsByTransportLocked(TransportTailscale, 0)
				r.closeMuxByTransport(TransportTailscale, false)
				changed = true
				return
			}
			if h.onUpdateWhileSuspendedLocked(r, state) {
				changed = true
				return
			}
			var nextAuth *string
			var authMismatchErr *string
			if state != "error" && auth != "" {
				if safeAuthURLForControl(auth, ts.controlURL) {
					a := auth
					nextAuth = &a
				} else if ts.controlURL != "" {
					m := authURLMismatchMessage
					authMismatchErr = &m
				}
			}
			var nextErr *string
			switch {
			case authMismatchErr != nil:
				nextErr = authMismatchErr
			case state == "error":
				message := "embedded Tailscale is unavailable"
				if auth != "" {
					message = auth
				}
				nextErr = &message
			case state == statePolicyRequiresLogs:
				message := policyRequiresLogsMessage
				nextErr = &message
			case state != "online" && state != "needs_approval" && h.tsLastError != nil:
				// Preserve diagnostic errors (e.g. invalid pre-auth key or
				// login URL origin mismatch) across starting/needs_login updates
				// until the node actually reaches online/needs_approval or restarts.
				nextErr = h.tsLastError
			}
			if state != "online" && h.tsState == "online" {
				h.closeConnectionsByTransportLocked(TransportTailscale, 0)
				r.closeMuxByTransport(TransportTailscale, false)
				changed = true
			}
			if state == "online" && h.tsState != "online" {
				select {
				case r.online <- struct{}{}:
				default:
				}
			}
			if state != h.tsState {
				ts.wakeFriends()
				changed = true
			}
			if !sameOptString(h.tsAuthURL, nextAuth) || !sameOptString(h.tsLastError, nextErr) {
				changed = true
			}
			h.tsState, h.tsAuthURL, h.tsLastError = state, nextAuth, nextErr
		})
		close(ts.started)
		if err != nil {
			message := "cannot start embedded Tailscale"
			if errors.Is(err, errConflictingTunnelMTU) {
				message = errConflictingTunnelMTU.Error()
			}
			h.tsRunError(r, ts, message)
			return
		}
		if tsCtx.Err() != nil || controller {
			return
		}
		listener, err := backend.listen()
		if err != nil {
			h.tsRunError(r, ts, "cannot listen on Tailscale")
			return
		}
		h.mu.Lock()
		if h.run != r || r.ts != ts || ts.stopped || tsCtx.Err() != nil {
			h.mu.unlockQuiet()
			_ = listener.Close()
			return
		}
		ts.listener = listener
		ts.wg.Add(1)
		h.mu.unlockQuiet()
		go h.discoveryLoop(r, ts)
		wrapped := &transportListener{Listener: listener, transport: TransportTailscale, gen: gen}
		if err := r.server.Serve(tls.NewListener(wrapped, r.serverTLS())); err != nil && tsCtx.Err() == nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			h.tsRunError(r, ts, "Tailscale listener stopped")
		}
	}()
}

func (h *Node) newMeshServer(r *networkRun) {
	r.server = &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { h.serveMesh(r, w, req) }),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       15 * time.Second,
		MaxHeaderBytes:    8192,
		ErrorLog:          log.New(io.Discard, "", 0),
		ConnContext:       connContextWithTransport,
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){
			muxALPN: func(_ *http.Server, conn *tls.Conn, _ http.Handler) {
				h.serveMux(r, conn)
			},
		},
		ConnState: func(c net.Conn, state http.ConnState) {
			info := extractConnTransport(c)
			h.mu.Lock()
			defer h.mu.unlockQuiet()
			switch state {
			case http.StateNew:
				if h.run != r || len(h.connections) >= 512 {
					_ = forceCloseConn(c)
				} else {
					h.connections[c] = connMeta{transport: info.transport, gen: info.gen}
				}
			case http.StateClosed:
				delete(h.connections, c)
			}
		},
	}
}

func (h *Node) tsRunError(r *networkRun, ts *tsSlot, message string) {
	h.mu.Lock()
	if h.run == r && r.ts == ts && !ts.storageFailed {
		h.tsState = "error"
		h.tsLastError = &message
		h.closeConnectionsByTransportLocked(TransportTailscale, 0)
		r.closeMuxByTransport(TransportTailscale, false)
		ts.wakeFriends()
		h.mu.Unlock()
		return
	}
	h.mu.unlockQuiet()
}

func (h *Node) closeConnectionsByTransportLocked(transport TransportKind, gen uint64) {
	if transport == TransportTailscale {
		if h.friendsEnabled && h.friends.State != "unsupported" {
			h.resetFriendsLocked("needs_login")
		}
		for conn := range h.shareIngress {
			_ = forceCloseConn(conn)
		}
		if h.run != nil {
			for id, p := range h.run.tsPeers {
				p.Online = false
				p.Transports = nil
				h.run.tsPeers[id] = p
			}
			clear(h.run.sharePeers)
		}
	} else if transport == TransportLAN {
		if gen == 0 || h.lanPairingWinGen == gen {
			h.lanPairingWinUntil = time.Time{}
			h.lanPairingWinGen = 0
		}
		if h.run != nil {
			clear(h.run.lanPeers)
			clear(h.run.lanCandidates)
			clear(h.run.lanNegCache)
		}
	}
	for conn, meta := range h.connections {
		if meta.transport == transport && (gen == 0 || meta.gen == gen) {
			_ = forceCloseConn(conn)
		}
	}
	h.closeContainerByTransportLocked(transport, gen)
	for _, p := range h.pairs {
		if p.transport == transport && (gen == 0 || p.slotGen == gen) && (p.view.State == "pending" || p.view.State == "approved") {
			p.view.State, p.view.Code = "rejected", ""
			_ = forceCloseConn(p.conn)
		}
	}
	h.rebuildPeersLocked()
}

func (h *Node) closeConnectionsLocked() {
	if h.friendsEnabled && h.friends.State != "unsupported" {
		h.resetFriendsLocked("needs_login")
	}
	if h.run != nil {
		h.run.closeAllMux(false)
		for id, p := range h.run.tsPeers {
			p.Online = false
			p.Transports = nil
			h.run.tsPeers[id] = p
		}
		clear(h.run.lanPeers)
		clear(h.run.lanCandidates)
		clear(h.run.lanNegCache)
		clear(h.run.sharePeers)
	}
	h.lanPairingWinUntil = time.Time{}
	h.lanPairingWinGen = 0
	for conn := range h.connections {
		_ = forceCloseConn(conn)
	}
	for conn := range h.shareIngress {
		_ = forceCloseConn(conn)
	}
	h.closeAllRemoteContainerLocked()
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
			peer.Transports = nil
			result[id] = peer
		}
	}
	return result
}

// stopTailscaleSlot tears down ONLY the Tailscale slot without touching r.server
// or any active LAN listener/connections.
func (h *Node) stopTailscaleSlot(r *networkRun, ts *tsSlot) {
	if ts == nil {
		return
	}
	ts.cancel()
	if r != nil {
		r.stopBgFallback()
		r.closeMuxByTransport(TransportTailscale, false)
	}
	h.mu.Lock()
	ts.stopped = true
	ln := ts.listener
	h.closeConnectionsByTransportLocked(TransportTailscale, ts.gen)
	h.mu.Unlock()
	<-ts.started
	h.mu.Lock()
	if ts.listener != nil {
		ln = ts.listener
	}
	h.mu.unlockQuiet()
	if ln != nil {
		_ = ln.Close()
	}
	// ListenFunnel waits for Running on tsnet's own context. Close the backend
	// to release that wait before joining the worker.
	if ts.backend != nil {
		ts.backend.close()
	}
	<-ts.done
	ts.wg.Wait()
	if ts.friendsDone != nil {
		<-ts.friendsDone
	}
	if r != nil {
		r.bgWg.Wait()
	}
}

// stopLANSlot tears down ONLY the LAN slot without touching r.server or any
// active Tailscale listener/connections. Establishes startup completion
// (<-lan.done) as a synchronization barrier BEFORE closing resources and
// waiting on lan.wg so no WaitGroup Add/Wait race or listener leak is possible.
func (h *Node) stopLANSlot(r *networkRun, lan *lanSlot) {
	if lan == nil {
		return
	}
	lan.cancel()
	if r != nil {
		r.closeMuxByTransport(TransportLAN, false)
	}
	h.mu.Lock()
	h.closeConnectionsByTransportLocked(TransportLAN, lan.gen)
	h.mu.Unlock()
	if lan.done != nil {
		<-lan.done
	}
	lan.mu.Lock()
	lan.stopped = true
	listeners := lan.listeners
	lan.listeners = nil
	mdns := lan.mdns
	lan.mdns = nil
	lan.mu.Unlock()
	for _, b := range listeners {
		if b.ln != nil {
			_ = b.ln.Close()
		}
	}
	if mdns != nil {
		_ = mdns.Close()
	}
	lan.wg.Wait()
}

func (h *Node) stopRun(r *networkRun) {
	if r == nil {
		return
	}
	r.cancel()
	r.stopBgFallback()
	r.closeAllMux(true)
	h.mu.Lock()
	ts := r.ts
	lan := r.lan
	r.ts = nil
	r.lan = nil
	h.closeConnectionsLocked()
	h.mu.Unlock()
	if lan != nil {
		h.stopLANSlot(r, lan)
	}
	if ts != nil {
		h.stopTailscaleSlot(r, ts)
	}
	if r.server != nil {
		r.server.Close()
	}
	r.bgWg.Wait()
	r.monitorWg.Wait()
}

func (h *Node) disconnect() error {
	if h.localOnly {
		return ErrLocalOnly
	}
	h.lifecycle.Lock()
	defer h.lifecycle.Unlock()
	h.mu.Lock()
	oldEnabled := h.disk.Enabled
	// Disconnect preserves both disk.TailscaleEnabled and disk.LAN.Enabled so
	// a subsequent Enable(false) restores the user's transports without re-login.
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
	h.run = nil
	h.tsState, h.tsAuthURL, h.tsLastError = "disabled", nil, nil
	h.lanState, h.lanLastError, h.lanPort = "disabled", nil, 0
	h.lanCurrentNetworks = nil
	h.lastError = nil
	h.discoveryWarning = nil
	h.nonCGNATWarning = nil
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
	salt, err := newLocalSalt()
	if err != nil {
		return err
	}
	state := diskState{
		Version:      currentStateVersion,
		ResetPending: true,
		LAN:          lanDiskConfig{Enabled: false, LocalSalt: salt},
		Outgoing:     map[string]outgoingGrant{},
		Incoming:     map[string]incomingGrant{},
		Peers:        map[string]Peer{},
	}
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
	var ts *tsSlot
	if r != nil {
		ts = r.ts
	}
	h.run = nil
	h.tsState, h.tsAuthURL, h.tsLastError = "disabled", nil, nil
	h.lanState, h.lanLastError, h.lanPort = "disabled", nil, 0
	h.lanCurrentNetworks = nil
	h.lastError = nil
	h.discoveryWarning = nil
	h.nonCGNATWarning = nil
	h.friendsEnabled = false
	if h.friends.State != "" {
		h.resetFriendsLocked("off")
	}
	h.udpPort = 0
	h.suspended = false
	if r != nil {
		r.closeAllMux(true)
	}
	h.closeConnectionsLocked()
	containerTD := h.retireAllContainerGrantsLocked("logout")
	h.disk, h.identity, h.id = state, identity, id
	h.pairs = map[string]*pendingPair{}
	h.grantGen = map[string]uint64{}
	h.mu.Unlock()
	containerTD.execute()
	if r != nil {
		// Cancel the whole run immediately so callers observing r.ctx (and child
		// slot contexts) unblock before bounded best-effort provider logout waits.
		r.cancel()
		// Revoke locally first. Provider logout is best effort and bounded;
		// lack of internet must not retain credentials or prevent a reset.
		if ts != nil {
			ts.cancel()
			<-ts.started
			if ts.backend != nil {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = ts.backend.logout(ctx)
				cancel()
			}
		}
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
	containerTD := h.fenceAllContainerGrantsLocked("shutdown")
	h.mu.Unlock()
	containerTD.execute()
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
	if !h.anyOnlineLocked(h.run) {
		return nil, ErrOffline
	}
	return h.run, nil
}

func (h *Node) currentTSRun() (*networkRun, *tsSlot, error) {
	h.mu.Lock()
	defer h.mu.unlockQuiet()
	if !h.tsOnlineLocked(h.run, 0) {
		return nil, nil, ErrOffline
	}
	return h.run, h.run.ts, nil
}
