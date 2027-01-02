//go:build !ios && !android

package mesh

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"runtime"
	"sync"
	"time"
	"unicode/utf8"
)

// Desktop container constants and resource budgets.
const (
	DesktopIPCVersion = 10
	ContainerC2CAPI   = 1
	ContainerSSHAPI   = 1
	MinMeshBrokerAPI  = 1
	ContainerC2CProto = "noli-c2c/1"
	MaxContainerLease = 24 * time.Hour
	MaxSafeJSInt      = (int64(1) << 53) - 1
	MaxThreadIDBytes  = 512
	ThreadSlugHexLen  = 24
	MaxEditorGrantID  = 128

	maxContainerActiveGrants  = 256
	maxContainerTotalGrantIDs = 4096
	maxPolicyEventQueue       = 256

	maxC2CSessionsGlobal   = 64
	maxC2CSessionsPerPeer  = 16
	maxC2CSessionsPerGrant = 2

	maxC2CStreamsGlobal   = 128
	maxC2CStreamsPerPeer  = 64
	maxC2CStreamsPerGrant = 32

	maxC2CPendingGlobal   = 16
	maxC2CPendingPerPeer  = 4
	maxC2CPendingPerGrant = 4

	defaultContainerExpirySlice = 60 * time.Second
	defaultC2CHalfCloseTimeout  = 30 * time.Second
	defaultC2CIdleTimeout       = 15 * time.Second

	// Timeout layering ladder:
	// 4s bridge < 6s broker < 7s target Mesh broker dial_local < 10s source OpenStream < 15s overall remote setup.
	defaultC2CBrokerDialTimeout   = 7 * time.Second
	defaultC2COpenStreamTimeout   = 10 * time.Second
	defaultC2COverallSetupTimeout = 15 * time.Second
	defaultContainerSSHSetup      = 15 * time.Second
	defaultContainerBindTimeout   = 5 * time.Second

	// Binary framing record kinds shared with container-broker.
	ContainerFrameData   byte = 1
	ContainerFrameStdout byte = 2
	ContainerFrameStderr byte = 3
	ContainerFrameSignal byte = 4
	ContainerFrameExit   byte = 5
	ContainerFrameEOF    byte = 6
	ContainerFrameResize byte = 7

	MaxC2CDataPayload = 32 << 10 // 32768 bytes
)

// Static container errors. Container grant denials never wrap pairing ErrDenied.
var (
	ErrContainerValidation   = errors.New("invalid container policy request")
	ErrContainerLeaseTooLong = errors.New("container lease exceeds 24 hour maximum")
	ErrContainerGrantExpired = errors.New("container grant has expired")
	ErrContainerGrantRevoked = errors.New("container grant has been revoked")
	ErrContainerGrantDenied  = errors.New("container grant denied")
	ErrContainerBusy         = errors.New("container capacity limit reached")
	ErrContainerUnavailable  = errors.New("container integration unavailable")
	ErrContainerUnsupported  = errors.New("peer does not support container operations")
)

// ContainerValidationError carries a static validation reason while matching
// ErrContainerValidation via errors.Is.
type ContainerValidationError struct {
	Reason string
}

func (e *ContainerValidationError) Error() string { return e.Reason }
func (e *ContainerValidationError) Unwrap() error { return ErrContainerValidation }

func validationErr(reason string) error {
	return &ContainerValidationError{Reason: reason}
}

// ContainerHost is an optional desktop capability interface. Base mesh.Host
// remains unchanged so mobile builds and legacy test fakes require no changes.
type ContainerHost interface {
	ContainerBrokerConfigured() bool
	DialContainerLocal(ctx context.Context, purpose, threadID string, generation int64, targetPort uint16) (net.Conn, error)
	ServeContainerSSH(ctx context.Context, conn net.Conn, key crypto.PrivateKey, threadID string, generation int64)
}

// ContainerCapabilities reports local IPC 10 container readiness.
type ContainerCapabilities struct {
	DesktopIPC      int  `json:"desktop_ipc"`
	C2CAPI          int  `json:"c2c_api"`
	ContainerSSHAPI int  `json:"container_ssh_api"`
	BrokerReady     bool `json:"broker_ready"`
}

// GrantStateEvent is a bounded, ordered Mesh -> Node event on container_policy.
type GrantStateEvent struct {
	Event       string `json:"event"`
	PolicyEpoch uint64 `json:"policy_epoch"`
	GrantID     string `json:"grant_id"`
	State       string `json:"state"`
	Reason      string `json:"reason"`
}

// ContainerThreadSlug computes the 24-character lowercase hex selector
// sha256(threadID)[:24] used by --container, ssh_container_dial, and /v1/ssh-container.
func ContainerThreadSlug(threadID string) string {
	sum := sha256.Sum256([]byte(threadID))
	return hex.EncodeToString(sum[:12])
}

// IsValidContainerThreadSlug validates a 24-character lowercase hex slug.
func IsValidContainerThreadSlug(slug string) bool {
	if len(slug) != ThreadSlugHexLen {
		return false
	}
	for i := range len(slug) {
		c := slug[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}

// IsValidContainerThreadID validates raw thread IDs carried exclusively in JSON:
// 1..512 bytes valid UTF-8 with zero ASCII control characters. '%' is allowed.
func IsValidContainerThreadID(id string) bool {
	if len(id) == 0 || len(id) > MaxThreadIDBytes || !utf8.ValidString(id) {
		return false
	}
	for i := range len(id) {
		b := id[i]
		if b < 0x20 || b == 0x7f {
			return false
		}
	}
	return true
}

// IsValidEditorGrantID validates an explicit policy record ID for editor grants.
func IsValidEditorGrantID(id string) bool {
	if len(id) == 0 || len(id) > MaxEditorGrantID {
		return false
	}
	for i := range len(id) {
		b := id[i]
		if b <= 0x20 || b >= 0x7f {
			return false
		}
	}
	return true
}

// IsReservedContainerPort reports ports forbidden for restricted C2C and editor
// dynamic container-loopback forwarding.
func IsReservedContainerPort(port uint16) bool {
	switch port {
	case 0, 4096, 18080, 18081, 18082:
		return true
	default:
		return false
	}
}

func isValidContainerGeneration(gen int64) bool {
	return gen >= 0 && gen <= MaxSafeJSInt
}

type grantKind uint8

const (
	grantKindC2C grantKind = iota + 1
	grantKindEditor
)

type grantDirection uint8

const (
	grantDirOutbound grantDirection = iota + 1
	grantDirInbound
	grantDirLocal
)

func parseC2CDirection(s string) (grantDirection, bool) {
	switch s {
	case "outbound":
		return grantDirOutbound, true
	case "inbound":
		return grantDirInbound, true
	default:
		return 0, false
	}
}

func parseEditorDirection(s string) (grantDirection, bool) {
	switch s {
	case "outbound":
		return grantDirOutbound, true
	case "inbound":
		return grantDirInbound, true
	case "local":
		return grantDirLocal, true
	default:
		return 0, false
	}
}

type containerBinding struct {
	Kind            grantKind
	Direction       grantDirection
	SourcePeerID    string
	TargetPeerID    string
	SourceThreadID  string
	TargetThreadID  string
	TargetSlug      string
	TargetPort      uint16
	LocalGeneration int64
}

type editorLookupKey struct {
	direction grantDirection
	peerID    string
	slug      string
}

func (b containerBinding) editorKey(localID string) editorLookupKey {
	switch b.Direction {
	case grantDirOutbound:
		return editorLookupKey{direction: grantDirOutbound, peerID: b.TargetPeerID, slug: b.TargetSlug}
	case grantDirInbound:
		return editorLookupKey{direction: grantDirInbound, peerID: b.SourcePeerID, slug: b.TargetSlug}
	default:
		return editorLookupKey{direction: grantDirLocal, peerID: localID, slug: b.TargetSlug}
	}
}

func (b containerBinding) requiresLocalBroker() bool {
	if b.Kind == grantKindC2C {
		return true
	}
	return b.Direction == grantDirInbound || b.Direction == grantDirLocal
}

func (b containerBinding) localAttachmentThread() (string, bool) {
	switch {
	case b.Kind == grantKindC2C && b.Direction == grantDirOutbound:
		return b.SourceThreadID, true
	case b.Kind == grantKindC2C && b.Direction == grantDirInbound:
		return b.TargetThreadID, true
	case b.Kind == grantKindEditor && (b.Direction == grantDirInbound || b.Direction == grantDirLocal):
		return b.TargetThreadID, true
	default:
		return "", false
	}
}

type containerGrant struct {
	id          string
	regID       uint64
	policyEpoch uint64
	binding     containerBinding

	// Distinct pairing generation types captured at registration under Node.mu:
	// incoming Controller.Generation is string; outgoing grantGenLocked is uint64.
	incomingPairGen string
	outgoingPairGen uint64
	peerSPKI        []byte
	localIdentityID string

	expiresAt time.Time
	deadline  time.Time

	ctx    context.Context
	cancel context.CancelFunc

	// Timer runs ONLY while liveAccessCount > 0 (zero timers at rest).
	liveAccessCount   int
	sshTransportCount int
	timer             *time.Timer
	timerGen          uint64

	c2cSessions     map[*muxSession]struct{}
	c2cStreams      map[*muxStream]struct{}
	c2cBrokerConns  map[net.Conn]struct{}
	pendingC2CConns map[net.Conn]c2cPendingConnMeta
	sshConns        map[net.Conn]struct{}
}

type c2cPendingConnMeta struct {
	transport TransportKind
	slotGen   uint64
}

type retiredGrantRecord struct {
	direction    grantDirection
	kind         grantKind
	sourcePeerID string
	targetPeerID string
	targetSlug   string
	reason       string
	expiresAt    time.Time
	retiredAt    time.Time
}

type fencedGrantRecord struct {
	binding   containerBinding
	expiresAt time.Time
	fencedAt  time.Time
}

type c2cSessionMeta struct {
	grantID     string
	regID       uint64
	peerID      string
	direction   grantDirection
	policyEpoch uint64
	transport   TransportKind
	slotGen     uint64
}

type c2cDialFlight struct {
	grantID     string
	regID       uint64
	peerID      string
	policyEpoch uint64
	cancel      context.CancelFunc
	done        chan struct{}
	sess        *muxSession
	err         error
}

type containerRegistry struct {
	policyEpoch uint64
	nextRegID   uint64
	policy      *ContainerPolicySession

	brokerReady        bool
	brokerAPI          int
	brokerC2C          bool
	brokerContainerSSH bool

	active    map[string]*containerGrant
	editorIdx map[editorLookupKey]string
	retired   map[string]retiredGrantRecord
	fenced    map[string]fencedGrantRecord

	// C2C session and stream capacity accounting (guarded by Node.mu).
	c2cSessions              map[*muxSession]c2cSessionMeta
	c2cOutboundByID          map[string][]*muxSession
	c2cInboundByID           map[string][]*muxSession
	c2cSessionsPeer          map[string]int
	c2cPendingSessionsGlobal int
	c2cPendingSessionsPeer   map[string]int
	c2cPendingSessionsGrant  map[string]int
	c2cDialFlights           map[string]*c2cDialFlight
	c2cStreamsGlobal         int
	c2cStreamsPeer           map[string]int
	c2cStreamsGrant          map[string]int
	c2cPendingGlobal         int
	c2cPendingPeer           map[string]int
	c2cPendingGrant          map[string]int

	// Test seams (zero/nil uses production defaults).
	nowFn               func() time.Time
	expirySlice         time.Duration
	halfCloseTimeout    time.Duration
	brokerDialTimeout   time.Duration
	openStreamTimeout   time.Duration
	overallSetupTimeout time.Duration
	c2cIdleTimeout      time.Duration
	bindTimeout         time.Duration
	allowWindows        bool
	c2cOnAcceptDelay    func()
}

type containerState = *containerRegistry

func (h *Node) ensureContainersLocked() *containerRegistry {
	if h.containers == nil {
		h.containers = &containerRegistry{
			active:                  make(map[string]*containerGrant),
			editorIdx:               make(map[editorLookupKey]string),
			retired:                 make(map[string]retiredGrantRecord),
			fenced:                  make(map[string]fencedGrantRecord),
			c2cSessions:             make(map[*muxSession]c2cSessionMeta),
			c2cOutboundByID:         make(map[string][]*muxSession),
			c2cInboundByID:          make(map[string][]*muxSession),
			c2cSessionsPeer:         make(map[string]int),
			c2cPendingSessionsPeer:  make(map[string]int),
			c2cPendingSessionsGrant: make(map[string]int),
			c2cDialFlights:          make(map[string]*c2cDialFlight),
			c2cStreamsPeer:          make(map[string]int),
			c2cStreamsGrant:         make(map[string]int),
			c2cPendingPeer:          make(map[string]int),
			c2cPendingGrant:         make(map[string]int),
		}
	}
	return h.containers
}

func (reg *containerRegistry) now() time.Time {
	if reg != nil && reg.nowFn != nil {
		return reg.nowFn()
	}
	return time.Now()
}

func (reg *containerRegistry) getExpirySlice() time.Duration {
	if reg != nil && reg.expirySlice > 0 {
		return reg.expirySlice
	}
	return defaultContainerExpirySlice
}

func (reg *containerRegistry) getHalfCloseTimeout() time.Duration {
	if reg != nil && reg.halfCloseTimeout > 0 {
		return reg.halfCloseTimeout
	}
	return defaultC2CHalfCloseTimeout
}

func (reg *containerRegistry) getBrokerDialTimeout() time.Duration {
	if reg != nil && reg.brokerDialTimeout > 0 {
		return reg.brokerDialTimeout
	}
	return defaultC2CBrokerDialTimeout
}

func (reg *containerRegistry) getOpenStreamTimeout() time.Duration {
	if reg != nil && reg.openStreamTimeout > 0 {
		return reg.openStreamTimeout
	}
	return defaultC2COpenStreamTimeout
}

func (reg *containerRegistry) getOverallSetupTimeout() time.Duration {
	if reg != nil && reg.overallSetupTimeout > 0 {
		return reg.overallSetupTimeout
	}
	return defaultC2COverallSetupTimeout
}

func (reg *containerRegistry) getC2CIdleTimeout() time.Duration {
	if reg != nil && reg.c2cIdleTimeout > 0 {
		return reg.c2cIdleTimeout
	}
	return defaultC2CIdleTimeout
}

func (reg *containerRegistry) getBindTimeout() time.Duration {
	if reg != nil && reg.bindTimeout > 0 {
		return reg.bindTimeout
	}
	return defaultContainerBindTimeout
}

func (h *Node) containerPlatformSupportedLocked() bool {
	if h.containers != nil && h.containers.allowWindows {
		return true
	}
	return runtime.GOOS != "windows"
}

func initContainerHost(host Host) bool {
	ch, ok := host.(ContainerHost)
	if !ok || ch == nil {
		return false
	}
	return ch.ContainerBrokerConfigured()
}

func (h *Node) containerHost() (ContainerHost, bool) {
	ch, ok := h.host.(ContainerHost)
	if !ok || ch == nil || !h.containerBrokerConfigured {
		return nil, false
	}
	return ch, true
}

// ContainerCapabilities returns local IPC 10 container readiness.
func (h *Node) ContainerCapabilities() ContainerCapabilities {
	h.mu.Lock()
	defer h.mu.unlockQuiet()
	caps := ContainerCapabilities{
		DesktopIPC: DesktopIPCVersion,
	}
	if h.closed || h.controller || privilegedProcess() || !h.containerPlatformSupportedLocked() {
		return caps
	}
	caps.C2CAPI = ContainerC2CAPI
	caps.ContainerSSHAPI = ContainerSSHAPI
	if h.containers != nil && h.containers.policy != nil && h.containers.brokerReady && h.containers.brokerAPI >= MinMeshBrokerAPI {
		if _, configured := h.containerHost(); configured {
			caps.BrokerReady = true
		}
	}
	return caps
}

// IsLocalOnly reports whether the node was opened with WithLocalOnly().
func (h *Node) IsLocalOnly() bool {
	return h.localOnly
}

// ContainerPolicySession owns one active container_policy epoch.
type ContainerPolicySession struct {
	node  *Node
	epoch uint64

	// Mutation sequence & idempotent replay state (used sequentially by the single policy reader).
	seqMu     sync.Mutex
	hasLast   bool
	lastSeq   uint64
	lastHash  [sha256.Size]byte
	lastReply any
	lastErr   error

	// Event queue leaf lock (ordered strictly AFTER Node.mu; never does I/O or calls back into Node.mu).
	evMu      sync.Mutex
	events    []GrantStateEvent
	wakeCh    chan struct{}
	fencedCh  chan struct{}
	fenceOnce sync.Once
	fenced    bool
	closed    bool
}

// OpenContainerPolicy opens the single active container_policy session on this node.
func (h *Node) OpenContainerPolicy() (*ContainerPolicySession, error) {
	h.mu.Lock()
	defer h.mu.unlockQuiet()
	if h.closed {
		return nil, ErrClosed
	}
	if h.controller {
		return nil, ErrControllerOnly
	}
	reg := h.ensureContainersLocked()
	if reg.policy != nil {
		return nil, ErrContainerBusy
	}
	reg.policyEpoch++
	sess := &ContainerPolicySession{
		node:     h,
		epoch:    reg.policyEpoch,
		wakeCh:   make(chan struct{}, 1),
		fencedCh: make(chan struct{}),
	}
	reg.policy = sess
	reg.brokerReady = false
	reg.brokerAPI = 0
	reg.brokerC2C = false
	reg.brokerContainerSSH = false
	return sess, nil
}

func (s *ContainerPolicySession) Epoch() uint64           { return s.epoch }
func (s *ContainerPolicySession) Events() <-chan struct{} { return s.wakeCh }
func (s *ContainerPolicySession) Fenced() <-chan struct{} { return s.fencedCh }

func (s *ContainerPolicySession) signalFenced() {
	s.fenceOnce.Do(func() {
		close(s.fencedCh)
	})
}

// enqueueEvent queues a coalesced, ordered grant_state event without blocking under Node.mu.
// If the bounded queue overflows even after coalescing, it signals fencing so the policy
// session closes cleanly.
func (s *ContainerPolicySession) enqueueEvent(grantID, state, reason string) {
	if s == nil || grantID == "" {
		return
	}
	ev := GrantStateEvent{
		Event:       "grant_state",
		PolicyEpoch: s.epoch,
		GrantID:     grantID,
		State:       state,
		Reason:      reason,
	}
	overflow := false
	s.evMu.Lock()
	if s.closed || s.fenced {
		s.evMu.Unlock()
		return
	}
	// Once a terminal "retired" event is queued for grantID, never let a later
	// "detached" from transport teardown overwrite or follow it. If an earlier
	// non-retired event for grantID is already queued, coalesce it in place before
	// checking queue capacity so 256 active grants cannot trigger a false overflow.
	existingIdx := -1
	for i := len(s.events) - 1; i >= 0; i-- {
		if s.events[i].GrantID == grantID {
			if s.events[i].State == "retired" {
				s.evMu.Unlock()
				return
			}
			if s.events[i].State == state && s.events[i].Reason == reason {
				s.evMu.Unlock()
				return
			}
			existingIdx = i
			break
		}
	}
	if existingIdx >= 0 {
		// Remove prior entry for grantID and append latest state at tail (FIFO latest-edge).
		s.events = append(s.events[:existingIdx], s.events[existingIdx+1:]...)
		s.events = append(s.events, ev)
	} else {
		if len(s.events) >= maxPolicyEventQueue {
			s.events = coalesceGrantEvents(s.events)
		}
		if len(s.events) >= maxPolicyEventQueue {
			// Still full after coalescing: slow/stalled policy reader -> fence cleanly.
			s.fenced = true
			s.events = nil
			overflow = true
		} else {
			s.events = append(s.events, ev)
		}
	}
	s.evMu.Unlock()
	if overflow {
		s.signalFenced()
		return
	}
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

func coalesceGrantEvents(in []GrantStateEvent) []GrantStateEvent {
	lastIdx := make(map[string]int, len(in))
	for i, ev := range in {
		if prev, ok := lastIdx[ev.GrantID]; ok && in[prev].State == "retired" {
			continue
		}
		lastIdx[ev.GrantID] = i
	}
	out := make([]GrantStateEvent, 0, len(lastIdx))
	for i, ev := range in {
		if lastIdx[ev.GrantID] == i {
			out = append(out, ev)
		}
	}
	return out
}

// DrainEvents returns all queued events in order and reports whether the session
// was fenced due to event queue overflow.
func (s *ContainerPolicySession) DrainEvents() ([]GrantStateEvent, bool) {
	s.evMu.Lock()
	defer s.evMu.Unlock()
	if s.fenced {
		return nil, true
	}
	if len(s.events) == 0 {
		return nil, false
	}
	out := s.events
	s.events = nil
	return out, false
}

type containerTeardown struct {
	cancels  []context.CancelFunc
	sessions []*muxSession
	streams  []*muxStream
	conns    []net.Conn
}

func (td *containerTeardown) collectGrantLocked(g *containerGrant) {
	if g == nil {
		return
	}
	if g.timer != nil {
		g.timer.Stop()
		g.timer = nil
	}
	g.timerGen++
	if g.cancel != nil {
		td.cancels = append(td.cancels, g.cancel)
	}
	for s := range g.c2cSessions {
		td.sessions = append(td.sessions, s)
	}
	clear(g.c2cSessions)
	for st := range g.c2cStreams {
		td.streams = append(td.streams, st)
	}
	clear(g.c2cStreams)
	for c := range g.c2cBrokerConns {
		td.conns = append(td.conns, c)
	}
	clear(g.c2cBrokerConns)
	for c := range g.pendingC2CConns {
		td.conns = append(td.conns, c)
	}
	clear(g.pendingC2CConns)
	for c := range g.sshConns {
		td.conns = append(td.conns, c)
	}
	clear(g.sshConns)
}

func (td *containerTeardown) execute() {
	for _, cancel := range td.cancels {
		cancel()
	}
	for _, st := range td.streams {
		st.abortReset()
	}
	for _, s := range td.sessions {
		_ = s.Close()
	}
	for _, c := range td.conns {
		_ = forceCloseConn(c)
	}
}

// Close ends this policy session. If it is still the active policy owner, its
// epoch is fenced (non-terminal): all active grants it owns close immediately
// without permanently retiring their grant IDs. An old session cannot affect a
// newer epoch.
func (s *ContainerPolicySession) Close() {
	if s == nil {
		return
	}
	s.evMu.Lock()
	s.closed = true
	s.events = nil
	s.evMu.Unlock()
	s.signalFenced()

	var td containerTeardown
	h := s.node
	h.mu.Lock()
	if h.containers != nil && h.containers.policy == s {
		reg := h.containers
		reg.policy = nil
		reg.brokerReady = false
		reg.brokerAPI = 0
		reg.brokerC2C = false
		reg.brokerContainerSSH = false
		now := reg.now()
		for id, g := range reg.active {
			if g.policyEpoch == s.epoch {
				h.fenceGrantLocked(id, g, now, &td)
			}
		}
		h.cancelDialFlightsForEpochLocked(s.epoch, &td)
	}
	h.mu.unlockQuiet()
	td.execute()
}

// Policy mutation request and reply payloads.

type BrokerStateRequest struct {
	Ready         bool     `json:"ready"`
	MeshBrokerAPI int      `json:"mesh_broker_api"`
	C2C           bool     `json:"c2c"`
	ContainerSSH  bool     `json:"container_ssh"`
	Ops           []string `json:"ops,omitempty"`
}

type BrokerStateReply struct {
	Seq          uint64 `json:"seq"`
	Ready        bool   `json:"ready"`
	C2C          bool   `json:"c2c"`
	ContainerSSH bool   `json:"container_ssh"`
}

type C2CGrantSpec struct {
	GrantID        string `json:"grant_id"`
	SourcePeerID   string `json:"source_peer_id"`
	SourceThreadID string `json:"source_thread_id"`
	TargetThreadID string `json:"target_thread_id"`
	TargetPort     uint16 `json:"target_port"`
	ExpiresAt      int64  `json:"expires_at"`
	TTLMS          *int64 `json:"ttl_ms,omitempty"`
}

type C2CRegisterRequest struct {
	Direction        string       `json:"direction"`
	TargetPeerID     string       `json:"target_peer_id"`
	SourceGeneration *int64       `json:"source_generation,omitempty"`
	TargetGeneration *int64       `json:"target_generation,omitempty"`
	Grant            C2CGrantSpec `json:"grant"`
}

type EditorRegisterRequest struct {
	GrantID          string `json:"grant_id"`
	Direction        string `json:"direction"`
	SourcePeerID     string `json:"source_peer_id"`
	TargetPeerID     string `json:"target_peer_id"`
	TargetThreadID   string `json:"target_thread_id"`
	TargetSlug       string `json:"target_slug,omitempty"`
	TargetGeneration *int64 `json:"target_generation,omitempty"`
	ExpiresAt        int64  `json:"expires_at"`
	TTLMS            *int64 `json:"ttl_ms,omitempty"`
}

type GrantRenewRequest struct {
	GrantID   string `json:"grant_id"`
	ExpiresAt int64  `json:"expires_at"`
	TTLMS     *int64 `json:"ttl_ms,omitempty"`
}

type GrantLeaseReply struct {
	Seq        uint64 `json:"seq"`
	GrantID    string `json:"grant_id"`
	TargetSlug string `json:"target_slug,omitempty"`
	ExpiresAt  int64  `json:"expires_at"`
	TTLMS      int64  `json:"ttl_ms"`
}

type GrantRevokeReply struct {
	Seq   uint64 `json:"seq"`
	State string `json:"state"`
}

type AttachmentInvalidateReply struct {
	Seq     uint64 `json:"seq"`
	Revoked int    `json:"revoked"`
}

func (s *ContainerPolicySession) runSeq(seq uint64, op string, req any, fn func() (any, error)) (any, error) {
	if seq == 0 {
		return nil, validationErr("policy sequence number must be positive")
	}
	payload, err := json.Marshal(struct {
		Op  string `json:"op"`
		Seq uint64 `json:"seq"`
		Req any    `json:"req"`
	}{Op: op, Seq: seq, Req: req})
	if err != nil {
		return nil, validationErr("invalid policy mutation")
	}
	hash := sha256.Sum256(payload)

	s.seqMu.Lock()
	defer s.seqMu.Unlock()
	if s.hasLast {
		if seq < s.lastSeq {
			return nil, validationErr("stale policy sequence number")
		}
		if seq == s.lastSeq {
			if hash == s.lastHash {
				return s.lastReply, s.lastErr
			}
			return nil, validationErr("conflicting retry for policy sequence number")
		}
	}
	reply, runErr := fn()
	s.hasLast = true
	s.lastSeq = seq
	s.lastHash = hash
	s.lastReply = reply
	s.lastErr = runErr
	return reply, runErr
}

func hasRequiredBrokerOps(ops []string, needC2C, needSSH bool) bool {
	if ops == nil {
		return true
	}
	if len(ops) == 0 {
		return !needC2C && !needSSH
	}
	present := make(map[string]bool, len(ops))
	for _, op := range ops {
		present[op] = true
	}
	if needC2C && !present["dial_local"] {
		return false
	}
	if needSSH && (!present["dial_local"] || !present["exec_stdio"] || !present["sftp_stdio"]) {
		return false
	}
	return true
}

func (s *ContainerPolicySession) ApplyBrokerState(seq uint64, req BrokerStateRequest) (BrokerStateReply, error) {
	res, err := s.runSeq(seq, "broker_state", req, func() (any, error) {
		var td containerTeardown
		h := s.node
		h.mu.Lock()
		if h.closed {
			h.mu.unlockQuiet()
			return BrokerStateReply{}, ErrClosed
		}
		reg := h.containers
		if reg == nil || reg.policy != s {
			h.mu.unlockQuiet()
			return BrokerStateReply{}, ErrContainerUnavailable
		}
		if req.Ready {
			if req.MeshBrokerAPI < MinMeshBrokerAPI {
				h.mu.unlockQuiet()
				return BrokerStateReply{}, validationErr("unsupported mesh_broker_api version")
			}
			if !hasRequiredBrokerOps(req.Ops, req.C2C, req.ContainerSSH) {
				h.mu.unlockQuiet()
				return BrokerStateReply{}, validationErr("broker missing required restricted operations")
			}
		}
		prevReady, prevC2C, prevSSH := reg.brokerReady, reg.brokerC2C, reg.brokerContainerSSH
		if !req.Ready {
			reg.brokerReady = false
			reg.brokerAPI = 0
			reg.brokerC2C = false
			reg.brokerContainerSSH = false
		} else {
			reg.brokerReady = true
			reg.brokerAPI = req.MeshBrokerAPI
			reg.brokerC2C = req.C2C && !h.localOnly
			reg.brokerContainerSSH = req.ContainerSSH
		}
		now := reg.now()
		// Fence any active grants whose required local broker capability disappeared.
		if (prevReady && !reg.brokerReady) || (prevC2C && !reg.brokerC2C) || (prevSSH && !reg.brokerContainerSSH) {
			for id, g := range reg.active {
				if !g.binding.requiresLocalBroker() {
					continue
				}
				fence := !reg.brokerReady ||
					(g.binding.Kind == grantKindC2C && !reg.brokerC2C) ||
					(g.binding.Kind == grantKindEditor && !reg.brokerContainerSSH)
				if fence {
					h.fenceGrantLocked(id, g, now, &td)
				}
			}
			if !reg.brokerReady || !reg.brokerC2C {
				h.cancelAllDialFlightsLocked(&td)
			}
		}
		reply := BrokerStateReply{
			Seq:          seq,
			Ready:        reg.brokerReady,
			C2C:          reg.brokerC2C,
			ContainerSSH: reg.brokerContainerSSH,
		}
		h.mu.unlockQuiet()
		td.execute()
		return reply, nil
	})
	if err != nil {
		return BrokerStateReply{}, err
	}
	return res.(BrokerStateReply), nil
}

// resolveLease validates expires_at and optional ttl_ms against the hard 24h ceiling.
// Never silently clamps over-limit leases. Always returns a pure wall-clock expiresAt
// (monotonic reading stripped via Round(0)) so wall-clock sleep checks never fall back
// to monotonic subtraction on TTL-only grants.
func resolveLease(now time.Time, expiresAtMS int64, ttlMS *int64) (expiresAt time.Time, ttl time.Duration, err error) {
	maxMS := MaxContainerLease.Milliseconds()
	wallNow := now.Round(0)
	if ttlMS != nil {
		if *ttlMS <= 0 {
			return time.Time{}, 0, ErrContainerGrantExpired
		}
		if *ttlMS > maxMS {
			return time.Time{}, 0, ErrContainerLeaseTooLong
		}
		if expiresAtMS == 0 {
			ttl = time.Duration(*ttlMS) * time.Millisecond
			return wallNow.Add(ttl), ttl, nil
		}
	}
	if expiresAtMS <= 0 {
		return time.Time{}, 0, validationErr("expires_at must be a positive Unix millisecond timestamp")
	}
	expiresAt = time.UnixMilli(expiresAtMS)
	wallTTL := expiresAt.Sub(wallNow)
	if wallTTL <= 0 {
		return time.Time{}, 0, ErrContainerGrantExpired
	}
	if wallTTL > MaxContainerLease {
		return time.Time{}, 0, ErrContainerLeaseTooLong
	}
	if ttlMS != nil {
		reqTTL := time.Duration(*ttlMS) * time.Millisecond
		diff := wallTTL - reqTTL
		if diff < 0 {
			diff = -diff
		}
		if diff > 5*time.Second {
			return time.Time{}, 0, validationErr("conflicting expires_at and ttl_ms values")
		}
		effectiveTTL := min(wallTTL, reqTTL)
		return wallNow.Add(effectiveTTL), effectiveTTL, nil
	}
	return expiresAt, wallTTL, nil
}

func (s *ContainerPolicySession) RegisterC2C(seq uint64, req C2CRegisterRequest) (GrantLeaseReply, error) {
	res, err := s.runSeq(seq, "c2c_register", req, func() (any, error) {
		h := s.node
		if h.localOnly {
			return GrantLeaseReply{}, ErrLocalOnly
		}
		dir, ok := parseC2CDirection(req.Direction)
		if !ok {
			return GrantLeaseReply{}, validationErr("invalid c2c direction")
		}
		g := req.Grant
		if !isCanonicalHexID(g.GrantID) {
			return GrantLeaseReply{}, validationErr("c2c grant_id must be 64 lowercase hex characters")
		}
		if !isCanonicalHexID(g.SourcePeerID) || !isCanonicalHexID(req.TargetPeerID) {
			return GrantLeaseReply{}, validationErr("invalid peer instance_id")
		}
		if g.SourcePeerID == req.TargetPeerID {
			return GrantLeaseReply{}, validationErr("same-machine c2c is not permitted over mesh")
		}
		if !IsValidContainerThreadID(g.SourceThreadID) || !IsValidContainerThreadID(g.TargetThreadID) {
			return GrantLeaseReply{}, validationErr("invalid container thread_id")
		}
		if IsReservedContainerPort(g.TargetPort) {
			return GrantLeaseReply{}, validationErr("target_port is reserved or invalid")
		}
		var localGen int64
		if dir == grantDirOutbound {
			if req.SourceGeneration == nil || req.TargetGeneration != nil || !isValidContainerGeneration(*req.SourceGeneration) {
				return GrantLeaseReply{}, validationErr("outbound c2c requires valid source_generation")
			}
			localGen = *req.SourceGeneration
		} else {
			if req.TargetGeneration == nil || req.SourceGeneration != nil || !isValidContainerGeneration(*req.TargetGeneration) {
				return GrantLeaseReply{}, validationErr("inbound c2c requires valid target_generation")
			}
			localGen = *req.TargetGeneration
		}

		var td containerTeardown
		h.mu.Lock()
		if h.closed {
			h.mu.unlockQuiet()
			return GrantLeaseReply{}, ErrClosed
		}
		reg := h.containers
		if reg == nil || reg.policy != s {
			h.mu.unlockQuiet()
			return GrantLeaseReply{}, ErrContainerUnavailable
		}
		now := reg.now()
		expiresAt, ttl, err := resolveLease(now, g.ExpiresAt, g.TTLMS)
		if err != nil {
			h.mu.unlockQuiet()
			return GrantLeaseReply{}, err
		}
		var incomingGen string
		var outgoingGen uint64
		var peerSPKI []byte
		if dir == grantDirOutbound {
			if g.SourcePeerID != h.id {
				h.mu.unlockQuiet()
				return GrantLeaseReply{}, validationErr("outbound c2c source_peer_id must match local instance")
			}
			out, exists := h.disk.Outgoing[req.TargetPeerID]
			if !exists {
				h.mu.unlockQuiet()
				return GrantLeaseReply{}, ErrNotPaired
			}
			outgoingGen = h.grantGenLocked(req.TargetPeerID)
			peerSPKI = bytes.Clone(out.SPKI)
		} else {
			if req.TargetPeerID != h.id {
				h.mu.unlockQuiet()
				return GrantLeaseReply{}, validationErr("inbound c2c target_peer_id must match local instance")
			}
			inc, exists := h.disk.Incoming[g.SourcePeerID]
			if !exists {
				h.mu.unlockQuiet()
				return GrantLeaseReply{}, ErrContainerGrantDenied
			}
			if inc.Role == RoleControlNoSSH {
				h.mu.unlockQuiet()
				return GrantLeaseReply{}, ErrSSHNotGranted
			}
			incomingGen = inc.Generation
			peerSPKI = bytes.Clone(inc.SPKI)
		}
		binding := containerBinding{
			Kind:            grantKindC2C,
			Direction:       dir,
			SourcePeerID:    g.SourcePeerID,
			TargetPeerID:    req.TargetPeerID,
			SourceThreadID:  g.SourceThreadID,
			TargetThreadID:  g.TargetThreadID,
			TargetPort:      g.TargetPort,
			LocalGeneration: localGen,
		}
		reply, err := h.installGrantLocked(s, g.GrantID, binding, incomingGen, outgoingGen, peerSPKI, now, expiresAt, ttl, seq, &td)
		h.mu.unlockQuiet()
		td.execute()
		return reply, err
	})
	if err != nil {
		return GrantLeaseReply{}, err
	}
	return res.(GrantLeaseReply), nil
}

func (s *ContainerPolicySession) RegisterEditor(seq uint64, req EditorRegisterRequest) (GrantLeaseReply, error) {
	res, err := s.runSeq(seq, "editor_register", req, func() (any, error) {
		h := s.node
		dir, ok := parseEditorDirection(req.Direction)
		if !ok {
			return GrantLeaseReply{}, validationErr("invalid editor direction")
		}
		if h.localOnly && dir != grantDirLocal {
			return GrantLeaseReply{}, ErrLocalOnly
		}
		if !IsValidEditorGrantID(req.GrantID) {
			return GrantLeaseReply{}, validationErr("editor_register requires a valid grant_id")
		}
		if !isCanonicalHexID(req.SourcePeerID) || !isCanonicalHexID(req.TargetPeerID) {
			return GrantLeaseReply{}, validationErr("invalid peer instance_id")
		}
		if !IsValidContainerThreadID(req.TargetThreadID) {
			return GrantLeaseReply{}, validationErr("invalid target_thread_id")
		}
		slug := ContainerThreadSlug(req.TargetThreadID)
		if req.TargetSlug != "" {
			if !IsValidContainerThreadSlug(req.TargetSlug) || req.TargetSlug != slug {
				return GrantLeaseReply{}, validationErr("target_slug does not match sha256(target_thread_id)[:24]")
			}
		}
		var localGen int64
		switch dir {
		case grantDirOutbound:
			if req.TargetGeneration != nil {
				return GrantLeaseReply{}, validationErr("outbound editor_register must omit target_generation")
			}
			if req.SourcePeerID == req.TargetPeerID {
				return GrantLeaseReply{}, validationErr("outbound editor peers must be distinct")
			}
		case grantDirInbound:
			if req.TargetGeneration == nil || !isValidContainerGeneration(*req.TargetGeneration) {
				return GrantLeaseReply{}, validationErr("inbound editor_register requires valid target_generation")
			}
			if req.SourcePeerID == req.TargetPeerID {
				return GrantLeaseReply{}, validationErr("inbound editor peers must be distinct")
			}
			localGen = *req.TargetGeneration
		case grantDirLocal:
			if req.TargetGeneration == nil || !isValidContainerGeneration(*req.TargetGeneration) {
				return GrantLeaseReply{}, validationErr("local editor_register requires valid target_generation")
			}
			if req.SourcePeerID != req.TargetPeerID {
				return GrantLeaseReply{}, validationErr("local editor source and target peer must equal self")
			}
			localGen = *req.TargetGeneration
		}

		var td containerTeardown
		h.mu.Lock()
		if h.closed {
			h.mu.unlockQuiet()
			return GrantLeaseReply{}, ErrClosed
		}
		reg := h.containers
		if reg == nil || reg.policy != s {
			h.mu.unlockQuiet()
			return GrantLeaseReply{}, ErrContainerUnavailable
		}
		now := reg.now()
		expiresAt, ttl, err := resolveLease(now, req.ExpiresAt, req.TTLMS)
		if err != nil {
			h.mu.unlockQuiet()
			return GrantLeaseReply{}, err
		}
		var incomingGen string
		var outgoingGen uint64
		var peerSPKI []byte
		switch dir {
		case grantDirOutbound:
			if req.SourcePeerID != h.id {
				h.mu.unlockQuiet()
				return GrantLeaseReply{}, validationErr("outbound editor source_peer_id must match local instance")
			}
			out, exists := h.disk.Outgoing[req.TargetPeerID]
			if !exists {
				h.mu.unlockQuiet()
				return GrantLeaseReply{}, ErrNotPaired
			}
			outgoingGen = h.grantGenLocked(req.TargetPeerID)
			peerSPKI = bytes.Clone(out.SPKI)
		case grantDirInbound:
			if req.TargetPeerID != h.id {
				h.mu.unlockQuiet()
				return GrantLeaseReply{}, validationErr("inbound editor target_peer_id must match local instance")
			}
			inc, exists := h.disk.Incoming[req.SourcePeerID]
			if !exists {
				h.mu.unlockQuiet()
				return GrantLeaseReply{}, ErrContainerGrantDenied
			}
			if inc.Role == RoleControlNoSSH {
				h.mu.unlockQuiet()
				return GrantLeaseReply{}, ErrSSHNotGranted
			}
			incomingGen = inc.Generation
			peerSPKI = bytes.Clone(inc.SPKI)
		case grantDirLocal:
			if req.SourcePeerID != h.id || req.TargetPeerID != h.id {
				h.mu.unlockQuiet()
				return GrantLeaseReply{}, validationErr("local editor peer ids must match local instance")
			}
		}
		binding := containerBinding{
			Kind:            grantKindEditor,
			Direction:       dir,
			SourcePeerID:    req.SourcePeerID,
			TargetPeerID:    req.TargetPeerID,
			TargetThreadID:  req.TargetThreadID,
			TargetSlug:      slug,
			LocalGeneration: localGen,
		}
		reply, err := h.installGrantLocked(s, req.GrantID, binding, incomingGen, outgoingGen, peerSPKI, now, expiresAt, ttl, seq, &td)
		h.mu.unlockQuiet()
		td.execute()
		return reply, err
	})
	if err != nil {
		return GrantLeaseReply{}, err
	}
	return res.(GrantLeaseReply), nil
}

func (h *Node) installGrantLocked(
	s *ContainerPolicySession,
	grantID string,
	binding containerBinding,
	incomingGen string,
	outgoingGen uint64,
	peerSPKI []byte,
	now, expiresAt time.Time,
	ttl time.Duration,
	seq uint64,
	td *containerTeardown,
) (GrantLeaseReply, error) {
	reg := h.containers
	wallNow := now.Round(0)
	// Terminal retirement permanently blocks grant_id reuse.
	if _, retired := reg.retired[grantID]; retired {
		return GrantLeaseReply{}, ErrContainerGrantRevoked
	}
	if _, exists := reg.active[grantID]; exists {
		return GrantLeaseReply{}, validationErr("grant_id is already active")
	}
	// If previously fenced, first check whether its original lease already expired
	// (lease expiry is terminal and permanently blocks grant_id reuse), otherwise
	// allow re-registration ONLY with an identical binding.
	wasFenced := false
	if fenced, ok := reg.fenced[grantID]; ok {
		if !wallNow.Before(fenced.expiresAt) {
			delete(reg.fenced, grantID)
			reg.retired[grantID] = retiredGrantRecord{
				direction:    fenced.binding.Direction,
				kind:         fenced.binding.Kind,
				sourcePeerID: fenced.binding.SourcePeerID,
				targetPeerID: fenced.binding.TargetPeerID,
				targetSlug:   fenced.binding.TargetSlug,
				reason:       "expired",
				expiresAt:    fenced.expiresAt,
				retiredAt:    wallNow,
			}
			return GrantLeaseReply{}, ErrContainerGrantRevoked
		}
		if fenced.binding != binding {
			return GrantLeaseReply{}, validationErr("fenced grant re-registration binding mismatch")
		}
		wasFenced = true
	}
	if binding.Kind == grantKindEditor {
		key := binding.editorKey(h.id)
		if existingID, conflict := reg.editorIdx[key]; conflict {
			// If the existing grant has already expired at rest, retire it first.
			if eg := reg.active[existingID]; eg != nil && h.grantExpiredAtLocked(eg, now) {
				h.retireGrantLocked(existingID, eg, "expired", true, now, td)
			} else {
				return GrantLeaseReply{}, validationErr("conflicting editor grant for target selector")
			}
		}
	}

	// Lazily retire expired idle active grants (and convert expired fenced records
	// to terminal retired records) without running periodic timers at rest.
	h.sweepExpiredActiveGrantsLocked(now, td)
	if len(reg.active) >= maxContainerActiveGrants {
		return GrantLeaseReply{}, ErrContainerBusy
	}
	totalIDs := len(reg.active) + len(reg.retired) + len(reg.fenced)
	if !wasFenced && totalIDs >= maxContainerTotalGrantIDs {
		return GrantLeaseReply{}, ErrContainerBusy
	}
	if wasFenced {
		delete(reg.fenced, grantID)
	}

	reg.nextRegID++
	ctx, cancel := context.WithCancel(context.Background())
	grant := &containerGrant{
		id:              grantID,
		regID:           reg.nextRegID,
		policyEpoch:     s.epoch,
		binding:         binding,
		incomingPairGen: incomingGen,
		outgoingPairGen: outgoingGen,
		peerSPKI:        peerSPKI,
		localIdentityID: h.id,
		expiresAt:       expiresAt,
		deadline:        now.Add(ttl),
		ctx:             ctx,
		cancel:          cancel,
		c2cSessions:     make(map[*muxSession]struct{}),
		c2cStreams:      make(map[*muxStream]struct{}),
		c2cBrokerConns:  make(map[net.Conn]struct{}),
		pendingC2CConns: make(map[net.Conn]c2cPendingConnMeta),
		sshConns:        make(map[net.Conn]struct{}),
	}
	reg.active[grantID] = grant
	if binding.Kind == grantKindEditor {
		reg.editorIdx[binding.editorKey(h.id)] = grantID
	}

	remainingMS := max(expiresAt.Sub(wallNow).Milliseconds(), 1)
	return GrantLeaseReply{
		Seq:        seq,
		GrantID:    grantID,
		TargetSlug: binding.TargetSlug,
		ExpiresAt:  expiresAt.UnixMilli(),
		TTLMS:      remainingMS,
	}, nil
}

func (s *ContainerPolicySession) RenewGrant(seq uint64, req GrantRenewRequest) (GrantLeaseReply, error) {
	res, err := s.runSeq(seq, "grant_renew", req, func() (any, error) {
		if !IsValidEditorGrantID(req.GrantID) {
			return GrantLeaseReply{}, validationErr("invalid grant_id")
		}
		var td containerTeardown
		h := s.node
		h.mu.Lock()
		if h.closed {
			h.mu.unlockQuiet()
			return GrantLeaseReply{}, ErrClosed
		}
		reg := h.containers
		if reg == nil || reg.policy != s {
			h.mu.unlockQuiet()
			return GrantLeaseReply{}, ErrContainerUnavailable
		}
		if _, retired := reg.retired[req.GrantID]; retired {
			h.mu.unlockQuiet()
			return GrantLeaseReply{}, ErrContainerGrantRevoked
		}
		g := reg.active[req.GrantID]
		if g == nil || g.policyEpoch != s.epoch {
			h.mu.unlockQuiet()
			return GrantLeaseReply{}, ErrContainerGrantDenied
		}
		now := reg.now()
		if h.grantExpiredAtLocked(g, now) {
			h.retireGrantLocked(g.id, g, "expired", true, now, &td)
			h.mu.unlockQuiet()
			td.execute()
			return GrantLeaseReply{}, ErrContainerGrantExpired
		}
		if !h.grantPairingValidLocked(g) {
			h.retireGrantLocked(g.id, g, "pairing_changed", true, now, &td)
			h.mu.unlockQuiet()
			td.execute()
			return GrantLeaseReply{}, ErrContainerGrantRevoked
		}
		newExpiresAt, newTTL, err := resolveLease(now, req.ExpiresAt, req.TTLMS)
		if err != nil {
			h.mu.unlockQuiet()
			return GrantLeaseReply{}, err
		}
		if !newExpiresAt.After(g.expiresAt) {
			h.mu.unlockQuiet()
			return GrantLeaseReply{}, validationErr("renewal expires_at must be strictly later than current lease")
		}
		delta := newExpiresAt.Sub(g.expiresAt)
		newDeadline := g.deadline.Add(delta)
		wallDeadline := now.Add(newTTL)
		if wallDeadline.Before(newDeadline) {
			newDeadline = wallDeadline
		}
		if !newDeadline.After(g.deadline) {
			h.mu.unlockQuiet()
			return GrantLeaseReply{}, validationErr("renewal must extend monotonic deadline")
		}
		g.expiresAt = newExpiresAt
		g.deadline = newDeadline
		if g.liveAccessCount > 0 {
			h.armGrantSliceTimerLocked(g, now)
		}
		reply := GrantLeaseReply{
			Seq:        seq,
			GrantID:    g.id,
			TargetSlug: g.binding.TargetSlug,
			ExpiresAt:  g.expiresAt.UnixMilli(),
			TTLMS:      max(g.expiresAt.Sub(now.Round(0)).Milliseconds(), 1),
		}
		h.mu.unlockQuiet()
		return reply, nil
	})
	if err != nil {
		return GrantLeaseReply{}, err
	}
	return res.(GrantLeaseReply), nil
}

func (s *ContainerPolicySession) RevokeGrant(seq uint64, grantID string) (GrantRevokeReply, error) {
	res, err := s.runSeq(seq, "grant_revoke", grantID, func() (any, error) {
		if !IsValidEditorGrantID(grantID) {
			return GrantRevokeReply{}, validationErr("invalid grant_id")
		}
		var td containerTeardown
		h := s.node
		h.mu.Lock()
		if h.closed {
			h.mu.unlockQuiet()
			return GrantRevokeReply{}, ErrClosed
		}
		reg := h.containers
		if reg == nil || reg.policy != s {
			h.mu.unlockQuiet()
			return GrantRevokeReply{}, ErrContainerUnavailable
		}
		now := reg.now()
		if g := reg.active[grantID]; g != nil {
			h.retireGrantLocked(grantID, g, "revoked", false, now, &td)
		} else if fenced, ok := reg.fenced[grantID]; ok {
			delete(reg.fenced, grantID)
			reg.retired[grantID] = retiredGrantRecord{
				direction:    fenced.binding.Direction,
				kind:         fenced.binding.Kind,
				sourcePeerID: fenced.binding.SourcePeerID,
				targetPeerID: fenced.binding.TargetPeerID,
				targetSlug:   fenced.binding.TargetSlug,
				reason:       "revoked",
				expiresAt:    fenced.expiresAt,
				retiredAt:    now,
			}
		} else if _, already := reg.retired[grantID]; !already {
			// Record durable denial for an offline/restart-replayed revocation; fail
			// closed with ErrContainerBusy if the bounded tombstone registry is full.
			if len(reg.active)+len(reg.retired)+len(reg.fenced) >= maxContainerTotalGrantIDs {
				h.mu.unlockQuiet()
				return GrantRevokeReply{}, ErrContainerBusy
			}
			wallNow := now.Round(0)
			reg.retired[grantID] = retiredGrantRecord{
				reason:    "revoked",
				expiresAt: wallNow.Add(MaxContainerLease),
				retiredAt: wallNow,
			}
		}
		h.mu.unlockQuiet()
		td.execute()
		return GrantRevokeReply{Seq: seq, State: "revoked"}, nil
	})
	if err != nil {
		return GrantRevokeReply{}, err
	}
	return res.(GrantRevokeReply), nil
}

func (s *ContainerPolicySession) InvalidateAttachment(seq uint64, threadID string, generation int64) (AttachmentInvalidateReply, error) {
	req := struct {
		ThreadID   string `json:"thread_id"`
		Generation int64  `json:"generation"`
	}{ThreadID: threadID, Generation: generation}
	res, err := s.runSeq(seq, "attachment_invalidate", req, func() (any, error) {
		if !IsValidContainerThreadID(threadID) {
			return AttachmentInvalidateReply{}, validationErr("invalid thread_id")
		}
		if !isValidContainerGeneration(generation) {
			return AttachmentInvalidateReply{}, validationErr("invalid generation")
		}
		var td containerTeardown
		h := s.node
		h.mu.Lock()
		if h.closed {
			h.mu.unlockQuiet()
			return AttachmentInvalidateReply{}, ErrClosed
		}
		reg := h.containers
		if reg == nil || reg.policy != s {
			h.mu.unlockQuiet()
			return AttachmentInvalidateReply{}, ErrContainerUnavailable
		}
		now := reg.now()
		count := 0
		for id, g := range reg.active {
			if localThread, ok := g.binding.localAttachmentThread(); ok && localThread == threadID && g.binding.LocalGeneration == generation {
				h.retireGrantLocked(id, g, "attachment_invalidated", false, now, &td)
				count++
			}
		}
		for id, fenced := range reg.fenced {
			if localThread, ok := fenced.binding.localAttachmentThread(); ok && localThread == threadID && fenced.binding.LocalGeneration == generation {
				delete(reg.fenced, id)
				reg.retired[id] = retiredGrantRecord{
					direction:    fenced.binding.Direction,
					kind:         fenced.binding.Kind,
					sourcePeerID: fenced.binding.SourcePeerID,
					targetPeerID: fenced.binding.TargetPeerID,
					targetSlug:   fenced.binding.TargetSlug,
					reason:       "attachment_invalidated",
					expiresAt:    fenced.expiresAt,
					retiredAt:    now,
				}
				count++
			}
		}
		h.mu.unlockQuiet()
		td.execute()
		return AttachmentInvalidateReply{Seq: seq, Revoked: count}, nil
	})
	if err != nil {
		return AttachmentInvalidateReply{}, err
	}
	return res.(AttachmentInvalidateReply), nil
}

// Sleep-safe wall-clock expiry timer helpers. Zero timers run while liveAccessCount == 0.

func (h *Node) grantExpiredAtLocked(g *containerGrant, now time.Time) bool {
	if g == nil {
		return true
	}
	wallNow := now.Round(0)
	return !wallNow.Before(g.expiresAt) || !now.Before(g.deadline)
}

func (h *Node) grantPairingValidLocked(g *containerGrant) bool {
	if g == nil || g.localIdentityID != h.id {
		return false
	}
	switch g.binding.Direction {
	case grantDirLocal:
		return g.binding.SourcePeerID == h.id && g.binding.TargetPeerID == h.id
	case grantDirOutbound:
		out, ok := h.disk.Outgoing[g.binding.TargetPeerID]
		return ok && bytes.Equal(out.SPKI, g.peerSPKI) && h.grantGenLocked(g.binding.TargetPeerID) == g.outgoingPairGen
	case grantDirInbound:
		inc, ok := h.disk.Incoming[g.binding.SourcePeerID]
		return ok && bytes.Equal(inc.SPKI, g.peerSPKI) && inc.Generation == g.incomingPairGen && inc.Role != RoleControlNoSSH
	default:
		return false
	}
}

func (h *Node) retainGrantLiveAccessLocked(g *containerGrant) {
	if g == nil {
		return
	}
	g.liveAccessCount++
	if g.liveAccessCount == 1 {
		h.armGrantSliceTimerLocked(g, h.containers.now())
	}
}

func (h *Node) releaseGrantLiveAccessLocked(g *containerGrant) {
	if g == nil {
		return
	}
	if g.liveAccessCount > 0 {
		g.liveAccessCount--
	}
	if g.liveAccessCount == 0 {
		if g.timer != nil {
			g.timer.Stop()
			g.timer = nil
		}
		g.timerGen++
	}
}

func (h *Node) armGrantSliceTimerLocked(g *containerGrant, now time.Time) {
	if g == nil || g.liveAccessCount <= 0 {
		return
	}
	if g.timer != nil {
		g.timer.Stop()
		g.timer = nil
	}
	g.timerGen++
	gen := g.timerGen
	grantID := g.id
	regID := g.regID

	remWall := g.expiresAt.Sub(now.Round(0))
	remMono := g.deadline.Sub(now)
	rem := min(remWall, remMono)
	if rem < 0 {
		rem = 0
	}
	sliceMax := h.containers.getExpirySlice()
	delay := min(rem, sliceMax)
	g.timer = time.AfterFunc(delay, func() {
		h.onGrantExpirySlice(grantID, regID, gen)
	})
}

func (h *Node) onGrantExpirySlice(grantID string, regID, timerGen uint64) {
	var td containerTeardown
	h.mu.Lock()
	reg := h.containers
	if h.closed || reg == nil {
		h.mu.unlockQuiet()
		return
	}
	g := reg.active[grantID]
	if g == nil || g.regID != regID || g.timerGen != timerGen || g.liveAccessCount <= 0 {
		h.mu.unlockQuiet()
		return
	}
	now := reg.now()
	if h.grantExpiredAtLocked(g, now) {
		h.retireGrantLocked(grantID, g, "expired", true, now, &td)
		h.mu.unlockQuiet()
		td.execute()
		return
	}
	// Not yet expired: re-arm next bounded wall-clock slice.
	h.armGrantSliceTimerLocked(g, now)
	h.mu.unlockQuiet()
}

// Retirement (terminal) vs Fencing (non-terminal) primitives.

func (h *Node) retireGrantLocked(grantID string, g *containerGrant, reason string, emitPolicyEvent bool, now time.Time, td *containerTeardown) {
	reg := h.containers
	if reg == nil || g == nil {
		return
	}
	if reg.active[grantID] == g {
		delete(reg.active, grantID)
	}
	if g.binding.Kind == grantKindEditor {
		key := g.binding.editorKey(g.localIdentityID)
		if reg.editorIdx[key] == grantID {
			delete(reg.editorIdx, key)
		}
	}
	delete(reg.fenced, grantID)
	reg.retired[grantID] = retiredGrantRecord{
		direction:    g.binding.Direction,
		kind:         g.binding.Kind,
		sourcePeerID: g.binding.SourcePeerID,
		targetPeerID: g.binding.TargetPeerID,
		targetSlug:   g.binding.TargetSlug,
		reason:       reason,
		expiresAt:    g.expiresAt,
		retiredAt:    now,
	}
	if f := reg.c2cDialFlights[grantID]; f != nil && f.regID == g.regID {
		delete(reg.c2cDialFlights, grantID)
		if f.cancel != nil {
			td.cancels = append(td.cancels, f.cancel)
		}
	}
	h.detachGrantSessionsLocked(g, td)
	td.collectGrantLocked(g)
	if emitPolicyEvent && reg.policy != nil && reg.policy.epoch == g.policyEpoch {
		reg.policy.enqueueEvent(grantID, "retired", reason)
	}
}

func (h *Node) fenceGrantLocked(grantID string, g *containerGrant, now time.Time, td *containerTeardown) {
	reg := h.containers
	if reg == nil || g == nil {
		return
	}
	// Lease expiry is always terminal: never downgrade an already-expired grant to fenced.
	if h.grantExpiredAtLocked(g, now) {
		h.retireGrantLocked(grantID, g, "expired", true, now, td)
		return
	}
	if reg.active[grantID] == g {
		delete(reg.active, grantID)
	}
	if g.binding.Kind == grantKindEditor {
		key := g.binding.editorKey(g.localIdentityID)
		if reg.editorIdx[key] == grantID {
			delete(reg.editorIdx, key)
		}
	}
	// Preserve immutable binding so a subsequent policy epoch may re-register the
	// same grant_id ONLY with an unchanged binding (before its original expiry).
	if _, alreadyRetired := reg.retired[grantID]; !alreadyRetired {
		reg.fenced[grantID] = fencedGrantRecord{
			binding:   g.binding,
			expiresAt: g.expiresAt,
			fencedAt:  now.Round(0),
		}
	}
	if f := reg.c2cDialFlights[grantID]; f != nil && f.regID == g.regID {
		delete(reg.c2cDialFlights, grantID)
		if f.cancel != nil {
			td.cancels = append(td.cancels, f.cancel)
		}
	}
	h.detachGrantSessionsLocked(g, td)
	td.collectGrantLocked(g)
}

func (h *Node) detachGrantSessionsLocked(g *containerGrant, td *containerTeardown) {
	reg := h.containers
	if reg == nil || g == nil {
		return
	}
	for sess := range g.c2cSessions {
		td.sessions = append(td.sessions, sess)
		h.removeC2CSessionFromIndexLocked(sess)
	}
	clear(g.c2cSessions)
}

func (h *Node) removeC2CSessionFromIndexLocked(sess *muxSession) {
	reg := h.containers
	if reg == nil || sess == nil {
		return
	}
	meta, ok := reg.c2cSessions[sess]
	if !ok {
		return
	}
	delete(reg.c2cSessions, sess)
	if n := reg.c2cSessionsPeer[meta.peerID]; n <= 1 {
		delete(reg.c2cSessionsPeer, meta.peerID)
	} else {
		reg.c2cSessionsPeer[meta.peerID] = n - 1
	}
	removeFromSlice := func(m map[string][]*muxSession, id string, target *muxSession) {
		list := m[id]
		for i, s := range list {
			if s == target {
				list = append(list[:i], list[i+1:]...)
				break
			}
		}
		if len(list) == 0 {
			delete(m, id)
		} else {
			m[id] = list
		}
	}
	if meta.direction == grantDirOutbound {
		removeFromSlice(reg.c2cOutboundByID, meta.grantID, sess)
	} else {
		removeFromSlice(reg.c2cInboundByID, meta.grantID, sess)
	}
	if g := reg.active[meta.grantID]; g != nil && g.regID == meta.regID {
		if _, present := g.c2cSessions[sess]; present {
			delete(g.c2cSessions, sess)
			h.releaseGrantLiveAccessLocked(g)
		}
	}
}

func (h *Node) cancelDialFlightsForEpochLocked(epoch uint64, td *containerTeardown) {
	reg := h.containers
	if reg == nil {
		return
	}
	for id, f := range reg.c2cDialFlights {
		if f.policyEpoch == epoch {
			delete(reg.c2cDialFlights, id)
			if f.cancel != nil {
				td.cancels = append(td.cancels, f.cancel)
			}
		}
	}
}

func (h *Node) cancelAllDialFlightsLocked(td *containerTeardown) {
	reg := h.containers
	if reg == nil {
		return
	}
	for id, f := range reg.c2cDialFlights {
		delete(reg.c2cDialFlights, id)
		if f.cancel != nil {
			td.cancels = append(td.cancels, f.cancel)
		}
	}
}

// sweepExpiredActiveGrantsLocked lazily retires expired idle active grants (and
// promotes expired fenced grants to terminal retired records) without periodic
// timers at rest. Terminal retired records are preserved for the helper lifetime
// and never evicted to permit grant_id reuse.
func (h *Node) sweepExpiredActiveGrantsLocked(now time.Time, td *containerTeardown) {
	reg := h.containers
	if reg == nil {
		return
	}
	wallNow := now.Round(0)
	for id, g := range reg.active {
		if h.grantExpiredAtLocked(g, now) {
			h.retireGrantLocked(id, g, "expired", true, now, td)
		}
	}
	for id, f := range reg.fenced {
		if !wallNow.Before(f.expiresAt) {
			delete(reg.fenced, id)
			reg.retired[id] = retiredGrantRecord{
				direction:    f.binding.Direction,
				kind:         f.binding.Kind,
				sourcePeerID: f.binding.SourcePeerID,
				targetPeerID: f.binding.TargetPeerID,
				targetSlug:   f.binding.TargetSlug,
				reason:       "expired",
				expiresAt:    f.expiresAt,
				retiredAt:    wallNow,
			}
		}
	}
}

// Centralized Node lifecycle hooks called while caller holds Node.mu.
// Transport hooks close only non-blocking network sockets/muxes; grant teardown
// hooks return containerTeardown for execution AFTER releasing Node.mu.

func (h *Node) closeContainerByTransportLocked(transport TransportKind, gen uint64) {
	reg := h.containers
	if reg == nil {
		return
	}
	var toClose []*muxSession
	for sess, meta := range reg.c2cSessions {
		if meta.transport == transport && (gen == 0 || meta.slotGen == gen) {
			toClose = append(toClose, sess)
		}
	}
	for _, sess := range toClose {
		h.removeC2CSessionFromIndexLocked(sess)
		_ = sess.Close()
	}
	for _, g := range reg.active {
		for conn, pm := range g.pendingC2CConns {
			if pm.transport == transport && (gen == 0 || pm.slotGen == gen) {
				_ = forceCloseConn(conn)
			}
		}
	}
	// Cancel any in-flight C2C dial if the remaining transport is offline.
	if !h.anyOnlineLocked(h.run) {
		var td containerTeardown
		h.cancelAllDialFlightsLocked(&td)
		for _, cancel := range td.cancels {
			cancel()
		}
	}
}

func (h *Node) closeAllRemoteContainerLocked() {
	reg := h.containers
	if reg == nil {
		return
	}
	var td containerTeardown
	h.cancelAllDialFlightsLocked(&td)
	var toClose []*muxSession
	for sess := range reg.c2cSessions {
		toClose = append(toClose, sess)
	}
	for _, sess := range toClose {
		h.removeC2CSessionFromIndexLocked(sess)
		_ = sess.Close()
	}
	for _, g := range reg.active {
		for conn := range g.pendingC2CConns {
			_ = forceCloseConn(conn)
		}
	}
	for _, cancel := range td.cancels {
		cancel()
	}
}

func (h *Node) retireIncomingContainerGrantsLocked(controllerID, reason string) containerTeardown {
	var td containerTeardown
	reg := h.containers
	if reg == nil {
		return td
	}
	now := reg.now()
	wallNow := now.Round(0)
	for id, g := range reg.active {
		if g.binding.Direction == grantDirInbound && g.binding.SourcePeerID == controllerID {
			h.retireGrantLocked(id, g, reason, true, now, &td)
		}
	}
	for id, fenced := range reg.fenced {
		if fenced.binding.Direction == grantDirInbound && fenced.binding.SourcePeerID == controllerID {
			delete(reg.fenced, id)
			reg.retired[id] = retiredGrantRecord{
				direction:    fenced.binding.Direction,
				kind:         fenced.binding.Kind,
				sourcePeerID: fenced.binding.SourcePeerID,
				targetPeerID: fenced.binding.TargetPeerID,
				targetSlug:   fenced.binding.TargetSlug,
				reason:       reason,
				expiresAt:    fenced.expiresAt,
				retiredAt:    wallNow,
			}
		}
	}
	return td
}

func (h *Node) closeIncomingContainerTransportsLocked(controllerID string) containerTeardown {
	var td containerTeardown
	reg := h.containers
	if reg == nil {
		return td
	}
	for _, g := range reg.active {
		if g.binding.Direction == grantDirInbound && g.binding.SourcePeerID == controllerID {
			for sess := range g.c2cSessions {
				h.removeC2CSessionFromIndexLocked(sess)
				td.sessions = append(td.sessions, sess)
			}
			for st := range g.c2cStreams {
				td.streams = append(td.streams, st)
			}
			for c := range g.c2cBrokerConns {
				td.conns = append(td.conns, c)
			}
			for c := range g.pendingC2CConns {
				td.conns = append(td.conns, c)
			}
			for c := range g.sshConns {
				td.conns = append(td.conns, c)
			}
		}
	}
	return td
}

func (h *Node) retireOutgoingContainerGrantsLocked(serverID, reason string) containerTeardown {
	var td containerTeardown
	reg := h.containers
	if reg == nil {
		return td
	}
	now := reg.now()
	wallNow := now.Round(0)
	for id, g := range reg.active {
		if g.binding.Direction == grantDirOutbound && g.binding.TargetPeerID == serverID {
			h.retireGrantLocked(id, g, reason, true, now, &td)
		}
	}
	for id, fenced := range reg.fenced {
		if fenced.binding.Direction == grantDirOutbound && fenced.binding.TargetPeerID == serverID {
			delete(reg.fenced, id)
			reg.retired[id] = retiredGrantRecord{
				direction:    fenced.binding.Direction,
				kind:         fenced.binding.Kind,
				sourcePeerID: fenced.binding.SourcePeerID,
				targetPeerID: fenced.binding.TargetPeerID,
				targetSlug:   fenced.binding.TargetSlug,
				reason:       reason,
				expiresAt:    fenced.expiresAt,
				retiredAt:    wallNow,
			}
		}
	}
	return td
}

func (h *Node) retireAllContainerGrantsLocked(reason string) containerTeardown {
	var td containerTeardown
	reg := h.containers
	if reg == nil {
		return td
	}
	now := reg.now()
	wallNow := now.Round(0)
	for id, g := range reg.active {
		h.retireGrantLocked(id, g, reason, true, now, &td)
	}
	for id, fenced := range reg.fenced {
		delete(reg.fenced, id)
		reg.retired[id] = retiredGrantRecord{
			direction:    fenced.binding.Direction,
			kind:         fenced.binding.Kind,
			sourcePeerID: fenced.binding.SourcePeerID,
			targetPeerID: fenced.binding.TargetPeerID,
			targetSlug:   fenced.binding.TargetSlug,
			reason:       reason,
			expiresAt:    fenced.expiresAt,
			retiredAt:    wallNow,
		}
	}
	h.cancelAllDialFlightsLocked(&td)
	return td
}

func (h *Node) fenceAllContainerGrantsLocked(_ string) containerTeardown {
	var td containerTeardown
	reg := h.containers
	if reg == nil {
		return td
	}
	now := reg.now()
	policy := reg.policy
	reg.policy = nil
	reg.brokerReady = false
	reg.brokerAPI = 0
	reg.brokerC2C = false
	reg.brokerContainerSSH = false
	for id, g := range reg.active {
		h.fenceGrantLocked(id, g, now, &td)
	}
	h.cancelAllDialFlightsLocked(&td)
	if policy != nil {
		policy.evMu.Lock()
		policy.closed = true
		policy.events = nil
		policy.evMu.Unlock()
		policy.signalFenced()
	}
	return td
}

func (h *Node) revalidateContainerLeasesLocked() containerTeardown {
	var td containerTeardown
	reg := h.containers
	if reg == nil {
		return td
	}
	now := reg.now()
	for id, g := range reg.active {
		if h.grantExpiredAtLocked(g, now) {
			h.retireGrantLocked(id, g, "expired", true, now, &td)
		} else if !h.grantPairingValidLocked(g) {
			h.retireGrantLocked(id, g, "pairing_changed", true, now, &td)
		}
	}
	h.sweepExpiredActiveGrantsLocked(now, &td)
	return td
}
