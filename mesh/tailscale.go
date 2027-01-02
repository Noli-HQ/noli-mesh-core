package mesh

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/envknob"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/netns"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/types/key"
)

const meshPort = "7443"

// tunnelMTUKnob sizes tsnet's netstack link MTU via Tailscale's envknob.
const tunnelMTUKnob = "TS_DEBUG_MTU"

// vpnTunnelSafeMTU plus Tailscale's worst-case IPv6/UDP/WireGuard overhead (80 bytes)
// fills, but never exceeds, a 1280-byte VPN tunnel such as Cloudflare WARP.
const vpnTunnelSafeMTU = "1200"

// friendsGatewayMTU meets RFC 8200's 1280-byte minimum IPv6 link MTU required
// by gVisor's IPv6 stack so Tailscale Funnel relays (which reach the node over
// IPv6) can connect. Non-gateway nodes keep vpnTunnelSafeMTU (1200) so TCP
// transfers with a 1280-byte gateway stay unfragmented via MSS negotiation.
// Gateway-to-gateway transfers and large Funnel responses from a gateway itself
// behind a 1280-byte host VPN (such as WARP) remain a known trade-off of 1280.
const friendsGatewayMTU = "1280"

var (
	// tunnelMTUOperatorSet and tunnelMTUOperatorValue capture once at package
	// init whether TS_DEBUG_MTU was explicitly supplied by the operator. An
	// operator override always takes precedence and is never overwritten.
	tunnelMTUOperatorSet   bool
	tunnelMTUOperatorValue string

	// tsnetEnvMu coordinates process-global Tailscale envknob state
	// (TS_DEBUG_MTU and TS_USE_CACHED_NETMAP) with active tsnet.Server
	// instances. tstun.DefaultTUNMTU reads TS_DEBUG_MTU via os.Getenv at
	// netstack NIC creation and inject buffer allocation, so TS_DEBUG_MTU is
	// only mutated when activeTsnetServers == 0 to avoid desynchronizing a
	// running or starting stack (and never mutated at runtime on mobile CGO
	// builds). Lock order: never acquire tsnetEnvMu while holding
	// tailscaleBackend.mu, and never hold tailscaleBackend.mu across
	// tsnet.Server.Close or IPN bus watcher teardown.
	tsnetEnvMu         sync.Mutex
	activeTsnetServers int
	activeTsnetMTU     string
	pendingTsnetRes    []*tsnetMTUReservation
)

var errConflictingTunnelMTU = errors.New("cannot change embedded Tailscale MTU while another node is running")

type tsnetMTUReservation struct {
	mtu      string
	replaced *tailscaleBackend
	held     bool
}

func init() {
	// This userspace node installs no TUN or routes, so socket pinning only bypasses
	// host VPN routing such as WARP on Linux and macOS. Follow host routing on every OS.
	netns.SetEnabled(false)
	// Host routing can put peer UDP inside a 1280-byte VPN tunnel. Tailscale's default
	// 1280-byte inner MTU produces 1360-byte datagrams there, which the host must
	// fragment, while disco path checks use small unpadded pings. Keep full-size TCP
	// segments unfragmented on such paths; an explicit operator value still wins.
	if value, set := os.LookupEnv(tunnelMTUKnob); set {
		tunnelMTUOperatorSet = true
		tunnelMTUOperatorValue = value
		activeTsnetMTU = value
	} else {
		envknob.Setenv(tunnelMTUKnob, vpnTunnelSafeMTU)
		activeTsnetMTU = vpnTunnelSafeMTU
	}
	// Never upload Tailscale client logs. Release builds compile with
	// ts_omit_logtail so tsnet.Server.startLogger and ipnlocal.sockstatLogger
	// are compiled out completely (no logtail uploader, no filch files or
	// deleted FDs). Untagged builds also disable logtail process-wide via
	// disableLogtail(). NoLogsNoSupport keeps tsnet's log transport a no-op,
	// stops netlog and reports the opt-out to control on every build. Set both
	// before any tsnet.Server exists, independent of the host environment.
	envknob.SetNoLogsNoSupport()
	disableLogtail()
}

func desiredTunnelMTU(friendsEnabled bool) string {
	tsnetEnvMu.Lock()
	defer tsnetEnvMu.Unlock()
	return desiredTunnelMTULocked(friendsEnabled)
}

func desiredTunnelMTULocked(friendsEnabled bool) string {
	return desiredTunnelMTUForPolicy(allowRuntimeTunnelMTUMutation, tunnelMTUOperatorSet, tunnelMTUOperatorValue, activeTsnetMTU, friendsEnabled)
}

func desiredTunnelMTUForPolicy(allowRuntimeMutation, operatorSet bool, operatorValue, currentMTU string, friendsEnabled bool) string {
	if !allowRuntimeMutation {
		return currentMTU
	}
	if operatorSet {
		return operatorValue
	}
	if friendsEnabled {
		return friendsGatewayMTU
	}
	return vpnTunnelSafeMTU
}

// reserveTunnelMTU atomically checks whether this node may transition to mtu
// (discounting its own currentRun's active tsnet server if any) and records a
// pending reservation so another independent Node in the same process cannot
// acquire a conflicting MTU during disk persistence or run teardown/restart.
func reserveTunnelMTU(currentRun *networkRun, mtu string) (*tsnetMTUReservation, error) {
	tsnetEnvMu.Lock()
	defer tsnetEnvMu.Unlock()
	if !allowRuntimeTunnelMTUMutation || tunnelMTUOperatorSet {
		return &tsnetMTUReservation{}, nil
	}
	var replaced *tailscaleBackend
	others := activeTsnetServers
	if currentRun != nil && currentRun.ts != nil {
		if b, ok := currentRun.ts.backend.(*tailscaleBackend); ok {
			replaced = b
			if b.envHeld {
				others--
			}
		}
	}
	if others > 0 && activeTsnetMTU != mtu {
		return nil, errConflictingTunnelMTU
	}
	for _, pending := range pendingTsnetRes {
		if pending.mtu != mtu {
			return nil, errConflictingTunnelMTU
		}
	}
	res := &tsnetMTUReservation{mtu: mtu, replaced: replaced, held: true}
	pendingTsnetRes = append(pendingTsnetRes, res)
	return res, nil
}

func (r *tsnetMTUReservation) release() {
	if r == nil {
		return
	}
	tsnetEnvMu.Lock()
	releaseReservationLocked(r)
	tsnetEnvMu.Unlock()
}

func releaseReservationLocked(r *tsnetMTUReservation) {
	if r == nil || !r.held {
		return
	}
	r.held = false
	for i, pending := range pendingTsnetRes {
		if pending == r {
			last := len(pendingTsnetRes) - 1
			pendingTsnetRes[i] = pendingTsnetRes[last]
			pendingTsnetRes[last] = nil
			pendingTsnetRes = pendingTsnetRes[:last]
			break
		}
	}
}

// statePolicyRequiresLogs is terminal for a run: upstream has set
// WantRunning=false, and only a new run (disconnect, then connect) re-checks.
const statePolicyRequiresLogs = "policy_requires_logs"

const policyRequiresLogsMessage = "This tailnet requires Tailscale network flow logs, which need client log uploads. " +
	"Noli never uploads Tailscale logs, so it cannot connect to this tailnet. Ask the tailnet admin to turn off " +
	"network flow logging, then disconnect and reconnect, or log out and use a different tailnet."

// Untagged non-test builds of tsnet.Server.Start (and pre-upgrade installs
// from earlier releases) can create these files: the logtail identity
// (PrivateID) and the filch upload buffer. Release builds omit logtail
// completely via ts_omit_logtail, and Tailscale v1.106.8's logtail.Disable
// stops a disabled uploader from draining buffered lines too. Keep removing
// these files so legacy state on disk is purged and no log identity or
// buffered lines stay at rest.
var tailscaleLogFiles = []string{"tailscaled.log.conf", "tailscaled.log1.txt", "tailscaled.log2.txt"}

const udpPortHintFile = "udp-port"

func readUDPPortHint(dir string) uint16 {
	data, present, err := readPrivateFile(filepath.Join(dir, udpPortHintFile), 16)
	if err != nil || !present || len(data) == 0 {
		return 0
	}
	for _, b := range data {
		if b < '0' || b > '9' {
			return 0
		}
	}
	n, err := strconv.ParseUint(string(data), 10, 16)
	if err != nil || n == 0 {
		return 0
	}
	return uint16(n)
}

func writeUDPPortHint(dir string, port uint16, syncFn func(*os.File) error) error {
	if port == 0 {
		return nil
	}
	if syncFn == nil {
		syncFn = (*os.File).Sync
	}
	return writePrivateFile(dir, udpPortHintFile, []byte(strconv.Itoa(int(port))), syncFn)
}

func removeTailscaleLogState(dir string) error {
	for _, name := range tailscaleLogFiles {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// tailnetRequiresLogs reports whether the node's own netmap requires
// data-plane audit (network flow) logs, which this no-logs process refuses.
func tailnetRequiresLogs(status *ipnstate.Status) bool {
	return status != nil && status.Self != nil && (status.Self.HasCap(tailcfg.CapabilityDataPlaneAuditLogs) ||
		slices.Contains(status.Self.Capabilities, tailcfg.CapabilityDataPlaneAuditLogs))
}

func tailnetRequiresLogsNode(node *tailcfg.Node) bool {
	return node != nil && (node.HasCap(tailcfg.CapabilityDataPlaneAuditLogs) ||
		slices.Contains(node.Capabilities, tailcfg.CapabilityDataPlaneAuditLogs))
}

type networkPeer struct {
	sameTailnet bool
	// funnelRelay marks IPv6-only Tailscale Funnel ingress relay entries so
	// discovery excludes them from the "no IPv4 address" warning and probes.
	funnelRelay bool
	// nonCGNATIPv4 marks Headscale peers configured outside 100.64.0.0/10 so
	// discovery surfaces the actionable CGNAT warning instead of "no IPv4".
	nonCGNATIPv4 bool
	ID           string
	Addresses    []string
	// Online is control's view that the peer is connected; it is a readiness
	// hint only and never an authorization input.
	Online bool
}

type peerChangeEvent struct {
	// reconcile requests a full authoritative discovery reconciliation (e.g.
	// initial watch seed, watch reconnect, or self identity swap).
	reconcile bool
	// warningOnly indicates only Funnel relay classification changed (so
	// controller-only nodes may refresh discoveryWarning with zero probes).
	warningOnly bool
	// changed holds StableIDs of peers added or with changed discovery metadata.
	changed []string
	// removed holds StableIDs of peers deleted from the tailnet peer index.
	removed []string
	// cameOnline holds StableIDs of non-relay peers now reported Online==true
	// for immediate WaitServer readiness wakeups.
	cameOnline []string
}

type networkBackend interface {
	start(context.Context, bool, func(string, string)) error
	listen() (net.Listener, error)
	dial(context.Context, string) (net.Conn, error)
	peers(context.Context) ([]networkPeer, error)
	// sameTailnetPeer performs a live (never async-cached) check of peerID's
	// current tailnet membership and dialable IPv4 addresses for DialShare.
	sameTailnetPeer(context.Context, string) (networkPeer, bool, error)
	peerID(context.Context, string, bool) (string, error)
	logout(context.Context) error
	// networkChanged makes the backend re-read interfaces and routes now.
	networkChanged() error
	close()
}

type peerLookupBackend interface {
	peerByID(context.Context, string) (networkPeer, bool, error)
}

type peerPeeker interface {
	peekPeer(id string) (present, online, seeded bool)
	countWithoutIPv4() (count int, seeded bool)
}

type peerNotifierBackend interface {
	setOnPeerChange(func(peerChangeEvent))
}

func lookupBackendPeer(ctx context.Context, backend networkBackend, peerID string) (networkPeer, bool, error) {
	if fast, ok := backend.(peerLookupBackend); ok {
		return fast.peerByID(ctx, peerID)
	}
	peers, err := backend.peers(ctx)
	if err != nil {
		return networkPeer{}, false, err
	}
	for _, peer := range peers {
		if peer.ID == peerID {
			return peer, true, nil
		}
	}
	return networkPeer{}, false, nil
}

// slimPeer retains only the minimal metadata needed for discovery, dialing,
// WaitServer wakeups, and Funnel relay convergence — never full *tailcfg.Node
// or *ipnstate.Status structs (protects iOS jetsam limits).
type slimPeer struct {
	nodeID        tailcfg.NodeID
	nodeKey       key.NodePublic
	relayResolved bool
	nonCGNATIPv4  bool
	peer          networkPeer // peer.sameTailnet is always false in cache (fail-closed)
}

type peerSeedFlight struct {
	done  chan struct{}
	peers []networkPeer
	retry bool
	err   error
}

type relayResolveFlight struct {
	done        chan struct{}
	resolvedAny bool
	remaining   int
	staleEpoch  bool
}

const (
	ipnBusWatchMask = ipn.NotifyInitialState | ipn.NotifyInitialPrefs | ipn.NotifyInitialStatus | ipn.NotifyPeerChanges

	defaultWatchBackoffMin   = 250 * time.Millisecond
	defaultWatchBackoffMax   = 10 * time.Second
	defaultWatchHealthyAfter = 30 * time.Second
	defaultWatchFatalAfter   = 2 * time.Minute
	defaultRelayRetryMin     = 250 * time.Millisecond
	defaultRelayRetryMax     = 5 * time.Minute
	coldSeedTimeout          = 10 * time.Second
)

// stateStorageFailed is reported through the backend update callback when
// protected tsnet state cannot be persisted. It ends the run's availability.
const stateStorageFailed = "storage_failed"

const (
	authURLMismatchMessage = "control server returned a login URL from an unexpected origin; verify Headscale server_url matches your configured control server URL"
	nonCGNATPrefixWarning  = "Headscale peers use a non-CGNAT IPv4 prefix; configure 100.64.0.0/10 in Headscale"
	authKeyRejectedMessage = "control server rejected the pre-auth key; check that it is valid, unused, and not expired"
)

type tailscaleBackend struct {
	onTailnet         func(string)
	onSelf            func()
	onPort            func(uint16)
	onLogout          func(error)
	onPeerChange      func(peerChangeEvent) // guarded by mu
	onNonCGNATWarning func(string)
	onDiagnosticError func(string)
	controlURL        string
	authKey           string
	syncFile          func(*os.File) error
	startServer       func(*tsnet.Server) error
	targetGOOS        string
	funnelStart       context.Context
	server            *tsnet.Server
	protected         *protectedTailscale
	mtu               string
	// Test overrides for watch reconnect & off-loop relay backoff.
	watchBackoffMin   time.Duration
	watchBackoffMax   time.Duration
	watchHealthyAfter time.Duration
	watchFatalAfter   time.Duration
	relayRetryMin     time.Duration
	relayRetryMax     time.Duration
	// reservation and envHeld are guarded by tsnetEnvMu.
	reservation *tsnetMTUReservation
	envHeld     bool
	initialized bool
	// started is set once Start returned: tsnet.Server.Sys is only safe to
	// read after that. A kick requested during Start is replayed then.
	started     bool
	pendingKick bool
	watchCtx    context.Context
	watchCancel context.CancelFunc
	watcher     *local.IPNBusWatcher
	watchDone   chan struct{}
	relayWake   chan struct{}
	relayDone   chan struct{}
	watchMu     sync.Mutex
	closeMu     sync.Mutex
	// Lock hierarchy (acyclic):
	//   closeMu -> tsnetEnvMu
	//   closeMu -> watchMu -> mu
	//   Node.mu -> peerMu (read-only leaf check for peerPeeker)
	// peerMu, seedMu, and relayMu are leaf locks never nested with mu or each
	// other, and never held across any LocalAPI RPC or onPeerChange callback.
	mu            sync.RWMutex
	client        *local.Client
	unsignedPeers map[peerLookupKey]bool // cached per (StableID, NodePublic) until peer leaves, gains IPv4, or run restarts

	peerMu          sync.RWMutex
	peersByStable   map[string]slimPeer
	stableByNodeID  map[tailcfg.NodeID]string
	selfNodeID      tailcfg.NodeID
	selfStableID    string
	watchConnected  bool
	watchEpoch      uint64
	peerIndexGen    uint64
	peerIndexSeeded bool
	relayCursor     string

	seedMu     sync.Mutex
	seedFlight *peerSeedFlight

	relayMu     sync.Mutex
	relayFlight *relayResolveFlight
}

func (b *tailscaleBackend) setOnPeerChange(fn func(peerChangeEvent)) {
	b.mu.Lock()
	b.onPeerChange = fn
	b.mu.Unlock()
}

func (b *tailscaleBackend) emitPeerChange(ev peerChangeEvent) {
	if !ev.reconcile && !ev.warningOnly && len(ev.changed) == 0 && len(ev.removed) == 0 && len(ev.cameOnline) == 0 {
		return
	}
	b.mu.RLock()
	fn := b.onPeerChange
	b.mu.RUnlock()
	if fn != nil {
		fn(ev)
	}
}

func (b *tailscaleBackend) getWatchBackoffMin() time.Duration {
	if b.watchBackoffMin > 0 {
		return b.watchBackoffMin
	}
	return defaultWatchBackoffMin
}

func (b *tailscaleBackend) getWatchBackoffMax() time.Duration {
	if b.watchBackoffMax > 0 {
		return b.watchBackoffMax
	}
	return defaultWatchBackoffMax
}

func (b *tailscaleBackend) getWatchHealthyAfter() time.Duration {
	if b.watchHealthyAfter > 0 {
		return b.watchHealthyAfter
	}
	return defaultWatchHealthyAfter
}

func (b *tailscaleBackend) getWatchFatalAfter() time.Duration {
	if b.watchFatalAfter > 0 {
		return b.watchFatalAfter
	}
	return defaultWatchFatalAfter
}

func (b *tailscaleBackend) getRelayRetryMin() time.Duration {
	if b.relayRetryMin > 0 {
		return b.relayRetryMin
	}
	return defaultRelayRetryMin
}

func (b *tailscaleBackend) getRelayRetryMax() time.Duration {
	if b.relayRetryMax > 0 {
		return b.relayRetryMax
	}
	return defaultRelayRetryMax
}

func (b *tailscaleBackend) getWatchCtx() context.Context {
	b.mu.RLock()
	ctx := b.watchCtx
	b.mu.RUnlock()
	if ctx != nil {
		return ctx
	}
	return context.Background()
}

func (b *tailscaleBackend) triggerRelayResolver() {
	b.mu.RLock()
	wake := b.relayWake
	b.mu.RUnlock()
	if wake != nil {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
}

func (b *tailscaleBackend) setReservation(res *tsnetMTUReservation) {
	tsnetEnvMu.Lock()
	b.reservation = res
	tsnetEnvMu.Unlock()
}

func (b *tailscaleBackend) releaseReservation() {
	tsnetEnvMu.Lock()
	releaseReservationLocked(b.reservation)
	b.reservation = nil
	tsnetEnvMu.Unlock()
}

func (b *tailscaleBackend) releaseTsnetEnv() {
	tsnetEnvMu.Lock()
	if b.envHeld {
		b.envHeld = false
		if activeTsnetServers > 0 {
			activeTsnetServers--
		}
	}
	tsnetEnvMu.Unlock()
}

func (b *tailscaleBackend) acquireTsnetEnv() error {
	tsnetEnvMu.Lock()
	defer tsnetEnvMu.Unlock()
	mtu := activeTsnetMTU
	if allowRuntimeTunnelMTUMutation && !tunnelMTUOperatorSet {
		if b.mtu != "" {
			mtu = b.mtu
		} else {
			mtu = desiredTunnelMTULocked(false)
		}
	}
	res := b.reservation
	releaseOwn := func() {
		releaseReservationLocked(res)
		b.reservation = nil
	}
	// Validate all process-wide env preconditions before mutating any envknob.
	if allowRuntimeTunnelMTUMutation && !tunnelMTUOperatorSet {
		for _, pending := range pendingTsnetRes {
			// Skip this backend's own reservation and any pending replacement
			// belonging to this node (so an interrupted SetFriends disk write
			// never breaks this node's already-starting ordinary run).
			if pending == res || pending.replaced == b {
				continue
			}
			if pending.mtu != mtu {
				releaseOwn()
				return errConflictingTunnelMTU
			}
		}
		if activeTsnetServers > 0 && activeTsnetMTU != mtu {
			releaseOwn()
			return errConflictingTunnelMTU
		}
	}
	needDisableCachedNetmap := b.protected != nil && envknob.BoolDefaultTrue("TS_USE_CACHED_NETMAP")
	if needDisableCachedNetmap && activeTsnetServers > 0 {
		// The netmap disk cache is a plaintext file under Dir outside Store.
		// Protected processes never write it; fail closed if another server is
		// concurrently active rather than mutating process-wide env knobs live.
		releaseOwn()
		return errors.New("cannot start protected embedded Tailscale while another server is active")
	}
	if allowRuntimeTunnelMTUMutation && !tunnelMTUOperatorSet && activeTsnetServers == 0 && activeTsnetMTU != mtu {
		envknob.Setenv(tunnelMTUKnob, mtu)
		activeTsnetMTU = mtu
	}
	if needDisableCachedNetmap {
		envknob.Setenv("TS_USE_CACHED_NETMAP", "false")
	}
	releaseOwn()
	activeTsnetServers++
	b.envHeld = true
	return nil
}

type protectedTailscale struct {
	key  *dataKey
	sync func(*os.File) error
}

// newBackend builds the run's backend; protected stores seal tsnet's state.
func (s *stateStore) newBackend(name string) networkBackend {
	backend := newTailscaleBackend(s.dir, name).(*tailscaleBackend)
	backend.syncFile = s.sync
	if s.protector != nil {
		backend.protected = &protectedTailscale{key: s.key, sync: s.sync}
	}
	return backend
}

func newTailscaleBackend(dir, name string) networkBackend {
	return &tailscaleBackend{
		syncFile: (*os.File).Sync,
		server: &tsnet.Server{
			// Keep the app-owned node distinct from a system Tailscale installation.
			Dir: filepath.Join(dir, "tailscale"), Hostname: "noli-" + name,
			ControlURL: defaultControlURL,
			UserLogf:   func(string, ...any) {}, Logf: func(string, ...any) {},
		},
	}
}

func isLocalSocketBindError(srv *tsnet.Server, err error) bool {
	if err == nil {
		return false
	}
	if srv == nil || srv.Sys() == nil {
		return true
	}
	if errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, syscall.EACCES) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "listen" {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "bind") || strings.Contains(msg, "address already in use")
}

func sanitizeControlErrMessage(raw string, usedAuthKey bool) string {
	lower := strings.ToLower(raw)
	switch {
	case usedAuthKey && (strings.Contains(lower, "auth") || strings.Contains(lower, "key") || strings.Contains(lower, "expired") || strings.Contains(lower, "invalid") || strings.Contains(lower, "unauthorized") || strings.Contains(lower, "forbidden") || strings.Contains(lower, "401") || strings.Contains(lower, "403") || strings.Contains(lower, "404")):
		return authKeyRejectedMessage
	case strings.Contains(lower, "x509:") || strings.Contains(lower, "certificate"):
		return "control server TLS certificate is not trusted by this device"
	case strings.Contains(lower, "invalid auth") || strings.Contains(lower, "preauth") || strings.Contains(lower, "authkey"):
		return authKeyRejectedMessage
	default:
		return ""
	}
}

func isMobileGOOS(goos string) bool {
	return goos == "ios" || goos == "android"
}

func (b *tailscaleBackend) persistUDPPortOnDisk() bool {
	goos := b.targetGOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	return b.protected == nil && !isMobileGOOS(goos)
}

func (b *tailscaleBackend) localUDPPort() uint16 {
	b.mu.RLock()
	srv := b.server
	b.mu.RUnlock()
	if srv == nil {
		return 0
	}
	sys := srv.Sys()
	if sys == nil {
		return 0
	}
	ms, ok := sys.MagicSock.GetOK()
	if !ok || ms == nil {
		return 0
	}
	return ms.LocalPort()
}

func (b *tailscaleBackend) hasLiveClient() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.client != nil
}

func (b *tailscaleBackend) stopWatcher() {
	b.watchMu.Lock()
	defer b.watchMu.Unlock()
	b.mu.Lock()
	watchCancel := b.watchCancel
	watcher := b.watcher
	watchDone := b.watchDone
	relayDone := b.relayDone
	b.watchCtx = nil
	b.watchCancel = nil
	b.watcher = nil
	b.watchDone = nil
	b.relayWake = nil
	b.relayDone = nil
	b.mu.Unlock()
	if watchCancel != nil {
		watchCancel()
	}
	if watcher != nil {
		_ = watcher.Close()
	}
	if watchDone != nil {
		<-watchDone
	}
	if relayDone != nil {
		<-relayDone
	}
}

func (b *tailscaleBackend) start(ctx context.Context, interactive bool, update func(string, string)) error {
	defer b.releaseReservation()
	if err := privateDir(b.server.Dir); err != nil {
		return err
	}
	if err := removeTailscaleLogState(b.server.Dir); err != nil {
		return errors.New("cannot clear Tailscale log state")
	}
	var sealedStore ipn.StateStore
	var savedPort uint16
	if b.protected != nil {
		store, err := openSealedTailscaleStore(b.server.Dir, b.protected.key, b.protected.sync, func() { update(stateStorageFailed, "") })
		if err != nil {
			return errors.New("cannot read protected Tailscale state")
		}
		sealedStore = store
		b.server.Store = sealedStore
	} else if b.persistUDPPortOnDisk() {
		savedPort = readUDPPortHint(b.server.Dir)
		if b.server.Port == 0 && savedPort != 0 {
			b.server.Port = savedPort
		}
	}
	if err := b.acquireTsnetEnv(); err != nil {
		return err
	}

	startFn := b.startServer
	if startFn == nil {
		startFn = (*tsnet.Server).Start
	}
	b.mu.Lock()
	b.initialized = true
	srv := b.server
	if srv.ControlURL == "" {
		srv.ControlURL = effectiveControlURL(b.controlURL)
	}
	usedAuthKey := b.authKey != "" || srv.AuthKey != ""
	authKey := b.authKey
	if authKey == "" {
		authKey = srv.AuthKey
	}
	b.mu.Unlock()
	// Always drop references to one-shot pre-auth keys once Start completes.
	defer func() {
		b.mu.Lock()
		b.authKey = ""
		if b.server != nil {
			b.server.AuthKey = ""
		}
		b.mu.Unlock()
		srv.AuthKey = ""
	}()
	// On any startup failure after acquiring the tsnet env slot, tear down the
	// server (if initialized), cancel and join the status watcher so no late
	// callback can overwrite runError, and release activeTsnetServers — except
	// when ctx was cancelled after Start() succeeded and b.client is live, so
	// Node.logout() can still deliver bounded best-effort provider logout
	// before close() tears everything down.
	ok := false
	defer func() {
		if !ok {
			if ctx.Err() != nil && b.hasLiveClient() {
				b.stopWatcher()
				return
			}
			b.close()
		}
	}()
	if err := startFn(srv); err != nil {
		// magicsock.bindSocket already retries [requestedPort, currentPort, 0],
		// so a busy UDP port normally falls back inside Start. If Start still
		// fails with a non-zero requested port while not cancelled, close the
		// failed server and retry once on a fresh Server with Port: 0 and clean
		// Store (never copying a desktop FileStore mutated by the failed Start).
		// For one-shot auth keys, copy AuthKey onto the retry server ONLY when
		// Start failed locally on socket bind before any control registration.
		canRetry := srv.Port != 0 && ctx.Err() == nil && (!usedAuthKey || isLocalSocketBindError(srv, err))
		if canRetry {
			if srv.Sys() != nil {
				_ = srv.Close()
			}
			fresh := &tsnet.Server{
				Dir:        srv.Dir,
				Hostname:   srv.Hostname,
				ControlURL: srv.ControlURL,
				UserLogf:   srv.UserLogf,
				Logf:       srv.Logf,
				Store:      sealedStore,
				Port:       0,
			}
			if usedAuthKey {
				fresh.AuthKey = authKey
			}
			b.mu.Lock()
			b.server = fresh
			b.mu.Unlock()
			srv = fresh
			err = startFn(srv)
		}
		if err != nil {
			return errors.New("cannot start embedded Tailscale")
		}
	}
	inMemory, err := srv.LocalClient()
	if err != nil {
		return errors.New("cannot access embedded Tailscale")
	}
	// tsnet's LocalAPI is in-process and needs no credentials, but a client
	// that sends them looks them up on every request: on macOS that searches
	// for the Tailscale app's same-user proof by forking lsof under a global
	// lock, and Go waits for exec without a deadline. Under load a forked
	// child can stall before exec, so logout, status and shutdown hung behind
	// it (noli-mesh-core#9). OmitAuth keeps every request in memory.
	client := &local.Client{Dial: inMemory.Dial, OmitAuth: true}
	if b.onSelf != nil {
		// ListenFunnel uses tsnet's own LocalClient. Configure it before first use,
		// keeping the Mesh status watcher on the separate client above.
		configureFunnelClient(inMemory, b)
	}
	b.mu.Lock()
	b.client = client
	b.started = true
	kick := b.pendingKick
	b.mu.Unlock()
	if err := removeTailscaleLogState(srv.Dir); err != nil {
		return errors.New("cannot clear Tailscale log state")
	}
	if err := ctx.Err(); err != nil {
		// Keep b.server and b.client live so Node.logout() can still deliver
		// bounded best-effort provider logout before close() tears down, while
		// skipping port persistence and watcher startup for the cancelled run.
		return err
	}
	// Record the startup-bound UDP port hint; if magicsock later rebinds at
	// runtime, the hint updates on the next start.
	if actual := b.localUDPPort(); actual != 0 {
		if b.onPort != nil {
			b.onPort(actual)
		}
		if b.persistUDPPortOnDisk() && actual != savedPort {
			_ = writeUDPPortHint(srv.Dir, actual, b.syncFile)
		}
	}
	if kick {
		if err := b.networkChanged(); err != nil {
			return err
		}
	}
	if err := b.startWatcher(ctx, client, usedAuthKey, update); err != nil {
		return err
	}
	// When enrolling with a pre-auth key, LocalBackend.Start already initiated
	// cc.Login; calling StartLoginInteractive would cancel the in-flight
	// registration and burn single-use Headscale pre-auth keys.
	if interactive && !usedAuthKey {
		if err := startInteractiveLoginIfNeeded(ctx, client); err != nil {
			return err
		}
	}
	ok = true
	return nil
}

func startInteractiveLoginIfNeeded(ctx context.Context, client *local.Client) error {
	status, err := client.StatusWithoutPeers(ctx)
	if err != nil {
		return errors.New("cannot read Tailscale login status")
	}
	// A refused audit-log tailnet is not a sign-in problem; do not prompt.
	if status != nil && status.BackendState != "Running" && status.BackendState != "NeedsMachineAuth" && !tailnetRequiresLogs(status) {
		if err := client.StartLoginInteractive(ctx); err != nil {
			return errors.New("cannot request Tailscale login")
		}
	}
	return nil
}

func isWatchFellBehind(msg string) bool {
	return strings.Contains(msg, "fell behind")
}

func (b *tailscaleBackend) startWatcher(ctx context.Context, client *local.Client, usedAuthKey bool, update func(string, string)) error {
	watchCtx, watchCancel := context.WithCancel(ctx)
	// Subscribe to initial state/prefs/status plus incremental peer changes.
	// On v1.106.8 Notify.NetMap and ObsoleteNotifyInitialNetMap are removed/rejected;
	// NotifyInitialStatus + NotifyPeerChanges seeds the slim peer index and delivers
	// full-Node upserts (including promoted patches) and explicit PeersRemoved.
	watcher, err := client.WatchIPNBus(watchCtx, ipnBusWatchMask)
	if err != nil {
		watchCancel()
		return errors.New("cannot watch embedded Tailscale")
	}
	watchDone := make(chan struct{})
	relayWake := make(chan struct{}, 1)
	relayDone := make(chan struct{})
	b.mu.Lock()
	b.watchCtx = watchCtx
	b.watchCancel = watchCancel
	b.watcher = watcher
	b.watchDone = watchDone
	b.relayWake = relayWake
	b.relayDone = relayDone
	b.mu.Unlock()

	b.peerMu.Lock()
	b.watchConnected = true
	b.watchEpoch++
	b.peerIndexGen++
	b.peerIndexSeeded = false
	b.relayCursor = ""
	clear(b.peersByStable)
	clear(b.stableByNodeID)
	b.peerMu.Unlock()

	go b.runRelayResolver(watchCtx, client, relayWake, relayDone)

	go func() {
		defer close(watchDone)
		curWatcher := watcher
		var curSubCancel context.CancelFunc
		defer func() {
			if curWatcher != nil {
				_ = curWatcher.Close()
			}
			if curSubCancel != nil {
				curSubCancel()
			}
		}()
		state, authURL := "starting", ""
		lastSentState, lastSentAuth, sentOnce := "", "", false
		initial := true
		streamStart := time.Now()
		var backoff time.Duration
		var disconnectedAt time.Time
		for {
			n, err := curWatcher.Next()
			if err != nil {
				dropped := curWatcher
				curWatcher = nil
				if dropped != nil {
					_ = dropped.Close()
				}
				if curSubCancel != nil {
					curSubCancel()
					curSubCancel = nil
				}
				b.mu.Lock()
				if b.watcher == dropped {
					b.watcher = nil
				}
				b.mu.Unlock()
				if watchCtx.Err() != nil {
					return
				}
				// Clear and invalidate the peer index so no unmonitored cache
				// survives across reconnect backoff, without tearing down live
				// Mesh connections on transient watch drops.
				b.peerMu.Lock()
				b.watchConnected = false
				b.watchEpoch++
				b.peerIndexSeeded = false
				b.peerIndexGen++
				b.relayCursor = ""
				clear(b.peersByStable)
				clear(b.stableByNodeID)
				b.peerMu.Unlock()
				b.mu.Lock()
				if len(b.unsignedPeers) > 0 {
					clear(b.unsignedPeers)
				}
				b.mu.Unlock()

				if disconnectedAt.IsZero() {
					disconnectedAt = time.Now()
				}
				if backoff == 0 || time.Since(streamStart) >= b.getWatchHealthyAfter() {
					backoff = b.getWatchBackoffMin()
				} else {
					backoff = min(backoff*2, b.getWatchBackoffMax())
				}

				for {
					if watchCtx.Err() != nil {
						return
					}
					rem := b.getWatchFatalAfter() - time.Since(disconnectedAt)
					if rem <= 0 {
						update("error", "")
						return
					}
					wait := min(backoff, rem)
					timer := time.NewTimer(wait)
					select {
					case <-watchCtx.Done():
						timer.Stop()
						return
					case <-timer.C:
					}
					openRem := b.getWatchFatalAfter() - time.Since(disconnectedAt)
					if openRem <= 0 {
						update("error", "")
						return
					}
					subCtx, subCancel := context.WithCancel(watchCtx)
					var openDone atomic.Bool
					openTimer := time.AfterFunc(openRem, func() {
						if openDone.CompareAndSwap(false, true) {
							subCancel()
						}
					})
					newWatcher, subErr := client.WatchIPNBus(subCtx, ipnBusWatchMask)
					openTimer.Stop()
					if !openDone.CompareAndSwap(false, true) {
						if newWatcher != nil {
							_ = newWatcher.Close()
						}
						subCancel()
						if watchCtx.Err() == nil {
							update("error", "")
						}
						return
					}
					if subErr != nil {
						subCancel()
						backoff = min(backoff*2, b.getWatchBackoffMax())
						continue
					}
					b.mu.Lock()
					if b.watchCancel == nil || watchCtx.Err() != nil {
						b.mu.Unlock()
						_ = newWatcher.Close()
						subCancel()
						return
					}
					b.watcher = newWatcher
					b.mu.Unlock()
					curWatcher = newWatcher
					curSubCancel = subCancel
					b.peerMu.Lock()
					b.watchConnected = true
					b.watchEpoch++
					b.peerIndexGen++
					b.peerMu.Unlock()
					streamStart = time.Now()
					initial = true
					break
				}
				continue
			}
			if watchCtx.Err() != nil {
				return
			}
			fellBehind := n.ErrMessage != nil && isWatchFellBehind(*n.ErrMessage)
			if !fellBehind {
				disconnectedAt = time.Time{}
			}

			// 1. Seed slim peer index from InitialStatus (zero RPCs on read loop).
			if n.InitialStatus != nil {
				b.applyInitialStatus(n.InitialStatus)
			}
			// 2. Process SelfChange BEFORE PeersChanged so self-filtering uses
			// updated identity and a node swap clears stale peers first.
			selfSwapped := false
			if n.SelfChange != nil {
				selfSwapped = b.applySelfChange(n.SelfChange)
				if b.onSelf != nil {
					b.onSelf()
				}
			}
			// 3. Apply peer deltas (PeersChanged / PeersRemoved).
			if len(n.PeersChanged) > 0 || len(n.PeersRemoved) > 0 || selfSwapped {
				b.applyPeerDelta(n.PeersChanged, n.PeersRemoved, selfSwapped)
			}

			if state == statePolicyRequiresLogs {
				initial = false
				continue
			}
			if n.State != nil {
				switch *n.State {
				case ipn.Running:
					state, authURL = "online", ""
				case ipn.NeedsLogin:
					state = "needs_login"
				case ipn.NeedsMachineAuth:
					state, authURL = "needs_approval", ""
				default:
					state, authURL = "starting", ""
				}
			}
			if n.BrowseToURL != nil && *n.BrowseToURL != "" {
				if safeAuthURLForControl(*n.BrowseToURL, b.controlURL) {
					authURL = *n.BrowseToURL
				} else if b.controlURL != "" {
					authURL = ""
					if b.onDiagnosticError != nil {
						b.onDiagnosticError(authURLMismatchMessage)
					}
				}
			}
			if n.ErrMessage != nil && !fellBehind && *n.ErrMessage != "" && state != "online" {
				if diag := sanitizeControlErrMessage(*n.ErrMessage, usedAuthKey); diag != "" && b.onDiagnosticError != nil {
					b.onDiagnosticError(diag)
				}
			}
			if n.InitialStatus != nil && n.InitialStatus.Self != nil {
				if b.onTailnet != nil {
					b.onTailnet(strings.TrimSuffix(n.InitialStatus.MagicDNSSuffix, "."))
				}
				if tailnetRequiresLogs(n.InitialStatus) {
					state, authURL = statePolicyRequiresLogs, ""
				}
			}
			if n.SelfChange != nil && tailnetRequiresLogsNode(n.SelfChange) {
				state, authURL = statePolicyRequiresLogs, ""
			}

			// Upstream refuses an audit-log tailnet with an ErrMessage and
			// WantRunning=false; confirm it from the node's own capabilities.
			// Use explicit positive triggers so pure peer deltas never issue
			// LocalAPI RPCs on the watch loop.
			hasUsableInitial := n.InitialStatus != nil && n.InitialStatus.Self != nil
			needStatus := (initial && !hasUsableInitial) ||
				(n.State != nil && b.onTailnet != nil && !hasUsableInitial) ||
				(n.SelfChange != nil && b.onTailnet != nil) ||
				(n.ErrMessage != nil && !fellBehind) ||
				(n.Prefs != nil && n.Prefs.Valid() && !n.Prefs.WantRunning())
			if needStatus {
				status, err := client.StatusWithoutPeers(watchCtx)
				if watchCtx.Err() != nil {
					return
				}
				if b.onTailnet != nil {
					if err == nil {
						b.onTailnet(strings.TrimSuffix(status.MagicDNSSuffix, "."))
					} else if n.State != nil {
						b.onTailnet("")
					}
				}
				if err == nil && tailnetRequiresLogs(status) {
					state, authURL = statePolicyRequiresLogs, ""
				}
			}
			if watchCtx.Err() != nil {
				return
			}
			initial = false
			// Suppress unchanged state/authURL updates so pure peer deltas,
			// fell-behind notices, and seamless reconnects never clear a
			// persistence error recorded in Node.lastError.
			if !sentOnce || state != lastSentState || authURL != lastSentAuth {
				sentOnce = true
				lastSentState, lastSentAuth = state, authURL
				update(state, authURL)
			}
		}
	}()
	return nil
}

func (b *tailscaleBackend) applyInitialStatus(status *ipnstate.Status) {
	if status == nil {
		return
	}
	var selfNodeID tailcfg.NodeID
	var selfStableID string
	if status.Self != nil {
		selfNodeID = status.Self.NodeID
		selfStableID = string(status.Self.ID)
	}
	b.mu.RLock()
	cachedUnsigned := make(map[peerLookupKey]bool, len(b.unsignedPeers))
	for k, v := range b.unsignedPeers {
		cachedUnsigned[k] = v
	}
	b.mu.RUnlock()

	newByStable := make(map[string]slimPeer, len(status.Peer))
	newByNodeID := make(map[tailcfg.NodeID]string, len(status.Peer))
	var cameOnline []string
	hasUnresolved := false

	for nodeKey, peer := range status.Peer {
		if peer == nil || peer.ID == "" || len(peer.TailscaleIPs) == 0 {
			continue
		}
		stableID := string(peer.ID)
		if (selfNodeID != 0 && peer.NodeID == selfNodeID) || (selfStableID != "" && stableID == selfStableID) {
			continue
		}
		nonCGNAT := hasNonCGNATIPv4Addrs(peer.TailscaleIPs)
		addrs := meshCGNATIPv4Addresses(peer.TailscaleIPs)
		pk := peer.PublicKey
		if pk.IsZero() {
			pk = nodeKey
		}
		relayResolved := true
		funnelRelay := false
		if len(addrs) == 0 {
			if pk.IsZero() {
				relayResolved = true
			} else if cached, ok := cachedUnsigned[peerLookupKey{id: peer.ID, key: pk}]; ok {
				funnelRelay = cached
				relayResolved = true
			} else {
				relayResolved = false
				hasUnresolved = true
			}
		}
		sp := slimPeer{
			nodeID:        peer.NodeID,
			nodeKey:       pk,
			relayResolved: relayResolved,
			nonCGNATIPv4:  nonCGNAT,
			peer: networkPeer{
				ID:           stableID,
				Addresses:    addrs,
				Online:       peer.Online,
				funnelRelay:  funnelRelay,
				nonCGNATIPv4: nonCGNAT,
			},
		}
		newByStable[stableID] = sp
		if peer.NodeID != 0 {
			newByNodeID[peer.NodeID] = stableID
		}
		if peer.Online && !funnelRelay {
			cameOnline = append(cameOnline, stableID)
		}
	}

	b.peerMu.Lock()
	if selfNodeID != 0 {
		b.selfNodeID = selfNodeID
	}
	if selfStableID != "" {
		b.selfStableID = selfStableID
	}
	b.peersByStable = newByStable
	b.stableByNodeID = newByNodeID
	b.peerIndexSeeded = true
	b.peerIndexGen++
	hasNonCGNAT := b.hasNonCGNATPeersLocked()
	b.peerMu.Unlock()

	b.reportNonCGNATWarning(hasNonCGNAT)
	if hasUnresolved {
		b.triggerRelayResolver()
	}
	b.emitPeerChange(peerChangeEvent{
		reconcile:  true,
		cameOnline: cameOnline,
	})
}

func (b *tailscaleBackend) applySelfChange(self *tailcfg.Node) bool {
	if self == nil {
		return false
	}
	swapped := false
	b.peerMu.Lock()
	newStable := string(self.StableID)
	if (b.selfNodeID != 0 && self.ID != 0 && self.ID != b.selfNodeID) ||
		(b.selfStableID != "" && newStable != "" && newStable != b.selfStableID) {
		swapped = true
		clear(b.peersByStable)
		clear(b.stableByNodeID)
		b.peerIndexGen++
	}
	if self.ID != 0 {
		b.selfNodeID = self.ID
	}
	if newStable != "" {
		b.selfStableID = newStable
	}
	b.peerMu.Unlock()
	if swapped {
		b.mu.Lock()
		if len(b.unsignedPeers) > 0 {
			clear(b.unsignedPeers)
		}
		b.mu.Unlock()
	}
	return swapped
}

func (b *tailscaleBackend) applyPeerDelta(changed []*tailcfg.Node, removed []tailcfg.NodeID, selfSwapped bool) {
	var ev peerChangeEvent
	ev.reconcile = selfSwapped
	type unsignedUpdate struct {
		lk    peerLookupKey
		value bool
	}
	var unsignedUpdates []unsignedUpdate
	var unsignedPruneIDs []tailcfg.StableNodeID

	b.peerMu.Lock()
	if b.peersByStable == nil {
		b.peersByStable = make(map[string]slimPeer, len(changed))
	}
	if b.stableByNodeID == nil {
		b.stableByNodeID = make(map[tailcfg.NodeID]string, len(changed))
	}
	for _, node := range changed {
		if node == nil {
			continue
		}
		stableID := string(node.StableID)
		if (b.selfNodeID != 0 && node.ID == b.selfNodeID) || (b.selfStableID != "" && stableID == b.selfStableID) {
			continue
		}
		nonCGNAT := hasNonCGNATIPv4Prefixes(node.Addresses)
		ips := nodeTailscaleIPs(node.Addresses)
		if stableID == "" || (len(ips) == 0 && !nonCGNAT) {
			if node.ID != 0 {
				if oldStable, ok := b.stableByNodeID[node.ID]; ok {
					delete(b.stableByNodeID, node.ID)
					if cur, exists := b.peersByStable[oldStable]; exists && cur.nodeID == node.ID {
						delete(b.peersByStable, oldStable)
						ev.removed = append(ev.removed, oldStable)
						unsignedPruneIDs = append(unsignedPruneIDs, tailcfg.StableNodeID(oldStable))
					}
				}
			}
			if stableID != "" {
				if prev, exists := b.peersByStable[stableID]; exists {
					if prev.nodeID != 0 && b.stableByNodeID[prev.nodeID] == stableID {
						delete(b.stableByNodeID, prev.nodeID)
					}
					delete(b.peersByStable, stableID)
					ev.removed = append(ev.removed, stableID)
					unsignedPruneIDs = append(unsignedPruneIDs, tailcfg.StableNodeID(stableID))
				}
			}
			continue
		}

		addrs := meshIPv4Addresses(ips)
		online := node.Online != nil && *node.Online
		funnelRelay := len(addrs) == 0 && !nonCGNAT && node.UnsignedPeerAPIOnly
		np := networkPeer{
			ID:           stableID,
			Addresses:    addrs,
			Online:       online,
			funnelRelay:  funnelRelay,
			nonCGNATIPv4: nonCGNAT,
		}
		if node.ID != 0 {
			if oldStable := b.stableByNodeID[node.ID]; oldStable != "" && oldStable != stableID {
				if cur, exists := b.peersByStable[oldStable]; exists && cur.nodeID == node.ID {
					delete(b.peersByStable, oldStable)
					ev.removed = append(ev.removed, oldStable)
					unsignedPruneIDs = append(unsignedPruneIDs, tailcfg.StableNodeID(oldStable))
				}
			}
		}
		prev, existed := b.peersByStable[stableID]
		if existed && prev.nodeID != 0 && prev.nodeID != node.ID && b.stableByNodeID[prev.nodeID] == stableID {
			delete(b.stableByNodeID, prev.nodeID)
		}
		b.peersByStable[stableID] = slimPeer{
			nodeID:        node.ID,
			nodeKey:       node.Key,
			relayResolved: true,
			nonCGNATIPv4:  nonCGNAT,
			peer:          np,
		}
		if node.ID != 0 {
			b.stableByNodeID[node.ID] = stableID
		}
		if len(addrs) == 0 && !node.Key.IsZero() {
			unsignedUpdates = append(unsignedUpdates, unsignedUpdate{
				lk:    peerLookupKey{id: node.StableID, key: node.Key},
				value: funnelRelay,
			})
		} else if len(addrs) > 0 {
			unsignedPruneIDs = append(unsignedPruneIDs, node.StableID)
		}

		meaningful := !existed ||
			prev.peer.Online != np.Online ||
			prev.peer.funnelRelay != np.funnelRelay ||
			!slices.Equal(prev.peer.Addresses, np.Addresses)
		if meaningful {
			if !np.funnelRelay || (existed && prev.peer.funnelRelay != np.funnelRelay) {
				ev.changed = append(ev.changed, stableID)
			}
		}
		if np.Online && !np.funnelRelay && (!existed || !prev.peer.Online || prev.peer.funnelRelay) {
			ev.cameOnline = append(ev.cameOnline, stableID)
		}
	}

	for _, nid := range removed {
		if nid == 0 {
			continue
		}
		if stableID, ok := b.stableByNodeID[nid]; ok {
			delete(b.stableByNodeID, nid)
			if cur, exists := b.peersByStable[stableID]; exists && cur.nodeID == nid {
				delete(b.peersByStable, stableID)
				ev.removed = append(ev.removed, stableID)
				unsignedPruneIDs = append(unsignedPruneIDs, tailcfg.StableNodeID(stableID))
			}
		}
	}
	if len(changed) > 0 || len(removed) > 0 {
		b.peerIndexGen++
	}
	hasNonCGNAT := b.hasNonCGNATPeersLocked()
	b.peerMu.Unlock()

	b.reportNonCGNATWarning(hasNonCGNAT)

	if len(unsignedPruneIDs) > 0 || len(unsignedUpdates) > 0 {
		b.mu.Lock()
		for _, id := range unsignedPruneIDs {
			for k := range b.unsignedPeers {
				if k.id == id {
					delete(b.unsignedPeers, k)
				}
			}
		}
		if len(unsignedUpdates) > 0 && b.unsignedPeers == nil {
			b.unsignedPeers = make(map[peerLookupKey]bool, len(unsignedUpdates))
		}
		for _, u := range unsignedUpdates {
			if _, exists := b.unsignedPeers[u.lk]; exists || len(b.unsignedPeers) < maxUnsignedPeerCacheEntries {
				b.unsignedPeers[u.lk] = u.value
			}
		}
		b.mu.Unlock()
	}

	b.emitPeerChange(ev)
}

func (b *tailscaleBackend) runRelayResolver(watchCtx context.Context, client *local.Client, wake <-chan struct{}, done chan struct{}) {
	defer close(done)
	backoff := b.getRelayRetryMin()
	var retryTimer *time.Timer
	var retryC <-chan time.Time
	stopTimer := func() {
		if retryTimer != nil {
			if !retryTimer.Stop() {
				select {
				case <-retryTimer.C:
				default:
				}
			}
			retryC = nil
		}
	}
	defer stopTimer()

	for {
		select {
		case <-watchCtx.Done():
			return
		case <-wake:
			stopTimer()
			backoff = b.getRelayRetryMin()
		case <-retryC:
			retryC = nil
		}

		for watchCtx.Err() == nil {
			resolvedAny, remaining, staleEpoch := b.resolveUnresolvedRelays(watchCtx, client)
			if staleEpoch {
				backoff = b.getRelayRetryMin()
				continue
			}
			if remaining == 0 {
				backoff = b.getRelayRetryMin()
				break
			}
			if resolvedAny {
				backoff = b.getRelayRetryMin()
				continue
			}
			if retryTimer == nil {
				retryTimer = time.NewTimer(backoff)
			} else {
				retryTimer.Reset(backoff)
			}
			retryC = retryTimer.C
			backoff = min(backoff*2, b.getRelayRetryMax())
			break
		}
	}
}

func (b *tailscaleBackend) resolveUnresolvedRelays(callerCtx context.Context, client *local.Client) (bool, int, bool) {
	if client == nil || callerCtx.Err() != nil {
		return false, 0, false
	}
	baseCtx := b.getWatchCtx()
	b.relayMu.Lock()
	flight := b.relayFlight
	if flight == nil {
		flight = &relayResolveFlight{done: make(chan struct{})}
		b.relayFlight = flight
		go b.runRelayResolveFlight(baseCtx, client, flight)
	}
	b.relayMu.Unlock()

	select {
	case <-flight.done:
		return flight.resolvedAny, flight.remaining, flight.staleEpoch
	case <-callerCtx.Done():
		return false, 0, false
	}
}

func (b *tailscaleBackend) runRelayResolveFlight(baseCtx context.Context, client *local.Client, flight *relayResolveFlight) {
	defer func() {
		b.relayMu.Lock()
		if b.relayFlight == flight {
			b.relayFlight = nil
		}
		b.relayMu.Unlock()
		close(flight.done)
	}()

	type pendingRelay struct {
		stableID string
		nodeID   tailcfg.NodeID
		nodeKey  key.NodePublic
	}

	b.peerMu.RLock()
	if !b.watchConnected || !b.peerIndexSeeded {
		b.peerMu.RUnlock()
		return
	}
	epoch := b.watchEpoch
	cursor := b.relayCursor
	var unresolved []pendingRelay
	for id, sp := range b.peersByStable {
		if !sp.relayResolved && len(sp.peer.Addresses) == 0 && !sp.nodeKey.IsZero() {
			unresolved = append(unresolved, pendingRelay{
				stableID: id,
				nodeID:   sp.nodeID,
				nodeKey:  sp.nodeKey,
			})
		}
	}
	b.peerMu.RUnlock()

	if len(unresolved) == 0 {
		return
	}
	sort.Slice(unresolved, func(i, j int) bool {
		if unresolved[i].stableID != unresolved[j].stableID {
			return unresolved[i].stableID < unresolved[j].stableID
		}
		return unresolved[i].nodeKey.Less(unresolved[j].nodeKey)
	})
	// Rotate past relayCursor so persistent failures in a prefix cannot starve later peers.
	if cursor != "" && len(unresolved) > 1 {
		startIdx := sort.Search(len(unresolved), func(i int) bool { return unresolved[i].stableID > cursor })
		if startIdx > 0 && startIdx < len(unresolved) {
			rotated := make([]pendingRelay, 0, len(unresolved))
			rotated = append(rotated, unresolved[startIdx:]...)
			rotated = append(rotated, unresolved[:startIdx]...)
			unresolved = rotated
		}
	}
	limit := min(len(unresolved), maxFunnelRelayLookupsPerRun)
	lookupCtx, cancel := context.WithTimeout(baseCtx, funnelRelayLookupTimeout)
	defer cancel()

	type resolvedRelay struct {
		pendingRelay
		isRelay bool
	}
	var resolved []resolvedRelay
	nextCursor := cursor
	for _, item := range unresolved[:limit] {
		if lookupCtx.Err() != nil {
			break
		}
		nextCursor = item.stableID
		who, err := client.WhoIsNodeKey(lookupCtx, item.nodeKey)
		if err != nil || who == nil || who.Node == nil {
			continue
		}
		resolved = append(resolved, resolvedRelay{
			pendingRelay: item,
			isRelay:      who.Node.UnsignedPeerAPIOnly,
		})
	}

	var flippedIDs []string
	var cacheUpdates []struct {
		lk    peerLookupKey
		value bool
	}
	b.peerMu.Lock()
	if b.watchConnected && b.watchEpoch == epoch {
		b.relayCursor = nextCursor
		for _, item := range resolved {
			cur, ok := b.peersByStable[item.stableID]
			if !ok || cur.relayResolved || cur.nodeID != item.nodeID || cur.nodeKey != item.nodeKey || len(cur.peer.Addresses) > 0 {
				continue
			}
			prevRelay := cur.peer.funnelRelay
			cur.relayResolved = true
			cur.peer.funnelRelay = item.isRelay
			b.peersByStable[item.stableID] = cur
			cacheUpdates = append(cacheUpdates, struct {
				lk    peerLookupKey
				value bool
			}{
				lk:    peerLookupKey{id: tailcfg.StableNodeID(item.stableID), key: item.nodeKey},
				value: item.isRelay,
			})
			if prevRelay != item.isRelay {
				b.peerIndexGen++
				flippedIDs = append(flippedIDs, item.stableID)
			}
		}
		remaining := 0
		for _, sp := range b.peersByStable {
			if !sp.relayResolved && len(sp.peer.Addresses) == 0 && !sp.nodeKey.IsZero() {
				remaining++
			}
		}
		flight.resolvedAny = len(cacheUpdates) > 0
		flight.remaining = remaining
	} else if b.watchConnected && b.peerIndexSeeded {
		flight.staleEpoch = true
	}
	b.peerMu.Unlock()

	if len(cacheUpdates) > 0 {
		b.mu.Lock()
		if b.unsignedPeers == nil {
			b.unsignedPeers = make(map[peerLookupKey]bool, len(cacheUpdates))
		}
		for _, u := range cacheUpdates {
			if _, exists := b.unsignedPeers[u.lk]; exists || len(b.unsignedPeers) < maxUnsignedPeerCacheEntries {
				b.unsignedPeers[u.lk] = u.value
			}
		}
		b.mu.Unlock()
	}
	if len(flippedIDs) > 0 {
		b.emitPeerChange(peerChangeEvent{
			changed:     flippedIDs,
			warningOnly: true,
		})
	}
}

func (b *tailscaleBackend) hasNonCGNATPeersLocked() bool {
	for _, sp := range b.peersByStable {
		if sp.nonCGNATIPv4 && len(sp.peer.Addresses) == 0 {
			return true
		}
	}
	return false
}

func (b *tailscaleBackend) reportNonCGNATWarning(hasNonCGNAT bool) {
	if b.onNonCGNATWarning == nil {
		return
	}
	if hasNonCGNAT {
		b.onNonCGNATWarning(nonCGNATPrefixWarning)
	} else {
		b.onNonCGNATWarning("")
	}
}

func hasNonCGNATIPv4Addrs(ips []netip.Addr) bool {
	for _, ip := range ips {
		ip = ip.Unmap()
		if ip.Is4() && !tsaddr.IsTailscaleIP(ip) && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
			return true
		}
	}
	return false
}

func hasNonCGNATIPv4Prefixes(prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if !p.IsSingleIP() {
			continue
		}
		ip := p.Addr().Unmap()
		if ip.Is4() && !tsaddr.IsTailscaleIP(ip) && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
			return true
		}
	}
	return false
}

func meshCGNATIPv4Addresses(ips []netip.Addr) []string {
	var addresses []string
	for _, ip := range ips {
		ip = ip.Unmap()
		if ip.Is4() && tsaddr.IsTailscaleIP(ip) {
			addresses = append(addresses, net.JoinHostPort(ip.String(), meshPort))
		}
	}
	return addresses
}

func (b *tailscaleBackend) listen() (net.Listener, error) {
	return b.server.Listen("tcp4", ":"+meshPort)
}
func (b *tailscaleBackend) dial(ctx context.Context, address string) (net.Conn, error) {
	return b.server.Dial(ctx, "tcp4", address)
}
func (b *tailscaleBackend) localClient() (*local.Client, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.client == nil {
		return nil, errors.New("Tailscale is starting")
	}
	return b.client, nil
}

const (
	funnelRelayLookupTimeout    = time.Second
	maxFunnelRelayLookupsPerRun = 128
	maxUnsignedPeerCacheEntries = 2048
)

type peerLookupKey struct {
	id  tailcfg.StableNodeID
	key key.NodePublic
}

func (b *tailscaleBackend) snapshotPeersLocked() ([]networkPeer, bool) {
	result := make([]networkPeer, 0, len(b.peersByStable))
	hasUnresolved := false
	for _, sp := range b.peersByStable {
		result = append(result, sp.peer)
		if !sp.relayResolved && len(sp.peer.Addresses) == 0 && !sp.nodeKey.IsZero() {
			hasUnresolved = true
		}
	}
	return result, hasUnresolved
}

func (b *tailscaleBackend) peers(ctx context.Context) ([]networkPeer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	client, err := b.localClient()
	if err != nil {
		return nil, err
	}
	b.peerMu.RLock()
	if b.watchConnected && b.peerIndexSeeded {
		result, hasUnresolved := b.snapshotPeersLocked()
		b.peerMu.RUnlock()
		if !hasUnresolved {
			return result, nil
		}
		b.resolveUnresolvedRelays(ctx, client)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		b.peerMu.RLock()
		if b.watchConnected && b.peerIndexSeeded {
			result, _ = b.snapshotPeersLocked()
			b.peerMu.RUnlock()
			return result, nil
		}
		b.peerMu.RUnlock()
	} else {
		b.peerMu.RUnlock()
	}
	return b.fetchPeersCold(ctx, client)
}

func (b *tailscaleBackend) peerByID(ctx context.Context, id string) (networkPeer, bool, error) {
	if err := ctx.Err(); err != nil {
		return networkPeer{}, false, err
	}
	client, err := b.localClient()
	if err != nil {
		return networkPeer{}, false, err
	}
	b.peerMu.RLock()
	if b.watchConnected && b.peerIndexSeeded {
		sp, ok := b.peersByStable[id]
		b.peerMu.RUnlock()
		return sp.peer, ok, nil
	}
	b.peerMu.RUnlock()
	peers, err := b.fetchPeersCold(ctx, client)
	if err != nil {
		return networkPeer{}, false, err
	}
	for _, peer := range peers {
		if peer.ID == id {
			return peer, true, nil
		}
	}
	return networkPeer{}, false, nil
}

func (b *tailscaleBackend) peekPeer(id string) (present, online, seeded bool) {
	b.peerMu.RLock()
	defer b.peerMu.RUnlock()
	if !b.watchConnected || !b.peerIndexSeeded {
		return false, false, false
	}
	sp, ok := b.peersByStable[id]
	if !ok {
		return false, false, true
	}
	return true, sp.peer.Online && !sp.peer.funnelRelay, true
}

func (b *tailscaleBackend) countWithoutIPv4() (count int, seeded bool) {
	b.peerMu.RLock()
	defer b.peerMu.RUnlock()
	if !b.watchConnected || !b.peerIndexSeeded {
		return 0, false
	}
	for _, sp := range b.peersByStable {
		if len(sp.peer.Addresses) == 0 && !sp.peer.funnelRelay && !sp.nonCGNATIPv4 {
			count++
		}
	}
	return count, true
}

func (b *tailscaleBackend) fetchPeersCold(ctx context.Context, client *local.Client) ([]networkPeer, error) {
	for range 2 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		baseCtx := b.getWatchCtx()
		b.seedMu.Lock()
		flight := b.seedFlight
		if flight == nil {
			flight = &peerSeedFlight{done: make(chan struct{})}
			b.seedFlight = flight
			go b.runColdSeedFlight(baseCtx, client, flight)
		}
		b.seedMu.Unlock()

		select {
		case <-flight.done:
			if flight.err != nil {
				return nil, flight.err
			}
			if flight.retry {
				continue
			}
			return slices.Clone(flight.peers), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return nil, errors.New("cannot read Tailscale peers")
}

func (b *tailscaleBackend) runColdSeedFlight(baseCtx context.Context, client *local.Client, flight *peerSeedFlight) {
	defer func() {
		b.seedMu.Lock()
		if b.seedFlight == flight {
			b.seedFlight = nil
		}
		b.seedMu.Unlock()
		close(flight.done)
	}()

	b.peerMu.RLock()
	connected := b.watchConnected
	startEpoch := b.watchEpoch
	startGen := b.peerIndexGen
	if connected && b.peerIndexSeeded {
		peers, _ := b.snapshotPeersLocked()
		b.peerMu.RUnlock()
		flight.peers = peers
		return
	}
	b.peerMu.RUnlock()

	fetchCtx, cancel := context.WithTimeout(baseCtx, coldSeedTimeout)
	defer cancel()
	status, err := client.Status(fetchCtx)
	if err != nil {
		flight.err = errors.New("cannot read Tailscale peers")
		return
	}

	entries, byNodeID, resolvedUnsigned, hasUnresolved := b.classifyStatusPeersLocal(fetchCtx, client, status)

	var selfNodeID tailcfg.NodeID
	var selfStableID string
	if status != nil && status.Self != nil {
		selfNodeID = status.Self.NodeID
		selfStableID = string(status.Self.ID)
	}

	b.peerMu.Lock()
	switch {
	case b.watchConnected && b.peerIndexSeeded:
		// Priority 1: Watch connected/reconnected and seeded the live bus
		// index while Status was in flight. Discard stale Status & unsigned
		// updates and return the fresher bus index.
		peers, _ := b.snapshotPeersLocked()
		b.peerMu.Unlock()
		flight.peers = peers
		return

	case connected && b.watchConnected && b.watchEpoch == startEpoch && b.peerIndexGen == startGen:
		// Priority 2: Watch stayed live with no intervening events; safe to seed.
		if selfNodeID != 0 {
			b.selfNodeID = selfNodeID
		}
		if selfStableID != "" {
			b.selfStableID = selfStableID
		}
		b.peersByStable = entries
		b.stableByNodeID = byNodeID
		b.peerIndexSeeded = true
		b.peerIndexGen++
		hasNonCGNAT := b.hasNonCGNATPeersLocked()
		peers, _ := b.snapshotPeersLocked()
		b.peerMu.Unlock()
		b.reportNonCGNATWarning(hasNonCGNAT)
		if len(resolvedUnsigned) > 0 {
			b.mu.Lock()
			if b.unsignedPeers == nil {
				b.unsignedPeers = make(map[peerLookupKey]bool, len(resolvedUnsigned))
			}
			for k, v := range resolvedUnsigned {
				if _, exists := b.unsignedPeers[k]; exists || len(b.unsignedPeers) < maxUnsignedPeerCacheEntries {
					b.unsignedPeers[k] = v
				}
			}
			b.mu.Unlock()
		}
		if hasUnresolved {
			b.triggerRelayResolver()
		}
		flight.peers = peers
		return

	case !connected && !b.watchConnected && b.watchEpoch == startEpoch && b.peerIndexGen == startGen:
		// Priority 3: Watch remained disconnected throughout (reconnect backoff
		// or direct unit test without watcher). Return live coalesced peers
		// without caching them into an unmonitored index.
		b.peerMu.Unlock()
		hasNonCGNAT := false
		peers := make([]networkPeer, 0, len(entries))
		for _, sp := range entries {
			if sp.nonCGNATIPv4 {
				hasNonCGNAT = true
			}
			peers = append(peers, sp.peer)
		}
		b.reportNonCGNATWarning(hasNonCGNAT)
		flight.peers = peers
		return

	default:
		// Priority 4: Epoch or generation changed (e.g. PeersRemoved or drop)
		// while !peerIndexSeeded. Discard stale Status & unsigned updates and
		// signal caller to retry once.
		b.peerMu.Unlock()
		flight.retry = true
		return
	}
}

// classifyStatusPeersLocal builds slim peer entries from a Status snapshot
// without mutating b.unsignedPeers (caller commits resolvedUnsigned only after
// generation validation passes).
func (b *tailscaleBackend) classifyStatusPeersLocal(ctx context.Context, client *local.Client, status *ipnstate.Status) (map[string]slimPeer, map[tailcfg.NodeID]string, map[peerLookupKey]bool, bool) {
	entries := make(map[string]slimPeer)
	byNodeID := make(map[tailcfg.NodeID]string)
	if status == nil {
		return entries, byNodeID, nil, false
	}
	var selfNodeID tailcfg.NodeID
	var selfStableID string
	if status.Self != nil {
		selfNodeID = status.Self.NodeID
		selfStableID = string(status.Self.ID)
	}
	b.mu.RLock()
	cachedUnsigned := make(map[peerLookupKey]bool, len(b.unsignedPeers))
	for k, v := range b.unsignedPeers {
		cachedUnsigned[k] = v
	}
	b.mu.RUnlock()

	type pendingPeer struct {
		stableID string
		lk       peerLookupKey
		peer     *ipnstate.PeerStatus
	}
	var toLookup []pendingPeer
	for nodeKey, peer := range status.Peer {
		if peer == nil || peer.ID == "" || len(peer.TailscaleIPs) == 0 {
			continue
		}
		stableID := string(peer.ID)
		if (selfNodeID != 0 && peer.NodeID == selfNodeID) || (selfStableID != "" && stableID == selfStableID) {
			continue
		}
		nonCGNAT := hasNonCGNATIPv4Addrs(peer.TailscaleIPs)
		addrs := meshCGNATIPv4Addresses(peer.TailscaleIPs)
		pk := peer.PublicKey
		if pk.IsZero() {
			pk = nodeKey
		}
		relayResolved := true
		funnelRelay := false
		if len(addrs) == 0 && !nonCGNAT {
			if pk.IsZero() {
				relayResolved = true
			} else if cached, ok := cachedUnsigned[peerLookupKey{id: peer.ID, key: pk}]; ok {
				funnelRelay = cached
				relayResolved = true
			} else {
				relayResolved = false
				toLookup = append(toLookup, pendingPeer{
					stableID: stableID,
					lk:       peerLookupKey{id: peer.ID, key: pk},
					peer:     peer,
				})
			}
		}
		entries[stableID] = slimPeer{
			nodeID:        peer.NodeID,
			nodeKey:       pk,
			relayResolved: relayResolved,
			nonCGNATIPv4:  nonCGNAT,
			peer: networkPeer{
				ID:           stableID,
				Addresses:    addrs,
				Online:       peer.Online,
				funnelRelay:  funnelRelay,
				nonCGNATIPv4: nonCGNAT,
			},
		}
		if peer.NodeID != 0 {
			byNodeID[peer.NodeID] = stableID
		}
	}

	var resolvedUnsigned map[peerLookupKey]bool
	if len(toLookup) > 0 && client != nil && ctx.Err() == nil {
		sort.Slice(toLookup, func(i, j int) bool {
			if toLookup[i].lk.id != toLookup[j].lk.id {
				return toLookup[i].lk.id < toLookup[j].lk.id
			}
			return toLookup[i].lk.key.Less(toLookup[j].lk.key)
		})
		limit := min(len(toLookup), maxFunnelRelayLookupsPerRun)
		lookupCtx, cancel := context.WithTimeout(ctx, funnelRelayLookupTimeout)
		defer cancel()
		resolvedUnsigned = make(map[peerLookupKey]bool, limit)
		for _, item := range toLookup[:limit] {
			if lookupCtx.Err() != nil {
				break
			}
			who, err := client.WhoIsNodeKey(lookupCtx, item.lk.key)
			if err != nil || who == nil || who.Node == nil {
				continue
			}
			relay := isFunnelRelayPeer(item.peer, who.Node)
			sp := entries[item.stableID]
			sp.relayResolved = true
			sp.peer.funnelRelay = relay
			entries[item.stableID] = sp
			resolvedUnsigned[item.lk] = relay
		}
	}
	hasUnresolved := false
	for _, sp := range entries {
		if !sp.relayResolved && len(sp.peer.Addresses) == 0 && !sp.nodeKey.IsZero() {
			hasUnresolved = true
			break
		}
	}
	return entries, byNodeID, resolvedUnsigned, hasUnresolved
}

func (b *tailscaleBackend) sameTailnetPeer(ctx context.Context, peerID string) (networkPeer, bool, error) {
	if err := ctx.Err(); err != nil {
		return networkPeer{}, false, err
	}
	client, err := b.localClient()
	if err != nil {
		return networkPeer{}, false, err
	}
	status, err := client.StatusWithoutPeers(ctx)
	if err != nil {
		return networkPeer{}, false, errors.New("cannot read Tailscale status")
	}
	if status == nil {
		return networkPeer{}, false, nil
	}
	if status.Self != nil && string(status.Self.ID) == peerID {
		return networkPeer{}, false, nil
	}
	var nodeID tailcfg.NodeID
	b.peerMu.RLock()
	if sp, ok := b.peersByStable[peerID]; ok {
		nodeID = sp.nodeID
	}
	b.peerMu.RUnlock()
	if nodeID != 0 {
		node, err := client.PeerByID(ctx, nodeID)
		if err == nil && node != nil {
			if status.Self != nil && (node.ID == status.Self.NodeID || string(node.StableID) == string(status.Self.ID)) {
				return networkPeer{}, false, nil
			}
			if string(node.StableID) == peerID {
				ips := nodeTailscaleIPs(node.Addresses)
				if len(ips) == 0 {
					return networkPeer{}, false, nil
				}
				return networkPeer{
					ID:          peerID,
					Addresses:   meshIPv4Addresses(ips),
					sameTailnet: sameTailnet(node.Name, status.MagicDNSSuffix),
					Online:      node.Online != nil && *node.Online,
				}, true, nil
			}
		}
		if ctx.Err() != nil {
			return networkPeer{}, false, ctx.Err()
		}
	}
	full, err := client.Status(ctx)
	if err != nil {
		return networkPeer{}, false, errors.New("cannot read Tailscale peers")
	}
	if full == nil {
		return networkPeer{}, false, nil
	}
	for _, peer := range full.Peer {
		if peer == nil || string(peer.ID) != peerID || len(peer.TailscaleIPs) == 0 {
			continue
		}
		if full.Self != nil && (peer.ID == full.Self.ID || (peer.NodeID != 0 && peer.NodeID == full.Self.NodeID)) {
			return networkPeer{}, false, nil
		}
		return networkPeer{
			ID:           peerID,
			Addresses:    meshCGNATIPv4Addresses(peer.TailscaleIPs),
			sameTailnet:  sameTailnet(peer.DNSName, full.MagicDNSSuffix),
			Online:       peer.Online,
			nonCGNATIPv4: hasNonCGNATIPv4Addrs(peer.TailscaleIPs),
		}, true, nil
	}
	return networkPeer{}, false, nil
}

func (b *tailscaleBackend) tailscalePeers(ctx context.Context, client *local.Client, status *ipnstate.Status) []networkPeer {
	var lookup func(context.Context, key.NodePublic) (*tailcfg.Node, bool)
	if client != nil {
		lookup = func(ctx context.Context, k key.NodePublic) (*tailcfg.Node, bool) {
			who, err := client.WhoIsNodeKey(ctx, k)
			if err != nil || who == nil || who.Node == nil {
				return nil, false
			}
			return who.Node, true
		}
	}
	return b.tailscalePeersWithLookup(ctx, status, lookup)
}

func (b *tailscaleBackend) tailscalePeersWithLookup(ctx context.Context, status *ipnstate.Status, lookup func(context.Context, key.NodePublic) (*tailcfg.Node, bool)) []networkPeer {
	if status == nil {
		return nil
	}
	type pendingPeer struct {
		idx  int
		lk   peerLookupKey
		peer *ipnstate.PeerStatus
	}
	result := make([]networkPeer, 0, len(status.Peer))
	var ipv6Peers []pendingPeer
	var liveIPv6Keys map[peerLookupKey]struct{}
	for nodeKey, peer := range status.Peer {
		if peer == nil || peer.ID == "" || len(peer.TailscaleIPs) == 0 {
			continue
		}
		p := networkPeer{
			ID:          string(peer.ID),
			Online:      peer.Online,
			sameTailnet: sameTailnet(peer.DNSName, status.MagicDNSSuffix),
			Addresses:   meshIPv4Addresses(peer.TailscaleIPs),
		}
		idx := len(result)
		result = append(result, p)
		if len(p.Addresses) == 0 {
			pk := peer.PublicKey
			if pk.IsZero() {
				pk = nodeKey
			}
			lk := peerLookupKey{id: peer.ID, key: pk}
			ipv6Peers = append(ipv6Peers, pendingPeer{idx: idx, lk: lk, peer: peer})
			if liveIPv6Keys == nil {
				liveIPv6Keys = make(map[peerLookupKey]struct{})
			}
			liveIPv6Keys[lk] = struct{}{}
		}
	}
	if len(ipv6Peers) == 0 {
		b.mu.Lock()
		if len(b.unsignedPeers) > 0 {
			clear(b.unsignedPeers)
		}
		b.mu.Unlock()
		return result
	}
	var toLookup []pendingPeer
	b.mu.Lock()
	for k := range b.unsignedPeers {
		if _, live := liveIPv6Keys[k]; !live {
			delete(b.unsignedPeers, k)
		}
	}
	for _, item := range ipv6Peers {
		if cached, ok := b.unsignedPeers[item.lk]; ok {
			result[item.idx].funnelRelay = cached
		} else if !item.lk.key.IsZero() {
			toLookup = append(toLookup, item)
		}
	}
	b.mu.Unlock()
	if len(toLookup) == 0 || lookup == nil {
		return result
	}
	sort.Slice(toLookup, func(i, j int) bool {
		if toLookup[i].lk.id != toLookup[j].lk.id {
			return toLookup[i].lk.id < toLookup[j].lk.id
		}
		return toLookup[i].lk.key.Less(toLookup[j].lk.key)
	})
	limit := min(len(toLookup), maxFunnelRelayLookupsPerRun)
	lookupCtx, cancel := context.WithTimeout(ctx, funnelRelayLookupTimeout)
	defer cancel()
	resolved := make(map[peerLookupKey]bool, limit)
	for _, item := range toLookup[:limit] {
		if lookupCtx.Err() != nil {
			break
		}
		node, ok := lookup(lookupCtx, item.lk.key)
		if !ok {
			continue
		}
		relay := isFunnelRelayPeer(item.peer, node)
		result[item.idx].funnelRelay = relay
		resolved[item.lk] = relay
	}
	if len(resolved) > 0 {
		b.mu.Lock()
		if b.unsignedPeers == nil {
			b.unsignedPeers = make(map[peerLookupKey]bool, len(resolved))
		}
		for k, v := range resolved {
			if _, exists := b.unsignedPeers[k]; exists || len(b.unsignedPeers) < maxUnsignedPeerCacheEntries {
				b.unsignedPeers[k] = v
			}
		}
		b.mu.Unlock()
	}
	return result
}

// isFunnelRelayPeer reports whether peer is an IPv6-only Tailscale Funnel
// ingress relay (or other unsigned PeerAPI-only service peer) that should be
// excluded from the "no IPv4 address" discovery warning and discovery probes.
// Tailscale Funnel ingress nodes appear in the target node's netmap with
// tailcfg.Node.UnsignedPeerAPIOnly set and receive no network access beyond
// PeerAPI; genuine user devices never have UnsignedPeerAPIOnly set.
// Group 4 (WatchIPNBus) preserves this exact UnsignedPeerAPIOnly + no-IPv4
// predicate directly from netmap node entries without WhoIs lookups.
func isFunnelRelayPeer(peer *ipnstate.PeerStatus, node *tailcfg.Node) bool {
	if peer == nil || node == nil || len(meshIPv4Addresses(peer.TailscaleIPs)) > 0 {
		return false
	}
	return node.UnsignedPeerAPIOnly
}

func nodeTailscaleIPs(prefixes []netip.Prefix) []netip.Addr {
	var ips []netip.Addr
	for _, prefix := range prefixes {
		if prefix.IsSingleIP() && tsaddr.IsTailscaleIP(prefix.Addr()) {
			ips = append(ips, prefix.Addr())
		}
	}
	return ips
}

// Noli uses IPv4 inside the tunnel so its 1200-byte MTU does not rely on
// gVisor's IPv6 stack, which refuses link MTUs below 1280. The outer host
// transport can still use either IP family.
func meshIPv4Addresses(ips []netip.Addr) []string {
	var addresses []string
	for _, ip := range ips {
		if ip.Is4() {
			addresses = append(addresses, net.JoinHostPort(ip.String(), meshPort))
		}
	}
	return addresses
}
func (b *tailscaleBackend) peerID(ctx context.Context, address string, requireSameTailnet bool) (string, error) {
	client, err := b.localClient()
	if err != nil {
		return "", err
	}
	who, err := client.WhoIs(ctx, address)
	if err != nil || who.Node == nil || strings.TrimSpace(string(who.Node.StableID)) == "" {
		return "", errors.New("unknown Tailscale peer")
	}
	if requireSameTailnet {
		status, err := client.StatusWithoutPeers(ctx)
		if err != nil || !sameTailnet(who.Node.Name, status.MagicDNSSuffix) {
			return "", errors.New("different or unknown tailnet")
		}
	}
	return string(who.Node.StableID), nil
}
func (b *tailscaleBackend) logout(ctx context.Context) (err error) {
	if b.onLogout != nil {
		defer func() { b.onLogout(err) }()
	}
	client, err := b.localClient()
	if err != nil {
		return err
	}
	return client.Logout(ctx)
}

// errNetworkMonitor means the pinned tsnet no longer exposes its network
// monitor where TestPinnedTailscaleNetworkHooks expects it.
var errNetworkMonitor = errors.New("embedded Tailscale network monitor unavailable")

// networkChanged injects a link-change event into the running node's netmon,
// which re-reads interfaces and the default route, and rebinds when they
// changed. tsnet keeps its monitor private; the only route is Sys(), which
// Tailscale documents as "not a stable API". It is used under the pin-and-test
// policy in README.md ("Network change hooks"): TestPinnedTailscaleNetworkHooks
// fails on any other tailscale.com version, and a tsnet that drops the path
// is a release blocker, never a silent fallback to netmon's own polling.
func (b *tailscaleBackend) networkChanged() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.started {
		b.pendingKick = b.initialized
		return nil
	}
	sys := b.server.Sys()
	if sys == nil {
		return errNetworkMonitor
	}
	monitor, ok := sys.NetMon.GetOK()
	if !ok || monitor == nil {
		return errNetworkMonitor
	}
	monitor.InjectEvent()
	return nil
}

func (b *tailscaleBackend) close() {
	b.closeMu.Lock()
	defer b.closeMu.Unlock()
	b.stopWatcher()
	b.peerMu.Lock()
	b.watchConnected = false
	b.watchEpoch++
	b.peerIndexSeeded = false
	b.peerIndexGen++
	b.relayCursor = ""
	clear(b.peersByStable)
	clear(b.stableByNodeID)
	b.peerMu.Unlock()
	b.mu.Lock()
	initialized := b.initialized
	srv := b.server
	b.initialized = false
	b.started = false
	b.client = nil
	if len(b.unsignedPeers) > 0 {
		clear(b.unsignedPeers)
	}
	b.mu.Unlock()
	defer b.releaseReservation()
	defer b.releaseTsnetEnv()
	if initialized && srv != nil && srv.Sys() != nil {
		_ = srv.Close()
	}
}
