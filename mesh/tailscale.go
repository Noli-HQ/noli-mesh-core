package mesh

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/envknob"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/netns"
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
	if currentRun != nil {
		if b, ok := currentRun.backend.(*tailscaleBackend); ok {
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

type networkPeer struct {
	sameTailnet bool
	// funnelRelay marks IPv6-only Tailscale Funnel ingress relay entries so
	// discovery excludes them from the "no IPv4 address" warning and probes.
	funnelRelay bool
	ID          string
	Addresses   []string
	// Online is control's view that the peer is connected; it is a readiness
	// hint only and never an authorization input.
	Online bool
}

type networkBackend interface {
	start(context.Context, bool, func(string, string)) error
	listen() (net.Listener, error)
	dial(context.Context, string) (net.Conn, error)
	peers(context.Context) ([]networkPeer, error)
	peerID(context.Context, string, bool) (string, error)
	logout(context.Context) error
	// networkChanged makes the backend re-read interfaces and routes now.
	networkChanged() error
	close()
}

// stateStorageFailed is reported through the backend update callback when
// protected tsnet state cannot be persisted. It ends the run's availability.
const stateStorageFailed = "storage_failed"

type tailscaleBackend struct {
	onTailnet   func(string)
	onSelf      func()
	onPort      func(uint16)
	onLogout    func(error)
	syncFile    func(*os.File) error
	startServer func(*tsnet.Server) error
	targetGOOS  string
	funnelStart context.Context
	server      *tsnet.Server
	protected   *protectedTailscale
	mtu         string
	// reservation and envHeld are guarded by tsnetEnvMu.
	reservation *tsnetMTUReservation
	envHeld     bool
	initialized bool
	// started is set once Start returned: tsnet.Server.Sys is only safe to
	// read after that. A kick requested during Start is replayed then.
	started       bool
	pendingKick   bool
	watchCancel   context.CancelFunc
	watcher       *local.IPNBusWatcher
	watchDone     chan struct{}
	watchMu       sync.Mutex
	closeMu       sync.Mutex
	mu            sync.RWMutex
	client        *local.Client
	unsignedPeers map[peerLookupKey]bool // cached per (StableID, NodePublic) until peer leaves, gains IPv4, or run restarts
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
			ControlURL: "https://controlplane.tailscale.com",
			UserLogf:   func(string, ...any) {}, Logf: func(string, ...any) {},
		},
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
	b.watchCancel = nil
	b.watcher = nil
	b.watchDone = nil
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
	b.mu.Unlock()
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
		if srv.Port != 0 && ctx.Err() == nil {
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
	if err := b.startWatcher(ctx, client, update); err != nil {
		return err
	}
	if interactive {
		status, err := client.Status(ctx)
		if err != nil {
			return errors.New("cannot read Tailscale login status")
		}
		// A refused audit-log tailnet is not a sign-in problem; do not prompt.
		if status.BackendState != "Running" && status.BackendState != "NeedsMachineAuth" && !tailnetRequiresLogs(status) {
			if err := client.StartLoginInteractive(ctx); err != nil {
				return errors.New("cannot request Tailscale login")
			}
		}
	}
	ok = true
	return nil
}

func (b *tailscaleBackend) startWatcher(ctx context.Context, client *local.Client, update func(string, string)) error {
	watchCtx, watchCancel := context.WithCancel(ctx)
	// A cached or early netmap can be refused inside Start, before this watcher
	// exists; that ErrMessage is not replayed, so the first (initial) notification
	// always reconciles against the node's own capabilities.
	watcher, err := client.WatchIPNBus(watchCtx, ipn.NotifyInitialState|ipn.NotifyInitialPrefs|ipn.NotifyNoNetMap)
	if err != nil {
		watchCancel()
		return errors.New("cannot watch embedded Tailscale")
	}
	watchDone := make(chan struct{})
	b.mu.Lock()
	b.watchCancel = watchCancel
	b.watcher = watcher
	b.watchDone = watchDone
	b.mu.Unlock()
	go func() {
		defer close(watchDone)
		defer watcher.Close()
		state, authURL, initial := "starting", "", true
		for {
			n, err := watcher.Next()
			if err != nil {
				if watchCtx.Err() == nil {
					update("error", "")
				}
				return
			}
			if watchCtx.Err() != nil {
				return
			}
			if n.SelfChange != nil && b.onSelf != nil {
				b.onSelf()
			}
			if state == statePolicyRequiresLogs {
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
			if n.BrowseToURL != nil && safeAuthURL(*n.BrowseToURL) {
				authURL = *n.BrowseToURL
			}
			// Upstream refuses an audit-log tailnet with an ErrMessage and
			// WantRunning=false; confirm it from the node's own capabilities.
			if b.onTailnet != nil && (n.SelfChange != nil || n.State != nil) || initial || n.ErrMessage != nil || (n.Prefs != nil && n.Prefs.Valid() && !n.Prefs.WantRunning()) {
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
			update(state, authURL)
		}
	}()
	return nil
}

func safeAuthURL(value string) bool {
	u, err := url.Parse(value)
	return err == nil && u.Scheme == "https" && u.User == nil && u.Port() == "" &&
		(u.Hostname() == "login.tailscale.com" || u.Hostname() == "controlplane.tailscale.com")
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

func (b *tailscaleBackend) peers(ctx context.Context) ([]networkPeer, error) {
	client, err := b.localClient()
	if err != nil {
		return nil, err
	}
	status, err := client.Status(ctx)
	if err != nil {
		return nil, errors.New("cannot read Tailscale peers")
	}
	return b.tailscalePeers(ctx, client, status), nil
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
	b.mu.Lock()
	initialized := b.initialized
	srv := b.server
	b.initialized = false
	b.started = false
	b.client = nil
	b.mu.Unlock()
	defer b.releaseReservation()
	defer b.releaseTsnetEnv()
	if initialized && srv != nil && srv.Sys() != nil {
		_ = srv.Close()
	}
}
