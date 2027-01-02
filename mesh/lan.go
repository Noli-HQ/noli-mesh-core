package mesh

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/time/rate"
)

const (
	defaultLANPairingWindow = 5 * time.Minute
	maxLANPairingWindow     = 15 * time.Minute
	defaultLANWatchInterval = 3 * time.Second
	defaultLANPeerTTL       = 90 * time.Second
	defaultLANExpiryTick    = 15 * time.Second

	lanHandshakeTimeout      = 5 * time.Second
	lanPreAuthGlobalCap      = 64
	lanPreAuthPerIPCap       = 8
	lanHandshakeRatePerIP    = rate.Limit(10)
	lanHandshakeBurstPerIP   = 20
	lanRateLimiterMaxIPs     = 1024

	lanPairGlobalInterval = 10 * time.Second // 6/min
	lanPairGlobalBurst    = 6
	lanPairPerIPInterval  = 30 * time.Second // 2/min
	lanPairPerIPBurst     = 3
	maxLANPendingPairs    = 4

	maxLANPeersJSONBytes = 64 * 1024
	maxLANPeersEntries   = 64
	maxLANPeersAddrs     = 4
)

var (
	ErrLANOffline        = errors.New("LAN mesh transport is not active on a trusted network")
	ErrLANPublicNetwork  = errors.New("cannot trust a Windows Public network; switch the network profile to Private or Domain in Windows Settings")
	ErrLANNetworkUnknown = errors.New("network is not currently detected on any eligible local interface")
	ErrInvalidLANPeers   = errors.New("invalid LAN peers snapshot")
)

type ipRateEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

type lanRateState struct {
	handshakeByIP map[string]*ipRateEntry
	pairByIP      map[string]*ipRateEntry
	pairGlobal    *rate.Limiter

	preAuthMu    sync.Mutex
	preAuthTotal int
	preAuthByIP  map[string]int
}

func newLANRateState() *lanRateState {
	return &lanRateState{
		handshakeByIP: make(map[string]*ipRateEntry),
		pairByIP:      make(map[string]*ipRateEntry),
		pairGlobal:    rate.NewLimiter(rate.Every(lanPairGlobalInterval), lanPairGlobalBurst),
		preAuthByIP:   make(map[string]int),
	}
}

func (h *Node) getLANRates() *lanRateState {
	h.lanRateMu.Lock()
	defer h.lanRateMu.Unlock()
	if h.lanRates == nil {
		h.lanRates = newLANRateState()
	}
	return h.lanRates
}

func extractRemoteIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().String()
	}
	return host
}

func getOrEvictIPLimiter(m map[string]*ipRateEntry, ip string, r rate.Limit, burst int, now time.Time) *rate.Limiter {
	if e, ok := m[ip]; ok {
		e.lastSeen = now
		return e.limiter
	}
	if len(m) >= lanRateLimiterMaxIPs {
		// Evict oldest entry (bounded LRU).
		var oldestKey string
		var oldestTime time.Time
		for k, v := range m {
			if oldestKey == "" || v.lastSeen.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.lastSeen
			}
		}
		if oldestKey != "" {
			delete(m, oldestKey)
		}
	}
	lim := rate.NewLimiter(r, burst)
	m[ip] = &ipRateEntry{limiter: lim, lastSeen: now}
	return lim
}

func (h *Node) allowLANHandshakeRate(remoteAddr string) bool {
	ip := extractRemoteIP(remoteAddr)
	now := time.Now()
	h.lanRateMu.Lock()
	defer h.lanRateMu.Unlock()
	if h.lanRates == nil {
		h.lanRates = newLANRateState()
	}
	return getOrEvictIPLimiter(h.lanRates.handshakeByIP, ip, lanHandshakeRatePerIP, lanHandshakeBurstPerIP, now).AllowN(now, 1)
}

// allowLANPairRate enforces both per-IP (2/min burst 3, LRU capped at 1024 IPs)
// and global (6/min burst 6) rate limits across ALL LAN POST /v1/pair offers
// (including re-pairs from already-paired controllers). Per-IP is checked first
// so a single flooding IP cannot exhaust the global pairing budget.
func (h *Node) allowLANPairRate(remoteAddr string) bool {
	ip := extractRemoteIP(remoteAddr)
	now := time.Now()
	h.lanRateMu.Lock()
	defer h.lanRateMu.Unlock()
	if h.lanRates == nil {
		h.lanRates = newLANRateState()
	}
	perIP := getOrEvictIPLimiter(h.lanRates.pairByIP, ip, rate.Every(lanPairPerIPInterval), lanPairPerIPBurst, now)
	resIP := perIP.ReserveN(now, 1)
	if !resIP.OK() || resIP.DelayFrom(now) > 0 {
		resIP.CancelAt(now)
		return false
	}
	resGlobal := h.lanRates.pairGlobal.ReserveN(now, 1)
	if !resGlobal.OK() || resGlobal.DelayFrom(now) > 0 {
		resGlobal.CancelAt(now)
		resIP.CancelAt(now)
		return false
	}
	return true
}

func (r *lanRateState) acquirePreAuth(ip string) bool {
	r.preAuthMu.Lock()
	defer r.preAuthMu.Unlock()
	if r.preAuthTotal >= lanPreAuthGlobalCap || r.preAuthByIP[ip] >= lanPreAuthPerIPCap {
		return false
	}
	r.preAuthTotal++
	r.preAuthByIP[ip]++
	return true
}

func (r *lanRateState) releasePreAuth(ip string) {
	r.preAuthMu.Lock()
	defer r.preAuthMu.Unlock()
	if r.preAuthTotal > 0 {
		r.preAuthTotal--
	}
	if n := r.preAuthByIP[ip]; n <= 1 {
		delete(r.preAuthByIP, ip)
	} else {
		r.preAuthByIP[ip] = n - 1
	}
}

// lanTLSListener performs pre-TLS subnet enforcement, per-IP handshake rate
// limiting, bounded pre-auth concurrency (64 total / 8 per IP), and a strict
// 5-second TLS 1.3 handshake deadline BEFORE delivering concrete *tls.Conn
// connections to http.Server.Serve. The pre-auth slot remains held until the
// peer's SPKI is confirmed paired (via connTransportInfo.promote) OR the
// connection closes, preventing unpaired LAN hosts from exhausting the shared
// 512-connection cap.
type lanTLSListener struct {
	base             net.Listener
	node             *Node
	serverTLS        *tls.Config
	gen              uint64
	ifaceIndex       int
	ifaceSubnet      netip.Prefix
	rates            *lanRateState
	handshakeTimeout time.Duration

	ctx       context.Context
	cancel    context.CancelFunc
	ready     chan net.Conn
	done      chan struct{}
	wg        sync.WaitGroup
	errMu     sync.Mutex
	acceptErr error
	once      sync.Once
}

func newLANTLSListener(base net.Listener, node *Node, serverTLS *tls.Config, gen uint64, ifaceIndex int, ifaceSubnet netip.Prefix) *lanTLSListener {
	return newLANTLSListenerWithTimeout(base, node, serverTLS, gen, ifaceIndex, ifaceSubnet, lanHandshakeTimeout)
}

func newLANTLSListenerWithTimeout(base net.Listener, node *Node, serverTLS *tls.Config, gen uint64, ifaceIndex int, ifaceSubnet netip.Prefix, timeout time.Duration) *lanTLSListener {
	ctx, cancel := context.WithCancel(context.Background())
	l := &lanTLSListener{
		base:             base,
		node:             node,
		serverTLS:        serverTLS,
		gen:              gen,
		ifaceIndex:       ifaceIndex,
		ifaceSubnet:      ifaceSubnet,
		rates:            node.getLANRates(),
		handshakeTimeout: timeout,
		ctx:              ctx,
		cancel:           cancel,
		ready:            make(chan net.Conn, lanPreAuthGlobalCap),
		done:             make(chan struct{}),
	}
	go l.acceptLoop()
	return l
}

func isTransientAcceptErr(err error) bool {
	if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) || errors.Is(err, syscall.EAGAIN) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (l *lanTLSListener) acceptLoop() {
	defer close(l.done)
	for {
		raw, err := l.base.Accept()
		if err != nil {
			if l.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				l.cancel()
				return
			}
			if isTransientAcceptErr(err) {
				timer := time.NewTimer(50 * time.Millisecond)
				select {
				case <-l.ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
					continue
				}
			}
			l.errMu.Lock()
			l.acceptErr = err
			l.errMu.Unlock()
			l.cancel()
			return
		}
		remoteStr := ""
		if raw.RemoteAddr() != nil {
			remoteStr = raw.RemoteAddr().String()
		}
		// 1. Pre-TLS subnet enforcement (reject routed cross-subnet & IPv4-mapped bypasses).
		if l.ifaceSubnet.IsValid() && !remoteAddrInSubnet(remoteStr, l.ifaceSubnet) {
			_ = forceCloseConn(raw)
			continue
		}
		// 2. Per-IP handshake rate limiter.
		if !l.node.allowLANHandshakeRate(remoteStr) {
			_ = forceCloseConn(raw)
			continue
		}
		// 3. Separate unauthenticated LAN pre-auth slot cap (64 total / 8 per IP).
		ip := extractRemoteIP(remoteStr)
		if !l.rates.acquirePreAuth(ip) {
			_ = forceCloseConn(raw)
			continue
		}
		wrapped := &preTLSTransportConn{
			Conn: raw,
			info: connTransportInfo{
				transport:   TransportLAN,
				gen:         l.gen,
				ifaceIndex:  l.ifaceIndex,
				ifaceSubnet: l.ifaceSubnet,
			},
			preAuthRelease: func() { l.rates.releasePreAuth(ip) },
		}
		wrapped.info.promote = wrapped.releasePreAuth
		l.wg.Add(1)
		go l.handshake(wrapped)
	}
}

func (l *lanTLSListener) handshake(wrapped *preTLSTransportConn) {
	defer l.wg.Done()
	timeout := l.handshakeTimeout
	if timeout <= 0 {
		timeout = lanHandshakeTimeout
	}
	hsCtx, hsCancel := context.WithTimeout(l.ctx, timeout)
	defer hsCancel()
	stopClose := context.AfterFunc(hsCtx, func() {
		_ = forceCloseConn(wrapped)
	})
	tlsConn := tls.Server(wrapped, l.serverTLS)
	if err := tlsConn.HandshakeContext(hsCtx); err != nil {
		stopClose()
		_ = forceCloseConn(tlsConn)
		return
	}
	if !stopClose() || l.ctx.Err() != nil {
		_ = forceCloseConn(tlsConn)
		return
	}
	select {
	case <-l.ctx.Done():
		_ = forceCloseConn(tlsConn)
	case l.ready <- tlsConn:
	}
}

func (l *lanTLSListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.ready:
		return conn, nil
	case <-l.done:
		l.errMu.Lock()
		err := l.acceptErr
		l.errMu.Unlock()
		if err != nil {
			return nil, err
		}
		return nil, net.ErrClosed
	case <-l.ctx.Done():
		l.errMu.Lock()
		err := l.acceptErr
		l.errMu.Unlock()
		if err != nil {
			return nil, err
		}
		return nil, net.ErrClosed
	}
}

func (l *lanTLSListener) Close() error {
	var err error
	l.once.Do(func() {
		l.cancel()
		err = l.base.Close()
		<-l.done
		// Wait for every in-flight handshake goroutine to exit BEFORE draining
		// l.ready so no handshake can enqueue a socket after Close returns.
		l.wg.Wait()
		for {
			select {
			case c := <-l.ready:
				_ = forceCloseConn(c)
			default:
				return
			}
		}
	})
	return err
}

func (l *lanTLSListener) Addr() net.Addr { return l.base.Addr() }

func (h *Node) evalLANInterfaces(ctx context.Context, localSalt []byte, trusted []TrustedNetwork) []interfaceTrustDecision {
	h.mu.Lock()
	hook := h.evaluateLANInterfaces
	h.mu.unlockQuiet()
	if hook != nil {
		return hook(localSalt, trusted)
	}
	return evaluateLANInterfacesWithContext(ctx, localSalt, trusted)
}

func buildLANBindTuples(decisions []interfaceTrustDecision) []lanBindTuple {
	var out []lanBindTuple
	for _, d := range decisions {
		if !d.Eligible || len(d.LocalAddrs) == 0 {
			continue
		}
		ip, ok := localIPForSubnet(d.LocalAddrs, d.Subnet)
		if !ok {
			continue
		}
		out = append(out, lanBindTuple{
			fingerprintID: d.FingerprintID,
			ifaceIndex:    d.IfaceIndex,
			localIP:       ip,
			subnet:        d.Subnet.Masked(),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ifaceIndex != out[j].ifaceIndex {
			return out[i].ifaceIndex < out[j].ifaceIndex
		}
		if out[i].fingerprintID != out[j].fingerprintID {
			return out[i].fingerprintID < out[j].fingerprintID
		}
		return out[i].localIP.Compare(out[j].localIP) < 0
	})
	return out
}

func (h *Node) startLANSlot(r *networkRun) {
	if r == nil {
		return
	}
	h.mu.Lock()
	if h.closed || h.run != r || !h.disk.Enabled || !h.disk.LAN.Enabled || h.suspended || r.lan != nil {
		h.mu.unlockQuiet()
		return
	}
	h.nextLANGen++
	gen := h.nextLANGen
	controller := h.controller
	salt := slices.Clone(h.disk.LAN.LocalSalt)
	trusted := slices.Clone(h.disk.LAN.TrustedNetworks)
	listenOverride := h.lanListenAddrOverride
	disableMDNS := h.lanDisableMDNS
	lanCtx, lanCancel := context.WithCancel(r.ctx)
	lan := &lanSlot{
		gen:            gen,
		ctx:            lanCtx,
		cancel:         lanCancel,
		done:           make(chan struct{}),
		listenOverride: listenOverride != "",
	}
	r.lan = lan
	if controller {
		// Mobile controller-only nodes never advertise or listen on LAN; they
		// accept SSRF-validated paired snapshots via SetLANPeers and explicit DiscoverLAN.
		h.lanState = "online"
		h.lanLastError = nil
		h.lanPort = 0
		h.lanCurrentNetworks = nil
		close(lan.done)
		h.rebuildPeersLocked()
		h.mu.Unlock()
		return
	}
	h.lanState = "starting"
	h.lanLastError = nil
	h.mu.Unlock()

	go func() {
		defer close(lan.done)
		decisions := h.evalLANInterfaces(lanCtx, salt, trusted)
		if lanCtx.Err() != nil {
			return
		}
		candidates := decisionsToCandidates(decisions)

		var eligible []interfaceTrustDecision
		for _, d := range decisions {
			if d.Eligible && len(d.LocalAddrs) > 0 {
				eligible = append(eligible, d)
			}
		}
		bindTuples := buildLANBindTuples(decisions)

		// Fail closed on unrecognized / Windows Public networks: zero listeners,
		// zero mDNS, zero open LAN ports, silently fall back to Tailscale.
		if len(eligible) == 0 && listenOverride == "" {
			h.mu.Lock()
			if h.run == r && r.lan == lan {
				h.lanCurrentNetworks = candidates
				h.lanState = "suspended_unrecognized"
				h.lanPort = 0
				h.lanLastError = nil
				h.closeConnectionsByTransportLocked(TransportLAN, 0)
				r.closeMuxByTransport(TransportLAN, false)
				h.mu.Unlock()
				return
			}
			h.mu.unlockQuiet()
			return
		}

		// Bind one interface-scoped TCP4 listener per eligible interface (never 0.0.0.0).
		var bound []lanBoundListener
		var mdnsIfaces []mdnsBoundIface
		var firstPort uint16

		if listenOverride != "" && len(eligible) == 0 {
			// Test-only explicit loopback listener mode.
			rawLn, err := net.Listen("tcp4", listenOverride)
			if err != nil {
				h.setLANError(r, lan, "cannot bind LAN listener")
				return
			}
			port := uint16(rawLn.Addr().(*net.TCPAddr).Port)
			firstPort = port
			tlsLn := newLANTLSListener(rawLn, h, r.serverTLS(), gen, 0, netip.Prefix{})
			bound = append(bound, lanBoundListener{ln: tlsLn})
		} else {
			for _, d := range eligible {
				ip, ok := localIPForSubnet(d.LocalAddrs, d.Subnet)
				if !ok {
					continue
				}
				var rawLn net.Listener
				var err error
				if listenOverride != "" {
					rawLn, err = net.Listen("tcp4", listenOverride)
				} else {
					rawLn, err = net.Listen("tcp4", net.JoinHostPort(ip.String(), meshPort))
					if err != nil {
						rawLn, err = net.Listen("tcp4", net.JoinHostPort(ip.String(), "0"))
					}
				}
				if err != nil {
					continue
				}
				tcpAddr, ok := rawLn.Addr().(*net.TCPAddr)
				if !ok || tcpAddr.Port <= 0 {
					_ = rawLn.Close()
					continue
				}
				port := uint16(tcpAddr.Port)
				if firstPort == 0 {
					firstPort = port
				}
				subnet := d.Subnet
				if listenOverride != "" {
					// When tests explicitly override listen address to 127.0.0.1,
					// honor d.Subnet only if the bound address itself is in d.Subnet.
					if boundIP, ok := netip.AddrFromSlice(tcpAddr.IP); ok && !d.Subnet.Contains(boundIP.Unmap()) {
						subnet = netip.Prefix{}
					}
				}
				tlsLn := newLANTLSListener(rawLn, h, r.serverTLS(), gen, d.IfaceIndex, subnet)
				bound = append(bound, lanBoundListener{
					ln:          tlsLn,
					ifaceIndex:  d.IfaceIndex,
					ifaceSubnet: subnet,
				})
				mdnsIfaces = append(mdnsIfaces, mdnsBoundIface{
					ifaceIndex: d.IfaceIndex,
					ifaceName:  d.IfaceName,
					localIP:    ip,
					subnet:     d.Subnet,
					port:       port,
				})
			}
		}

		if len(bound) == 0 {
			h.setLANError(r, lan, "cannot bind LAN mesh listener on trusted interfaces")
			return
		}

		h.mu.Lock()
		lan.mu.Lock()
		if h.run != r || r.lan != lan || lan.stopped || lanCtx.Err() != nil {
			lan.mu.Unlock()
			h.mu.unlockQuiet()
			for _, b := range bound {
				_ = b.ln.Close()
			}
			return
		}
		lan.listeners = bound
		lan.bindTuples = bindTuples
		lan.mu.Unlock()
		h.lanCurrentNetworks = candidates
		h.lanPort = firstPort
		h.lanState = "online"
		h.lanLastError = nil
		pairingOpen := !h.lanPairingWinUntil.IsZero() && time.Now().Before(h.lanPairingWinUntil) && h.lanPairingWinGen == gen
		selfID := h.id
		h.rebuildPeersLocked()
		h.mu.Unlock()

		// Start interface-scoped mDNS responder + browser with rotating daily tag.
		if !disableMDNS && len(mdnsIfaces) > 0 {
			curTag := mdnsCurrentTag(selfID, time.Now())
			svc, err := startPlatformMDNS(mdnsConfig{
				tag:         curTag,
				pairingOpen: pairingOpen,
				interfaces:  mdnsIfaces,
				onDiscovered: func(discovered mdnsDiscoveredService) {
					h.handleMDNSDiscovered(r, lan, discovered)
				},
				onDiagnostic: func(msg string) {
					h.mu.Lock()
					if h.run == r && r.lan == lan && h.lanLastError == nil {
						m := msg
						h.lanLastError = &m
						h.mu.Unlock()
						return
					}
					h.mu.unlockQuiet()
				},
			})
			if err != nil {
				h.mu.Lock()
				if h.run == r && r.lan == lan && lanCtx.Err() == nil && h.lanLastError == nil {
					m := "LAN mDNS discovery unavailable: " + err.Error()
					h.lanLastError = &m
					h.mu.Unlock()
				} else {
					h.mu.unlockQuiet()
				}
			} else if svc != nil {
				lan.mu.Lock()
				if lan.stopped || lanCtx.Err() != nil {
					lan.mu.Unlock()
					_ = svc.Close()
					return
				}
				lan.mdns = svc
				lan.wg.Add(1)
				lan.mu.Unlock()
				go h.runMDNSDailyRollover(r, lan, svc, selfID)
				// Reconcile pairing-window state in case OpenPairingWindow ran
				// while startPlatformMDNS was initializing.
				h.syncLANMDNSAdvertisement(r, lan)
			}
		}

		// Periodically expire stale mDNS peer & pairing-candidate entries.
		lan.mu.Lock()
		if !lan.stopped && lanCtx.Err() == nil {
			lan.wg.Add(1)
			lan.mu.Unlock()
			go h.runLANPeerExpiryLoop(r, lan)
		} else {
			lan.mu.Unlock()
			return
		}

		// Serve each bound LAN listener concurrently on r.server.
		for _, b := range bound {
			ln := b.ln
			lan.mu.Lock()
			if lan.stopped || lanCtx.Err() != nil {
				lan.mu.Unlock()
				return
			}
			lan.wg.Add(1)
			lan.mu.Unlock()
			go func() {
				defer lan.wg.Done()
				if err := r.server.Serve(ln); err != nil && lanCtx.Err() == nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
					h.setLANError(r, lan, "LAN listener stopped")
				}
			}()
		}
	}()
}

// syncLANMDNSAdvertisement serializes mDNS advertisement updates under
// lan.mdnsMu while reading the latest pairing-window state under h.mu so
// concurrent open/close/startup/rollover transitions can never apply out of order.
func (h *Node) syncLANMDNSAdvertisement(r *networkRun, lan *lanSlot) {
	if lan == nil {
		return
	}
	lan.mdnsMu.Lock()
	defer lan.mdnsMu.Unlock()

	lan.mu.Lock()
	svc := lan.mdns
	stopped := lan.stopped
	lan.mu.Unlock()
	if svc == nil || stopped || lan.ctx.Err() != nil {
		return
	}
	h.mu.Lock()
	if h.run != r || r.lan != lan {
		h.mu.unlockQuiet()
		return
	}
	now := time.Now()
	pairingOpen := !h.lanPairingWinUntil.IsZero() && now.Before(h.lanPairingWinUntil) && h.lanPairingWinGen == lan.gen
	selfID := h.id
	h.mu.unlockQuiet()
	svc.Update(mdnsCurrentTag(selfID, now), pairingOpen)
}

func (h *Node) setLANError(r *networkRun, lan *lanSlot, msg string) {
	h.mu.Lock()
	if h.run == r && r.lan == lan {
		h.lanState = "error"
		h.lanLastError = &msg
		h.lanPort = 0
		h.closeConnectionsByTransportLocked(TransportLAN, lan.gen)
		r.closeMuxByTransport(TransportLAN, false)
		h.mu.Unlock()
		return
	}
	h.mu.unlockQuiet()
}

// runMDNSDailyRollover re-advertises a fresh rotating daily HMAC-SHA256 tag at
// each UTC midnight so continuously-running hosts stay inside peers' day±1 window.
func (h *Node) runMDNSDailyRollover(r *networkRun, lan *lanSlot, _ mdnsService, _ string) {
	defer lan.wg.Done()
	for {
		wait := durationUntilNextUTCMidnight(time.Now())
		timer := time.NewTimer(wait)
		select {
		case <-lan.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		h.syncLANMDNSAdvertisement(r, lan)
	}
}

// runLANPeerExpiryLoop bounds desktop LAN mDNS discovery lifetimes so powered-off
// or departed hosts that miss an RFC 6762 TTL=0 goodbye packet are removed cleanly.
func (h *Node) runLANPeerExpiryLoop(r *networkRun, lan *lanSlot) {
	defer lan.wg.Done()
	h.mu.Lock()
	tick := h.lanExpiryTick
	ttl := h.lanPeerTTL
	h.mu.unlockQuiet()
	if tick <= 0 {
		tick = defaultLANExpiryTick
	}
	if ttl <= 0 {
		ttl = defaultLANPeerTTL
	}
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	for {
		select {
		case <-lan.ctx.Done():
			return
		case now := <-ticker.C:
			h.expireLANPeers(r, lan, now, ttl)
		}
	}
}

func (h *Node) expireLANPeers(r *networkRun, lan *lanSlot, now time.Time, ttl time.Duration) {
	h.mu.Lock()
	if !h.lanOnlineLocked(r, lan.gen) {
		h.mu.unlockQuiet()
		return
	}
	changed := false
	for tag, cand := range r.lanCandidates {
		if cand.lanGen != lan.gen || now.Sub(cand.lastSeen) > ttl {
			delete(r.lanCandidates, tag)
		}
	}
	for instID, lp := range r.lanPeers {
		if lp.lanGen != lan.gen || now.Sub(lp.lastSeen) > ttl {
			delete(r.lanPeers, instID)
			h.clearLANNegCacheForInstanceLocked(r, instID)
			changed = true
		}
	}
	if changed {
		h.rebuildPeersLocked()
		h.mu.Unlock()
		return
	}
	h.mu.unlockQuiet()
}

func (h *Node) handleMDNSDiscovered(r *networkRun, lan *lanSlot, svc mdnsDiscoveredService) {
	if !isValidMDNSTag(svc.tag) {
		return
	}
	now := time.Now()
	if svc.goodbye {
		h.mu.Lock()
		if !h.lanOnlineLocked(r, lan.gen) {
			h.mu.unlockQuiet()
			return
		}
		delete(r.lanCandidates, svc.tag)
		changed := false
		if instID, matched := mdnsMatchPairedInstance(svc.tag, h.disk.Outgoing, now); matched {
			if lp, exists := r.lanPeers[instID]; exists && lp.lanGen == lan.gen &&
				(lp.tag == "" || lp.tag == svc.tag) &&
				(svc.ifaceIndex == 0 || lp.ifaceIndex == 0 || lp.ifaceIndex == svc.ifaceIndex) {
				delete(r.lanPeers, instID)
				h.clearLANNegCacheForInstanceLocked(r, instID)
				changed = true
			}
		} else {
			for instID, lp := range r.lanPeers {
				if lp.lanGen == lan.gen &&
					(lp.tag == "" || lp.tag == svc.tag) &&
					mdnsMatchesInstance(svc.tag, instID, now) &&
					(svc.ifaceIndex == 0 || lp.ifaceIndex == 0 || lp.ifaceIndex == svc.ifaceIndex) {
					delete(r.lanPeers, instID)
					h.clearLANNegCacheForInstanceLocked(r, instID)
					changed = true
				}
			}
		}
		if changed {
			h.rebuildPeersLocked()
			h.mu.Unlock()
			return
		}
		h.mu.unlockQuiet()
		return
	}

	if len(svc.addrs) == 0 {
		return
	}
	addrs := make([]string, 0, min(len(svc.addrs), maxLANPeersAddrs))
	for _, ap := range svc.addrs {
		if len(addrs) >= maxLANPeersAddrs {
			break
		}
		if !isRFC1918IPv4(ap.Addr()) || ap.Port() == 0 {
			continue
		}
		addrs = append(addrs, ap.String())
	}
	if len(addrs) == 0 {
		return
	}

	h.mu.Lock()
	if !h.lanOnlineLocked(r, lan.gen) || mdnsMatchesInstance(svc.tag, h.id, now) {
		h.mu.unlockQuiet()
		return
	}
	if r.lanCandidates == nil {
		r.lanCandidates = make(map[string]lanCandidateEntry)
	}
	if svc.pairingOpen {
		if len(r.lanCandidates) < maxLANPeersEntries || r.lanCandidates[svc.tag].tag != "" {
			r.lanCandidates[svc.tag] = lanCandidateEntry{
				tag:         svc.tag,
				pairingOpen: true,
				addrs:       addrs,
				ifaceIndex:  svc.ifaceIndex,
				lanGen:      lan.gen,
				lastSeen:    now,
			}
		}
	} else {
		delete(r.lanCandidates, svc.tag)
	}
	// Automatically match ONLY already-paired servers (pinned SPKI on dial).
	instID, matched := mdnsMatchPairedInstance(svc.tag, h.disk.Outgoing, now)
	if !matched {
		h.mu.unlockQuiet()
		return
	}
	if r.lanPeers == nil {
		r.lanPeers = make(map[string]lanPeerEntry)
	}
	prev, existed := r.lanPeers[instID]
	r.lanPeers[instID] = lanPeerEntry{
		instanceID: instID,
		name:       h.disk.Outgoing[instID].Name,
		tag:        svc.tag,
		addrs:      addrs,
		ifaceIndex: svc.ifaceIndex,
		lastSeen:   now,
		lanGen:     lan.gen,
		unpaired:   false,
	}
	changed := !existed || !slices.Equal(prev.addrs, addrs) || prev.lanGen != lan.gen || prev.ifaceIndex != svc.ifaceIndex
	if changed {
		h.clearLANNegCacheForInstanceLocked(r, instID)
		h.rebuildPeersLocked()
		h.notifyPeerWaiterLocked(r, instID)
		h.mu.Unlock()
		return
	}
	h.mu.unlockQuiet()
}

// runDesktopLANNetworkMonitor watches host interface/gateway/Windows-profile
// changes on desktop nodes (including LAN-only mode without tsnet) so leaving a
// trusted network or switching to Windows Public tears down LAN immediately, and
// arriving on a trusted network brings LAN online automatically.
func (h *Node) runDesktopLANNetworkMonitor(r *networkRun) {
	defer r.monitorWg.Done()
	h.mu.Lock()
	interval := h.lanWatchInterval
	h.mu.unlockQuiet()
	if interval <= 0 {
		interval = defaultLANWatchInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-ticker.C:
		}
		h.mu.Lock()
		if h.closed || h.controller || h.suspended || h.run != r || !h.disk.Enabled || !h.disk.LAN.Enabled {
			h.mu.unlockQuiet()
			continue
		}
		// Skip periodic real-NIC polling when a test explicitly pinned a loopback
		// listener override without installing an evaluateLANInterfaces hook.
		if h.lanListenAddrOverride != "" && h.evaluateLANInterfaces == nil {
			h.mu.unlockQuiet()
			continue
		}
		salt := slices.Clone(h.disk.LAN.LocalSalt)
		trusted := slices.Clone(h.disk.LAN.TrustedNetworks)
		lan := r.lan
		lanOnline := h.lanState == "online"
		curCandidates := slices.Clone(h.lanCurrentNetworks)
		h.mu.unlockQuiet()

		var curTuples []lanBindTuple
		if lan != nil {
			lan.mu.Lock()
			curTuples = slices.Clone(lan.bindTuples)
			lan.mu.Unlock()
		}

		evalCtx, evalCancel := context.WithTimeout(r.ctx, 2*time.Second)
		decisions := h.evalLANInterfaces(evalCtx, salt, trusted)
		evalCancel()
		if r.ctx.Err() != nil {
			return
		}
		nextTuples := buildLANBindTuples(decisions)
		nextCandidates := decisionsToCandidates(decisions)

		if lanOnline && len(nextTuples) > 0 && slices.Equal(curTuples, nextTuples) {
			if !slices.Equal(curCandidates, nextCandidates) {
				h.mu.Lock()
				if h.run == r {
					h.lanCurrentNetworks = nextCandidates
					h.mu.Unlock()
				} else {
					h.mu.unlockQuiet()
				}
			}
			continue
		}
		if !lanOnline && len(nextTuples) == 0 {
			if !slices.Equal(curCandidates, nextCandidates) {
				h.mu.Lock()
				if h.run == r {
					h.lanCurrentNetworks = nextCandidates
					h.mu.Unlock()
				} else {
					h.mu.unlockQuiet()
				}
			}
			continue
		}
		h.reconcileLANAfterNetworkChange(r.ctx)
	}
}

// onNetworkChanged reacts to platform connectivity updates:
//   - Mobile controllers bump lanGen, immediately close active LAN connections
//     and LAN muxes, and clear stale injected LAN peers for instant failover.
//   - Desktop hosts re-evaluate per-interface trust asynchronously and tear down
//     lanSlot immediately if the network became untrusted, changed local IP, or
//     switched to Windows Public.
func (h *Node) onNetworkChanged(r *networkRun) {
	h.mu.Lock()
	if h.run != r || r == nil {
		h.mu.unlockQuiet()
		return
	}
	if h.controller {
		changed := len(r.lanPeers) > 0 || len(r.lanCandidates) > 0 || len(r.lanNegCache) > 0
		if r.lan != nil {
			h.nextLANGen++
			r.lan.gen = h.nextLANGen
		}
		h.closeConnectionsByTransportLocked(TransportLAN, 0)
		r.closeMuxByTransport(TransportLAN, false)
		if changed {
			h.mu.Unlock()
			return
		}
		h.mu.unlockQuiet()
		return
	}
	shouldReeval := h.disk.Enabled && h.disk.LAN.Enabled && !h.suspended && !h.closed
	h.mu.unlockQuiet()
	if shouldReeval {
		go h.reconcileLANAfterNetworkChange(r.ctx)
	}
}

func (h *Node) reconcileLANAfterNetworkChange(ctx context.Context) {
	if err := h.lifecycle.lockContext(ctx); err != nil {
		return
	}
	defer h.lifecycle.Unlock()
	h.mu.Lock()
	if h.closed || h.controller || h.suspended || !h.disk.Enabled || !h.disk.LAN.Enabled || h.run == nil {
		h.mu.unlockQuiet()
		return
	}
	r := h.run
	salt := slices.Clone(h.disk.LAN.LocalSalt)
	trusted := slices.Clone(h.disk.LAN.TrustedNetworks)
	lan := r.lan
	lanOnline := h.lanState == "online"
	h.mu.unlockQuiet()

	var currentTuples []lanBindTuple
	if lan != nil {
		lan.mu.Lock()
		currentTuples = slices.Clone(lan.bindTuples)
		lan.mu.Unlock()
	}

	evalCtx, evalCancel := context.WithTimeout(r.ctx, 2*time.Second)
	decisions := h.evalLANInterfaces(evalCtx, salt, trusted)
	evalCancel()

	candidates := decisionsToCandidates(decisions)
	nextTuples := buildLANBindTuples(decisions)
	// Keep healthy LAN sessions alive ONLY when the exact (fingerprintID,
	// ifaceIndex, localIP, subnet) bind topology is unchanged — DHCP lease
	// changes or Wi-Fi/Ethernet swaps trigger an immediate clean rebind.
	if lanOnline && len(nextTuples) > 0 && slices.Equal(currentTuples, nextTuples) {
		h.mu.Lock()
		if h.run == r {
			h.lanCurrentNetworks = candidates
			h.mu.Unlock()
			return
		}
		h.mu.unlockQuiet()
		return
	}
	// Otherwise stop the old LAN slot (closing all LAN listeners, mDNS, and LAN
	// sockets immediately) and re-start (which transitions cleanly to either
	// suspended_unrecognized or newly bound trusted interfaces).
	h.mu.Lock()
	if h.closed || h.suspended || h.run != r || !h.disk.Enabled || !h.disk.LAN.Enabled {
		h.mu.unlockQuiet()
		return
	}
	oldLAN := r.lan
	r.lan = nil
	h.lanCurrentNetworks = candidates
	if len(nextTuples) == 0 {
		h.lanState = "suspended_unrecognized"
		h.lanPort = 0
		h.lanLastError = nil
	}
	h.closeConnectionsByTransportLocked(TransportLAN, 0)
	r.closeMuxByTransport(TransportLAN, false)
	h.mu.Unlock()

	if oldLAN != nil {
		h.stopLANSlot(r, oldLAN)
	}
	if len(nextTuples) > 0 {
		h.startLANSlot(r)
	}
}

func (h *Node) setLANEnabled(enabled bool) error {
	if h.localOnly {
		return ErrLocalOnly
	}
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
		return errors.New("local Tailscale reset is incomplete; retry Log out and reset first")
	}
	oldLANEnabled := h.disk.LAN.Enabled
	oldEnabled := h.disk.Enabled
	h.disk.LAN.Enabled = enabled
	if enabled && !h.disk.Enabled {
		h.disk.Enabled = true
	}
	if !enabled && !h.disk.TailscaleEnabled {
		h.disk.Enabled = false
	}
	saveErr := h.store.save(h.disk)
	if saveErr != nil && !stateSaveCommitted(saveErr) {
		if enabled {
			// Additive enable failure: roll back cleanly.
			h.disk.LAN.Enabled = oldLANEnabled
			h.disk.Enabled = oldEnabled
			h.mu.unlockQuiet()
			return saveErr
		}
		// Security-reducing disable failure: fail closed! Stop active LAN
		// immediately and report persistence error rather than leaving LAN serving.
		h.disk.LAN.Enabled = oldLANEnabled
		h.disk.Enabled = oldEnabled
		msg := saveErr.Error()
		h.lastError = &msg
		r := h.run
		var oldLAN *lanSlot
		if r != nil && r.lan != nil {
			oldLAN = r.lan
			r.lan = nil
			h.lanState = "disabled"
			h.lanPort = 0
			h.lanCurrentNetworks = nil
			h.closeConnectionsByTransportLocked(TransportLAN, 0)
			r.closeMuxByTransport(TransportLAN, false)
		}
		h.mu.Unlock()
		if oldLAN != nil {
			h.stopLANSlot(r, oldLAN)
		}
		return saveErr
	}
	if saveErr != nil {
		msg := saveErr.Error()
		h.lastError = &msg
	}

	r := h.run
	var oldLAN *lanSlot
	var stopWholeRun *networkRun
	if !enabled {
		if r != nil {
			if r.lan != nil {
				oldLAN = r.lan
				r.lan = nil
				h.closeConnectionsByTransportLocked(TransportLAN, 0)
				r.closeMuxByTransport(TransportLAN, false)
			}
			if !h.disk.Enabled && r.ts == nil {
				stopWholeRun = r
				h.run = nil
				h.suspended = false
			}
		}
		h.lanState = "disabled"
		h.lanLastError = nil
		h.lanPort = 0
		h.lanCurrentNetworks = nil
		h.rebuildPeersLocked()
		h.mu.Unlock()
		if oldLAN != nil {
			h.stopLANSlot(r, oldLAN)
		}
		if stopWholeRun != nil {
			h.stopRun(stopWholeRun)
		}
		return saveErr
	}

	needStart := !h.suspended && (r == nil || r.lan == nil || h.lanState == "disabled" || h.lanState == "error" || h.lanState == "suspended")
	if needStart && r != nil && r.lan != nil {
		oldLAN = r.lan
		r.lan = nil
		h.closeConnectionsByTransportLocked(TransportLAN, 0)
		r.closeMuxByTransport(TransportLAN, false)
	}
	h.mu.Unlock()

	if oldLAN != nil {
		h.stopLANSlot(r, oldLAN)
	}
	if needStart {
		r = h.ensureRun()
		h.startLANSlot(r)
	}
	return saveErr
}

func (h *Node) trustLANNetwork(fingerprintID, label string) error {
	if h.localOnly {
		return ErrLocalOnly
	}
	h.lifecycle.Lock()
	defer h.lifecycle.Unlock()
	h.settle()

	if h.controller {
		return ErrControllerOnly
	}
	fingerprintID = strings.TrimSpace(strings.ToLower(fingerprintID))
	if !validHex64(fingerprintID) {
		return ErrLANNetworkUnknown
	}
	h.mu.Lock()
	if h.closed {
		h.mu.unlockQuiet()
		return ErrClosed
	}
	salt := slices.Clone(h.disk.LAN.LocalSalt)
	trusted := slices.Clone(h.disk.LAN.TrustedNetworks)
	h.mu.unlockQuiet()

	evalCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	decisions := h.evalLANInterfaces(evalCtx, salt, trusted)
	cancel()

	var matched *interfaceTrustDecision
	for i := range decisions {
		if decisions[i].FingerprintID == fingerprintID {
			matched = &decisions[i]
			break
		}
	}
	if matched == nil {
		return ErrLANNetworkUnknown
	}
	if matched.WinCategory == "public" {
		return ErrLANPublicNetwork
	}
	cleanLabel := strings.TrimSpace(label)
	if cleanLabel == "" {
		cleanLabel = matched.IfaceName + " (" + matched.Subnet.String() + ")"
	}
	if len(cleanLabel) > 64 {
		cleanLabel = cleanLabel[:64]
	}

	h.mu.Lock()
	if h.closed {
		h.mu.unlockQuiet()
		return ErrClosed
	}
	oldTrusted := slices.Clone(h.disk.LAN.TrustedNetworks)
	updated := false
	for i, tn := range h.disk.LAN.TrustedNetworks {
		if tn.ID == fingerprintID {
			h.disk.LAN.TrustedNetworks[i].Label = cleanLabel
			h.disk.LAN.TrustedNetworks[i].Subnet = matched.Subnet.String()
			h.disk.LAN.TrustedNetworks[i].VirtualRouter = matched.VirtualRouter
			updated = true
			break
		}
	}
	if !updated {
		if len(h.disk.LAN.TrustedNetworks) >= maxTrustedNetworks {
			h.mu.unlockQuiet()
			return errors.New("maximum number of trusted LAN networks reached; forget an older network first")
		}
		h.disk.LAN.TrustedNetworks = append(h.disk.LAN.TrustedNetworks, TrustedNetwork{
			ID:            fingerprintID,
			Label:         cleanLabel,
			Subnet:        matched.Subnet.String(),
			AddedMS:       time.Now().UnixMilli(),
			VirtualRouter: matched.VirtualRouter,
		})
	}
	saveErr := h.store.save(h.disk)
	if saveErr != nil && !stateSaveCommitted(saveErr) {
		h.disk.LAN.TrustedNetworks = oldTrusted
		h.mu.unlockQuiet()
		return saveErr
	}
	if saveErr != nil {
		msg := saveErr.Error()
		h.lastError = &msg
	}
	r := h.run
	var oldLAN *lanSlot
	shouldRestartLAN := h.disk.Enabled && h.disk.LAN.Enabled && !h.suspended
	if shouldRestartLAN && r != nil && r.lan != nil {
		oldLAN = r.lan
		r.lan = nil
		h.closeConnectionsByTransportLocked(TransportLAN, 0)
		r.closeMuxByTransport(TransportLAN, false)
	}
	h.mu.Unlock()

	if oldLAN != nil {
		h.stopLANSlot(r, oldLAN)
	}
	if shouldRestartLAN {
		r = h.ensureRun()
		h.startLANSlot(r)
	}
	return saveErr
}

func (h *Node) forgetLANNetwork(fingerprintID string) error {
	if h.localOnly {
		return ErrLocalOnly
	}
	h.lifecycle.Lock()
	defer h.lifecycle.Unlock()
	h.settle()

	if h.controller {
		return ErrControllerOnly
	}
	fingerprintID = strings.TrimSpace(strings.ToLower(fingerprintID))

	h.mu.Lock()
	if h.closed {
		h.mu.unlockQuiet()
		return ErrClosed
	}
	oldTrusted := slices.Clone(h.disk.LAN.TrustedNetworks)
	nextTrusted := make([]TrustedNetwork, 0, len(oldTrusted))
	removed := false
	for _, tn := range oldTrusted {
		if tn.ID == fingerprintID {
			removed = true
			continue
		}
		nextTrusted = append(nextTrusted, tn)
	}
	if !removed {
		h.mu.unlockQuiet()
		return nil
	}
	h.disk.LAN.TrustedNetworks = nextTrusted
	saveErr := h.store.save(h.disk)
	if saveErr != nil && !stateSaveCommitted(saveErr) {
		// Fail closed on distrust persistence failure: roll back memory to match
		// disk, record lastError, AND immediately stop lanSlot so the distrusted
		// network never continues serving LAN traffic.
		h.disk.LAN.TrustedNetworks = oldTrusted
		msg := saveErr.Error()
		h.lastError = &msg
		r := h.run
		var oldLAN *lanSlot
		if r != nil && r.lan != nil {
			oldLAN = r.lan
			r.lan = nil
			h.lanState = "suspended_unrecognized"
			h.lanPort = 0
			h.closeConnectionsByTransportLocked(TransportLAN, 0)
			r.closeMuxByTransport(TransportLAN, false)
		}
		h.mu.Unlock()
		if oldLAN != nil {
			h.stopLANSlot(r, oldLAN)
		}
		return saveErr
	}
	if saveErr != nil {
		msg := saveErr.Error()
		h.lastError = &msg
	}

	r := h.run
	var oldLAN *lanSlot
	shouldReeval := h.disk.Enabled && h.disk.LAN.Enabled && !h.suspended
	if r != nil && r.lan != nil {
		oldLAN = r.lan
		r.lan = nil
		h.closeConnectionsByTransportLocked(TransportLAN, 0)
		r.closeMuxByTransport(TransportLAN, false)
	}
	h.mu.Unlock()

	if oldLAN != nil {
		h.stopLANSlot(r, oldLAN)
	}
	if shouldReeval {
		r = h.ensureRun()
		h.startLANSlot(r)
	}
	return saveErr
}

// openPairingWindow opens the AirDrop-style timed LAN pairing window bound to
// the current lanGen (default 5 min, max 15 min) and updates mDNS TXT p=1.
func (h *Node) openPairingWindow(duration time.Duration) (int64, error) {
	if h.controller {
		return 0, ErrControllerOnly
	}
	if h.localOnly {
		return 0, ErrLocalOnly
	}
	if duration <= 0 {
		duration = defaultLANPairingWindow
	}
	if duration > maxLANPairingWindow {
		duration = maxLANPairingWindow
	}
	h.mu.Lock()
	if h.closed {
		h.mu.unlockQuiet()
		return 0, ErrClosed
	}
	r := h.run
	if !h.lanOnlineLocked(r, 0) || r.lan == nil {
		h.mu.unlockQuiet()
		return 0, ErrLANOffline
	}
	lan := r.lan
	until := time.Now().Add(duration)
	h.lanPairingWinGen = lan.gen
	h.lanPairingWinUntil = until
	h.mu.Unlock()

	h.syncLANMDNSAdvertisement(r, lan)
	// Schedule expiry cleanup bound to (lan.ctx, lan.gen, until) and tracked by lan.wg.
	lan.mu.Lock()
	if !lan.stopped && lan.ctx.Err() == nil {
		lan.wg.Add(1)
		lan.mu.Unlock()
		go func() {
			defer lan.wg.Done()
			timer := time.NewTimer(time.Until(until))
			defer timer.Stop()
			select {
			case <-lan.ctx.Done():
				return
			case <-timer.C:
			}
			h.mu.Lock()
			if h.run == r && r.lan == lan && h.lanPairingWinGen == lan.gen && h.lanPairingWinUntil.Equal(until) {
				h.lanPairingWinUntil = time.Time{}
				h.lanPairingWinGen = 0
				h.mu.Unlock()
				h.syncLANMDNSAdvertisement(r, lan)
				return
			}
			h.mu.unlockQuiet()
		}()
	} else {
		lan.mu.Unlock()
	}
	return until.UnixMilli(), nil
}

func (h *Node) closePairingWindow() error {
	if h.controller {
		return ErrControllerOnly
	}
	if h.localOnly {
		return ErrLocalOnly
	}
	h.mu.Lock()
	if h.closed {
		h.mu.unlockQuiet()
		return ErrClosed
	}
	if h.lanPairingWinUntil.IsZero() && h.lanPairingWinGen == 0 {
		h.mu.unlockQuiet()
		return nil
	}
	h.lanPairingWinUntil = time.Time{}
	h.lanPairingWinGen = 0
	r := h.run
	var lan *lanSlot
	if r != nil {
		lan = r.lan
	}
	h.mu.Unlock()
	if lan != nil {
		h.syncLANMDNSAdvertisement(r, lan)
	}
	return nil
}

type lanPeerSnapshotInput struct {
	Tag         string   `json:"tag"`
	PairingOpen bool     `json:"pairing_open"`
	Addrs       []string `json:"addrs"`
}

// setLANPeers ingests a full replacement snapshot of locally discovered Noli
// services from mobile native browsers (iOS NWBrowser / Android NsdManager).
// Strictly validates size, counts, ports, and RFC 1918 IPv4-only addresses to
// prevent SSRF. Only already-paired servers (matched via daily rotating HMAC
// tag against disk.Outgoing) become auto-dialable; unpaired p=1 entries are
// stored as candidates and probed strictly on explicit DiscoverLAN().
func (h *Node) setLANPeers(rawJSON []byte) error {
	if h.localOnly {
		return ErrLocalOnly
	}
	if len(rawJSON) > maxLANPeersJSONBytes {
		return ErrInvalidLANPeers
	}
	var entries []lanPeerSnapshotInput
	if len(strings.TrimSpace(string(rawJSON))) == 0 {
		entries = nil
	} else {
		if err := json.Unmarshal(rawJSON, &entries); err != nil {
			return ErrInvalidLANPeers
		}
	}
	if len(entries) > maxLANPeersEntries {
		return ErrInvalidLANPeers
	}
	type validatedEntry struct {
		tag         string
		pairingOpen bool
		addrs       []string
	}
	validated := make([]validatedEntry, 0, len(entries))
	for _, entry := range entries {
		tag := strings.ToLower(strings.TrimSpace(entry.Tag))
		if !isValidMDNSTag(tag) {
			return ErrInvalidLANPeers
		}
		if len(entry.Addrs) == 0 || len(entry.Addrs) > maxLANPeersAddrs {
			return ErrInvalidLANPeers
		}
		addrs := make([]string, 0, len(entry.Addrs))
		for _, rawAddr := range entry.Addrs {
			ap, err := netip.ParseAddrPort(strings.TrimSpace(rawAddr))
			if err != nil || ap.Port() == 0 || !isRFC1918IPv4(ap.Addr()) {
				return ErrInvalidLANPeers
			}
			addrs = append(addrs, ap.String())
		}
		validated = append(validated, validatedEntry{
			tag:         tag,
			pairingOpen: entry.PairingOpen,
			addrs:       addrs,
		})
	}

	now := time.Now()
	h.mu.Lock()
	if h.closed {
		h.mu.unlockQuiet()
		return ErrClosed
	}
	r := h.run
	if !h.lanOnlineLocked(r, 0) || r.lan == nil {
		h.mu.unlockQuiet()
		return nil
	}
	lanGen := r.lan.gen
	nextCandidates := make(map[string]lanCandidateEntry)
	nextPeers := make(map[string]lanPeerEntry)
	for _, v := range validated {
		if mdnsMatchesInstance(v.tag, h.id, now) {
			continue
		}
		if v.pairingOpen {
			nextCandidates[v.tag] = lanCandidateEntry{
				tag:         v.tag,
				pairingOpen: true,
				addrs:       v.addrs,
				lanGen:      lanGen,
				lastSeen:    now,
			}
		}
		if instID, matched := mdnsMatchPairedInstance(v.tag, h.disk.Outgoing, now); matched {
			nextPeers[instID] = lanPeerEntry{
				instanceID: instID,
				name:       h.disk.Outgoing[instID].Name,
				addrs:      v.addrs,
				lastSeen:   now,
				lanGen:     lanGen,
				unpaired:   false,
			}
			h.clearLANNegCacheForInstanceLocked(r, instID)
			h.notifyPeerWaiterLocked(r, instID)
		}
	}
	// Preserve any already-verified unpaired entries from an active DiscoverLAN
	// ONLY while their tag remains present with p=1 in the snapshot.
	for instID, existing := range r.lanPeers {
		if !existing.unpaired || existing.lanGen != lanGen {
			continue
		}
		if _, already := nextPeers[instID]; already {
			continue
		}
		for tag, cand := range nextCandidates {
			if mdnsMatchesInstance(tag, instID, now) {
				existing.addrs = cand.addrs
				existing.lastSeen = now
				nextPeers[instID] = existing
				break
			}
		}
	}
	r.lanCandidates = nextCandidates
	r.lanPeers = nextPeers
	h.rebuildPeersLocked()
	h.mu.Unlock()
	return nil
}

// discoverLAN performs explicit user-triggered LAN discovery:
//   - Refreshes desktop mDNS browse queries (if active).
//   - Probes p=1 pairing-open candidates with GET /v1/discovery (pin == nil),
//     verifying info.InstanceID == fingerprint(peerCert.SPKI).
//   - Records verified candidates in r.lanPeers (in-memory, scoped to lanGen) so
//     they appear in Status.Peers and can be paired via StartPair(instanceID).
func (h *Node) discoverLAN() error {
	if h.localOnly {
		return ErrLocalOnly
	}
	h.mu.Lock()
	if h.closed {
		h.mu.unlockQuiet()
		return ErrClosed
	}
	r := h.run
	if !h.lanOnlineLocked(r, 0) || r.lan == nil {
		h.mu.unlockQuiet()
		return ErrLANOffline
	}
	lan := r.lan
	lanGen := lan.gen
	h.mu.unlockQuiet()

	lan.mu.Lock()
	mdns := lan.mdns
	lan.mu.Unlock()

	if mdns != nil {
		mdns.BrowseNow()
		timer := time.NewTimer(300 * time.Millisecond)
		select {
		case <-lan.ctx.Done():
			timer.Stop()
			return ErrLANOffline
		case <-timer.C:
		}
	}

	h.mu.Lock()
	if !h.lanOnlineLocked(r, lanGen) {
		h.mu.unlockQuiet()
		return ErrLANOffline
	}
	cands := make([]lanCandidateEntry, 0, len(r.lanCandidates))
	for _, c := range r.lanCandidates {
		if c.pairingOpen && c.lanGen == lanGen && len(c.addrs) > 0 {
			cands = append(cands, c)
		}
	}
	h.mu.unlockQuiet()

	if len(cands) == 0 {
		return nil
	}

	probeCtx, cancel := context.WithTimeout(lan.ctx, 4*time.Second)
	defer cancel()

	type verifiedLANPeer struct {
		instanceID string
		name       string
		tag        string
		addrs      []string
		ifaceIndex int
	}
	var (
		resMu   sync.Mutex
		results []verifiedLANPeer
		wg      sync.WaitGroup
		sem     = make(chan struct{}, 8)
	)

	for _, cand := range cands {
		cand := cand
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-probeCtx.Done():
				return
			}
			for _, addr := range cand.addrs {
				if probeCtx.Err() != nil {
					return
				}
				pCtx, pCancel := context.WithTimeout(probeCtx, 2500*time.Millisecond)
				raw, err := h.dialLANRaw(pCtx, addr)
				if err != nil {
					pCancel()
					continue
				}
				stopClose := context.AfterFunc(pCtx, func() { _ = forceCloseConn(raw) })
				conn := tls.Client(raw, r.clientTLS(nil))
				if err := conn.HandshakeContext(pCtx); err != nil {
					stopClose()
					pCancel()
					_ = forceCloseConn(conn)
					continue
				}
				_ = conn.SetDeadline(time.Now().Add(2500 * time.Millisecond))
				resp, _, reqErr := request(conn, http.MethodGet, "/v1/discovery", nil)
				var info discoveryInfo
				var ok bool
				if reqErr == nil && resp != nil {
					if resp.StatusCode == http.StatusOK {
						if err := readJSON(bufio.NewReader(io.LimitReader(resp.Body, maxWireLine+1)), &info); err == nil {
							state := conn.ConnectionState()
							if info.Version == 1 && len(state.PeerCertificates) == 1 &&
								info.InstanceID == fingerprint(state.PeerCertificates[0].RawSubjectPublicKeyInfo) &&
								info.InstanceID != r.id &&
								mdnsMatchesInstance(cand.tag, info.InstanceID, time.Now()) {
								ok = true
							}
						}
					}
					_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
					_ = resp.Body.Close()
				}
				stopClose()
				_ = forceCloseConn(conn)
				pCancel()
				if ok {
					resMu.Lock()
					results = append(results, verifiedLANPeer{
						instanceID: info.InstanceID,
						name:       cleanName(info.Name),
						tag:        cand.tag,
						addrs:      cand.addrs,
						ifaceIndex: cand.ifaceIndex,
					})
					resMu.Unlock()
					return
				}
			}
		}()
	}
	wg.Wait()

	if len(results) == 0 {
		return nil
	}
	now := time.Now()
	h.mu.Lock()
	if !h.lanOnlineLocked(r, lanGen) {
		h.mu.unlockQuiet()
		return nil
	}
	if r.lanPeers == nil {
		r.lanPeers = make(map[string]lanPeerEntry)
	}
	for _, res := range results {
		_, isPaired := h.disk.Outgoing[res.instanceID]
		r.lanPeers[res.instanceID] = lanPeerEntry{
			instanceID: res.instanceID,
			name:       res.name,
			tag:        res.tag,
			addrs:      res.addrs,
			ifaceIndex: res.ifaceIndex,
			lastSeen:   now,
			lanGen:     lanGen,
			unpaired:   !isPaired,
		}
		h.notifyPeerWaiterLocked(r, res.instanceID)
	}
	h.rebuildPeersLocked()
	h.mu.Unlock()
	return nil
}

func validHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func parsePortString(s string) (uint16, bool) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, false
	}
	return uint16(n), true
}
