package mesh

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	maxInboundMuxTotal          = 128
	maxInboundMuxPerPeer        = 4
	maxInboundMuxStreamsTotal   = 256
	maxInboundMuxStreamsPerPeer = 72
	maxOutboundMuxTotal         = 128

	defaultMuxLivenessWindow   = 2500 * time.Millisecond
	defaultMuxLivenessStaleAge = 1 * time.Second
	defaultMuxUnsupportedTTL   = 60 * time.Second

	muxRefusalWriteTimeout = 2 * time.Second
	muxRefusalDrainTimeout = 1 * time.Second
	muxRefusalDrainLimit   = 4096
)

var errMuxUnsupported = errors.New("peer does not support noli-mux/1")

type muxUnsupportedEntry struct {
	until    time.Time
	grantGen uint64
	spki     []byte
}

type muxDialFlight struct {
	id        string
	peerID    string
	spki      []byte
	grantGen  uint64
	tsEpoch   uint64
	lanEpoch  uint64
	peerEpoch uint64

	cancel context.CancelFunc
	done   chan struct{}

	// Guarded by r.muxMu.
	waiters    int
	canUseTS   bool
	canUseLAN  bool
	doneFlag   bool
	sess       *muxSession
	legacyConn *tls.Conn
	legacyTr   TransportKind
	legacyGen  uint64
	err        error
}

func (f *muxDialFlight) claimLegacyConn(r *networkRun) (*tls.Conn, TransportKind, uint64) {
	r.muxMu.Lock()
	c := f.legacyConn
	tr := f.legacyTr
	gen := f.legacyGen
	f.legacyConn = nil
	r.muxMu.Unlock()
	return c, tr, gen
}

func (f *muxDialFlight) release(h *Node, r *networkRun) {
	var orphan *tls.Conn
	r.muxMu.Lock()
	if f.waiters > 0 {
		f.waiters--
	}
	if f.doneFlag && f.waiters == 0 && f.legacyConn != nil {
		orphan = f.legacyConn
		f.legacyConn = nil
	}
	r.muxMu.Unlock()
	if orphan != nil {
		_ = forceCloseConn(orphan)
		h.untrack(orphan)
	}
}

func (h *Node) muxSessionConfig(isClient bool, onAccept func(*muxStream) (bool, bool), onClose func(*muxSession)) muxConfig {
	h.mu.Lock()
	cfg := muxConfig{
		keepaliveInterval: h.muxKeepaliveInterval,
		keepaliveTimeout:  h.muxKeepaliveTimeout,
		writeTimeout:      h.muxWriteTimeout,
		flushInactivity:   h.muxFlushInactivity,
		flushMaxDuration:  h.muxFlushMaxDuration,
		finDrainTimeout:   h.muxFinDrainTimeout,
		maxStreams:        muxMaxStreamsPerSession,
		onAccept:          onAccept,
		onSessionClose:    onClose,
	}
	if isClient {
		cfg.idleTimeout = h.muxClientIdleTimeout
	} else {
		cfg.idleTimeout = h.muxServerIdleTimeout
	}
	h.mu.unlockQuiet()
	return cfg.withDefaults(isClient)
}

func (h *Node) maxInboundMuxLimitLocked() int {
	if h.muxMaxInboundSessions > 0 {
		return h.muxMaxInboundSessions
	}
	return maxInboundMuxTotal
}

func (h *Node) maxOutboundMuxLimitLocked() int {
	if h.muxMaxOutboundSessions > 0 {
		return h.muxMaxOutboundSessions
	}
	return maxOutboundMuxTotal
}

func (h *Node) maxOutboundMuxLimit() int {
	h.mu.Lock()
	limit := h.maxOutboundMuxLimitLocked()
	h.mu.unlockQuiet()
	return limit
}

func (h *Node) getMuxLivenessParams() (window, staleAge, unsupportedTTL time.Duration) {
	h.mu.Lock()
	window = h.muxLivenessWindow
	staleAge = h.muxLivenessStaleAge
	unsupportedTTL = h.muxUnsupportedTTL
	h.mu.unlockQuiet()
	if window <= 0 {
		window = defaultMuxLivenessWindow
	}
	if staleAge <= 0 {
		staleAge = defaultMuxLivenessStaleAge
	}
	if unsupportedTTL <= 0 {
		unsupportedTTL = defaultMuxUnsupportedTTL
	}
	return window, staleAge, unsupportedTTL
}

// Registry helpers on *networkRun.
// Lock order is strictly: Node.mu -> r.muxMu -> sess.mu -> stream.mu -> ctrlMu.

func (r *networkRun) hasInboundMuxLocked(id string, sess *muxSession) bool {
	if r == nil {
		return false
	}
	_, ok := r.inboundMux[id][sess]
	return ok
}

func (r *networkRun) removeInboundMux(id string, sess *muxSession) {
	if r == nil || sess == nil {
		return
	}
	r.muxMu.Lock()
	if set := r.inboundMux[id]; set != nil {
		if _, ok := set[sess]; ok {
			delete(set, sess)
			if r.inboundMuxTotal > 0 {
				r.inboundMuxTotal--
			}
			if len(set) == 0 {
				delete(r.inboundMux, id)
			}
		}
	}
	r.muxMu.Unlock()
}

func (r *networkRun) releaseInboundStreamPermit(id string) {
	if r == nil {
		return
	}
	r.muxMu.Lock()
	if r.inboundMuxStreamsTotal > 0 {
		r.inboundMuxStreamsTotal--
	}
	if n := r.inboundMuxStreamsPerPeer[id]; n > 1 {
		r.inboundMuxStreamsPerPeer[id] = n - 1
	} else {
		delete(r.inboundMuxStreamsPerPeer, id)
	}
	r.muxMu.Unlock()
}

func (r *networkRun) removeOutboundMux(id string, sess *muxSession) {
	if r == nil || sess == nil {
		return
	}
	r.muxMu.Lock()
	if r.outboundMux[id] == sess {
		delete(r.outboundMux, id)
		if r.outboundMuxTotal > 0 {
			r.outboundMuxTotal--
		}
	} else if set := r.outboundMuxDraining[id]; set != nil {
		if _, ok := set[sess]; ok {
			delete(set, sess)
			if r.outboundMuxTotal > 0 {
				r.outboundMuxTotal--
			}
			if len(set) == 0 {
				delete(r.outboundMuxDraining, id)
			}
		}
	}
	r.muxMu.Unlock()
}

// moveOutboundToDrainingLocked moves sess from active outboundMux[id] into
// outboundMuxDraining[id] while preserving outboundMuxTotal and lifecycle
// teardown ownership. Caller must hold r.muxMu.
func (r *networkRun) moveOutboundToDrainingLocked(id string, sess *muxSession) {
	if r.outboundMux[id] != sess {
		return
	}
	delete(r.outboundMux, id)
	if r.outboundMuxDraining == nil {
		r.outboundMuxDraining = make(map[string]map[*muxSession]struct{})
	}
	if r.outboundMuxDraining[id] == nil {
		r.outboundMuxDraining[id] = make(map[*muxSession]struct{})
	}
	r.outboundMuxDraining[id][sess] = struct{}{}
}

// evictIdleOutboundLocked atomically reserves and evicts one truly idle active
// outbound session to free a slot when outboundMuxTotal reaches the cap. It
// skips any session whose atomic TryReserveEvict fails (e.g., a concurrent
// OpenStream attached first), preferring the least-recently-active idle victim.
// Caller holds r.muxMu (strictly preserves r.muxMu -> sess.mu lock order).
func (r *networkRun) evictIdleOutboundLocked(skipID string) *muxSession {
	var tried map[*muxSession]struct{}
	for {
		var victimID string
		var victim *muxSession
		for id, s := range r.outboundMux {
			if id == skipID || s == nil {
				continue
			}
			if tried != nil {
				if _, skip := tried[s]; skip {
					continue
				}
			}
			if !s.IsIdle() {
				continue
			}
			if victim == nil || s.lastStreamActivityNano.Load() < victim.lastStreamActivityNano.Load() {
				victimID = id
				victim = s
			}
		}
		if victim == nil {
			return nil
		}
		if victim.TryReserveEvict() {
			delete(r.outboundMux, victimID)
			if r.outboundMuxTotal > 0 {
				r.outboundMuxTotal--
			}
			return victim
		}
		if tried == nil {
			tried = make(map[*muxSession]struct{}, 4)
		}
		tried[victim] = struct{}{}
	}
}

// closeInboundMux synchronously removes and closes every inbound mux session
// for controller id. Safe to call while holding Node.mu (closes rawConn
// non-blockingly and never invokes callbacks inline).
func (r *networkRun) closeInboundMux(id string) {
	if r == nil {
		return
	}
	var toClose []*muxSession
	r.muxMu.Lock()
	if set := r.inboundMux[id]; len(set) > 0 {
		for s := range set {
			toClose = append(toClose, s)
			if r.inboundMuxTotal > 0 {
				r.inboundMuxTotal--
			}
		}
		delete(r.inboundMux, id)
	}
	r.muxMu.Unlock()
	for _, s := range toClose {
		_ = s.Close()
	}
}

// closeOutboundMux synchronously bumps peer epoch, cancels any in-flight dial,
// clears legacy cache, and closes both active and draining outbound mux sessions
// for server id. Safe to call while holding Node.mu.
func (r *networkRun) closeOutboundMux(id string) {
	if r == nil {
		return
	}
	var toClose []*muxSession
	var flightCancel context.CancelFunc
	r.muxMu.Lock()
	if r.muxPeerEpoch == nil {
		r.muxPeerEpoch = make(map[string]uint64)
	}
	r.muxPeerEpoch[id]++
	delete(r.muxUnsupported, id)
	if s := r.outboundMux[id]; s != nil {
		delete(r.outboundMux, id)
		if r.outboundMuxTotal > 0 {
			r.outboundMuxTotal--
		}
		toClose = append(toClose, s)
	}
	if set := r.outboundMuxDraining[id]; len(set) > 0 {
		for s := range set {
			if r.outboundMuxTotal > 0 {
				r.outboundMuxTotal--
			}
			toClose = append(toClose, s)
		}
		delete(r.outboundMuxDraining, id)
	}
	if f := r.outboundMuxDialing[id]; f != nil {
		delete(r.outboundMuxDialing, id)
		flightCancel = f.cancel
	}
	r.muxMu.Unlock()

	if flightCancel != nil {
		flightCancel()
	}
	for _, s := range toClose {
		_ = s.Close()
	}
}

// closeMuxByTransport synchronously bumps ONLY the specified transport's mux
// epoch and closes inbound/outbound/draining mux sessions belonging to that
// transport, leaving the other transport's live sessions untouched.
func (r *networkRun) closeMuxByTransport(transport TransportKind, permanent bool) {
	if r == nil {
		return
	}
	var toClose []*muxSession
	var cancels []context.CancelFunc
	r.muxMu.Lock()
	if transport == TransportLAN {
		r.lanMuxEpoch++
	} else {
		r.tsMuxEpoch++
	}
	if permanent {
		r.muxClosed = true
	}
	for id, set := range r.inboundMux {
		for s := range set {
			if s.transport == transport {
				delete(set, s)
				if r.inboundMuxTotal > 0 {
					r.inboundMuxTotal--
				}
				toClose = append(toClose, s)
			}
		}
		if len(set) == 0 {
			delete(r.inboundMux, id)
		}
	}
	for id, s := range r.outboundMux {
		if s != nil && s.transport == transport {
			delete(r.outboundMux, id)
			if r.outboundMuxTotal > 0 {
				r.outboundMuxTotal--
			}
			toClose = append(toClose, s)
		}
	}
	for id, set := range r.outboundMuxDraining {
		for s := range set {
			if s.transport == transport {
				delete(set, s)
				if r.outboundMuxTotal > 0 {
					r.outboundMuxTotal--
				}
				toClose = append(toClose, s)
			}
		}
		if len(set) == 0 {
			delete(r.outboundMuxDraining, id)
		}
	}
	for id, f := range r.outboundMuxDialing {
		if f == nil {
			delete(r.outboundMuxDialing, id)
			continue
		}
		if transport == TransportLAN {
			f.canUseLAN = false
		} else if transport == TransportTailscale {
			f.canUseTS = false
		}
		if permanent || (transport == TransportLAN && !f.canUseTS) || (transport == TransportTailscale && !f.canUseLAN) {
			if f.cancel != nil {
				cancels = append(cancels, f.cancel)
			}
			delete(r.outboundMuxDialing, id)
		}
	}
	r.muxMu.Unlock()

	for _, cancel := range cancels {
		cancel()
	}
	for _, s := range toClose {
		_ = s.Close()
	}
}

// closeAllMux synchronously closes every inbound, active outbound, and draining
// outbound mux session and cancels all in-flight mux dials.
func (r *networkRun) closeAllMux(permanent bool) {
	if r == nil {
		return
	}
	var toClose []*muxSession
	var cancels []context.CancelFunc
	r.muxMu.Lock()
	r.tsMuxEpoch++
	r.lanMuxEpoch++
	if permanent {
		r.muxClosed = true
	}
	clear(r.muxUnsupported)
	for id, set := range r.inboundMux {
		for s := range set {
			toClose = append(toClose, s)
		}
		delete(r.inboundMux, id)
	}
	r.inboundMuxTotal = 0
	for id, s := range r.outboundMux {
		if s != nil {
			toClose = append(toClose, s)
		}
		delete(r.outboundMux, id)
	}
	for id, set := range r.outboundMuxDraining {
		for s := range set {
			toClose = append(toClose, s)
		}
		delete(r.outboundMuxDraining, id)
	}
	r.outboundMuxTotal = 0
	for id, f := range r.outboundMuxDialing {
		if f != nil && f.cancel != nil {
			cancels = append(cancels, f.cancel)
		}
		delete(r.outboundMuxDialing, id)
	}
	r.muxMu.Unlock()

	for _, cancel := range cancels {
		cancel()
	}
	for _, s := range toClose {
		_ = s.Close()
	}
}

// Server side: TLSNextProto["noli-mux/1"] dispatch & stream admission.

func refuseMuxConn(conn *tls.Conn, reason uint32) {
	var hdr [muxHeaderSize]byte
	encodeMuxHeader(hdr[:], muxFrameGoAway, 0, 0, reason)
	_ = conn.SetWriteDeadline(time.Now().Add(muxRefusalWriteTimeout))
	if _, err := conn.Write(hdr[:]); err != nil {
		return
	}
	_ = conn.CloseWrite()
	_ = conn.SetReadDeadline(time.Now().Add(muxRefusalDrainTimeout))
	_, _ = io.Copy(io.Discard, io.LimitReader(conn, muxRefusalDrainLimit))
}

func selectInboundEvictionVictimLocked(set map[*muxSession]struct{}) *muxSession {
	var idleVictim *muxSession
	var oldestRecvVictim *muxSession
	for s := range set {
		if s.IsIdle() {
			if idleVictim == nil || s.createdNano < idleVictim.createdNano {
				idleVictim = s
			}
		}
		if oldestRecvVictim == nil || s.lastRecvNano.Load() < oldestRecvVictim.lastRecvNano.Load() {
			oldestRecvVictim = s
		}
	}
	if idleVictim != nil {
		return idleVictim
	}
	return oldestRecvVictim
}

func (h *Node) serveMux(r *networkRun, conn *tls.Conn) {
	// Clear inherited http.Server ReadTimeout/WriteTimeout (15s) immediately.
	_ = conn.SetDeadline(time.Time{})

	info := extractConnTransport(conn)
	state := conn.ConnectionState()
	if len(state.PeerCertificates) != 1 || state.PeerCertificates[0] == nil {
		return
	}
	spki := bytes.Clone(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
	id := fingerprint(spki)

	var sess *muxSession
	cfg := h.muxSessionConfig(false, func(st *muxStream) (bool, bool) {
		return h.onAcceptMuxStream(r, sess, info, id, spki, st)
	}, nil)

	var evicted *muxSession
	h.mu.Lock()
	grant, granted := h.disk.Incoming[id]
	granted = granted && bytes.Equal(grant.SPKI, spki)
	if info.transport == TransportUnknown {
		granted = false
	}
	online := h.transportOnlineLocked(r, info.transport, info.gen)
	if !granted {
		h.mu.unlockQuiet()
		refuseMuxConn(conn, muxGoAwayDenied)
		return
	}
	if info.transport == TransportLAN && info.promote != nil {
		info.promote()
	}
	if !online {
		h.mu.unlockQuiet()
		refuseMuxConn(conn, muxGoAwayUnavailable)
		return
	}
	maxInbound := h.maxInboundMuxLimitLocked()
	r.muxMu.Lock()
	if r.muxClosed {
		r.muxMu.Unlock()
		h.mu.unlockQuiet()
		refuseMuxConn(conn, muxGoAwayUnavailable)
		return
	}
	if r.inboundMuxTotal >= maxInbound {
		r.muxMu.Unlock()
		h.mu.unlockQuiet()
		refuseMuxConn(conn, muxGoAwayBusy)
		return
	}
	delete(h.connections, conn)
	if r.inboundMux == nil {
		r.inboundMux = make(map[string]map[*muxSession]struct{})
	}
	if r.inboundMux[id] == nil {
		r.inboundMux[id] = make(map[*muxSession]struct{})
	}
	if len(r.inboundMux[id]) >= maxInboundMuxPerPeer {
		evicted = selectInboundEvictionVictimLocked(r.inboundMux[id])
		if evicted != nil {
			delete(r.inboundMux[id], evicted)
			if r.inboundMuxTotal > 0 {
				r.inboundMuxTotal--
			}
		}
	}
	sess = allocMuxSession(conn, false, cfg)
	sess.transport = info.transport
	sess.slotGen = info.gen
	r.inboundMux[id][sess] = struct{}{}
	r.inboundMuxTotal++
	r.muxMu.Unlock()
	h.mu.unlockQuiet()

	if evicted != nil {
		_ = evicted.Close()
	}

	defer func() {
		r.removeInboundMux(id, sess)
		_ = sess.Close()
	}()

	sess.start()
	sess.Wait()
}

func (h *Node) onAcceptMuxStream(r *networkRun, sess *muxSession, info connTransportInfo, id string, spki []byte, st *muxStream) (bool, bool) {
	r.muxMu.Lock()
	if r.muxClosed || r.inboundMuxStreamsTotal >= maxInboundMuxStreamsTotal || r.inboundMuxStreamsPerPeer[id] >= maxInboundMuxStreamsPerPeer {
		r.muxMu.Unlock()
		return false, false
	}
	if r.inboundMuxStreamsPerPeer == nil {
		r.inboundMuxStreamsPerPeer = make(map[string]int)
	}
	r.inboundMuxStreamsTotal++
	r.inboundMuxStreamsPerPeer[id]++
	r.muxMu.Unlock()

	var (
		permitMu    sync.Mutex
		acceptDone  bool
		flushDone   bool
		releaseOnce sync.Once
	)
	maybeRelease := func() {
		permitMu.Lock()
		ready := acceptDone && flushDone
		permitMu.Unlock()
		if ready {
			releaseOnce.Do(func() {
				r.releaseInboundStreamPermit(id)
			})
		}
	}
	markAcceptDone := func() {
		permitMu.Lock()
		acceptDone = true
		permitMu.Unlock()
		maybeRelease()
	}
	markFlushDone := func() {
		permitMu.Lock()
		flushDone = true
		permitMu.Unlock()
		maybeRelease()
	}

	st.setOnFlushDone(markFlushDone)
	go h.acceptMuxStream(r, sess, info, id, spki, st, markAcceptDone)
	return false, true
}

func (h *Node) acceptMuxStream(r *networkRun, sess *muxSession, info connTransportInfo, id string, spki []byte, st *muxStream, markAcceptDone func()) {
	defer markAcceptDone()
	defer func() {
		if recover() != nil {
			st.rejectWithStatus(muxStatusUnavailable)
		}
	}()

	h.mu.Lock()
	grant, granted := h.disk.Incoming[id]
	granted = granted && bytes.Equal(grant.SPKI, spki)
	online := h.transportOnlineLocked(r, info.transport, info.gen)
	host := h.host
	finDrainTimeout := h.muxFinDrainTimeout
	acceptDelay := h.muxOnAcceptDelay
	h.mu.unlockQuiet()

	if !granted {
		st.rejectWithStatus(muxStatusDenied)
		sess.sendGoAwayAndClose(muxGoAwayDenied)
		return
	}
	if !online || host == nil {
		st.rejectWithStatus(muxStatusUnavailable)
		return
	}

	if acceptDelay != nil {
		acceptDelay()
	}

	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	stopWatch := make(chan struct{})
	go func() {
		select {
		case <-stopWatch:
		case <-sess.closedCh:
			cancel()
		case <-st.closeCh:
			cancel()
		}
	}()
	ingress, err := host.DialIngress(ctx)
	close(stopWatch)
	cancel()
	if err != nil {
		st.rejectWithStatus(muxStatusUnavailable)
		return
	}
	defer ingress.Close()

	st.setOnRemoteReset(func() { _ = ingress.Close() })
	st.setOnTransportClose(func() { _ = ingress.Close() })

	h.mu.Lock()
	current, exists := h.disk.Incoming[id]
	stillGranted := exists && bytes.Equal(current.SPKI, spki)
	stillOnline := h.transportOnlineLocked(r, info.transport, info.gen)
	r.muxMu.Lock()
	stillRegistered := !r.muxClosed && r.hasInboundMuxLocked(id, sess)
	r.muxMu.Unlock()
	if !stillGranted {
		h.mu.unlockQuiet()
		st.rejectWithStatus(muxStatusDenied)
		sess.sendGoAwayAndClose(muxGoAwayDenied)
		return
	}
	if !stillOnline || !stillRegistered {
		h.mu.unlockQuiet()
		st.rejectWithStatus(muxStatusUnavailable)
		return
	}
	if len(h.connections) >= 512 {
		h.mu.unlockQuiet()
		st.rejectWithStatus(muxStatusBusy)
		return
	}
	if h.inbound[id] == nil {
		h.inbound[id] = map[net.Conn]struct{}{}
	}
	h.inbound[id][st] = struct{}{}
	h.inbound[id][ingress] = struct{}{}
	h.connections[ingress] = connMeta{transport: info.transport, gen: info.gen}
	role, generation := current.Role, current.Generation
	h.mu.unlockQuiet()

	defer func() {
		h.mu.Lock()
		delete(h.inbound[id], st)
		delete(h.inbound[id], ingress)
		delete(h.connections, ingress)
		if len(h.inbound[id]) == 0 {
			delete(h.inbound, id)
		}
		h.mu.unlockQuiet()
	}()

	_ = ingress.SetWriteDeadline(time.Now().Add(5 * time.Second))
	preface := struct {
		Version      int    `json:"version"`
		ControllerID string `json:"controller_id"`
		Role         string `json:"role"`
		Generation   string `json:"generation"`
		Forwarded    bool   `json:"forwarded,omitempty"`
		Transport    string `json:"transport,omitempty"`
	}{1, id, role, generation, false, info.transport.String()}
	if writeJSON(ingress, preface) != nil {
		st.rejectWithStatus(muxStatusUnavailable)
		return
	}
	_ = ingress.SetWriteDeadline(time.Time{})

	watch := newMuxFinWatch(ingress, finDrainTimeout)
	st.setOnRemoteFIN(watch.onRemoteFIN)
	if !st.acceptStream() {
		return
	}
	bridgeMux(st, ingress, watch)
}

// Client side: dual-lane control mux dialer with singleflight, epoch validation,
// seamless HTTP/1.1 fallback, and single transparent redial on dead sessions.

func (h *Node) dialAddressesMux(ctx context.Context, r *networkRun, addresses []string, pin []byte) (*tls.Conn, error) {
	if len(addresses) == 0 {
		return nil, errors.New("this tailnet disables IPv4; Noli Mesh needs it, so enable Tailscale IPv4 addresses in the tailnet policy")
	}
	h.mu.Lock()
	ts := r.ts
	var backend networkBackend
	var tsGen uint64
	if h.tsOnlineLocked(r, 0) && ts != nil {
		backend = ts.backend
		tsGen = ts.gen
	}
	h.mu.unlockQuiet()
	if backend == nil {
		return nil, ErrOffline
	}
	for _, address := range addresses {
		raw, err := backend.dial(ctx, address)
		if err != nil {
			continue
		}
		conn := tls.Client(raw, r.clientMuxTLS(pin))
		if err := h.trackTransport(r, conn, TransportTailscale, tsGen); err != nil {
			return nil, err
		}
		stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
		err = conn.HandshakeContext(ctx)
		if !stop() || err != nil {
			_ = raw.Close()
			h.untrack(conn)
			continue
		}
		if deadline, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(deadline)
		}
		return conn, nil
	}
	return nil, errors.New("Noli peer unavailable or application key changed")
}

func (h *Node) finishHTTPConnect(r *networkRun, instanceID, path string, forwarded bool, grant outgoingGrant, grantGen uint64, transport TransportKind, slotGen, expectedEpoch, peerEpoch uint64, conn *tls.Conn) (net.Conn, error) {
	var closeTarget net.Conn = conn
	fail := func() (net.Conn, error) {
		_ = forceCloseConn(closeTarget)
		h.untrack(conn)
		if path == "/v1/ssh" {
			return nil, errors.New("peer did not open the SSH connection or is offline")
		}
		return nil, errors.New("peer did not open the RPC connection or is offline")
	}
	extra := ""
	if forwarded && path == "/v1/rpc" {
		extra = forwardedHeader + ": 1\r\n"
	}
	response, stream, err := requestWith(conn, "CONNECT", path, nil, extra)
	if stream != nil {
		closeTarget = stream
	}
	if err == nil && path == "/v1/ssh" && (response.StatusCode == http.StatusNotImplemented || response.StatusCode == sshRoleRefusal) {
		_ = forceCloseConn(closeTarget)
		h.untrack(conn)
		if response.StatusCode == sshRoleRefusal {
			return nil, ErrSSHNotGranted
		}
		return nil, ErrSSHUnsupported
	}
	if err == nil && response.StatusCode == http.StatusForbidden {
		_ = forceCloseConn(closeTarget)
		h.untrack(conn)
		return nil, ErrDenied
	}
	if err != nil || response.StatusCode != 200 {
		return fail()
	}
	h.mu.Lock()
	current, exists := h.disk.Outgoing[instanceID]
	valid := exists && bytes.Equal(current.SPKI, grant.SPKI) && h.grantGenLocked(instanceID) == grantGen && h.transportOnlineLocked(r, transport, slotGen)
	if valid && path == "/v1/rpc" && !forwarded {
		r.muxMu.Lock()
		valid = !r.muxClosed && r.muxEpochForLocked(transport) == expectedEpoch && r.muxPeerEpoch[instanceID] == peerEpoch
		r.muxMu.Unlock()
	}
	if !valid {
		h.mu.unlockQuiet()
		return fail()
	}
	if h.outbound[instanceID] == nil {
		h.outbound[instanceID] = map[net.Conn]struct{}{}
	}
	h.outbound[instanceID][conn] = struct{}{}
	h.mu.unlockQuiet()
	_ = conn.SetDeadline(time.Time{})
	return &tunnelConn{Conn: stream, Node: h, raw: conn, id: instanceID}, nil
}

func (h *Node) acquireOutboundMux(ctx context.Context, r *networkRun, instanceID string, grant outgoingGrant, grantGen, tsEpoch, lanEpoch, peerEpoch uint64, canUseTS, canUseLAN bool, unsupportedTTL time.Duration) (sess *muxSession, legacyConn *tls.Conn, legacyTr TransportKind, legacyGen uint64, canRedial bool, err error) {
	now := time.Now()
	maxOutbound := h.maxOutboundMuxLimit()
	var staleToClose *muxSession
	var drainingToMark *muxSession
	var flight *muxDialFlight
	var isLeader bool

	r.muxMu.Lock()
	if r.muxClosed || r.muxPeerEpoch[instanceID] != peerEpoch {
		r.muxMu.Unlock()
		return nil, nil, 0, 0, false, ErrOffline
	}
	if u, ok := r.muxUnsupported[instanceID]; ok {
		if now.Before(u.until) && u.grantGen == grantGen && bytes.Equal(u.spki, grant.SPKI) {
			r.muxMu.Unlock()
			return nil, nil, 0, 0, false, errMuxUnsupported
		}
		delete(r.muxUnsupported, instanceID)
	}
	if existing := r.outboundMux[instanceID]; existing != nil {
		expectedEpoch := tsEpoch
		if existing.transport == TransportLAN {
			expectedEpoch = lanEpoch
		}
		if !existing.IsClosed() && existing.grantGen == grantGen && bytes.Equal(existing.spki, grant.SPKI) && r.muxEpochForLocked(existing.transport) == expectedEpoch {
			if !existing.IsDraining() {
				r.muxMu.Unlock()
				return existing, nil, 0, 0, true, nil
			}
			r.moveOutboundToDrainingLocked(instanceID, existing)
			drainingToMark = existing
		} else {
			delete(r.outboundMux, instanceID)
			if r.outboundMuxTotal > 0 {
				r.outboundMuxTotal--
			}
			staleToClose = existing
		}
	}
	if existingFlight := r.outboundMuxDialing[instanceID]; existingFlight != nil &&
		existingFlight.tsEpoch == tsEpoch && existingFlight.lanEpoch == lanEpoch &&
		existingFlight.peerEpoch == peerEpoch && existingFlight.grantGen == grantGen &&
		bytes.Equal(existingFlight.spki, grant.SPKI) {
		flight = existingFlight
		flight.waiters++
	} else {
		if r.outboundMuxTotal >= maxOutbound {
			evicted := r.evictIdleOutboundLocked(instanceID)
			if evicted == nil {
				r.muxMu.Unlock()
				if drainingToMark != nil {
					drainingToMark.MarkDraining()
				}
				if staleToClose != nil {
					_ = staleToClose.Close()
				}
				return nil, nil, 0, 0, false, errMuxStreamBusy
			}
			if staleToClose == nil {
				staleToClose = evicted
			} else {
				go func(c *muxSession) { _ = c.Close() }(evicted)
			}
		}
		flightCtx, flightCancel := context.WithTimeout(r.ctx, 10*time.Second)
		flight = &muxDialFlight{
			id:        instanceID,
			peerID:    grant.PeerID,
			spki:      bytes.Clone(grant.SPKI),
			grantGen:  grantGen,
			tsEpoch:   tsEpoch,
			lanEpoch:  lanEpoch,
			peerEpoch: peerEpoch,
			cancel:    flightCancel,
			done:      make(chan struct{}),
			waiters:   1,
			canUseTS:  canUseTS,
			canUseLAN: canUseLAN,
		}
		if r.outboundMuxDialing == nil {
			r.outboundMuxDialing = make(map[string]*muxDialFlight)
		}
		r.outboundMuxDialing[instanceID] = flight
		isLeader = true
		go h.runOutboundMuxFlight(flightCtx, r, flight, unsupportedTTL)
	}
	r.muxMu.Unlock()

	if drainingToMark != nil {
		drainingToMark.MarkDraining()
	}
	if staleToClose != nil {
		_ = staleToClose.Close()
	}

	defer flight.release(h, r)

	select {
	case <-flight.done:
	case <-ctx.Done():
		return nil, nil, 0, 0, false, ctx.Err()
	}

	r.muxMu.Lock()
	resSess := flight.sess
	resErr := flight.err
	r.muxMu.Unlock()

	if errors.Is(resErr, errMuxUnsupported) {
		lc, tr, gen := flight.claimLegacyConn(r)
		return nil, lc, tr, gen, false, errMuxUnsupported
	}
	if resErr != nil {
		return nil, nil, 0, 0, false, resErr
	}
	return resSess, nil, 0, 0, !isLeader, nil
}

func (h *Node) runOutboundMuxFlight(flightCtx context.Context, r *networkRun, flight *muxDialFlight, unsupportedTTL time.Duration) {
	var (
		resSess       *muxSession
		resLegacyConn *tls.Conn
		resLegacyTr   TransportKind
		resLegacyGen  uint64
		resErr        error
		orphanConn    *tls.Conn
		evictedSess   *muxSession
	)
	defer func() {
		flight.cancel()
		var unownedLegacy *tls.Conn
		r.muxMu.Lock()
		if r.outboundMuxDialing[flight.id] == flight {
			delete(r.outboundMuxDialing, flight.id)
		}
		flight.sess = resSess
		flight.err = resErr
		if resLegacyConn != nil {
			if flight.waiters == 0 {
				unownedLegacy = resLegacyConn
			} else {
				flight.legacyConn = resLegacyConn
				flight.legacyTr = resLegacyTr
				flight.legacyGen = resLegacyGen
			}
		}
		flight.doneFlag = true
		close(flight.done)
		r.muxMu.Unlock()

		if unownedLegacy != nil {
			_ = forceCloseConn(unownedLegacy)
			h.untrack(unownedLegacy)
		}
		if orphanConn != nil {
			_ = forceCloseConn(orphanConn)
			h.untrack(orphanConn)
		}
		if evictedSess != nil {
			_ = evictedSess.Close()
		}
	}()

	conn, transport, slotGen, err := h.dialCandidateRoutes(flightCtx, r, flight.id, flight.peerID, flight.spki, true)
	if err != nil {
		resErr = err
		return
	}
	expectedEpoch := flight.tsEpoch
	if transport == TransportLAN {
		expectedEpoch = flight.lanEpoch
	}

	proto := conn.ConnectionState().NegotiatedProtocol
	if proto != muxALPN {
		h.mu.Lock()
		current, exists := h.disk.Outgoing[flight.id]
		valid := exists && bytes.Equal(current.SPKI, flight.spki) && h.grantGenLocked(flight.id) == flight.grantGen && h.transportOnlineLocked(r, transport, slotGen)
		r.muxMu.Lock()
		valid = valid && !r.muxClosed && r.muxEpochForLocked(transport) == expectedEpoch && r.muxPeerEpoch[flight.id] == flight.peerEpoch && r.outboundMuxDialing[flight.id] == flight
		if valid {
			if r.muxUnsupported == nil {
				r.muxUnsupported = make(map[string]muxUnsupportedEntry)
			}
			r.muxUnsupported[flight.id] = muxUnsupportedEntry{
				until:    time.Now().Add(unsupportedTTL),
				grantGen: flight.grantGen,
				spki:     bytes.Clone(flight.spki),
			}
		}
		r.muxMu.Unlock()
		h.mu.unlockQuiet()

		if !valid {
			orphanConn = conn
			resErr = ErrOffline
			return
		}
		resLegacyConn = conn
		resLegacyTr = transport
		resLegacyGen = slotGen
		resErr = errMuxUnsupported
		return
	}

	_ = conn.SetDeadline(time.Time{})

	cfg := h.muxSessionConfig(true, nil, func(closedSess *muxSession) {
		r.removeOutboundMux(flight.id, closedSess)
	})

	h.mu.Lock()
	current, exists := h.disk.Outgoing[flight.id]
	valid := exists && bytes.Equal(current.SPKI, flight.spki) && h.grantGenLocked(flight.id) == flight.grantGen && h.transportOnlineLocked(r, transport, slotGen)
	maxOutbound := h.maxOutboundMuxLimitLocked()
	r.muxMu.Lock()
	valid = valid && !r.muxClosed && r.muxEpochForLocked(transport) == expectedEpoch && r.muxPeerEpoch[flight.id] == flight.peerEpoch && r.outboundMuxDialing[flight.id] == flight
	if !valid {
		r.muxMu.Unlock()
		h.mu.unlockQuiet()
		orphanConn = conn
		resErr = ErrOffline
		return
	}
	if r.outboundMuxTotal >= maxOutbound {
		evictedSess = r.evictIdleOutboundLocked(flight.id)
		if evictedSess == nil {
			r.muxMu.Unlock()
			h.mu.unlockQuiet()
			orphanConn = conn
			resErr = errMuxStreamBusy
			return
		}
	}
	delete(h.connections, conn)
	if r.outboundMux == nil {
		r.outboundMux = make(map[string]*muxSession)
	}
	var prevDraining *muxSession
	if prev := r.outboundMux[flight.id]; prev != nil {
		r.moveOutboundToDrainingLocked(flight.id, prev)
		prevDraining = prev
	}
	sess := allocMuxSession(conn, true, cfg)
	sess.transport = transport
	sess.slotGen = slotGen
	sess.grantGen = flight.grantGen
	sess.spki = bytes.Clone(flight.spki)
	r.outboundMux[flight.id] = sess
	r.outboundMuxTotal++
	r.muxMu.Unlock()
	h.mu.unlockQuiet()

	if prevDraining != nil {
		prevDraining.MarkDraining()
	}
	sess.start()
	resSess = sess
}

func (h *Node) dialControlMux(instanceID string) (net.Conn, error) {
	h.mu.Lock()
	r := h.run
	canUseTS := h.tsOnlineLocked(r, 0)
	canUseLAN := h.lanOnlineLocked(r, 0)
	online := canUseTS || canUseLAN
	grant, exists := h.disk.Outgoing[instanceID]
	grantGen := h.grantGenLocked(instanceID)
	forceLegacy := h.muxForceLegacyDial
	var tsEpoch, lanEpoch, peerEpoch uint64
	if online && exists {
		r.muxMu.Lock()
		if r.muxClosed {
			online = false
		} else {
			tsEpoch = r.tsMuxEpoch
			lanEpoch = r.lanMuxEpoch
			peerEpoch = r.muxPeerEpoch[instanceID]
		}
		r.muxMu.Unlock()
	}
	h.mu.unlockQuiet()

	if !online {
		return nil, ErrOffline
	}
	if !exists {
		return nil, ErrNotPaired
	}
	if forceLegacy {
		return h.dialTunnelHTTP(instanceID, "/v1/rpc", false)
	}

	livenessWindow, staleAge, unsupportedTTL := h.getMuxLivenessParams()
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()

	redialed := false
	for {
		sess, legacyConn, legacyTr, legacyGen, canRedial, err := h.acquireOutboundMux(ctx, r, instanceID, grant, grantGen, tsEpoch, lanEpoch, peerEpoch, canUseTS, canUseLAN, unsupportedTTL)
		if errors.Is(err, errMuxUnsupported) {
			if legacyConn != nil {
				if deadline, ok := ctx.Deadline(); ok {
					_ = legacyConn.SetDeadline(deadline)
				}
				expectedEpoch := tsEpoch
				if legacyTr == TransportLAN {
					expectedEpoch = lanEpoch
				}
				return h.finishHTTPConnect(r, instanceID, "/v1/rpc", false, grant, grantGen, legacyTr, legacyGen, expectedEpoch, peerEpoch, legacyConn)
			}
			return h.dialTunnelHTTPContext(ctx, r, instanceID, "/v1/rpc", false, grant, grantGen, tsEpoch, lanEpoch, peerEpoch)
		}
		if errors.Is(err, errMuxStreamBusy) {
			return h.dialTunnelHTTPContext(ctx, r, instanceID, "/v1/rpc", false, grant, grantGen, tsEpoch, lanEpoch, peerEpoch)
		}
		if err != nil {
			if errors.Is(err, ErrOffline) || errors.Is(err, ErrNotPaired) || errors.Is(err, ErrDenied) {
				return nil, err
			}
			return nil, errors.New("peer did not open the RPC connection or is offline")
		}

		var checkWindow time.Duration
		if canRedial {
			rem := time.Until(deadlineOr(ctx, time.Now().Add(10*time.Second)))
			checkWindow = min(livenessWindow, rem/2)
			if checkWindow < 50*time.Millisecond {
				checkWindow = 0
			}
		}

		stream, openErr := sess.OpenStream(ctx, checkWindow, staleAge)
		if openErr == nil {
			expectedEpoch := tsEpoch
			if sess.transport == TransportLAN {
				expectedEpoch = lanEpoch
			}
			h.mu.Lock()
			current, stillExists := h.disk.Outgoing[instanceID]
			valid := stillExists && bytes.Equal(current.SPKI, grant.SPKI) && h.grantGenLocked(instanceID) == grantGen && h.transportOnlineLocked(r, sess.transport, sess.slotGen)
			r.muxMu.Lock()
			valid = valid && !r.muxClosed && r.muxEpochForLocked(sess.transport) == expectedEpoch && r.muxPeerEpoch[instanceID] == peerEpoch && !sess.IsClosed()
			r.muxMu.Unlock()
			if !valid {
				h.mu.unlockQuiet()
				stream.abortReset()
				return nil, errors.New("peer did not open the RPC connection or is offline")
			}
			if h.outbound[instanceID] == nil {
				h.outbound[instanceID] = map[net.Conn]struct{}{}
			}
			h.outbound[instanceID][stream] = struct{}{}
			h.mu.unlockQuiet()
			return &tunnelConn{Conn: stream, Node: h, raw: stream, id: instanceID}, nil
		}

		if errors.Is(openErr, ErrDenied) {
			r.removeOutboundMux(instanceID, sess)
			_ = sess.Close()
			return nil, ErrDenied
		}
		if errors.Is(openErr, errMuxStreamBusy) {
			return h.dialTunnelHTTPContext(ctx, r, instanceID, "/v1/rpc", false, grant, grantGen, tsEpoch, lanEpoch, peerEpoch)
		}
		if errors.Is(openErr, errMuxSessionBusy) {
			r.removeOutboundMux(instanceID, sess)
			_ = sess.Close()
			return h.dialTunnelHTTPContext(ctx, r, instanceID, "/v1/rpc", false, grant, grantGen, tsEpoch, lanEpoch, peerEpoch)
		}
		if errors.Is(openErr, errMuxStreamUnavail) || errors.Is(openErr, errMuxStreamReset) {
			return nil, errors.New("peer did not open the RPC connection or is offline")
		}
		if errors.Is(openErr, errMuxEvicted) {
			r.removeOutboundMux(instanceID, sess)
			_ = sess.Close()
			if !redialed && ctx.Err() == nil {
				redialed = true
				continue
			}
			if ctx.Err() == nil {
				return h.dialTunnelHTTPContext(ctx, r, instanceID, "/v1/rpc", false, grant, grantGen, tsEpoch, lanEpoch, peerEpoch)
			}
			return nil, errors.New("peer did not open the RPC connection or is offline")
		}
		if errors.Is(openErr, errMuxStreamRollover) || errors.Is(openErr, errMuxDraining) {
			r.muxMu.Lock()
			if r.outboundMux[instanceID] == sess {
				r.moveOutboundToDrainingLocked(instanceID, sess)
			}
			r.muxMu.Unlock()
			sess.MarkDraining()
			if !redialed && ctx.Err() == nil {
				redialed = true
				continue
			}
			return nil, errors.New("peer did not open the RPC connection or is offline")
		}
		if errors.Is(openErr, errMuxLivenessTimeout) {
			closeNow := false
			r.muxMu.Lock()
			if r.outboundMux[instanceID] == sess {
				if sess.TryReserveEvict() {
					delete(r.outboundMux, instanceID)
					if r.outboundMuxTotal > 0 {
						r.outboundMuxTotal--
					}
					closeNow = true
				} else {
					r.moveOutboundToDrainingLocked(instanceID, sess)
				}
			}
			r.muxMu.Unlock()
			if closeNow {
				_ = sess.Close()
			} else {
				sess.MarkDraining()
			}
			if !redialed && ctx.Err() == nil {
				redialed = true
				continue
			}
			return nil, errors.New("peer did not open the RPC connection or is offline")
		}
		if errors.Is(openErr, errMuxTransportClosed) {
			r.removeOutboundMux(instanceID, sess)
			_ = sess.Close()
			if canRedial && !redialed && ctx.Err() == nil {
				redialed = true
				continue
			}
			return nil, errors.New("peer did not open the RPC connection or is offline")
		}
		return nil, errors.New("peer did not open the RPC connection or is offline")
	}
}

func deadlineOr(ctx context.Context, fallback time.Time) time.Time {
	if d, ok := ctx.Deadline(); ok {
		return d
	}
	return fallback
}
