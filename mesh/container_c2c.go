//go:build !ios && !android

package mesh

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"
)

// c2cClientStream wraps a client-side C2C muxStream so Close/abortReset
// deterministically releases stream permits and grant live-access accounting,
// and Done() signals unexpected grant revocation, transport loss, or remote RST
// so BridgeC2C can tear down a stalled local broker socket immediately.
type c2cClientStream struct {
	*muxStream
	releaseOnce sync.Once
	releaseFn   func()
	doneCh      <-chan struct{}
}

func (s *c2cClientStream) Done() <-chan struct{} { return s.doneCh }

func (s *c2cClientStream) release() {
	s.releaseOnce.Do(func() {
		if s.releaseFn != nil {
			s.releaseFn()
		}
	})
}

func (s *c2cClientStream) Close() error {
	err := s.muxStream.Close()
	s.release()
	return err
}

func (s *c2cClientStream) abortReset() {
	s.muxStream.abortReset()
	s.release()
}

func (h *Node) outboundDialFlightsForPeerLocked(peerID string) int {
	reg := h.containers
	if reg == nil {
		return 0
	}
	n := 0
	for _, f := range reg.c2cDialFlights {
		if f.peerID == peerID {
			n++
		}
	}
	return n
}

func (h *Node) releaseC2CSession(sess *muxSession) {
	if sess == nil {
		return
	}
	h.mu.Lock()
	h.removeC2CSessionFromIndexLocked(sess)
	h.mu.unlockQuiet()
}

func (h *Node) releaseC2CStreamPermitLocked(peerID, grantID string, regID uint64) {
	reg := h.containers
	if reg == nil {
		return
	}
	if reg.c2cStreamsGlobal > 0 {
		reg.c2cStreamsGlobal--
	}
	if n := reg.c2cStreamsPeer[peerID]; n <= 1 {
		delete(reg.c2cStreamsPeer, peerID)
	} else {
		reg.c2cStreamsPeer[peerID] = n - 1
	}
	if n := reg.c2cStreamsGrant[grantID]; n <= 1 {
		delete(reg.c2cStreamsGrant, grantID)
	} else {
		reg.c2cStreamsGrant[grantID] = n - 1
	}
	if g := reg.active[grantID]; g != nil && g.regID == regID {
		h.releaseGrantLiveAccessLocked(g)
	}
}

func (h *Node) releaseC2CPendingPermitLocked(peerID, grantID string) {
	reg := h.containers
	if reg == nil {
		return
	}
	if reg.c2cPendingGlobal > 0 {
		reg.c2cPendingGlobal--
	}
	if n := reg.c2cPendingPeer[peerID]; n <= 1 {
		delete(reg.c2cPendingPeer, peerID)
	} else {
		reg.c2cPendingPeer[peerID] = n - 1
	}
	if n := reg.c2cPendingGrant[grantID]; n <= 1 {
		delete(reg.c2cPendingGrant, grantID)
	} else {
		reg.c2cPendingGrant[grantID] = n - 1
	}
}

func (h *Node) reserveC2CStreamAndPendingLocked(peerID, grantID string, g *containerGrant) bool {
	reg := h.containers
	if reg.c2cStreamsGlobal >= maxC2CStreamsGlobal ||
		reg.c2cStreamsPeer[peerID] >= maxC2CStreamsPerPeer ||
		reg.c2cStreamsGrant[grantID] >= maxC2CStreamsPerGrant ||
		reg.c2cPendingGlobal >= maxC2CPendingGlobal ||
		reg.c2cPendingPeer[peerID] >= maxC2CPendingPerPeer ||
		reg.c2cPendingGrant[grantID] >= maxC2CPendingPerGrant {
		return false
	}
	reg.c2cStreamsGlobal++
	reg.c2cStreamsPeer[peerID]++
	reg.c2cStreamsGrant[grantID]++
	reg.c2cPendingGlobal++
	reg.c2cPendingPeer[peerID]++
	reg.c2cPendingGrant[grantID]++
	h.retainGrantLiveAccessLocked(g)
	return true
}

func (h *Node) c2cMuxConfig(isClient bool, onAccept func(*muxStream) (bool, bool)) muxConfig {
	h.mu.Lock()
	cfg := muxConfig{
		keepaliveInterval: h.muxKeepaliveInterval,
		keepaliveTimeout:  h.muxKeepaliveTimeout,
		idleTimeout:       h.containers.getC2CIdleTimeout(),
		writeTimeout:      h.muxWriteTimeout,
		flushInactivity:   h.muxFlushInactivity,
		flushMaxDuration:  h.muxFlushMaxDuration,
		finDrainTimeout:   h.muxFinDrainTimeout,
		maxStreams:        maxC2CStreamsPerGrant,
		onAccept:          onAccept,
		onSessionClose:    h.releaseC2CSession,
	}
	h.mu.unlockQuiet()
	return cfg.withDefaults(isClient)
}

// evictIdleGrantSessionLocked tries to evict an idle/draining session belonging
// to the same grant when that grant already holds maxC2CSessionsPerGrant (2).
// Never disturbs unrelated grants. Caller holds Node.mu.
func (h *Node) evictIdleGrantSessionLocked(list []*muxSession) *muxSession {
	for _, s := range list {
		if s == nil {
			continue
		}
		if s.IsClosed() || s.TryReserveEvict() {
			h.removeC2CSessionFromIndexLocked(s)
			return s
		}
	}
	return nil
}

// --- Target C2C Admission (CONNECT /v1/container-c2c) ---

func (h *Node) acceptContainerC2C(r *networkRun, w http.ResponseWriter, req *http.Request) {
	if req.ContentLength > 0 || len(req.TransferEncoding) > 0 {
		http.Error(w, "CONNECT body forbidden", http.StatusBadRequest)
		return
	}
	info := transportFromRequest(req)
	spki := req.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo
	sourcePeerID := fingerprint(spki)

	h.mu.Lock()
	refusal := h.sshRefusal(r, info.transport, info.gen, spki)
	if refusal == 0 {
		if h.closed || h.controller || h.localOnly || privilegedProcess() || !h.containerPlatformSupportedLocked() {
			refusal = http.StatusServiceUnavailable
		} else if reg := h.containers; reg == nil || reg.policy == nil || !reg.brokerReady || !reg.brokerC2C || reg.brokerAPI < MinMeshBrokerAPI {
			refusal = http.StatusServiceUnavailable
		}
	}
	bindTimeout := defaultContainerBindTimeout
	if h.containers != nil {
		bindTimeout = h.containers.getBindTimeout()
	}
	h.mu.unlockQuiet()
	if refuseSSH(w, refusal) {
		return
	}
	if _, configured := h.containerHost(); !configured {
		http.Error(w, "container broker unavailable", http.StatusServiceUnavailable)
		return
	}

	rawConn, rw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	handedOff := false
	defer func() {
		if !handedOff {
			_ = forceCloseConn(rawConn)
			h.untrack(rawConn)
		}
	}()

	_ = rawConn.SetDeadline(time.Now().Add(bindTimeout))
	if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil || rw.Flush() != nil {
		return
	}

	var bind c2cBindRequest
	if err := readStrictWireJSON(rw.Reader, &bind); err != nil {
		_ = writeContainerBindAck(rawConn, false, "denied")
		return
	}
	if bind.Protocol != ContainerC2CProto {
		_ = writeContainerBindAck(rawConn, false, "unsupported")
		return
	}
	if !isCanonicalHexID(bind.GrantID) || !IsValidContainerThreadID(bind.SourceThreadID) || !IsValidContainerThreadID(bind.TargetThreadID) || IsReservedContainerPort(bind.TargetPort) {
		_ = writeContainerBindAck(rawConn, false, "denied")
		return
	}

	var (
		failCode    string
		evicted     *muxSession
		td          containerTeardown
		meta        c2cSessionMeta
		grantRegID  uint64
		policyEpoch uint64
	)

	h.mu.Lock()
	reg := h.containers
	switch {
	case h.closed || !h.transportOnlineLocked(r, info.transport, info.gen):
		failCode = "unavailable"
	case reg == nil || reg.policy == nil || !reg.brokerReady || !reg.brokerC2C || reg.brokerAPI < MinMeshBrokerAPI:
		failCode = "unavailable"
	default:
		now := reg.now()
		if ret, retired := reg.retired[bind.GrantID]; retired {
			if ret.kind == grantKindC2C && ret.direction == grantDirInbound && ret.sourcePeerID == sourcePeerID {
				failCode = "revoked"
			} else {
				failCode = "denied"
			}
		} else if fenced, isFenced := reg.fenced[bind.GrantID]; isFenced {
			if h.fencedExpiredAtLocked(fenced, now) {
				h.retireFencedGrantLocked(bind.GrantID, fenced, "expired", true, now)
				if fenced.binding.Kind == grantKindC2C && fenced.binding.Direction == grantDirInbound && fenced.binding.SourcePeerID == sourcePeerID {
					failCode = "expired"
				} else {
					failCode = "denied"
				}
			} else if fenced.binding.Kind == grantKindC2C && fenced.binding.Direction == grantDirInbound && fenced.binding.SourcePeerID == sourcePeerID {
				failCode = "unavailable"
			} else {
				failCode = "denied"
			}
		} else if g := reg.active[bind.GrantID]; g == nil {
			failCode = "denied"
		} else if g.binding.Kind != grantKindC2C ||
			g.binding.Direction != grantDirInbound ||
			g.binding.SourcePeerID != sourcePeerID ||
			g.binding.TargetPeerID != h.id ||
			g.binding.SourceThreadID != bind.SourceThreadID ||
			g.binding.TargetThreadID != bind.TargetThreadID ||
			g.binding.TargetPort != bind.TargetPort {
			failCode = "denied"
		} else if !h.grantPairingValidLocked(g) {
			h.retireGrantLocked(g.id, g, "pairing_changed", true, now, &td)
			failCode = "revoked"
		} else if h.grantExpiredAtLocked(g, now) {
			h.retireGrantLocked(g.id, g, "expired", true, now, &td)
			failCode = "expired"
		} else {
			if len(reg.c2cInboundByID[g.id])+reg.c2cPendingSessionsGrant[g.id] >= maxC2CSessionsPerGrant {
				evicted = h.evictIdleGrantSessionLocked(reg.c2cInboundByID[g.id])
			}
			if len(reg.c2cInboundByID[g.id])+reg.c2cPendingSessionsGrant[g.id] >= maxC2CSessionsPerGrant ||
				len(reg.c2cSessions)+reg.c2cPendingSessionsGlobal+len(reg.c2cDialFlights) >= maxC2CSessionsGlobal ||
				reg.c2cSessionsPeer[sourcePeerID]+reg.c2cPendingSessionsPeer[sourcePeerID]+h.outboundDialFlightsForPeerLocked(sourcePeerID) >= maxC2CSessionsPerPeer {
				failCode = "busy"
			} else {
				grantRegID = g.regID
				policyEpoch = g.policyEpoch
				meta = c2cSessionMeta{
					grantID:     g.id,
					regID:       g.regID,
					peerID:      sourcePeerID,
					direction:   grantDirInbound,
					policyEpoch: g.policyEpoch,
					transport:   info.transport,
					slotGen:     info.gen,
				}
				// Atomically reserve session capacity, pending transport ownership,
				// live-access ref, and untrack rawConn from h.connections BEFORE
				// sending bind ACK (Guard 2: always rawConn, never *prefixConn).
				reg.c2cPendingSessionsGlobal++
				reg.c2cPendingSessionsPeer[sourcePeerID]++
				reg.c2cPendingSessionsGrant[g.id]++
				g.pendingC2CConns[rawConn] = c2cPendingConnMeta{transport: info.transport, slotGen: info.gen}
				h.retainGrantLiveAccessLocked(g)
				delete(h.connections, rawConn)
				handedOff = true
			}
		}
	}
	h.mu.unlockQuiet()

	td.execute()
	if evicted != nil {
		_ = evicted.Close()
	}
	if failCode != "" {
		_ = writeContainerBindAck(rawConn, false, failCode)
		return
	}

	releasePendingSlotLocked := func(reg *containerRegistry, transferTo *muxSession) {
		if reg == nil {
			return
		}
		if reg.c2cPendingSessionsGlobal > 0 {
			reg.c2cPendingSessionsGlobal--
		}
		if n := reg.c2cPendingSessionsPeer[sourcePeerID]; n <= 1 {
			delete(reg.c2cPendingSessionsPeer, sourcePeerID)
		} else {
			reg.c2cPendingSessionsPeer[sourcePeerID] = n - 1
		}
		if n := reg.c2cPendingSessionsGrant[meta.grantID]; n <= 1 {
			delete(reg.c2cPendingSessionsGrant, meta.grantID)
		} else {
			reg.c2cPendingSessionsGrant[meta.grantID] = n - 1
		}
		activeG := reg.active[meta.grantID]
		if activeG != nil && activeG.regID == meta.regID {
			delete(activeG.pendingC2CConns, rawConn)
			if transferTo != nil {
				reg.c2cSessions[transferTo] = meta
				reg.c2cInboundByID[meta.grantID] = append(reg.c2cInboundByID[meta.grantID], transferTo)
				reg.c2cSessionsPeer[sourcePeerID]++
				activeG.c2cSessions[transferTo] = struct{}{}
			} else {
				h.releaseGrantLiveAccessLocked(activeG)
			}
		}
	}

	releasePreStart := func() {
		h.mu.Lock()
		releasePendingSlotLocked(h.containers, nil)
		h.mu.unlockQuiet()
		_ = forceCloseConn(rawConn)
	}

	if err := writeContainerBindAck(rawConn, true, ""); err != nil {
		releasePreStart()
		return
	}
	_ = rawConn.SetDeadline(time.Time{})

	streamConn := unwrapBufferedConn(rawConn, rw.Reader)
	var sess *muxSession
	cfg := h.c2cMuxConfig(false, func(st *muxStream) (bool, bool) {
		return h.onAcceptC2CStream(r, sess, meta, st)
	})
	sess = allocMuxSession(streamConn, false, cfg)
	sess.transport = info.transport
	sess.slotGen = info.gen
	sess.spki = bytes.Clone(spki)

	h.mu.Lock()
	reg = h.containers
	stillValid := !h.closed &&
		reg != nil &&
		reg.policy != nil &&
		reg.policy.epoch == policyEpoch &&
		reg.brokerReady &&
		reg.brokerC2C &&
		h.transportOnlineLocked(r, info.transport, info.gen)
	if stillValid {
		activeGrant := reg.active[meta.grantID]
		stillValid = activeGrant != nil && activeGrant.regID == grantRegID && !h.grantExpiredAtLocked(activeGrant, reg.now()) && h.grantPairingValidLocked(activeGrant)
	}
	if !stillValid {
		releasePendingSlotLocked(reg, nil)
		h.mu.unlockQuiet()
		_ = forceCloseConn(streamConn)
		return
	}
	// Atomically transfer the reserved pending session slot + live-access ref to sess.
	releasePendingSlotLocked(reg, sess)
	h.mu.unlockQuiet()

	defer func() {
		h.releaseC2CSession(sess)
		_ = sess.Close()
	}()

	sess.start()
	sess.Wait()
}

func (h *Node) onAcceptC2CStream(r *networkRun, sess *muxSession, meta c2cSessionMeta, st *muxStream) (bool, bool) {
	var closeSession bool
	h.mu.Lock()
	reg := h.containers
	if h.closed || reg == nil || reg.policy == nil || reg.policy.epoch != meta.policyEpoch || !reg.brokerReady || !reg.brokerC2C {
		h.mu.unlockQuiet()
		return false, false
	}
	g := reg.active[meta.grantID]
	if g == nil || g.regID != meta.regID {
		closeSession = true
		h.mu.unlockQuiet()
		if closeSession {
			go func() { _ = sess.Close() }()
		}
		return false, false
	}
	now := reg.now()
	if h.grantExpiredAtLocked(g, now) || !h.grantPairingValidLocked(g) {
		var td containerTeardown
		reason := "expired"
		if !h.grantPairingValidLocked(g) {
			reason = "pairing_changed"
		}
		h.retireGrantLocked(g.id, g, reason, true, now, &td)
		h.mu.unlockQuiet()
		td.execute()
		return false, false
	}
	if !h.reserveC2CStreamAndPendingLocked(meta.peerID, meta.grantID, g) {
		h.mu.unlockQuiet()
		return false, false
	}
	h.mu.unlockQuiet()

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
				h.mu.Lock()
				h.releaseC2CStreamPermitLocked(meta.peerID, meta.grantID, meta.regID)
				h.mu.unlockQuiet()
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
	go h.acceptC2CStreamWorker(r, sess, meta, st, markAcceptDone)
	return false, true
}

func (h *Node) acceptC2CStreamWorker(r *networkRun, sess *muxSession, meta c2cSessionMeta, st *muxStream, markAcceptDone func()) {
	defer markAcceptDone()
	var pendingOnce sync.Once
	releasePending := func() {
		pendingOnce.Do(func() {
			h.mu.Lock()
			h.releaseC2CPendingPermitLocked(meta.peerID, meta.grantID)
			h.mu.unlockQuiet()
		})
	}
	defer releasePending()
	defer func() {
		if recover() != nil {
			st.rejectWithStatus(muxStatusUnavailable)
		}
	}()

	var (
		targetThreadID  string
		targetGen       int64
		targetPort      uint16
		grantCtx        context.Context
		brokerDialTO    time.Duration
		halfCloseTO     time.Duration
		acceptDelayHook func()
		grantRetired    bool
		unavailable     bool
		td              containerTeardown
	)
	h.mu.Lock()
	reg := h.containers
	if h.closed || reg == nil || !h.transportOnlineLocked(r, meta.transport, meta.slotGen) {
		unavailable = true
	} else if g := reg.active[meta.grantID]; g == nil || g.regID != meta.regID {
		grantRetired = true
	} else if now := reg.now(); h.grantExpiredAtLocked(g, now) {
		h.retireGrantLocked(g.id, g, "expired", true, now, &td)
		grantRetired = true
	} else if !h.grantPairingValidLocked(g) {
		h.retireGrantLocked(g.id, g, "pairing_changed", true, now, &td)
		grantRetired = true
	} else if reg.policy == nil || reg.policy.epoch != meta.policyEpoch || !reg.brokerReady || !reg.brokerC2C {
		unavailable = true
	} else {
		targetThreadID = g.binding.TargetThreadID
		targetGen = g.binding.LocalGeneration
		targetPort = g.binding.TargetPort
		grantCtx = g.ctx
		brokerDialTO = reg.getBrokerDialTimeout()
		halfCloseTO = reg.getHalfCloseTimeout()
		acceptDelayHook = reg.c2cOnAcceptDelay
	}
	h.mu.unlockQuiet()
	td.execute()

	if grantRetired {
		_ = sess.Close()
		return
	}
	if unavailable {
		st.rejectWithStatus(muxStatusUnavailable)
		return
	}
	containerHost, configured := h.containerHost()
	if !configured {
		st.rejectWithStatus(muxStatusUnavailable)
		return
	}

	if acceptDelayHook != nil {
		acceptDelayHook()
	}

	dialCtx, dialCancel := context.WithTimeout(grantCtx, brokerDialTO)
	stopWatch := make(chan struct{})
	go func() {
		select {
		case <-stopWatch:
		case <-r.ctx.Done():
			dialCancel()
		case <-sess.closedCh:
			dialCancel()
		case <-st.closeCh:
			dialCancel()
		}
	}()
	brokerConn, err := containerHost.DialContainerLocal(dialCtx, "c2c", targetThreadID, targetGen, targetPort)
	close(stopWatch)
	dialCancel()
	if err != nil {
		// Guard 1: map broker/port refusal strictly to muxStatusUnavailable
		// (never muxStatusDenied), keeping the grant session alive.
		st.rejectWithStatus(muxStatusUnavailable)
		return
	}
	defer forceCloseConn(brokerConn)

	st.setOnRemoteReset(func() { _ = forceCloseConn(brokerConn) })
	st.setOnTransportClose(func() { _ = forceCloseConn(brokerConn) })

	var recheckRetired, recheckUnavailable bool
	var recheckTD containerTeardown
	h.mu.Lock()
	reg = h.containers
	if h.closed || reg == nil || !h.transportOnlineLocked(r, meta.transport, meta.slotGen) {
		recheckUnavailable = true
	} else if _, registered := reg.c2cSessions[sess]; !registered {
		recheckUnavailable = true
	} else if g := reg.active[meta.grantID]; g == nil || g.regID != meta.regID {
		recheckRetired = true
	} else if now := reg.now(); h.grantExpiredAtLocked(g, now) {
		h.retireGrantLocked(g.id, g, "expired", true, now, &recheckTD)
		recheckRetired = true
	} else if !h.grantPairingValidLocked(g) {
		h.retireGrantLocked(g.id, g, "pairing_changed", true, now, &recheckTD)
		recheckRetired = true
	} else if reg.policy == nil || reg.policy.epoch != meta.policyEpoch || !reg.brokerReady || !reg.brokerC2C {
		recheckUnavailable = true
	} else {
		g.c2cStreams[st] = struct{}{}
		g.c2cBrokerConns[brokerConn] = struct{}{}
	}
	h.mu.unlockQuiet()
	recheckTD.execute()

	if recheckRetired {
		_ = forceCloseConn(brokerConn)
		_ = sess.Close()
		return
	}
	if recheckUnavailable {
		_ = forceCloseConn(brokerConn)
		st.rejectWithStatus(muxStatusUnavailable)
		return
	}
	defer func() {
		h.mu.Lock()
		if h.containers != nil {
			if g := h.containers.active[meta.grantID]; g != nil && g.regID == meta.regID {
				delete(g.c2cStreams, st)
				delete(g.c2cBrokerConns, brokerConn)
			}
		}
		h.mu.unlockQuiet()
	}()

	releasePending()

	// Guard 5: always check boolean return of st.acceptStream() before starting transfer.
	if !st.acceptStream() {
		return
	}
	bridgeFramedC2C(brokerConn, st, halfCloseTO)
}

// --- Source C2C Admission & Grant-Scoped Mux Pool ---

// DialC2C validates an outbound C2C grant, reuses or opens the grant's isolated
// mux session, opens a stream waiting for target ACK (broker dial_local success),
// and returns the logical stream ready for framed Data(1)/EOF(6) relay.
func (h *Node) DialC2C(parent context.Context, grantID, sourceThreadID string, sourceGeneration int64) (net.Conn, error) {
	if h.controller {
		return nil, ErrControllerOnly
	}
	if h.localOnly {
		return nil, ErrLocalOnly
	}
	if !isCanonicalHexID(grantID) || !IsValidContainerThreadID(sourceThreadID) || !isValidContainerGeneration(sourceGeneration) {
		return nil, ErrContainerGrantDenied
	}

	var (
		r              *networkRun
		binding        containerBinding
		regID          uint64
		policyEpoch    uint64
		outgoingPair   outgoingGrant
		outgoingGen    uint64
		grantCtx       context.Context
		openStreamTO   time.Duration
		overallSetupTO time.Duration
		bindTO         time.Duration
		td             containerTeardown
	)

	h.mu.Lock()
	if h.closed {
		h.mu.unlockQuiet()
		return nil, ErrClosed
	}
	reg := h.containers
	if reg == nil || reg.policy == nil || !reg.brokerReady || !reg.brokerC2C || reg.brokerAPI < MinMeshBrokerAPI {
		h.mu.unlockQuiet()
		return nil, ErrContainerUnavailable
	}
	if _, retired := reg.retired[grantID]; retired {
		h.mu.unlockQuiet()
		return nil, ErrContainerGrantRevoked
	}
	if fenced, isFenced := reg.fenced[grantID]; isFenced {
		now := reg.now()
		if h.fencedExpiredAtLocked(fenced, now) {
			h.retireFencedGrantLocked(grantID, fenced, "expired", true, now)
			h.mu.unlockQuiet()
			return nil, ErrContainerGrantExpired
		}
		h.mu.unlockQuiet()
		return nil, ErrContainerUnavailable
	}
	g := reg.active[grantID]
	if g == nil ||
		g.binding.Kind != grantKindC2C ||
		g.binding.Direction != grantDirOutbound ||
		g.binding.SourceThreadID != sourceThreadID ||
		g.binding.LocalGeneration != sourceGeneration {
		h.mu.unlockQuiet()
		return nil, ErrContainerGrantDenied
	}
	now := reg.now()
	if h.grantExpiredAtLocked(g, now) {
		h.retireGrantLocked(g.id, g, "expired", true, now, &td)
		h.mu.unlockQuiet()
		td.execute()
		return nil, ErrContainerGrantExpired
	}
	if !h.grantPairingValidLocked(g) {
		h.retireGrantLocked(g.id, g, "pairing_changed", true, now, &td)
		h.mu.unlockQuiet()
		td.execute()
		return nil, ErrContainerGrantRevoked
	}
	r = h.run
	if !h.anyOnlineLocked(r) {
		h.mu.unlockQuiet()
		return nil, ErrOffline
	}
	if !h.reserveC2CStreamAndPendingLocked(g.binding.TargetPeerID, g.id, g) {
		h.mu.unlockQuiet()
		return nil, ErrContainerBusy
	}
	binding = g.binding
	regID = g.regID
	policyEpoch = g.policyEpoch
	outgoingPair = h.disk.Outgoing[g.binding.TargetPeerID]
	outgoingGen = g.outgoingPairGen
	grantCtx = g.ctx
	openStreamTO = reg.getOpenStreamTimeout()
	overallSetupTO = reg.getOverallSetupTimeout()
	bindTO = reg.getBindTimeout()
	h.mu.unlockQuiet()

	var pendingOnce sync.Once
	releasePending := func() {
		pendingOnce.Do(func() {
			h.mu.Lock()
			h.releaseC2CPendingPermitLocked(binding.TargetPeerID, grantID)
			h.mu.unlockQuiet()
		})
	}
	defer releasePending()

	streamOwned := false
	defer func() {
		if !streamOwned {
			h.mu.Lock()
			h.releaseC2CStreamPermitLocked(binding.TargetPeerID, grantID, regID)
			h.mu.unlockQuiet()
		}
	}()

	setupCtx, setupCancel := context.WithTimeout(parent, overallSetupTO)
	stopGrant := context.AfterFunc(grantCtx, setupCancel)
	stopRun := context.AfterFunc(r.ctx, setupCancel)
	defer func() {
		stopRun()
		stopGrant()
		setupCancel()
	}()

	livenessWindow, staleAge, _ := h.getMuxLivenessParams()

	redialed := false
	for {
		sess, reused, err := h.acquireOutboundC2CSession(setupCtx, r, grantID, regID, policyEpoch, binding, outgoingPair, outgoingGen, bindTO)
		if err != nil {
			return nil, err
		}

		openCtx, openCancel := context.WithTimeout(setupCtx, openStreamTO)
		var checkWindow time.Duration
		if reused {
			rem := time.Until(deadlineOr(openCtx, time.Now().Add(openStreamTO)))
			checkWindow = min(livenessWindow, rem/2)
			if checkWindow < 50*time.Millisecond {
				checkWindow = 0
			}
		}
		st, openErr := sess.OpenStream(openCtx, checkWindow, staleAge)
		openCancel()

		if openErr == nil {
			var recheckTD containerTeardown
			h.mu.Lock()
			reg = h.containers
			stillValid := !h.closed &&
				reg != nil &&
				reg.policy != nil &&
				reg.policy.epoch == policyEpoch &&
				reg.brokerReady &&
				reg.brokerC2C &&
				h.transportOnlineLocked(r, sess.transport, sess.slotGen) &&
				!sess.IsClosed()
			var activeG *containerGrant
			if stillValid {
				activeG = reg.active[grantID]
				if activeG == nil || activeG.regID != regID {
					stillValid = false
				} else if h.grantExpiredAtLocked(activeG, reg.now()) {
					h.retireGrantLocked(activeG.id, activeG, "expired", true, reg.now(), &recheckTD)
					stillValid = false
				} else if !h.grantPairingValidLocked(activeG) {
					h.retireGrantLocked(activeG.id, activeG, "pairing_changed", true, reg.now(), &recheckTD)
					stillValid = false
				}
			}
			if !stillValid {
				h.mu.unlockQuiet()
				recheckTD.execute()
				st.abortReset()
				return nil, ErrContainerUnavailable
			}
			activeG.c2cStreams[st] = struct{}{}
			h.mu.unlockQuiet()

			releasePending()
			streamOwned = true

			// Keep source stream permit and live-access ref held until BOTH the
			// caller closes the stream AND mux flushing completes (C2 I3), while
			// surfacing unexpected abort signals (grant revoke, transport loss,
			// remote RST) via Done() so BridgeC2C can tear down a stalled local
			// broker socket immediately (C2 R2 #1).
			abortCh := make(chan struct{})
			var abortOnce sync.Once
			signalAbort := func() {
				abortOnce.Do(func() { close(abortCh) })
			}
			st.setOnRemoteReset(signalAbort)
			st.setOnTransportClose(signalAbort)
			stopStreamGrant := context.AfterFunc(grantCtx, func() {
				st.abortReset()
				signalAbort()
			})
			stopStreamRun := context.AfterFunc(r.ctx, func() {
				st.abortReset()
				signalAbort()
			})

			var (
				permitMu    sync.Mutex
				closeDone   bool
				flushDone   bool
				releaseOnce sync.Once
			)
			maybeRelease := func() {
				permitMu.Lock()
				ready := closeDone && flushDone
				permitMu.Unlock()
				if ready {
					releaseOnce.Do(func() {
						stopStreamGrant()
						stopStreamRun()
						h.mu.Lock()
						if h.containers != nil {
							if cg := h.containers.active[grantID]; cg != nil && cg.regID == regID {
								delete(cg.c2cStreams, st)
							}
							h.releaseC2CStreamPermitLocked(binding.TargetPeerID, grantID, regID)
						}
						h.mu.unlockQuiet()
					})
				}
			}
			markCloseDone := func() {
				permitMu.Lock()
				closeDone = true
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
			return &c2cClientStream{
				muxStream: st,
				releaseFn: markCloseDone,
				doneCh:    abortCh,
			}, nil
		}

		// Guard 1: NEVER leak pairing ErrDenied out of C2C OpenStream!
		if errors.Is(openErr, ErrDenied) {
			h.releaseC2CSession(sess)
			_ = sess.Close()
			return nil, ErrContainerGrantDenied
		}
		if errors.Is(openErr, errMuxStreamBusy) || errors.Is(openErr, errMuxSessionBusy) {
			if errors.Is(openErr, errMuxSessionBusy) {
				h.releaseC2CSession(sess)
				_ = sess.Close()
			}
			return nil, ErrContainerBusy
		}
		if errors.Is(openErr, errMuxStreamUnavail) || errors.Is(openErr, errMuxStreamReset) {
			return nil, ErrContainerUnavailable
		}
		if errors.Is(openErr, errMuxDraining) || errors.Is(openErr, errMuxStreamRollover) || errors.Is(openErr, errMuxLivenessTimeout) || errors.Is(openErr, errMuxEvicted) || errors.Is(openErr, errMuxTransportClosed) {
			if errors.Is(openErr, errMuxDraining) || errors.Is(openErr, errMuxStreamRollover) {
				sess.MarkDraining()
			} else {
				h.releaseC2CSession(sess)
				_ = sess.Close()
			}
			if reused && !redialed && setupCtx.Err() == nil {
				redialed = true
				continue
			}
			return nil, ErrContainerUnavailable
		}
		return nil, ErrContainerUnavailable
	}
}

func (h *Node) acquireOutboundC2CSession(
	ctx context.Context,
	r *networkRun,
	grantID string,
	regID, policyEpoch uint64,
	binding containerBinding,
	outgoingPair outgoingGrant,
	outgoingGen uint64,
	bindTO time.Duration,
) (*muxSession, bool, error) {
	var (
		flight   *c2cDialFlight
		isLeader bool
		evicted  *muxSession
	)

	h.mu.Lock()
	reg := h.containers
	if h.closed || reg == nil || reg.policy == nil || reg.policy.epoch != policyEpoch || !reg.brokerReady || !reg.brokerC2C {
		h.mu.unlockQuiet()
		return nil, false, ErrContainerUnavailable
	}
	g := reg.active[grantID]
	if g == nil || g.regID != regID {
		h.mu.unlockQuiet()
		return nil, false, ErrContainerGrantRevoked
	}
	// Prefer an existing live, non-draining outbound session for this grant.
	for _, s := range reg.c2cOutboundByID[grantID] {
		if s == nil || s.IsClosed() || s.IsDraining() {
			continue
		}
		if h.transportOnlineLocked(r, s.transport, s.slotGen) {
			h.mu.unlockQuiet()
			return s, true, nil
		}
	}
	// Join an existing in-flight dial for this grant registration.
	if f := reg.c2cDialFlights[grantID]; f != nil && f.regID == regID && f.policyEpoch == policyEpoch {
		flight = f
	} else {
		if len(reg.c2cOutboundByID[grantID]) >= maxC2CSessionsPerGrant {
			evicted = h.evictIdleGrantSessionLocked(reg.c2cOutboundByID[grantID])
		}
		if len(reg.c2cOutboundByID[grantID]) >= maxC2CSessionsPerGrant ||
			len(reg.c2cSessions)+reg.c2cPendingSessionsGlobal+len(reg.c2cDialFlights) >= maxC2CSessionsGlobal ||
			reg.c2cSessionsPeer[binding.TargetPeerID]+reg.c2cPendingSessionsPeer[binding.TargetPeerID]+h.outboundDialFlightsForPeerLocked(binding.TargetPeerID) >= maxC2CSessionsPerPeer {
			h.mu.unlockQuiet()
			if evicted != nil {
				_ = evicted.Close()
			}
			return nil, false, ErrContainerBusy
		}
		flightCtx, flightCancel := context.WithTimeout(g.ctx, reg.getOverallSetupTimeout())
		stopRun := context.AfterFunc(r.ctx, flightCancel)
		flight = &c2cDialFlight{
			grantID:     grantID,
			regID:       regID,
			peerID:      binding.TargetPeerID,
			policyEpoch: policyEpoch,
			cancel:      flightCancel,
			done:        make(chan struct{}),
		}
		reg.c2cDialFlights[grantID] = flight
		isLeader = true
		go func() {
			defer stopRun()
			h.runOutboundC2CFlight(flightCtx, r, flight, binding, outgoingPair, outgoingGen, bindTO)
		}()
	}
	h.mu.unlockQuiet()

	if evicted != nil {
		_ = evicted.Close()
	}

	select {
	case <-flight.done:
	case <-ctx.Done():
		// Prefer a completed flight result if both raced simultaneously.
		select {
		case <-flight.done:
			if flight.err != nil {
				return nil, false, flight.err
			}
			return flight.sess, !isLeader, nil
		default:
		}
		h.mu.Lock()
		var retiredErr error
		if h.containers != nil {
			if _, retired := h.containers.retired[grantID]; retired {
				retiredErr = ErrContainerGrantRevoked
			}
		}
		h.mu.unlockQuiet()
		if retiredErr != nil {
			return nil, false, retiredErr
		}
		return nil, false, ErrContainerUnavailable
	}

	if flight.err != nil {
		return nil, false, flight.err
	}
	return flight.sess, !isLeader, nil
}

func (h *Node) runOutboundC2CFlight(
	flightCtx context.Context,
	r *networkRun,
	flight *c2cDialFlight,
	binding containerBinding,
	outgoingPair outgoingGrant,
	outgoingGen uint64,
	bindTO time.Duration,
) {
	var (
		resSess      *muxSession
		resErr       error
		retireReason string
	)
	defer func() {
		var retireTD containerTeardown
		flight.cancel()
		h.mu.Lock()
		if h.containers != nil {
			if h.containers.c2cDialFlights[flight.grantID] == flight {
				delete(h.containers.c2cDialFlights, flight.grantID)
			}
			if retireReason != "" {
				if g := h.containers.active[flight.grantID]; g != nil && g.regID == flight.regID {
					h.retireGrantLocked(g.id, g, retireReason, true, h.containers.now(), &retireTD)
				}
			}
		}
		flight.sess = resSess
		flight.err = resErr
		close(flight.done)
		h.mu.unlockQuiet()
		retireTD.execute()
	}()

	rawTLSConn, transport, slotGen, err := h.dialCandidateRoutes(flightCtx, r, binding.TargetPeerID, outgoingPair.PeerID, outgoingPair.SPKI, false)
	if err != nil {
		resErr = err
		return
	}
	handedOff := false
	defer func() {
		if !handedOff {
			_ = forceCloseConn(rawTLSConn)
			h.untrack(rawTLSConn)
		}
	}()

	// Bound discovery + CONNECT + bind to flightCtx's overall deadline AND
	// interrupt immediately if grantCtx/flightCtx cancels (revocation/shutdown).
	if dl, ok := flightCtx.Deadline(); ok {
		_ = rawTLSConn.SetDeadline(dl)
	}
	stopClose := context.AfterFunc(flightCtx, func() { _ = forceCloseConn(rawTLSConn) })
	defer stopClose()

	reader, err := persistentDiscoveryAndConnect(rawTLSConn, binding.TargetPeerID, headerNoliC2C, "/v1/container-c2c")
	if err != nil {
		resErr = err
		return
	}

	_ = rawTLSConn.SetDeadline(clampSetupDeadline(flightCtx, bindTO))
	bindReq := c2cBindRequest{
		Protocol:       ContainerC2CProto,
		GrantID:        flight.grantID,
		SourceThreadID: binding.SourceThreadID,
		TargetThreadID: binding.TargetThreadID,
		TargetPort:     binding.TargetPort,
	}
	if err := writeBoundedWireJSON(rawTLSConn, bindReq); err != nil {
		resErr = ErrContainerUnavailable
		return
	}
	ack, err := readContainerBindAck(reader)
	if err != nil {
		resErr = err
		return
	}
	if !ack.OK {
		mapped := mapBindAckError(ack.Code)
		if ack.Code == "revoked" {
			retireReason = "peer_revoked"
		} else if ack.Code == "expired" {
			retireReason = "peer_expired"
		}
		resErr = mapped
		return
	}
	if ack.TargetSlug != "" {
		resErr = ErrContainerUnavailable
		return
	}
	if !stopClose() {
		resErr = ErrContainerUnavailable
		return
	}

	_ = rawTLSConn.SetDeadline(time.Time{})
	streamConn := unwrapBufferedConn(rawTLSConn, reader)
	cfg := h.c2cMuxConfig(true, nil)

	var evicted *muxSession
	h.mu.Lock()
	reg := h.containers
	valid := !h.closed &&
		reg != nil &&
		reg.policy != nil &&
		reg.policy.epoch == flight.policyEpoch &&
		reg.brokerReady &&
		reg.brokerC2C &&
		h.transportOnlineLocked(r, transport, slotGen)
	var activeG *containerGrant
	if valid {
		activeG = reg.active[flight.grantID]
		valid = activeG != nil &&
			activeG.regID == flight.regID &&
			activeG.outgoingPairGen == outgoingGen &&
			!h.grantExpiredAtLocked(activeG, reg.now()) &&
			h.grantPairingValidLocked(activeG)
	}
	if !valid {
		h.mu.unlockQuiet()
		resErr = ErrContainerUnavailable
		return
	}
	if len(reg.c2cOutboundByID[flight.grantID]) >= maxC2CSessionsPerGrant {
		evicted = h.evictIdleGrantSessionLocked(reg.c2cOutboundByID[flight.grantID])
	}
	if len(reg.c2cOutboundByID[flight.grantID]) >= maxC2CSessionsPerGrant ||
		len(reg.c2cSessions)+reg.c2cPendingSessionsGlobal >= maxC2CSessionsGlobal ||
		reg.c2cSessionsPeer[binding.TargetPeerID]+reg.c2cPendingSessionsPeer[binding.TargetPeerID] >= maxC2CSessionsPerPeer {
		h.mu.unlockQuiet()
		if evicted != nil {
			_ = evicted.Close()
		}
		resErr = ErrContainerBusy
		return
	}

	// Guard 2: untrack the unwrapped raw *tls.Conn from h.connections (never *prefixConn).
	delete(h.connections, rawTLSConn)
	handedOff = true

	sess := allocMuxSession(streamConn, true, cfg)
	sess.transport = transport
	sess.slotGen = slotGen
	sess.grantGen = outgoingGen
	sess.spki = bytes.Clone(outgoingPair.SPKI)

	meta := c2cSessionMeta{
		grantID:     flight.grantID,
		regID:       flight.regID,
		peerID:      binding.TargetPeerID,
		direction:   grantDirOutbound,
		policyEpoch: flight.policyEpoch,
		transport:   transport,
		slotGen:     slotGen,
	}
	reg.c2cSessions[sess] = meta
	reg.c2cOutboundByID[flight.grantID] = append(reg.c2cOutboundByID[flight.grantID], sess)
	reg.c2cSessionsPeer[binding.TargetPeerID]++
	activeG.c2cSessions[sess] = struct{}{}
	h.retainGrantLiveAccessLocked(activeG)
	h.mu.unlockQuiet()

	if evicted != nil {
		_ = evicted.Close()
	}
	sess.start()
	resSess = sess
}
