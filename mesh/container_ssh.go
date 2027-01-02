//go:build !ios && !android

package mesh

import (
	"bufio"
	"context"
	"crypto"
	"net"
	"net/http"
	"sync"
	"time"
)

func (h *Node) attachEditorTransportLocked(g *containerGrant, rawConn net.Conn) {
	if g == nil {
		return
	}
	g.sshConns[rawConn] = struct{}{}
	h.retainGrantLiveAccessLocked(g)
	g.sshTransportCount++
	if g.sshTransportCount == 1 {
		if reg := h.containers; reg != nil && reg.policy != nil && reg.policy.epoch == g.policyEpoch {
			reg.policy.enqueueEvent(g.id, "attached", "ssh_connected")
		}
	}
}

func (h *Node) detachEditorTransportLocked(grantID string, regID uint64, rawConn net.Conn) {
	reg := h.containers
	if reg == nil {
		return
	}
	g := reg.active[grantID]
	if g == nil || g.regID != regID {
		return
	}
	if _, ok := g.sshConns[rawConn]; !ok {
		return
	}
	delete(g.sshConns, rawConn)
	h.releaseGrantLiveAccessLocked(g)
	if g.sshTransportCount > 0 {
		g.sshTransportCount--
	}
	if g.sshTransportCount == 0 {
		if reg.policy != nil && reg.policy.epoch == g.policyEpoch {
			reg.policy.enqueueEvent(g.id, "detached", "ssh_disconnected")
		}
	}
}

// ServeLocalContainerSSH authenticates a local editor grant by its 24-hex
// targetSlug without requiring h.run != nil (works offline and under --local-only).
// It reserves an SSH tunnel permit via Host.ReserveSSH, calls onAck (which writes
// the explicit IPC binding ACK and immediately releases the control request
// permit), and runs ServeContainerSSH directly on the control connection.
func (h *Node) ServeLocalContainerSSH(parent context.Context, conn net.Conn, reader *bufio.Reader, targetSlug string, onAck func(instanceID, slug string) error) error {
	if h.controller {
		return ErrControllerOnly
	}
	if !IsValidContainerThreadSlug(targetSlug) {
		return validationErr("invalid container target_slug")
	}
	if privilegedProcess() {
		return ErrContainerUnavailable
	}
	containerHost, configured := h.containerHost()
	if !configured {
		return ErrContainerUnavailable
	}

	var (
		localID     string
		privKey     crypto.PrivateKey
		grantID     string
		regID       uint64
		policyEpoch uint64
		threadID    string
		localGen    int64
		grantCtx    context.Context
		td          containerTeardown
	)

	h.mu.Lock()
	if h.closed {
		h.mu.unlockQuiet()
		return ErrClosed
	}
	if !h.containerPlatformSupportedLocked() {
		h.mu.unlockQuiet()
		return ErrContainerUnavailable
	}
	reg := h.containers
	if reg == nil || reg.policy == nil || !reg.brokerReady || !reg.brokerContainerSSH || reg.brokerAPI < MinMeshBrokerAPI {
		h.mu.unlockQuiet()
		return ErrContainerUnavailable
	}
	key := editorLookupKey{direction: grantDirLocal, peerID: h.id, slug: targetSlug}
	grantID = reg.editorIdx[key]
	if grantID == "" {
		// Distinguish fenced vs retired vs denied (promoting expired fenced grants to retired).
		if h.hasFencedEditorLocked(grantDirLocal, h.id, targetSlug, reg.now()) {
			h.mu.unlockQuiet()
			return ErrContainerUnavailable
		}
		if h.hasRetiredEditorLocked(grantDirLocal, h.id, targetSlug) {
			h.mu.unlockQuiet()
			return ErrContainerGrantRevoked
		}
		h.mu.unlockQuiet()
		return ErrContainerGrantDenied
	}
	g := reg.active[grantID]
	now := reg.now()
	if g == nil || g.binding.Kind != grantKindEditor || g.binding.Direction != grantDirLocal || g.binding.TargetSlug != targetSlug {
		h.mu.unlockQuiet()
		return ErrContainerGrantDenied
	}
	if h.grantExpiredAtLocked(g, now) {
		h.retireGrantLocked(g.id, g, "expired", true, now, &td)
		h.mu.unlockQuiet()
		td.execute()
		return ErrContainerGrantExpired
	}
	if !h.grantPairingValidLocked(g) {
		h.retireGrantLocked(g.id, g, "pairing_changed", true, now, &td)
		h.mu.unlockQuiet()
		td.execute()
		return ErrContainerGrantRevoked
	}
	localID = h.id
	privKey = h.identity.PrivateKey
	regID = g.regID
	policyEpoch = g.policyEpoch
	threadID = g.binding.TargetThreadID
	localGen = g.binding.LocalGeneration
	grantCtx = g.ctx
	h.mu.unlockQuiet()

	releaseSSH, ok := h.host.ReserveSSH()
	if !ok {
		return ErrContainerBusy
	}
	defer releaseSSH()

	var recheckTD containerTeardown
	h.mu.Lock()
	reg = h.containers
	stillValid := !h.closed &&
		h.id == localID &&
		reg != nil &&
		reg.policy != nil &&
		reg.policy.epoch == policyEpoch &&
		reg.brokerReady &&
		reg.brokerContainerSSH
	var activeG *containerGrant
	if stillValid {
		activeG = reg.active[grantID]
		if activeG == nil || activeG.regID != regID {
			stillValid = false
		} else if h.grantExpiredAtLocked(activeG, reg.now()) {
			h.retireGrantLocked(activeG.id, activeG, "expired", true, reg.now(), &recheckTD)
			stillValid = false
		}
	}
	if !stillValid {
		h.mu.unlockQuiet()
		recheckTD.execute()
		return ErrContainerUnavailable
	}
	h.attachEditorTransportLocked(activeG, conn)
	h.mu.unlockQuiet()

	defer func() {
		h.mu.Lock()
		h.detachEditorTransportLocked(grantID, regID, conn)
		h.mu.unlockQuiet()
	}()

	if onAck != nil {
		if err := onAck(localID, targetSlug); err != nil {
			return err
		}
	}

	serveCtx, serveCancel := context.WithCancel(grantCtx)
	defer serveCancel()
	var stopParent func() bool
	if parent != nil {
		stopParent = context.AfterFunc(parent, func() {
			serveCancel()
			_ = forceCloseConn(conn)
		})
		defer stopParent()
	}

	containerHost.ServeContainerSSH(serveCtx, unwrapBufferedConn(conn, reader), privKey, threadID, localGen)
	return nil
}

type containerSSHConn struct {
	net.Conn
	node      *Node
	raw       net.Conn
	peerID    string
	grantID   string
	regID     uint64
	closeOnce sync.Once
}

func (c *containerSSHConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		err = forceCloseConn(c.Conn)
		c.node.mu.Lock()
		delete(c.node.connections, c.raw)
		delete(c.node.outbound[c.peerID], c.raw)
		if len(c.node.outbound[c.peerID]) == 0 {
			delete(c.node.outbound, c.peerID)
		}
		c.node.detachEditorTransportLocked(c.grantID, c.regID, c.raw)
		c.node.mu.unlockQuiet()
	})
	return err
}

// DialContainerSSH opens a remote host-terminated container SSH stream to
// targetInstanceID for the 24-hex targetSlug. It verifies discovery header
// Noli-Container-SSH: 1, upgrades via CONNECT /v1/ssh-container, validates the
// target's explicit bind ACK before returning, and preserves prefetched bytes.
func (h *Node) DialContainerSSH(targetInstanceID, targetSlug string) (net.Conn, error) {
	if h.controller {
		return nil, ErrControllerOnly
	}
	if h.localOnly {
		return nil, ErrLocalOnly
	}
	if !isCanonicalHexID(targetInstanceID) || !IsValidContainerThreadSlug(targetSlug) {
		return nil, validationErr("invalid remote container ssh target")
	}

	var (
		r           *networkRun
		grantID     string
		regID       uint64
		policyEpoch uint64
		outGrant    outgoingGrant
		outPairGen  uint64
		grantCtx    context.Context
		bindTO      time.Duration
		td          containerTeardown
	)

	h.mu.Lock()
	if h.closed {
		h.mu.unlockQuiet()
		return nil, ErrClosed
	}
	reg := h.containers
	if reg == nil || reg.policy == nil {
		h.mu.unlockQuiet()
		return nil, ErrContainerUnavailable
	}
	key := editorLookupKey{direction: grantDirOutbound, peerID: targetInstanceID, slug: targetSlug}
	grantID = reg.editorIdx[key]
	if grantID == "" {
		if h.hasFencedEditorLocked(grantDirOutbound, targetInstanceID, targetSlug, reg.now()) {
			h.mu.unlockQuiet()
			return nil, ErrContainerUnavailable
		}
		if h.hasRetiredEditorLocked(grantDirOutbound, targetInstanceID, targetSlug) {
			h.mu.unlockQuiet()
			return nil, ErrContainerGrantRevoked
		}
		h.mu.unlockQuiet()
		return nil, ErrContainerGrantDenied
	}
	g := reg.active[grantID]
	now := reg.now()
	if g == nil || g.binding.Kind != grantKindEditor || g.binding.Direction != grantDirOutbound || g.binding.TargetSlug != targetSlug {
		h.mu.unlockQuiet()
		return nil, ErrContainerGrantDenied
	}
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
	outGrant = h.disk.Outgoing[targetInstanceID]
	outPairGen = g.outgoingPairGen
	regID = g.regID
	policyEpoch = g.policyEpoch
	grantCtx = g.ctx
	bindTO = reg.getBindTimeout()
	h.retainGrantLiveAccessLocked(g)
	h.mu.unlockQuiet()

	setupDone := false
	defer func() {
		if !setupDone {
			h.mu.Lock()
			if h.containers != nil {
				if cg := h.containers.active[grantID]; cg != nil && cg.regID == regID {
					h.releaseGrantLiveAccessLocked(cg)
				}
			}
			h.mu.unlockQuiet()
		}
	}()

	ctx, cancel := context.WithTimeout(r.ctx, defaultContainerSSHSetup)
	stopGrant := context.AfterFunc(grantCtx, cancel)
	defer func() {
		stopGrant()
		cancel()
	}()

	rawTLSConn, transport, slotGen, err := h.dialCandidateRoutes(ctx, r, targetInstanceID, outGrant.PeerID, outGrant.SPKI, false)
	if err != nil {
		return nil, err
	}
	handedOff := false
	defer func() {
		if !handedOff {
			_ = forceCloseConn(rawTLSConn)
			h.untrack(rawTLSConn)
		}
	}()

	// Bound discovery + CONNECT + bind to ctx's 15s overall deadline AND
	// interrupt immediately on grant revocation or run cancellation.
	if dl, ok := ctx.Deadline(); ok {
		_ = rawTLSConn.SetDeadline(dl)
	}
	stopClose := context.AfterFunc(ctx, func() { _ = forceCloseConn(rawTLSConn) })
	defer stopClose()

	reader, err := persistentDiscoveryAndConnect(rawTLSConn, targetInstanceID, headerNoliContainerSSH, "/v1/ssh-container")
	if err != nil {
		return nil, err
	}

	_ = rawTLSConn.SetDeadline(clampSetupDeadline(ctx, bindTO))
	if err := writeBoundedWireJSON(rawTLSConn, sshContainerBindRequest{
		Version:    1,
		TargetSlug: targetSlug,
	}); err != nil {
		return nil, ErrContainerUnavailable
	}
	ack, err := readContainerBindAck(reader)
	if err != nil {
		return nil, err
	}
	if !ack.OK {
		mapped := mapBindAckError(ack.Code)
		if ack.Code == "revoked" || ack.Code == "expired" {
			var retTD containerTeardown
			reason := "peer_revoked"
			if ack.Code == "expired" {
				reason = "peer_expired"
			}
			h.mu.Lock()
			if h.containers != nil {
				if cg := h.containers.active[grantID]; cg != nil && cg.regID == regID {
					h.retireGrantLocked(cg.id, cg, reason, true, h.containers.now(), &retTD)
				}
			}
			h.mu.unlockQuiet()
			retTD.execute()
		}
		return nil, mapped
	}
	// Addendum §2: Remote SSH bind ACK MUST echo the exact requested 24-hex target_slug.
	if ack.TargetSlug != targetSlug {
		return nil, validationErr("container SSH target_slug binding mismatch")
	}
	if !stopClose() {
		return nil, ErrContainerUnavailable
	}

	var recheckTD containerTeardown
	h.mu.Lock()
	reg = h.containers
	valid := !h.closed &&
		reg != nil &&
		reg.policy != nil &&
		reg.policy.epoch == policyEpoch &&
		h.transportOnlineLocked(r, transport, slotGen)
	var activeG *containerGrant
	if valid {
		activeG = reg.active[grantID]
		if activeG == nil || activeG.regID != regID || activeG.outgoingPairGen != outPairGen {
			valid = false
		} else if h.grantExpiredAtLocked(activeG, reg.now()) {
			h.retireGrantLocked(activeG.id, activeG, "expired", true, reg.now(), &recheckTD)
			valid = false
		} else if !h.grantPairingValidLocked(activeG) {
			h.retireGrantLocked(activeG.id, activeG, "pairing_changed", true, reg.now(), &recheckTD)
			valid = false
		}
	}
	if !valid {
		h.mu.unlockQuiet()
		recheckTD.execute()
		return nil, ErrContainerUnavailable
	}
	if h.outbound[targetInstanceID] == nil {
		h.outbound[targetInstanceID] = make(map[net.Conn]struct{})
	}
	// Track raw *tls.Conn (Guard 2).
	h.outbound[targetInstanceID][rawTLSConn] = struct{}{}
	// Attach first (1->2) then release setup ref (2->1) so the slice timer stays armed without churn.
	h.attachEditorTransportLocked(activeG, rawTLSConn)
	h.releaseGrantLiveAccessLocked(activeG)
	setupDone = true
	handedOff = true
	h.mu.unlockQuiet()

	_ = rawTLSConn.SetDeadline(time.Time{})
	return &containerSSHConn{
		Conn:    unwrapBufferedConn(rawTLSConn, reader),
		node:    h,
		raw:     rawTLSConn,
		peerID:  targetInstanceID,
		grantID: grantID,
		regID:   regID,
	}, nil
}

// --- Target Remote Container SSH (CONNECT /v1/ssh-container) ---

func (h *Node) acceptContainerSSH(r *networkRun, w http.ResponseWriter, req *http.Request) {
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
		} else if reg := h.containers; reg == nil || reg.policy == nil || !reg.brokerReady || !reg.brokerContainerSSH || reg.brokerAPI < MinMeshBrokerAPI {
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
	containerHost, configured := h.containerHost()
	if !configured || h.host == nil {
		http.Error(w, "container SSH unavailable", http.StatusServiceUnavailable)
		return
	}

	rawConn, rw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer forceCloseConn(rawConn)
	defer h.untrack(rawConn)

	_ = rawConn.SetDeadline(time.Now().Add(bindTimeout))
	if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil || rw.Flush() != nil {
		return
	}

	var bind sshContainerBindRequest
	if err := readStrictWireJSON(rw.Reader, &bind); err != nil {
		_ = writeContainerBindAck(rawConn, false, "denied")
		return
	}
	if bind.Version != 1 {
		_ = writeContainerBindAck(rawConn, false, "unsupported")
		return
	}
	if !IsValidContainerThreadSlug(bind.TargetSlug) {
		_ = writeContainerBindAck(rawConn, false, "denied")
		return
	}

	var (
		failCode    string
		grantID     string
		regID       uint64
		policyEpoch uint64
		threadID    string
		localGen    int64
		grantCtx    context.Context
		td          containerTeardown
	)
	h.mu.Lock()
	reg := h.containers
	switch {
	case h.closed || !h.transportOnlineLocked(r, info.transport, info.gen):
		failCode = "unavailable"
	case reg == nil || reg.policy == nil || !reg.brokerReady || !reg.brokerContainerSSH || reg.brokerAPI < MinMeshBrokerAPI:
		failCode = "unavailable"
	default:
		key := editorLookupKey{direction: grantDirInbound, peerID: sourcePeerID, slug: bind.TargetSlug}
		grantID = reg.editorIdx[key]
		if grantID == "" {
			if h.hasFencedEditorLocked(grantDirInbound, sourcePeerID, bind.TargetSlug, reg.now()) {
				failCode = "unavailable"
			} else if h.hasRetiredEditorLocked(grantDirInbound, sourcePeerID, bind.TargetSlug) {
				failCode = "revoked"
			} else {
				failCode = "denied"
			}
		} else if g := reg.active[grantID]; g == nil || g.binding.Kind != grantKindEditor || g.binding.Direction != grantDirInbound || g.binding.SourcePeerID != sourcePeerID || g.binding.TargetSlug != bind.TargetSlug {
			failCode = "denied"
		} else if now := reg.now(); !h.grantPairingValidLocked(g) {
			h.retireGrantLocked(g.id, g, "pairing_changed", true, now, &td)
			failCode = "revoked"
		} else if h.grantExpiredAtLocked(g, now) {
			h.retireGrantLocked(g.id, g, "expired", true, now, &td)
			failCode = "expired"
		} else {
			regID = g.regID
			policyEpoch = g.policyEpoch
			threadID = g.binding.TargetThreadID
			localGen = g.binding.LocalGeneration
			grantCtx = g.ctx
		}
	}
	h.mu.unlockQuiet()
	td.execute()

	if failCode != "" {
		_ = writeContainerBindAck(rawConn, false, failCode)
		return
	}

	releaseSSH, ok := h.host.ReserveSSH()
	if !ok {
		_ = writeContainerBindAck(rawConn, false, "busy")
		return
	}
	defer releaseSSH()

	var recheckTD containerTeardown
	h.mu.Lock()
	reg = h.containers
	stillValid := !h.closed &&
		h.incomingSSHAllowed(r, info.transport, info.gen, spki) &&
		reg != nil &&
		reg.policy != nil &&
		reg.policy.epoch == policyEpoch &&
		reg.brokerReady &&
		reg.brokerContainerSSH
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
		_ = writeContainerBindAck(rawConn, false, "unavailable")
		return
	}
	if h.inbound[sourcePeerID] == nil {
		h.inbound[sourcePeerID] = make(map[net.Conn]struct{})
	}
	h.inbound[sourcePeerID][rawConn] = struct{}{}
	h.attachEditorTransportLocked(activeG, rawConn)
	h.mu.unlockQuiet()

	defer func() {
		h.mu.Lock()
		delete(h.inbound[sourcePeerID], rawConn)
		if len(h.inbound[sourcePeerID]) == 0 {
			delete(h.inbound, sourcePeerID)
		}
		h.detachEditorTransportLocked(grantID, regID, rawConn)
		h.mu.unlockQuiet()
	}()

	if err := writeSSHContainerBindAck(rawConn, true, bind.TargetSlug, ""); err != nil {
		return
	}
	_ = rawConn.SetDeadline(time.Now().Add(defaultContainerSSHSetup))

	serveCtx, serveCancel := context.WithCancel(r.ctx)
	defer serveCancel()
	stopGrant := context.AfterFunc(grantCtx, func() {
		serveCancel()
		_ = forceCloseConn(rawConn)
	})
	defer stopGrant()

	containerHost.ServeContainerSSH(serveCtx, unwrapBufferedConn(rawConn, rw.Reader), r.identity.PrivateKey, threadID, localGen)
}

func (h *Node) hasFencedEditorLocked(dir grantDirection, peerID, slug string, now time.Time) bool {
	reg := h.containers
	if reg == nil {
		return false
	}
	wallNow := now.Round(0)
	found := false
	for id, f := range reg.fenced {
		if f.binding.Kind == grantKindEditor && f.binding.Direction == dir && f.binding.TargetSlug == slug {
			if f.binding.editorKey(h.id).peerID == peerID {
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
					continue
				}
				found = true
			}
		}
	}
	return found
}

func (h *Node) hasRetiredEditorLocked(dir grantDirection, peerID, slug string) bool {
	reg := h.containers
	if reg == nil {
		return false
	}
	for _, r := range reg.retired {
		if r.kind != grantKindEditor || r.direction != dir || r.targetSlug != slug {
			continue
		}
		switch dir {
		case grantDirInbound:
			if r.sourcePeerID == peerID {
				return true
			}
		case grantDirOutbound:
			if r.targetPeerID == peerID {
				return true
			}
		case grantDirLocal:
			if r.sourcePeerID == peerID && r.targetPeerID == peerID {
				return true
			}
		}
	}
	return false
}
