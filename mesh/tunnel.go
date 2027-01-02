package mesh

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"time"
)

func (h *Node) acceptTunnel(r *networkRun, w http.ResponseWriter, req *http.Request) {
	info := transportFromRequest(req)
	spki := req.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo
	id := fingerprint(spki)
	h.mu.Lock()
	grant, granted := h.disk.Incoming[id]
	granted = granted && bytes.Equal(grant.SPKI, spki)
	online := h.transportOnlineLocked(r, info.transport, info.gen)
	h.mu.unlockQuiet()
	// 403 means exactly "no grant for this key": controllers report it as
	// ErrDenied and stop retrying. A run that ended or a node going offline
	// between serveMesh's check and this one is transient: 503.
	if !granted {
		http.Error(w, "incoming application grant required", http.StatusForbidden)
		return
	}
	if !online {
		http.Error(w, "offline", http.StatusServiceUnavailable)
		return
	}
	if req.ContentLength > 0 || len(req.TransferEncoding) > 0 {
		http.Error(w, "CONNECT body forbidden", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	if h.host == nil {
		http.Error(w, "local mesh ingress unavailable", 503)
		return
	}
	ingress, err := h.host.DialIngress(ctx)
	if err != nil {
		http.Error(w, "local mesh ingress unavailable", 503)
		return
	}
	defer ingress.Close()
	conn, rw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer forceCloseConn(conn)
	defer h.untrack(conn)
	h.mu.Lock()
	current, exists := h.disk.Incoming[id]
	if !exists || !bytes.Equal(current.SPKI, spki) || !h.transportOnlineLocked(r, info.transport, info.gen) {
		h.mu.unlockQuiet()
		return
	}
	// Register BOTH remote conn and local ingress socket with identical connMeta
	// so single-transport teardown closes both halves without touching the other transport.
	if h.inbound[id] == nil {
		h.inbound[id] = map[net.Conn]struct{}{}
	}
	meta := connMeta{transport: info.transport, gen: info.gen}
	h.inbound[id][conn] = struct{}{}
	h.inbound[id][ingress] = struct{}{}
	h.connections[ingress] = meta
	h.mu.unlockQuiet()
	defer func() {
		h.mu.Lock()
		delete(h.inbound[id], conn)
		delete(h.inbound[id], ingress)
		delete(h.connections, ingress)
		h.mu.unlockQuiet()
	}()
	ingress.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, forwarded := req.Header[http.CanonicalHeaderKey(forwardedHeader)]
	preface := struct {
		Version      int    `json:"version"`
		ControllerID string `json:"controller_id"`
		Role         string `json:"role"`
		Generation   string `json:"generation"`
		Forwarded    bool   `json:"forwarded,omitempty"`
		Transport    string `json:"transport,omitempty"`
	}{1, id, current.Role, current.Generation, forwarded, info.transport.String()}
	if writeJSON(ingress, preface) != nil {
		return
	}
	ingress.SetWriteDeadline(time.Time{})
	if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if rw.Flush() != nil {
		return
	}
	conn.SetDeadline(time.Time{})
	bridge(unwrapBufferedConn(conn, rw.Reader), ingress)
}

func (h *Node) dialTunnel(instanceID string) (net.Conn, error) {
	return h.dialControlMux(instanceID)
}

// forwardedHeader marks an RPC tunnel the controller bridges to something other
// than itself. Its presence is the mark, whatever its value; SSH never sends it.
const forwardedHeader = "Noli-Forwarded"

func (h *Node) dialTunnelPath(instanceID, path string, forwarded bool) (net.Conn, error) {
	return h.dialTunnelHTTP(instanceID, path, forwarded)
}

func (h *Node) dialTunnelHTTP(instanceID, path string, forwarded bool) (net.Conn, error) {
	h.mu.Lock()
	r := h.run
	online := h.anyOnlineLocked(r)
	grant, exists := h.disk.Outgoing[instanceID]
	grantGen := h.grantGenLocked(instanceID)
	var tsEpoch, lanEpoch, peerEpoch uint64
	if online && exists {
		r.muxMu.Lock()
		tsEpoch = r.tsMuxEpoch
		lanEpoch = r.lanMuxEpoch
		peerEpoch = r.muxPeerEpoch[instanceID]
		r.muxMu.Unlock()
	}
	h.mu.unlockQuiet()
	if !online {
		return nil, ErrOffline
	}
	if !exists {
		return nil, ErrNotPaired
	}
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	return h.dialTunnelHTTPContext(ctx, r, instanceID, path, forwarded, grant, grantGen, tsEpoch, lanEpoch, peerEpoch)
}

func (h *Node) dialTunnelHTTPContext(ctx context.Context, r *networkRun, instanceID, path string, forwarded bool, grant outgoingGrant, grantGen, tsEpoch, lanEpoch, peerEpoch uint64) (net.Conn, error) {
	conn, transport, slotGen, err := h.dialCandidateRoutes(ctx, r, instanceID, grant.PeerID, grant.SPKI, false)
	if err != nil {
		return nil, err
	}
	expectedEpoch := tsEpoch
	if transport == TransportLAN {
		expectedEpoch = lanEpoch
	}
	return h.finishHTTPConnect(r, instanceID, path, forwarded, grant, grantGen, transport, slotGen, expectedEpoch, peerEpoch, conn)
}

const (
	serverReadyCheck             = 2 * time.Second
	defaultServerReadyPoll       = 250 * time.Millisecond
	notifyingServerReadyFallback = 5 * time.Second
)

func (h *Node) waitServer(ctx context.Context, instanceID string) error {
	var (
		poll         *time.Ticker
		pollInterval time.Duration
	)
	defer func() {
		if poll != nil {
			poll.Stop()
		}
	}()
	var (
		checkedRun      *networkRun
		checkedPeerID   string
		checkedGrantGen uint64
		prevPeerChanged <-chan struct{}
		lastLookupErr   bool
		needPeerCheck   = true
	)
	for {
		h.mu.Lock()
		closed := h.closed
		grant, exists := h.disk.Outgoing[instanceID]
		grantGen := h.grantGenLocked(instanceID)
		enabled, r, replacing := h.disk.Enabled, h.run, h.replacing
		tsOnline := h.tsOnlineLocked(r, 0)
		lanOnline := h.lanOnlineLocked(r, 0)
		anyOnline := tsOnline || lanOnline
		// LAN readiness: a verified LAN candidate is immediately ready without Tailscale lookup.
		lanReady := false
		if lanOnline && r != nil {
			if lp, ok := r.lanPeers[instanceID]; ok && len(lp.addrs) > 0 && r.lan != nil && lp.lanGen == r.lan.gen {
				lanReady = true
			}
		}
		var tsSlotRef *tsSlot
		if tsOnline && r != nil && r.ts != nil && r.ts.backend != nil {
			tsSlotRef = r.ts
		}
		notifies := r != nil && r.peerNotifies
		overridePoll := h.waitServerPoll
		var changed <-chan struct{}
		var peerChanged <-chan struct{}
		if !closed && exists && enabled && (r != nil || replacing) && !lanReady && ctx.Err() == nil {
			changed = h.mu.changedLocked()
			if anyOnline && r != nil {
				if prevPeerChanged != nil && r == checkedRun && grant.PeerID == checkedPeerID && grantGen == checkedGrantGen {
					select {
					case <-prevPeerChanged:
						needPeerCheck = true
					default:
					}
				}
				if r.peerWaiters == nil {
					r.peerWaiters = make(map[string]chan struct{})
				}
				ch := r.peerWaiters[instanceID]
				if ch == nil {
					ch = make(chan struct{})
					r.peerWaiters[instanceID] = ch
				}
				peerChanged = ch
			}
		}
		h.mu.unlockQuiet()

		if closed {
			return ErrClosed
		}
		if !exists {
			return ErrNotPaired
		}
		if !enabled || (r == nil && !replacing) {
			return ErrOffline
		}
		if lanReady {
			return nil
		}
		if !tsOnline || tsSlotRef == nil {
			checkedRun, checkedPeerID, checkedGrantGen, prevPeerChanged, lastLookupErr, needPeerCheck = nil, "", 0, peerChanged, false, true
		} else if grant.PeerID == "" {
			if needPeerCheck || r != checkedRun || grantGen != checkedGrantGen {
				checkedRun, checkedPeerID, checkedGrantGen, prevPeerChanged, needPeerCheck = r, "", grantGen, peerChanged, false
				tsCtx := r.ctx
				if tsSlotRef.ctx != nil {
					tsCtx = tsSlotRef.ctx
				}
				check, cancel := context.WithTimeout(tsCtx, serverReadyCheck)
				resolved := h.resolveTailscalePeerByPIN(check, r, tsSlotRef, instanceID, grant.SPKI)
				cancel()
				if resolved != "" {
					needPeerCheck = true
					continue
				}
			}
		} else if needPeerCheck || r != checkedRun || grant.PeerID != checkedPeerID || grantGen != checkedGrantGen {
			checkedRun, checkedPeerID, checkedGrantGen, prevPeerChanged, needPeerCheck = r, grant.PeerID, grantGen, peerChanged, false
			tsCtx := r.ctx
			if tsSlotRef.ctx != nil {
				tsCtx = tsSlotRef.ctx
			}
			check, cancel := context.WithTimeout(tsCtx, serverReadyCheck)
			peer, found, err := lookupBackendPeer(check, tsSlotRef.backend, grant.PeerID)
			cancel()
			lastLookupErr = err != nil
			if err == nil && found && peer.Online {
				// Revalidate under h.mu using SPKI + grantGen (not PeerID equality).
				h.mu.Lock()
				stillClosed := h.closed
				current, stillExists := h.disk.Outgoing[instanceID]
				stillEnabled, stillRun, stillReplacing := h.disk.Enabled, h.run, h.replacing
				stillValid := !stillClosed && stillExists && stillEnabled &&
					h.tsOnlineLocked(stillRun, 0) && stillRun == r &&
					bytes.Equal(current.SPKI, grant.SPKI) && h.grantGenLocked(instanceID) == grantGen
				h.mu.unlockQuiet()
				if stillValid {
					return nil
				}
				if stillClosed {
					return ErrClosed
				}
				if !stillExists {
					return ErrNotPaired
				}
				if !stillEnabled || (stillRun == nil && !stillReplacing) {
					return ErrOffline
				}
				needPeerCheck = true
				if ctx.Err() != nil {
					return ErrServerNotReady
				}
				continue
			}
		} else {
			prevPeerChanged = peerChanged
		}
		if ctx.Err() != nil {
			return ErrServerNotReady
		}
		var tick <-chan time.Time
		if tsOnline && (grant.PeerID != "" || len(grant.SPKI) > 0) {
			wantInterval := overridePoll
			if wantInterval <= 0 {
				if notifies {
					wantInterval = notifyingServerReadyFallback
				} else {
					wantInterval = defaultServerReadyPoll
				}
			}
			if notifies && lastLookupErr && wantInterval > defaultServerReadyPoll {
				wantInterval = defaultServerReadyPoll
			}
			if poll == nil {
				poll = time.NewTicker(wantInterval)
				pollInterval = wantInterval
			} else if pollInterval != wantInterval {
				poll.Reset(wantInterval)
				pollInterval = wantInterval
			}
			tick = poll.C
		} else if poll != nil {
			poll.Stop()
			poll = nil
			pollInterval = 0
		}
		select {
		case <-ctx.Done():
			return ErrServerNotReady
		case <-changed:
			if peerChanged != nil {
				select {
				case <-peerChanged:
					needPeerCheck = true
				default:
				}
			}
		case <-peerChanged:
			needPeerCheck = true
		case <-tick:
			needPeerCheck = true
		}
	}
}

type tunnelConn struct {
	net.Conn
	Node *Node
	raw  net.Conn
	id   string
}

func (c *tunnelConn) Close() error {
	err := forceCloseConn(c.Conn)
	c.Node.mu.Lock()
	delete(c.Node.connections, c.raw)
	delete(c.Node.outbound[c.id], c.raw)
	if len(c.Node.outbound[c.id]) == 0 {
		delete(c.Node.outbound, c.id)
	}
	c.Node.mu.unlockQuiet()
	return err
}

func (h *Node) revoke(id string) error {
	if h.controller {
		return ErrControllerOnly
	}
	var containerTD containerTeardown
	defer func() { containerTD.execute() }()
	h.mu.Lock()
	changed := false
	defer func() {
		if changed {
			h.mu.Unlock()
		} else {
			h.mu.unlockQuiet()
		}
	}()
	old, exists := h.disk.Incoming[id]
	if !exists {
		return errors.New("incoming controller not found")
	}
	delete(h.disk.Incoming, id)
	err := h.store.save(h.disk)
	if err != nil && !stateSaveCommitted(err) {
		h.disk.Incoming[id] = old
		return err
	}
	changed = true
	for conn := range h.inbound[id] {
		_ = forceCloseConn(conn)
	}
	if h.run != nil {
		h.run.closeInboundMux(id)
	}
	containerTD = h.retireIncomingContainerGrantsLocked(id, "pairing_revoked")
	for _, p := range h.pairs {
		if p.view.Direction == "incoming" && p.view.InstanceID == id && (p.view.State == "pending" || p.view.State == "approved") {
			p.view.State, p.view.Code = "rejected", ""
			_ = forceCloseConn(p.conn)
		}
	}
	return err
}

// Removing full control permanently retires actions bound to that generation,
// even if the app was offline until after the role was restored.
func (h *Node) setRole(id, role string) error {
	if h.controller {
		return ErrControllerOnly
	}
	if !approvableRole(role) {
		return ErrInvalidRole
	}
	var containerTD containerTeardown
	defer func() { containerTD.execute() }()
	h.mu.Lock()
	changed := false
	defer func() {
		if changed {
			h.mu.Unlock()
		} else {
			h.mu.unlockQuiet()
		}
	}()
	old, exists := h.disk.Incoming[id]
	if !exists {
		return errors.New("incoming controller not found")
	}
	if old.Role == role {
		return nil
	}
	grant := old
	if role == RoleControlNoSSH {
		generation, err := newRequestID()
		if err != nil {
			return err
		}
		grant.Generation = generation
	}
	grant.Role = role
	h.disk.Incoming[id] = grant
	err := h.store.save(h.disk)
	if err != nil && !stateSaveCommitted(err) {
		h.disk.Incoming[id] = old
		return err
	}
	changed = true
	for conn := range h.inbound[id] {
		_ = forceCloseConn(conn)
	}
	if h.run != nil {
		h.run.closeInboundMux(id)
	}
	if role == RoleControlNoSSH {
		containerTD = h.retireIncomingContainerGrantsLocked(id, "role_downgraded")
	} else {
		containerTD = h.closeIncomingContainerTransportsLocked(id)
	}
	return err
}

func (h *Node) forget(id string) error {
	var containerTD containerTeardown
	defer func() { containerTD.execute() }()
	h.mu.Lock()
	changed := false
	defer func() {
		if changed {
			h.mu.Unlock()
		} else {
			h.mu.unlockQuiet()
		}
	}()
	old, exists := h.disk.Outgoing[id]
	if !exists {
		return errors.New("outgoing paired server not found")
	}
	oldPeers := clonePeersMap(h.disk.Peers)
	var oldLANPeer lanPeerEntry
	hadLANPeer := false
	delete(h.disk.Outgoing, id)
	if h.run != nil {
		if lp, ok := h.run.lanPeers[id]; ok {
			oldLANPeer = lp
			hadLANPeer = true
			delete(h.run.lanPeers, id)
		}
	}
	h.rebuildPeersLocked()
	err := h.store.save(h.disk)
	if err != nil && !stateSaveCommitted(err) {
		h.disk.Outgoing[id] = old
		if h.run != nil && hadLANPeer {
			h.run.lanPeers[id] = oldLANPeer
		}
		h.disk.Peers = oldPeers
		return err
	}
	h.bumpGrantGenLocked(id)
	changed = true
	for conn := range h.outbound[id] {
		_ = forceCloseConn(conn)
	}
	delete(h.outbound, id)
	if h.run != nil {
		h.run.closeOutboundMux(id)
	}
	containerTD = h.retireOutgoingContainerGrantsLocked(id, "pairing_forgotten")
	for _, p := range h.pairs {
		if p.view.Direction == "outgoing" && p.view.InstanceID == id && (p.view.State == "pending" || p.view.State == "approved") {
			p.view.State, p.view.Code = "rejected", ""
			_ = forceCloseConn(p.conn)
		}
	}
	return err
}
