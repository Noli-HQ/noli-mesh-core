package mesh

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// Controller roles (noli#205, noli-mobile#16 Q32): the host chooses a role
// when it approves one request, and confirmation persists it in that
// request's incomingGrant with the request ID, so no other request or older
// grant can lend its role. The initiator does not see the role yet: binding it
// into compareCode would need a new offer field and a mesh_wire bump.
type pairOffer struct {
	Version      int    `json:"version"`
	RequestID    string `json:"request_id"`
	ControllerID string `json:"controller_id"`
	ServerID     string `json:"server_id"`
	Name         string `json:"name"`
}

type pairMessage struct {
	State string `json:"state"`
}

func newRequestID() (string, error) {
	var value [32]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", errors.New("cannot create pairing transaction")
	}
	return hex.EncodeToString(value[:]), nil
}

func bindRequestID(state tls.ConnectionState, nonce, controllerID, serverID string) (string, error) {
	material, err := state.ExportKeyingMaterial("EXPORTER-Noli-Transaction-v1", []byte(controllerID+"/"+serverID+"/"+nonce), 16)
	if err != nil {
		return "", errors.New("cannot bind pairing transaction")
	}
	return nonce + hex.EncodeToString(material), nil
}

func compareCode(state tls.ConnectionState, requestID, controllerID, serverID string) (string, error) {
	// The direction and both SPKI hashes are unambiguous fixed-length fields.
	// The exporter authenticates this precise TLS transcript including both
	// CertificateVerify proofs; the code is NEVER included in mesh messages.
	context := []byte("noli-pair-v1/controller-to-server/" + controllerID + "/" + serverID + "/" + requestID)
	material, err := state.ExportKeyingMaterial("EXPORTER-Noli-Pair-v1", context, 8)
	if err != nil {
		return "", errors.New("cannot bind pairing to TLS")
	}
	code := hex.EncodeToString(material)
	return code[:4] + "-" + code[4:8] + "-" + code[8:12] + "-" + code[12:], nil
}

func (h *Node) pairSlotLocked(direction string, transport TransportKind) (bool, error) {
	expired := h.expireLocked()
	count := 0
	lanCount := 0
	for _, p := range h.pairs {
		if p.view.Direction == direction && (p.view.State == "pending" || p.view.State == "approved") {
			count++
			if p.transport == TransportLAN {
				lanCount++
			}
		}
	}
	if count >= 8 || len(h.pairs) >= 128 {
		return expired, ErrPairingLimit
	}
	if direction == "incoming" && transport == TransportLAN && lanCount >= maxLANPendingPairs {
		return expired, ErrPairingLimit
	}
	return expired, nil
}

// resolvePeerLocked finds a peer by canonical InstanceID first, falling back to
// matching a non-empty legacy PeerID (preferring an online peer over an offline
// remembered entry, with deterministic tie-breaking by InstanceID).
func (h *Node) resolvePeerLocked(targetID string) (Peer, bool) {
	if targetID == "" {
		return Peer{}, false
	}
	if peer, ok := h.disk.Peers[targetID]; ok {
		return peer, true
	}
	var fallback Peer
	var found bool
	for _, peer := range h.disk.Peers {
		if peer.PeerID != "" && peer.PeerID == targetID {
			if peer.Online {
				if !found || !fallback.Online || peer.InstanceID < fallback.InstanceID {
					fallback = peer
					found = true
				}
			} else if !found || (!fallback.Online && peer.InstanceID < fallback.InstanceID) {
				fallback = peer
				found = true
			}
		}
	}
	return fallback, found
}

func (h *Node) startPair(targetID string) (Pairing, error) {
	r, err := h.currentRun()
	if err != nil {
		return Pairing{}, err
	}
	h.mu.Lock()
	peer, exists := h.resolvePeerLocked(targetID)
	if !exists || !peer.Online {
		h.mu.unlockQuiet()
		return Pairing{}, ErrPeerNotFound
	}
	expired, err := h.pairSlotLocked("outgoing", TransportTailscale)
	if err != nil {
		if expired {
			h.mu.Unlock()
		} else {
			h.mu.unlockQuiet()
		}
		return Pairing{}, err
	}
	// Pin lookup strictly by canonical InstanceID (never PeerID, avoiding "" == "" collisions).
	var pin []byte
	if grant, ok := h.disk.Outgoing[peer.InstanceID]; ok {
		pin = grant.SPKI
	}
	if expired {
		h.mu.Unlock()
	} else {
		h.mu.unlockQuiet()
	}
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	conn, transport, slotGen, err := h.dialCandidateRoutes(ctx, r, peer.InstanceID, peer.PeerID, pin, false)
	if err != nil {
		return Pairing{}, err
	}
	keep := false
	defer func() {
		if !keep {
			_ = forceCloseConn(conn)
			h.untrack(conn)
		}
	}()
	cert := conn.ConnectionState().PeerCertificates[0]
	if fingerprint(cert.RawSubjectPublicKeyInfo) != peer.InstanceID {
		return Pairing{}, errors.New("discovered application identity changed; discover again")
	}
	requestID, err := newRequestID()
	if err != nil {
		return Pairing{}, err
	}
	requestID, err = bindRequestID(conn.ConnectionState(), requestID[:32], r.id, peer.InstanceID)
	if err != nil {
		return Pairing{}, err
	}
	code, err := compareCode(conn.ConnectionState(), requestID, r.id, peer.InstanceID)
	if err != nil {
		return Pairing{}, err
	}
	offer, _ := json.Marshal(pairOffer{1, requestID, r.id, peer.InstanceID, h.name})
	sent := time.Now()
	response, _, err := request(conn, "POST", "/v1/pair", offer)
	if err != nil || response.StatusCode != 200 {
		return Pairing{}, errors.New("peer refused pairing request")
	}
	expires := time.Now().Add(pairLifetime)
	conn.SetDeadline(expires)
	p := &pendingPair{
		view: Pairing{
			RequestID:  requestID,
			PeerID:     peer.PeerID,
			InstanceID: peer.InstanceID,
			Name:       peer.Name,
			Direction:  "outgoing",
			Code:       code,
			State:      "pending",
			ExpiresMS:  expires.UnixMilli(),
		},
		spki:          bytes.Clone(cert.RawSubjectPublicKeyInfo),
		conn:          conn,
		transport:     transport,
		slotGen:       slotGen,
		decision:      make(chan string, 1),
		peerExpiresMS: sent.Add(pairLifetime).UnixMilli(),
	}
	h.mu.Lock()
	if !h.transportOnlineLocked(r, transport, slotGen) {
		h.mu.unlockQuiet()
		return Pairing{}, errors.New("mesh transport disconnected")
	}
	if expired, err := h.pairSlotLocked("outgoing", transport); err != nil {
		if expired {
			h.mu.Unlock()
		} else {
			h.mu.unlockQuiet()
		}
		return Pairing{}, err
	}
	h.pairs[requestID] = p
	view := p.view
	h.mu.Unlock()
	keep = true
	go h.finishOutgoing(r, p, bufio.NewReader(response.Body))
	return view, nil
}

func (h *Node) acceptPair(r *networkRun, w http.ResponseWriter, req *http.Request) {
	info := transportFromRequest(req)
	var offer pairOffer
	data, err := io.ReadAll(io.LimitReader(req.Body, maxWireLine+1))
	if err != nil || len(data) > maxWireLine {
		http.Error(w, "invalid request", 400)
		return
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&offer) != nil || decoder.Decode(new(any)) != io.EOF || offer.Version != 1 || offer.ServerID != r.id || len(offer.RequestID) != 64 {
		http.Error(w, "invalid request", 400)
		return
	}
	if _, err := hex.DecodeString(offer.RequestID); err != nil {
		http.Error(w, "invalid request", 400)
		return
	}
	cert := req.TLS.PeerCertificates[0]
	controllerID := fingerprint(cert.RawSubjectPublicKeyInfo)
	if offer.ControllerID != controllerID || controllerID == r.id {
		http.Error(w, "identity mismatch", 403)
		return
	}
	boundID, err := bindRequestID(*req.TLS, offer.RequestID[:32], controllerID, r.id)
	if err != nil || subtle.ConstantTimeCompare([]byte(boundID), []byte(offer.RequestID)) != 1 {
		http.Error(w, "transaction channel mismatch", 403)
		return
	}
	var peerID string
	if info.transport == TransportTailscale {
		h.mu.Lock()
		ts := r.ts
		var backend networkBackend
		if h.tsOnlineLocked(r, info.gen) && ts != nil {
			backend = ts.backend
		}
		h.mu.unlockQuiet()
		if backend == nil {
			http.Error(w, "pairing unavailable", 503)
			return
		}
		ctx, cancel := context.WithTimeout(ts.ctx, 3*time.Second)
		defer cancel()
		peerID, err = backend.peerID(ctx, req.RemoteAddr, false)
		if err != nil {
			http.Error(w, "unknown peer", 403)
			return
		}
	} else {
		// Apply LAN pairing rate limits to ALL LAN POST /v1/pair attempts (including
		// already-paired SPKIs) so no LAN peer can exhaust incoming pairing slots.
		if !h.allowLANPairRate(req.RemoteAddr) {
			http.Error(w, "too many pairing requests", http.StatusTooManyRequests)
			return
		}
	}
	code, err := compareCode(*req.TLS, offer.RequestID, controllerID, r.id)
	if err != nil {
		http.Error(w, "cannot bind transaction", 400)
		return
	}
	h.mu.Lock()
	if !h.transportOnlineLocked(r, info.transport, info.gen) {
		h.mu.unlockQuiet()
		http.Error(w, "pairing unavailable", 409)
		return
	}
	expired, slotErr := h.pairSlotLocked("incoming", info.transport)
	dup := h.pairs[offer.RequestID] != nil
	if expired {
		h.mu.Unlock()
	} else {
		h.mu.unlockQuiet()
	}
	if slotErr != nil || dup {
		http.Error(w, "pairing unavailable", 409)
		return
	}
	conn, rw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	h.mu.Lock()
	if !h.transportOnlineLocked(r, info.transport, info.gen) {
		h.mu.unlockQuiet()
		_ = forceCloseConn(conn)
		h.untrack(conn)
		return
	}
	expired, slotErr = h.pairSlotLocked("incoming", info.transport)
	if slotErr != nil || h.pairs[offer.RequestID] != nil {
		if expired {
			h.mu.Unlock()
		} else {
			h.mu.unlockQuiet()
		}
		_ = forceCloseConn(conn)
		h.untrack(conn)
		return
	}
	expires := time.Now().Add(pairLifetime)
	conn.SetDeadline(expires)
	p := &pendingPair{
		view: Pairing{
			RequestID:  offer.RequestID,
			PeerID:     peerID,
			InstanceID: controllerID,
			Name:       cleanName(offer.Name),
			Direction:  "incoming",
			Code:       code,
			State:      "pending",
			ExpiresMS:  expires.UnixMilli(),
		},
		spki:      bytes.Clone(cert.RawSubjectPublicKeyInfo),
		conn:      conn,
		transport: info.transport,
		slotGen:   info.gen,
		decision:  make(chan string, 1),
	}
	h.pairs[offer.RequestID] = p
	h.mu.Unlock()
	defer forceCloseConn(conn)
	defer h.untrack(conn)
	if _, err := rw.WriteString("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"); err != nil {
		h.pairFailed(p)
		return
	}
	if err := rw.Flush(); err != nil {
		h.pairFailed(p)
		return
	}
	messages := readPairMessages(conn, rw.Reader)
	approved := false
	for {
		select {
		case <-r.ctx.Done():
			h.pairFailed(p)
			return
		case decision := <-p.decision:
			if decision != "approve" {
				h.pairFailed(p)
				return
			}
			approved = true
			if writeJSON(conn, pairMessage{"approved"}) != nil {
				h.pairFailed(p)
				return
			}
		case message, ok := <-messages:
			if !ok || message.State != "confirm" || !approved {
				h.pairFailed(p)
				return
			}
			generation, err := newRequestID()
			if err != nil {
				h.pairFailed(p)
				return
			}
			h.mu.Lock()
			if h.run != r || p.view.State != "approved" || time.Now().UnixMilli() >= p.view.ExpiresMS || !approvableRole(p.role) {
				h.mu.unlockQuiet()
				h.pairFailed(p)
				return
			}
			old, exists := h.disk.Incoming[controllerID]
			h.disk.Incoming[controllerID] = incomingGrant{Controller: Controller{ControllerID: controllerID, Name: p.view.Name,
				CreatedMS: time.Now().UnixMilli(), Generation: generation, RequestID: offer.RequestID, Role: p.role}, SPKI: p.spki}
			if err := h.store.save(h.disk); err != nil {
				var containerTD containerTeardown
				if !stateSaveCommitted(err) {
					if exists {
						h.disk.Incoming[controllerID] = old
					} else {
						delete(h.disk.Incoming, controllerID)
					}
				} else if exists {
					for live := range h.inbound[controllerID] {
						_ = forceCloseConn(live)
					}
					r.closeInboundMux(controllerID)
					containerTD = h.retireIncomingContainerGrantsLocked(controllerID, "pairing_replaced")
				}
				message := err.Error()
				p.view.State, p.view.Code, p.view.Error = "error", "", &message
				h.mu.Unlock()
				containerTD.execute()
				return
			}
			// The grant has a new generation: connections registered under the
			// old one carry its preface, so they close as on revoke.
			var containerTD containerTeardown
			if exists {
				for live := range h.inbound[controllerID] {
					_ = forceCloseConn(live)
				}
				r.closeInboundMux(controllerID)
				containerTD = h.retireIncomingContainerGrantsLocked(controllerID, "pairing_replaced")
			}
			p.view.State, p.view.Code = "complete", ""
			h.mu.Unlock()
			containerTD.execute()
			writeJSON(conn, pairMessage{"complete"})
			return
		}
	}
}

func readPairMessages(conn net.Conn, reader *bufio.Reader) <-chan pairMessage {
	messages := make(chan pairMessage, 2)
	go func() {
		defer close(messages)
		// Exactly two protocol messages suffice (approved+complete on the
		// initiator; confirm on target). Buffered output avoids stranded sends
		// when cancellation closes the connection between read and delivery.
		for range 2 {
			var message pairMessage
			if readJSON(reader, &message) != nil {
				return
			}
			messages <- message
		}
	}()
	return messages
}

func (h *Node) finishOutgoing(r *networkRun, p *pendingPair, reader *bufio.Reader) {
	defer forceCloseConn(p.conn)
	defer h.untrack(p.conn)
	messages := readPairMessages(p.conn, reader)
	for {
		select {
		case <-r.ctx.Done():
			h.pairFailed(p)
			return
		case decision := <-p.decision:
			if decision != "confirm" || writeJSON(p.conn, pairMessage{"confirm"}) != nil {
				h.pairFailed(p)
				return
			}
		case message, ok := <-messages:
			if !ok {
				h.pairFailed(p)
				return
			}
			h.mu.Lock()
			if h.run != r || (p.view.State != "pending" && p.view.State != "approved") || time.Now().UnixMilli() >= p.view.ExpiresMS {
				h.mu.unlockQuiet()
				h.pairFailed(p)
				return
			}
			switch message.State {
			case "approved":
				if p.view.State != "pending" {
					h.mu.unlockQuiet()
					h.pairFailed(p)
					return
				}
				p.view.State = "approved"
				h.mu.Unlock()
			case "complete":
				if !p.confirmed || p.view.State != "approved" {
					h.mu.unlockQuiet()
					h.pairFailed(p)
					return
				}
				old, exists := h.disk.Outgoing[p.view.InstanceID]
				// Re-pairing over LAN must never erase a previously known Tailscale PeerID.
				nextPeerID := p.view.PeerID
				if nextPeerID == "" && exists {
					nextPeerID = old.PeerID
				}
				h.disk.Outgoing[p.view.InstanceID] = outgoingGrant{PairedServer: PairedServer{p.view.InstanceID, nextPeerID, p.view.Name}, SPKI: p.spki}
				if err := h.store.save(h.disk); err != nil {
					var containerTD containerTeardown
					if !stateSaveCommitted(err) {
						if exists {
							h.disk.Outgoing[p.view.InstanceID] = old
						} else {
							delete(h.disk.Outgoing, p.view.InstanceID)
						}
					} else if exists {
						h.bumpGrantGenLocked(p.view.InstanceID)
						for live := range h.outbound[p.view.InstanceID] {
							_ = forceCloseConn(live)
						}
						delete(h.outbound, p.view.InstanceID)
						r.closeOutboundMux(p.view.InstanceID)
						containerTD = h.retireOutgoingContainerGrantsLocked(p.view.InstanceID, "pairing_replaced")
					}
					message := err.Error()
					p.view.State, p.view.Code, p.view.Error = "error", "", &message
					h.mu.Unlock()
					containerTD.execute()
					return
				}
				h.bumpGrantGenLocked(p.view.InstanceID)
				var containerTD containerTeardown
				if exists {
					for live := range h.outbound[p.view.InstanceID] {
						_ = forceCloseConn(live)
					}
					delete(h.outbound, p.view.InstanceID)
					r.closeOutboundMux(p.view.InstanceID)
					containerTD = h.retireOutgoingContainerGrantsLocked(p.view.InstanceID, "pairing_replaced")
				}
				p.view.State, p.view.Code = "complete", ""
				h.mu.Unlock()
				containerTD.execute()
				return
			default:
				h.mu.unlockQuiet()
				h.pairFailed(p)
				return
			}
		}
	}
}

func (h *Node) pairFailed(p *pendingPair) {
	h.mu.Lock()
	changed := false
	defer func() {
		if changed {
			h.mu.Unlock()
		} else {
			h.mu.unlockQuiet()
		}
	}()
	if p.view.State != "pending" && p.view.State != "approved" {
		return
	}
	expiresMS := p.view.ExpiresMS
	if p.peerExpiresMS != 0 && p.peerExpiresMS < expiresMS {
		expiresMS = p.peerExpiresMS
	}
	if time.Now().UnixMilli() >= expiresMS {
		p.view.State = "expired"
	} else {
		p.view.State = "error"
		message := "pairing closed before completion"
		p.view.Error = &message
	}
	p.view.Code = ""
	changed = true
}

// decidePair records a decision on an active request. Approval needs the
// host's role for this request; confirm and reject take none.
func (h *Node) decidePair(requestID, decision, role string) error {
	h.mu.Lock()
	changed := h.expireLocked()
	defer func() {
		if changed {
			h.mu.Unlock()
		} else {
			h.mu.unlockQuiet()
		}
	}()
	p := h.pairs[requestID]
	if p == nil || (p.view.State != "pending" && p.view.State != "approved") {
		return ErrPairingNotActive
	}
	if decision != "approve" && role != "" {
		return errors.New("only approval takes a controller role")
	}
	switch decision {
	case "reject":
		p.view.State, p.view.Code = "rejected", ""
		_ = forceCloseConn(p.conn)
		changed = true
		return nil
	case "approve":
		if h.controller {
			return ErrControllerOnly
		}
		if p.view.Direction != "incoming" || p.view.State != "pending" {
			return errors.New("only pending incoming requests can be approved")
		}
		if !approvableRole(role) {
			return ErrInvalidRole
		}
		p.view.State, p.role = "approved", role
		changed = true
	case "confirm":
		if p.view.Direction != "outgoing" || p.view.State != "approved" || p.confirmed {
			return errors.New("target must approve before controller confirmation")
		}
		p.confirmed = true
	default:
		return fmt.Errorf("unsupported pairing decision")
	}
	p.decision <- decision
	return nil
}
