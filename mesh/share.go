package mesh

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"
)

// ShareHost accepts only the private per-thread service, never ordinary RPCs.
type ShareHost interface {
	DialShareIngress(context.Context) (net.Conn, error)
}

func sameTailnet(dnsName, suffix string) bool {
	suffix = strings.ToLower(strings.TrimSuffix(suffix, "."))
	name := strings.ToLower(strings.TrimSuffix(dnsName, "."))
	return suffix != "" && len(name) > len(suffix)+1 && strings.HasSuffix(name, "."+suffix)
}

func (h *Node) acceptShare(r *networkRun, w http.ResponseWriter, req *http.Request) {
	info := transportFromRequest(req)
	// /v1/share is strictly Tailscale-only (never permitted over LAN).
	if info.transport != TransportTailscale {
		http.Error(w, "share requires Tailscale", http.StatusForbidden)
		return
	}
	host, ok := h.host.(ShareHost)
	if !ok || h.controller || req.ContentLength > 0 || len(req.TransferEncoding) > 0 {
		http.NotFound(w, req)
		return
	}
	h.mu.Lock()
	ts := r.ts
	tsOnline := h.tsOnlineLocked(r, info.gen)
	var backend networkBackend
	if tsOnline && ts != nil {
		backend = ts.backend
	}
	h.mu.unlockQuiet()
	if !tsOnline || backend == nil {
		http.Error(w, "unavailable", 503)
		return
	}
	ctx, cancel := context.WithTimeout(ts.ctx, 5*time.Second)
	defer cancel()
	device, err := backend.peerID(ctx, req.RemoteAddr, true)
	if err != nil || device == "" {
		http.Error(w, "unknown device", 403)
		return
	}
	h.mu.Lock()
	if h.shareCount >= 256 || h.shareDevices[device] >= 64 || !h.tsOnlineLocked(r, info.gen) {
		h.mu.unlockQuiet()
		http.Error(w, "unavailable", 503)
		return
	}
	if h.shareDevices == nil {
		h.shareDevices = make(map[string]int)
		h.shareIngress = make(map[net.Conn]struct{})
	}
	var local net.Conn
	h.shareCount++
	h.shareDevices[device]++
	h.mu.unlockQuiet()
	defer func() {
		h.mu.Lock()
		delete(h.shareIngress, local)
		h.shareCount--
		h.shareDevices[device]--
		if h.shareDevices[device] == 0 {
			delete(h.shareDevices, device)
		}
		h.mu.unlockQuiet()
	}()
	local, err = host.DialShareIngress(ctx)
	if err != nil {
		http.Error(w, "share service unavailable", 503)
		return
	}
	defer forceCloseConn(local)
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer h.untrack(conn)
	defer forceCloseConn(conn)
	// The network half already counts against Mesh's connection limit.
	h.mu.Lock()
	if !h.tsOnlineLocked(r, info.gen) {
		h.mu.unlockQuiet()
		return
	}
	h.shareIngress[local] = struct{}{}
	h.mu.unlockQuiet()
	local.SetWriteDeadline(time.Now().Add(5 * time.Second))
	key := fingerprint(req.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	if writeJSON(local, struct {
		Gateway string `json:"gateway"`
	}{key}) != nil {
		return
	}
	local.SetWriteDeadline(time.Time{})
	if _, err = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil || rw.Flush() != nil {
		return
	}
	conn.SetDeadline(time.Time{})
	bridge(unwrapBufferedConn(conn, rw.Reader), local)
}

// DialShare checks current Tailscale membership independently of discovery.
// Requires Tailscale to be online (never LAN-only) and checks Tailscale-specific
// peer availability from r.tsPeers rather than merged Peer.Online.
func (h *Node) DialShare(id string) (net.Conn, error) {
	if h.localOnly {
		return nil, ErrLocalOnly
	}
	if _, ok := h.host.(ShareHost); !ok || h.controller {
		return nil, ErrControllerOnly
	}
	r, ts, err := h.currentTSRun()
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	var target Peer
	for _, p := range r.tsPeers {
		if p.InstanceID == id && p.Online {
			target = p
			break
		}
	}
	supportsShare := target.PeerID != "" && r.sharePeers[target.PeerID] == id
	backend := ts.backend
	h.mu.unlockQuiet()
	if target.PeerID == "" || backend == nil {
		return nil, ErrOffline
	}
	if !supportsShare {
		return nil, errors.New("share service requires an update")
	}
	ctx, cancel := context.WithTimeout(ts.ctx, 10*time.Second)
	defer cancel()
	peer, ok, err := backend.sameTailnetPeer(ctx, target.PeerID)
	if err != nil || !ok {
		return nil, ErrOffline
	}
	if !peer.sameTailnet {
		return nil, errors.New("different or unknown tailnet")
	}
	conn, err := h.dialAddresses(ctx, r, peer.Addresses, nil)
	if err != nil {
		return nil, err
	}
	var closeTarget net.Conn = conn
	if fingerprint(conn.ConnectionState().PeerCertificates[0].RawSubjectPublicKeyInfo) == id {
		response, stream, err := request(conn, "CONNECT", "/v1/share", nil)
		if stream != nil {
			closeTarget = stream
		}
		if err == nil && response.StatusCode == http.StatusOK && ctx.Err() == nil {
			conn.SetDeadline(time.Time{})
			return &tunnelConn{Conn: stream, Node: h, raw: conn, id: id}, nil
		}
	}
	_ = forceCloseConn(closeTarget)
	h.untrack(conn)
	return nil, ErrOffline
}
