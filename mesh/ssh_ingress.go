package mesh

import (
	"bytes"
	"net"
	"net/http"
	"time"
)

func (h *Node) incomingSSHAllowed(r *networkRun, transport TransportKind, gen uint64, spki []byte) bool {
	return h.sshRefusal(r, transport, gen, spki) == 0
}

// sshRoleRefusal answers SSH routes for a grant whose role excludes SSH
// (RoleControlNoSSH). It is not 403: controllers map 403 to ErrDenied ("pair
// again"), while this grant stays valid for RPC. Controllers report
// ErrSSHNotGranted.
const sshRoleRefusal = http.StatusConflict

// sshRefusal is the status an SSH route answers before any host check: 403
// only when this key holds no grant (controllers report ErrDenied and stop
// retrying), sshRoleRefusal when its grant's role excludes SSH, 503 when the
// run/slot ended or the transport is not online, 0 otherwise.
func (h *Node) sshRefusal(r *networkRun, transport TransportKind, gen uint64, spki []byte) int {
	grant, ok := h.disk.Incoming[fingerprint(spki)]
	if !ok || !bytes.Equal(grant.SPKI, spki) {
		return http.StatusForbidden
	}
	if grant.Role == RoleControlNoSSH {
		return sshRoleRefusal
	}
	if !h.transportOnlineLocked(r, transport, gen) {
		return http.StatusServiceUnavailable
	}
	return 0
}

// refuseSSH answers a nonzero sshRefusal and reports whether it did.
func refuseSSH(w http.ResponseWriter, refusal int) bool {
	switch refusal {
	case 0:
		return false
	case http.StatusForbidden:
		http.Error(w, "incoming application grant required", refusal)
	case sshRoleRefusal:
		http.Error(w, "this controller's role does not include SSH", refusal)
	default:
		http.Error(w, "offline", refusal)
	}
	return true
}

func (h *Node) acceptSSH(r *networkRun, w http.ResponseWriter, req *http.Request) {
	info := transportFromRequest(req)
	spki := req.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo
	id := fingerprint(spki)
	h.mu.Lock()
	refusal := h.sshRefusal(r, info.transport, info.gen, spki)
	h.mu.unlockQuiet()
	if refuseSSH(w, refusal) {
		return
	}
	if h.host == nil || privilegedProcess() {
		http.Error(w, "SSH requires an unprivileged Noli user", http.StatusServiceUnavailable)
		return
	}
	if req.ContentLength > 0 || len(req.TransferEncoding) > 0 {
		http.Error(w, "CONNECT body forbidden", http.StatusBadRequest)
		return
	}
	release, ok := h.host.ReserveSSH()
	if !ok {
		http.Error(w, "SSH unavailable or connection limit reached", http.StatusServiceUnavailable)
		return
	}
	defer release()
	conn, rw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer forceCloseConn(conn)
	defer h.untrack(conn)
	h.mu.Lock()
	if !h.incomingSSHAllowed(r, info.transport, info.gen, spki) {
		h.mu.unlockQuiet()
		return
	}
	if h.inbound[id] == nil {
		h.inbound[id] = map[net.Conn]struct{}{}
	}
	h.inbound[id][conn] = struct{}{}
	h.mu.unlockQuiet()
	defer func() { h.mu.Lock(); delete(h.inbound[id], conn); h.mu.unlockQuiet() }()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil || rw.Flush() != nil {
		return
	}
	h.host.ServeSSH(r.ctx, unwrapBufferedConn(conn, rw.Reader), r.identity.PrivateKey)
}
