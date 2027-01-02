package desktop

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/Noli-HQ/noli-mesh-core/mesh"
)

const (
	maxControlLine     = 1 << 20
	maxControlRequests = 64
	maxControlTunnels  = 64
	maxControlContexts = 64
	maxControlWaits    = 8
	// maxStatusWait caps status_wait's timeout_ms, and is the timeout when
	// it is omitted.
	maxStatusWait = 25 * time.Second
)

type controlRequest struct {
	Op           string `json:"op"`
	PeerID       string `json:"peer_id,omitempty"`
	RequestID    string `json:"request_id,omitempty"`
	ControllerID string `json:"controller_id,omitempty"`
	InstanceID   string `json:"instance_id,omitempty"`
	// Role is the host's choice for pair_approve and set_role and is refused
	// on any other op. An omitted role defaults to mesh.RoleControl for
	// pair_approve; set_role requires one.
	Role string `json:"role,omitempty"`
	// AfterSeq and TimeoutMS are status_wait's and refused on any other op.
	// An omitted after_seq is 0 (the current status at once); an omitted or
	// larger timeout_ms is maxStatusWait.
	AfterSeq   *uint64         `json:"after_seq,omitempty"`
	TimeoutMS  *int64          `json:"timeout_ms,omitempty"`
	Payload    json.RawMessage `json:"payload,omitempty"`
	PublicName *string         `json:"public_name,omitempty"`
	// Forwarded is dial's and refused on any other op: the caller bridges this
	// tunnel to something other than itself, such as a loopback port. The
	// server is told, so it can refuse to grant anything on identity alone.
	Forwarded *bool `json:"forwarded,omitempty"`
	// Lane is dial's optional lane hint ("control" or "bulk") and refused on
	// any other op. Omitted defaults to "control" when forwarded is false and
	// "bulk" when forwarded is true. forwarded:true with lane:"control" is refused.
	Lane *string `json:"lane,omitempty"`
	// Headscale & LAN fields (desktop_ipc 9), strictly scoped to their ops.
	ControlURL *string `json:"control_url,omitempty"`
	AuthKey    *string `json:"auth_key,omitempty"`
	Enabled    *bool   `json:"enabled,omitempty"`
	NetworkID  string  `json:"network_id,omitempty"`
	Label      string  `json:"label,omitempty"`
	DurationMS *int64  `json:"duration_ms,omitempty"`
}

// dialReply is dial's value: whether the tunnel was marked forwarded, so a
// caller can refuse to bridge through a helper that ignored the request.
type dialReply struct {
	Forwarded bool `json:"forwarded"`
}

type controlNode interface {
	Status() mesh.Status
	WaitStatus(ctx context.Context, after uint64) (mesh.Status, uint64, error)
	SetFriends(enabled bool, publicName *string) error
	Enable(interactive bool) error
	Disconnect() error
	Logout() error
	SetControlServer(rawURL string) error
	TailscaleSignOut() error
	EnableWithAuthKey(authKey string) error
	SetLANEnabled(enabled bool) error
	TrustLANNetwork(fingerprintID, label string) error
	ForgetLANNetwork(fingerprintID string) error
	OpenPairingWindow(duration time.Duration) (int64, error)
	ClosePairingWindow() error
	DiscoverLAN() error
	Discover() error
	StartPair(peerID string) (mesh.Pairing, error)
	DecidePair(requestID, decision string) error
	ApprovePair(requestID, role string) error
	SetRole(id, role string) error
	Revoke(id string) error
	Forget(id string) error
	SSHInfo(instanceID string) (mesh.SSHInfo, error)
	ContextRequest(ctx context.Context, instanceID string, payload json.RawMessage) (json.RawMessage, error)
	DialShare(instanceID string) (net.Conn, error)
	DialSSH(instanceID string) (net.Conn, error)
	DialForwarded(instanceID string) (net.Conn, error)
	DialBulk(instanceID string) (net.Conn, error)
	Dial(instanceID string) (net.Conn, error)
}

var _ controlNode = (*mesh.Node)(nil)

func isForwardOp(op string) bool {
	return op == "forward_open" || op == "forward_close" || op == "forward_list"
}

// validForwardRequestJSON enforces exact JSON keys (no duplicates, case
// variants, null or empty unexpected fields) for forward_* operations.
func validForwardRequestJSON(line []byte, op string) bool {
	decoder := json.NewDecoder(bytes.NewReader(line))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return false
	}
	seen := make(map[string]bool, 2)
	for decoder.More() {
		tok, err := decoder.Token()
		key, ok := tok.(string)
		if err != nil || !ok || seen[key] {
			return false
		}
		seen[key] = true
		var raw json.RawMessage
		if decoder.Decode(&raw) != nil {
			return false
		}
		switch key {
		case "op":
			var got string
			if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &got) != nil || got != op {
				return false
			}
		case "instance_id":
			if op != "forward_open" && op != "forward_close" {
				return false
			}
			var id string
			if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &id) != nil || !isCanonicalInstanceID(id) {
				return false
			}
		default:
			return false
		}
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') || decoder.Decode(new(any)) != io.EOF {
		return false
	}
	if !seen["op"] {
		return false
	}
	if op == "forward_open" || op == "forward_close" {
		return seen["instance_id"]
	}
	return true
}

// validControlRequest refuses fields that belong to another op.
func validControlRequest(req controlRequest) bool {
	if req.PublicName != nil && req.Op != "friends_on" && req.Op != "friends_off" {
		return false
	}
	if req.Role != "" && req.Op != "pair_approve" && req.Op != "set_role" {
		return false
	}
	if (req.AfterSeq != nil || req.TimeoutMS != nil) && req.Op != "status_wait" {
		return false
	}
	if req.Forwarded != nil && req.Op != "dial" {
		return false
	}
	if req.Lane != nil {
		if req.Op != "dial" || (*req.Lane != "control" && *req.Lane != "bulk") {
			return false
		}
		if *req.Lane == "control" && req.Forwarded != nil && *req.Forwarded {
			return false
		}
	}
	if req.ControlURL != nil && req.Op != "set_control_server" {
		return false
	}
	if req.AuthKey != nil && req.Op != "enable_with_auth_key" {
		return false
	}
	if req.Enabled != nil && req.Op != "lan_set_enabled" {
		return false
	}
	if req.NetworkID != "" && req.Op != "lan_trust_network" && req.Op != "lan_forget_network" {
		return false
	}
	if req.Label != "" && req.Op != "lan_trust_network" {
		return false
	}
	if req.DurationMS != nil && (req.Op != "lan_pairing_window_open" || *req.DurationMS < 0) {
		return false
	}
	switch req.Op {
	case "set_control_server":
		if req.ControlURL == nil || req.InstanceID != "" || req.PeerID != "" || req.RequestID != "" || req.ControllerID != "" || len(req.Payload) != 0 {
			return false
		}
	case "enable_with_auth_key":
		if req.AuthKey == nil || req.InstanceID != "" || req.PeerID != "" || req.RequestID != "" || req.ControllerID != "" || len(req.Payload) != 0 {
			return false
		}
	case "lan_set_enabled":
		if req.Enabled == nil || req.InstanceID != "" || req.PeerID != "" || req.RequestID != "" || req.ControllerID != "" || len(req.Payload) != 0 {
			return false
		}
	case "lan_trust_network", "lan_forget_network":
		if req.NetworkID == "" || req.InstanceID != "" || req.PeerID != "" || req.RequestID != "" || req.ControllerID != "" || len(req.Payload) != 0 {
			return false
		}
	case "lan_pairing_window_open", "lan_pairing_window_close", "lan_discover", "tailscale_sign_out":
		if req.InstanceID != "" || req.PeerID != "" || req.RequestID != "" || req.ControllerID != "" || len(req.Payload) != 0 {
			return false
		}
	case "status_stream":
		if req.InstanceID != "" || req.PeerID != "" || req.RequestID != "" || req.ControllerID != "" || len(req.Payload) != 0 {
			return false
		}
	case "forward_open", "forward_close":
		if !isCanonicalInstanceID(req.InstanceID) || req.PeerID != "" || req.RequestID != "" || req.ControllerID != "" || len(req.Payload) != 0 {
			return false
		}
	case "forward_list":
		if req.InstanceID != "" || req.PeerID != "" || req.RequestID != "" || req.ControllerID != "" || len(req.Payload) != 0 {
			return false
		}
	case "container_capabilities", "container_policy":
		if req.InstanceID != "" || req.PeerID != "" || req.RequestID != "" || req.ControllerID != "" || len(req.Payload) != 0 {
			return false
		}
	case "ssh_container_dial":
		if !isCanonicalInstanceID(req.InstanceID) || req.PeerID != "" || req.RequestID != "" || req.ControllerID != "" || len(req.Payload) == 0 {
			return false
		}
	}
	return req.TimeoutMS == nil || *req.TimeoutMS >= 0
}

// statusWaitReply is status_wait's value. Status is null when the wait timed
// out unchanged; Seq is then the caller's after_seq.
type statusWaitReply struct {
	Seq    uint64       `json:"seq"`
	Status *mesh.Status `json:"status"`
}

// statusWait waits for a status that differs from snapshot req.AfterSeq. The
// client closing its connection cancels the wait with context.Canceled.
func statusWait(h controlNode, reader *bufio.Reader, req controlRequest) (statusWaitReply, error) {
	var after uint64
	if req.AfterSeq != nil {
		after = *req.AfterSeq
	}
	timeout := maxStatusWait
	if req.TimeoutMS != nil && *req.TimeoutMS < maxStatusWait.Milliseconds() {
		timeout = time.Duration(*req.TimeoutMS) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	go func() { reader.ReadByte(); cancel() }()
	status, seq, err := h.WaitStatus(ctx, after)
	if err == nil {
		return statusWaitReply{Seq: seq, Status: &status}, nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return statusWaitReply{Seq: after}, nil
	}
	return statusWaitReply{}, err
}

func ServeControl(h *mesh.Node, listener net.Listener) error {
	return serveControl(h, listener)
}

func serveControl(h controlNode, listener net.Listener) error {
	requests := make(chan struct{}, maxControlRequests)
	tunnels := make(chan struct{}, maxControlTunnels)
	shares := make(chan struct{}, 256)
	contexts := make(chan struct{}, maxControlContexts)
	waits := make(chan struct{}, maxControlWaits)
	statusStreams := make(chan struct{}, maxControlStatusStreams)
	forwards := newForwardManager(h, tunnels)
	containers := newContainerSupervisor()
	watchCtx, cancelWatch := context.WithCancel(context.Background())
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		forwards.watchStatus(watchCtx)
	}()
	defer func() {
		cancelWatch()
		containers.closePermanent()
		forwards.closePermanent()
		<-watchDone
	}()
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		select {
		case requests <- struct{}{}:
			go controlConn(h, conn, requests, tunnels, contexts, waits, statusStreams, shares, forwards, containers)
		default:
			conn.Close()
		}
	}
}

const (
	controlReplyInitCap    = 1024
	controlReplyMaxPoolCap = 64 << 10
	controlLineInitCap     = 4096
	controlLineMaxPoolCap  = 64 << 10
)

type controlOKReply struct {
	OK    bool `json:"ok"`
	Value any  `json:"value"`
}

type controlErrReply struct {
	OK    bool   `json:"ok"`
	Error string `json:"error"`
}

var (
	controlReplySizeExceeded = []byte("{\"ok\":false,\"error\":\"control response exceeds size limit\"}\n")
	errControlReplyOverflow  = errors.New("control reply overflow")

	controlReplyPool = sync.Pool{
		New: func() any {
			return bytes.NewBuffer(make([]byte, 0, controlReplyInitCap))
		},
	}
	controlLinePool = sync.Pool{
		New: func() any {
			buf := make([]byte, 0, controlLineInitCap)
			return &buf
		},
	}
)

// limitedBuffer bounds destination buffer growth at limit bytes while
// recording overflow so controlReply can substitute its static error frame.
// Note that encoding/json still buffers inside its pooled encodeState before
// calling Write; limitedBuffer bounds destination growth and avoids an extra
// append copy for the trailing newline.
type limitedBuffer struct {
	buf      *bytes.Buffer
	limit    int
	overflow bool
}

func (w *limitedBuffer) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.limit {
		w.overflow = true
		return 0, errControlReplyOverflow
	}
	return w.buf.Write(p)
}

func encodeControlFrame(buf *bytes.Buffer, value any, err error) bool {
	buf.Reset()
	var response any
	if err == nil {
		response = controlOKReply{OK: true, Value: value}
	} else {
		// Every caller supplies a static application error; never relay transport,
		// provider, JSON parser, peer, path, or certificate contents here.
		response = controlErrReply{OK: false, Error: err.Error()}
	}
	w := limitedBuffer{buf: buf, limit: maxControlLine}
	encErr := json.NewEncoder(&w).Encode(response)
	return encErr != nil || w.overflow || buf.Len() > maxControlLine
}

func controlReply(conn net.Conn, value any, err error) error {
	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	buf := controlReplyPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer func() {
		buf.Reset()
		raw := buf.Bytes()
		clear(raw[:cap(raw)])
		if buf.Cap() <= controlReplyMaxPoolCap {
			controlReplyPool.Put(buf)
		}
	}()
	overflow := encodeControlFrame(buf, value, err)
	out := buf.Bytes()
	if overflow {
		out = controlReplySizeExceeded
	}
	_, writeErr := conn.Write(out)
	return writeErr
}

func controlConn(h controlNode, conn net.Conn, requests, tunnels, contexts, waits, statusStreams, shares chan struct{}, forwards *forwardManager, containers *containerSupervisor) {
	defer func() {
		if requests != nil {
			<-requests
		}
	}()
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	reader := bufio.NewReaderSize(conn, 4096)
	bufp := controlLinePool.Get().(*[]byte)
	line, err := readLineInto(reader, *bufp, maxControlLine)
	if err != nil {
		*bufp = (*bufp)[:0]
		controlLinePool.Put(bufp)
		controlReply(conn, nil, errors.New("invalid control request"))
		return
	}
	var req controlRequest
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	decodeErr := decoder.Decode(&req)
	var eofErr error
	if decodeErr == nil {
		eofErr = decoder.Decode(new(any))
	}
	valid := decodeErr == nil && eofErr == io.EOF && validControlRequest(req)
	var containerSSHInstanceID, containerSSHSlug string
	if valid {
		switch {
		case isForwardOp(req.Op):
			valid = validForwardRequestJSON(line, req.Op)
		case req.Op == "status_stream":
			valid = validStatusStreamRequestJSON(line)
		case req.Op == "dial":
			valid = validDialRequestJSON(line)
		case req.Op == "container_capabilities", req.Op == "container_policy":
			valid = validEmptyControlOpJSON(line, req.Op)
		case req.Op == "ssh_container_dial":
			containerSSHInstanceID, containerSSHSlug, valid = parseSSHContainerDialJSON(line)
		}
	}
	clear(line)
	if cap(line) <= controlLineMaxPoolCap {
		*bufp = line[:0]
		controlLinePool.Put(bufp)
	}
	if !valid {
		controlReply(conn, nil, errors.New("invalid control request"))
		return
	}
	conn.SetReadDeadline(time.Time{})
	releaseRequest := func() {
		if requests != nil {
			<-requests
			requests = nil
		}
	}
	cn, _ := h.(containerControlNode)
	var value any
	switch req.Op {
	case "status":
		value = h.Status()
	case "status_wait":
		select {
		case waits <- struct{}{}:
			defer func() { <-waits }()
		default:
			controlReply(conn, nil, errors.New("active status wait limit reached"))
			return
		}
		// A wait holds only its own small permit pool, so idle waiters never
		// starve status, trust management or tunnels.
		<-requests
		requests = nil
		value, err = statusWait(h, reader, req)
		if errors.Is(err, context.Canceled) {
			// The client closed its connection; nobody reads a reply.
			return
		}
	case "status_stream":
		select {
		case statusStreams <- struct{}{}:
			defer func() { <-statusStreams }()
		default:
			controlReply(conn, nil, errors.New("active status stream limit reached"))
			return
		}
		// Persistent status streams hold only their own bounded permit pool and
		// release requests immediately, so they never starve control ops or status_wait.
		<-requests
		requests = nil
		statusStream(h, conn, reader)
		return
	case "friends_on", "friends_off":
		err = h.SetFriends(req.Op == "friends_on", req.PublicName)
		if err == nil {
			value = h.Status()
		}
	case "login":
		err = h.Enable(true)
		if err == nil {
			value = h.Status()
		}
	case "set_control_server":
		err = h.SetControlServer(*req.ControlURL)
		if err == nil {
			value = h.Status()
		}
	case "tailscale_sign_out":
		err = h.TailscaleSignOut()
		if err == nil {
			value = h.Status()
		}
	case "enable_with_auth_key":
		key := *req.AuthKey
		req.AuthKey = nil
		err = h.EnableWithAuthKey(key)
		key = ""
		if err == nil {
			value = h.Status()
		}
	case "lan_set_enabled":
		err = h.SetLANEnabled(*req.Enabled)
		if err == nil {
			value = h.Status()
		}
	case "lan_trust_network":
		err = h.TrustLANNetwork(req.NetworkID, req.Label)
		if err == nil {
			value = h.Status()
		}
	case "lan_forget_network":
		err = h.ForgetLANNetwork(req.NetworkID)
		if err == nil {
			value = h.Status()
		}
	case "lan_pairing_window_open":
		var dur time.Duration
		if req.DurationMS != nil {
			dur = time.Duration(*req.DurationMS) * time.Millisecond
		}
		_, err = h.OpenPairingWindow(dur)
		if err == nil {
			value = h.Status()
		}
	case "lan_pairing_window_close":
		err = h.ClosePairingWindow()
		if err == nil {
			value = h.Status()
		}
	case "lan_discover":
		err = h.DiscoverLAN()
		if err == nil {
			value = h.Status()
		}
	case "disconnect":
		err = forwards.runDestructive("", true, h.Disconnect)
	case "logout":
		err = forwards.runDestructive("", true, h.Logout)
	case "discover":
		err = h.Discover()
		if err == nil {
			value = h.Status()
		}
	case "pair_start":
		target := req.InstanceID
		if target == "" {
			target = req.PeerID
		}
		value, err = h.StartPair(target)
	case "pair_confirm":
		err = h.DecidePair(req.RequestID, "confirm")
	case "pair_approve":
		role := req.Role
		if role == "" {
			role = mesh.RoleControl
		}
		err = h.ApprovePair(req.RequestID, role)
	case "pair_reject":
		err = h.DecidePair(req.RequestID, "reject")
	case "set_role":
		err = h.SetRole(req.ControllerID, req.Role)
	case "revoke":
		err = h.Revoke(req.ControllerID)
	case "forget":
		err = forwards.runDestructive(req.InstanceID, false, func() error { return h.Forget(req.InstanceID) })
	case "forward_open":
		if cn != nil && cn.IsLocalOnly() {
			err = mesh.ErrLocalOnly
		} else {
			value, err = forwards.open(req.InstanceID)
		}
	case "forward_close":
		forwards.closeInstance(req.InstanceID)
	case "forward_list":
		value = forwards.list()
	case "container_capabilities":
		if perr := verifyAcceptedPeer(conn); perr != nil {
			err = perr
		} else if cn == nil {
			err = mesh.ErrContainerUnsupported
		} else {
			value = cn.ContainerCapabilities()
		}
	case "container_policy":
		if perr := verifyAcceptedPeer(conn); perr != nil {
			_ = controlReply(conn, nil, perr)
			return
		}
		serveContainerPolicy(cn, containers, conn, reader, releaseRequest)
		return
	case "ssh_container_dial":
		if perr := verifyAcceptedPeer(conn); perr != nil {
			_ = controlReply(conn, nil, perr)
			return
		}
		handleSSHContainerDial(h, cn, containers, conn, reader, containerSSHInstanceID, containerSSHSlug, tunnels, releaseRequest)
		return
	case "ssh_info":
		value, err = h.SSHInfo(req.InstanceID)
	case "context_request":
		select {
		case contexts <- struct{}{}:
			defer func() { <-contexts }()
		default:
			controlReply(conn, nil, errors.New("active context limit reached"))
			return
		}
		// Scoped remote reads hold only their separate bounded permit. Trust
		// management and status remain available while all reads are blocked.
		<-requests
		requests = nil
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		// EOF closes the remote scoped connection even during dial/read.
		go func() { reader.ReadByte(); cancel() }()
		value, err = h.ContextRequest(ctx, req.InstanceID, req.Payload)
	case "dial", "ssh_dial", "share_dial":
		if req.Op == "share_dial" {
			tunnels = shares
		}
		select {
		case tunnels <- struct{}{}:
			defer func() { <-tunnels }()
		default:
			controlReply(conn, nil, errors.New("active tunnel limit reached"))
			return
		}
		var tunnel net.Conn
		var reply any
		if req.Op == "share_dial" {
			tunnel, err = h.DialShare(req.InstanceID)
		} else if req.Op == "ssh_dial" {
			tunnel, err = h.DialSSH(req.InstanceID)
		} else {
			forwarded := req.Forwarded != nil && *req.Forwarded
			if forwarded {
				tunnel, err = h.DialForwarded(req.InstanceID)
			} else if req.Lane != nil && *req.Lane == "bulk" {
				tunnel, err = h.DialBulk(req.InstanceID)
			} else {
				tunnel, err = h.Dial(req.InstanceID)
			}
			reply = dialReply{Forwarded: forwarded}
		}
		if err != nil {
			controlReply(conn, nil, err)
			return
		}
		defer tunnel.Close()
		if controlReply(conn, reply, nil) != nil {
			return
		}
		conn.SetDeadline(time.Time{})
		// The handshake is complete: only the tunnel permit remains held while
		// bridging, so idle tunnels cannot starve status or trust management.
		<-requests
		requests = nil
		// SSH stdin EOF is a framed channel message, not transport EOF. A raw
		// control/tunnel EOF is a disconnect and actively tears down sessions.
		bridge(unwrapBufferedConn(conn, reader), tunnel)
		return
	default:
		err = errors.New("unknown control operation")
	}
	controlReply(conn, value, err)
}
