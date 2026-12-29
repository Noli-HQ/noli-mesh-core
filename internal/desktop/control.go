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
}

// dialReply is dial's value: whether the tunnel was marked forwarded, so a
// caller can refuse to bridge through a helper that ignored the request.
type dialReply struct {
	Forwarded bool `json:"forwarded"`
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
func statusWait(h *mesh.Node, reader *bufio.Reader, req controlRequest) (statusWaitReply, error) {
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
	requests := make(chan struct{}, maxControlRequests)
	tunnels := make(chan struct{}, maxControlTunnels)
	shares := make(chan struct{}, 256)
	contexts := make(chan struct{}, maxControlContexts)
	waits := make(chan struct{}, maxControlWaits)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		select {
		case requests <- struct{}{}:
			go controlConn(h, conn, requests, tunnels, contexts, waits, shares)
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

func controlReply(conn net.Conn, value any, err error) error {
	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	var response any
	if err == nil {
		response = controlOKReply{OK: true, Value: value}
	} else {
		// Every caller supplies a static application error; never relay transport,
		// provider, JSON parser, peer, path, or certificate contents here.
		response = controlErrReply{OK: false, Error: err.Error()}
	}
	buf := controlReplyPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer func() {
		clear(buf.Bytes())
		buf.Reset()
		if buf.Cap() <= controlReplyMaxPoolCap {
			controlReplyPool.Put(buf)
		}
	}()
	w := limitedBuffer{buf: buf, limit: maxControlLine}
	encErr := json.NewEncoder(&w).Encode(response)
	out := buf.Bytes()
	if encErr != nil || w.overflow || len(out) > maxControlLine {
		out = controlReplySizeExceeded
	}
	_, writeErr := conn.Write(out)
	return writeErr
}

func controlConn(h *mesh.Node, conn net.Conn, requests, tunnels, contexts, waits, shares chan struct{}) {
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
	clear(line)
	if cap(line) <= controlLineMaxPoolCap {
		*bufp = line[:0]
		controlLinePool.Put(bufp)
	}
	if decodeErr != nil || eofErr != io.EOF || !validControlRequest(req) {
		controlReply(conn, nil, errors.New("invalid control request"))
		return
	}
	conn.SetReadDeadline(time.Time{})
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
	case "disconnect":
		err = h.Disconnect()
	case "logout":
		err = h.Logout()
	case "discover":
		err = h.Discover()
		if err == nil {
			value = h.Status()
		}
	case "pair_start":
		value, err = h.StartPair(req.PeerID)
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
		err = h.Forget(req.InstanceID)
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
		bridge(&bufferedConn{Conn: conn, reader: reader}, tunnel)
		return
	default:
		err = errors.New("unknown control operation")
	}
	controlReply(conn, value, err)
}
