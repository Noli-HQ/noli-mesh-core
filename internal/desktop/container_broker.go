package desktop

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/Noli-HQ/noli-mesh-core/internal/sshhost"
	"github.com/Noli-HQ/noli-mesh-core/mesh"
)

const (
	maxBrokerLine        = 4096
	maxBrokerExecReqLine = (1 << 20) + (64 << 10) // 1 MiB exec command + env + JSON overhead
	brokerHandshakeLimit = 7 * time.Second
	maxC2CHandshakes     = 16
	maxC2CServerConns    = 128
	maxC2COverloadReply  = 16
)

// validateServeEndpoints checks every configured and derived endpoint path for
// validity, platform length headroom (including .c2c and ingress suffixes), and
// collisions before creating, replacing, or removing any endpoint.
func validateServeEndpoints(control, ingress, containerBroker string, localOnly bool) error {
	if control == "" {
		return errors.New("invalid helper arguments")
	}
	if err := validateEndpointPath(control); err != nil {
		return err
	}
	if !localOnly && ingress == "" {
		return errors.New("invalid helper arguments")
	}

	paths := []string{control}
	if ingress != "" {
		if err := validateEndpointPath(ingress); err != nil {
			return err
		}
		paths = append(paths, ingress)
		for _, suffix := range []string{".context", ".share", ".friends"} {
			derived := ingress + suffix
			if err := validateEndpointPath(derived); err != nil {
				return err
			}
			paths = append(paths, derived)
		}
	}
	if containerBroker != "" {
		if err := validateEndpointPath(containerBroker); err != nil {
			return err
		}
		paths = append(paths, containerBroker)
		if !localOnly {
			c2cPath := control + ".c2c"
			if err := validateEndpointPath(c2cPath); err != nil {
				return err
			}
			paths = append(paths, c2cPath)
		}
	}

	seen := make(map[string]struct{}, len(paths))
	for _, p := range paths {
		key := canonicalEndpointKey(p)
		if _, dup := seen[key]; dup {
			return errors.New("helper endpoints must be distinct")
		}
		seen[key] = struct{}{}
	}
	return nil
}

// RestrictedBrokerClient connects exclusively to the owner-only restricted
// Mesh-facing container-broker endpoint.
type RestrictedBrokerClient struct {
	endpoint string
}

var _ sshhost.ContainerBroker = (*RestrictedBrokerClient)(nil)

func NewRestrictedBrokerClient(endpoint string) *RestrictedBrokerClient {
	return &RestrictedBrokerClient{endpoint: endpoint}
}

type brokerReply struct {
	OK            bool     `json:"ok"`
	Error         string   `json:"error,omitempty"`
	ErrorCode     string   `json:"error_code,omitempty"`
	MeshBrokerAPI int      `json:"mesh_broker_api,omitempty"`
	Ops           []string `json:"ops,omitempty"`
}

func (c *RestrictedBrokerClient) dialAndHandshake(ctx context.Context, req any, maxReqLine int) (net.Conn, *bufio.Reader, brokerReply, error) {
	if c == nil || c.endpoint == "" {
		return nil, nil, brokerReply{}, mesh.ErrContainerUnavailable
	}
	dialCtx, cancel := context.WithTimeout(ctx, brokerHandshakeLimit)
	defer cancel()

	conn, err := dialControl(dialCtx, c.endpoint)
	if err != nil {
		return nil, nil, brokerReply{}, mesh.ErrContainerUnavailable
	}
	stopClose := context.AfterFunc(dialCtx, func() { _ = conn.Close() })
	defer stopClose()

	if dl, ok := dialCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	data, err := json.Marshal(req)
	if err != nil || len(data)+1 > maxReqLine {
		clear(data)
		_ = conn.Close()
		return nil, nil, brokerReply{}, mesh.ErrContainerValidation
	}
	data = append(data, '\n')
	_, writeErr := conn.Write(data)
	clear(data)
	if writeErr != nil {
		_ = conn.Close()
		return nil, nil, brokerReply{}, mesh.ErrContainerUnavailable
	}
	reader := bufio.NewReaderSize(conn, 4096)
	line, err := readLine(reader, maxBrokerLine)
	if err != nil {
		_ = conn.Close()
		return nil, nil, brokerReply{}, mesh.ErrContainerUnavailable
	}
	if !mesh.ValidStrictJSONUTF8(line) {
		_ = conn.Close()
		return nil, nil, brokerReply{}, mesh.ErrContainerUnavailable
	}
	var reply brokerReply
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if dec.Decode(&reply) != nil || dec.Decode(new(any)) != io.EOF {
		_ = conn.Close()
		return nil, nil, brokerReply{}, mesh.ErrContainerUnavailable
	}
	if !stopClose() {
		_ = conn.Close()
		return nil, nil, brokerReply{}, mesh.ErrContainerUnavailable
	}
	if !reply.OK {
		_ = conn.Close()
		return nil, nil, reply, mesh.ErrContainerUnavailable
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, reader, reply, nil
}

// ProbeCapabilities queries the restricted broker's API version and operation set
// (expected ops: ["dial_local", "exec_stdio", "sftp_stdio"]).
func (c *RestrictedBrokerClient) ProbeCapabilities(ctx context.Context) (int, []string, error) {
	conn, _, reply, err := c.dialAndHandshake(ctx, struct {
		Version int    `json:"version"`
		Op      string `json:"op"`
	}{Version: 1, Op: "capabilities"}, maxBrokerLine)
	if err != nil {
		return 0, nil, err
	}
	_ = conn.Close()
	if reply.MeshBrokerAPI < mesh.MinMeshBrokerAPI {
		return 0, nil, mesh.ErrContainerUnsupported
	}
	return reply.MeshBrokerAPI, reply.Ops, nil
}

// DialContainerLocal opens a restricted broker dial_local stream in framed
// Data(1)/EOF(6) mode after verifying the target port is not reserved.
func (c *RestrictedBrokerClient) DialContainerLocal(ctx context.Context, purpose, threadID string, generation int64, targetPort uint16) (net.Conn, error) {
	if mesh.IsReservedContainerPort(targetPort) || !mesh.IsValidContainerThreadID(threadID) || generation < 0 {
		return nil, mesh.ErrContainerValidation
	}
	conn, reader, _, err := c.dialAndHandshake(ctx, struct {
		Version    int    `json:"version"`
		Op         string `json:"op"`
		Purpose    string `json:"purpose"`
		Framed     bool   `json:"framed"`
		ThreadID   string `json:"thread_id"`
		Generation int64  `json:"generation"`
		TargetPort uint16 `json:"target_port"`
	}{
		Version:    1,
		Op:         "dial_local",
		Purpose:    purpose,
		Framed:     true,
		ThreadID:   threadID,
		Generation: generation,
		TargetPort: targetPort,
	}, maxBrokerLine)
	if err != nil {
		return nil, err
	}
	return unwrapBufferedConn(conn, reader), nil
}

// DialLocal satisfies sshhost.ContainerBroker for container SSH dynamic forwarding.
func (c *RestrictedBrokerClient) DialLocal(ctx context.Context, threadID string, generation int64, targetPort uint16) (net.Conn, error) {
	return c.DialContainerLocal(ctx, "ssh_forward", threadID, generation, targetPort)
}

// OpenExec opens a restricted broker exec_stdio stream. Interactive PTY sessions
// use exec_stdio with tty:true, cols, rows (never pty_stdio). Caller never
// specifies container ID, execution user, or working directory.
func (c *RestrictedBrokerClient) OpenExec(ctx context.Context, req sshhost.ContainerExecRequest) (net.Conn, error) {
	if !mesh.IsValidContainerThreadID(req.ThreadID) || req.Generation < 0 {
		return nil, mesh.ErrContainerValidation
	}
	wireReq := struct {
		Version    int      `json:"version"`
		Op         string   `json:"op"`
		ThreadID   string   `json:"thread_id"`
		Generation int64    `json:"generation"`
		Shell      bool     `json:"shell,omitempty"`
		Command    string   `json:"command,omitempty"`
		Env        []string `json:"env,omitempty"`
		TTY        bool     `json:"tty,omitempty"`
		Cols       uint16   `json:"cols,omitempty"`
		Rows       uint16   `json:"rows,omitempty"`
	}{
		Version:    1,
		Op:         "exec_stdio",
		ThreadID:   req.ThreadID,
		Generation: req.Generation,
		Shell:      req.Shell,
		Env:        req.Env,
		TTY:        req.TTY,
	}
	if !req.Shell {
		wireReq.Command = req.Command
	}
	if req.TTY {
		wireReq.Cols = req.Cols
		wireReq.Rows = req.Rows
	}
	conn, reader, _, err := c.dialAndHandshake(ctx, wireReq, maxBrokerExecReqLine)
	if err != nil {
		return nil, err
	}
	return unwrapBufferedConn(conn, reader), nil
}

// OpenSFTP opens a restricted broker sftp_stdio stream (broker-owned SFTP binary).
func (c *RestrictedBrokerClient) OpenSFTP(ctx context.Context, threadID string, generation int64) (net.Conn, error) {
	if !mesh.IsValidContainerThreadID(threadID) || generation < 0 {
		return nil, mesh.ErrContainerValidation
	}
	conn, reader, _, err := c.dialAndHandshake(ctx, struct {
		Version    int    `json:"version"`
		Op         string `json:"op"`
		ThreadID   string `json:"thread_id"`
		Generation int64  `json:"generation"`
	}{
		Version:    1,
		Op:         "sftp_stdio",
		ThreadID:   threadID,
		Generation: generation,
	}, maxBrokerLine)
	if err != nil {
		return nil, err
	}
	return unwrapBufferedConn(conn, reader), nil
}

// --- Outbound C2C Listener (<control>.c2c) ---

type c2cDialNode interface {
	DialC2C(ctx context.Context, grantID, sourceThreadID string, sourceGeneration int64) (net.Conn, error)
}

var _ c2cDialNode = (*mesh.Node)(nil)

type c2cDialRequest struct {
	Version          int    `json:"version"`
	Op               string `json:"op"`
	GrantID          string `json:"grant_id"`
	SourceThreadID   string `json:"source_thread_id"`
	SourceGeneration int64  `json:"source_generation"`
}

func parseStrictInt64(raw json.RawMessage) (int64, bool) {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 {
		return 0, false
	}
	start := 0
	if b[0] == '-' {
		if len(b) == 1 {
			return 0, false
		}
		start = 1
	}
	if len(b)-start > 1 && b[start] == '0' {
		return 0, false
	}
	for i := start; i < len(b); i++ {
		if b[i] < '0' || b[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(string(b), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func parseStrictUint64(raw json.RawMessage) (uint64, bool) {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 {
		return 0, false
	}
	if len(b) > 1 && b[0] == '0' {
		return 0, false
	}
	for i := range len(b) {
		if b[i] < '0' || b[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(string(b), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func parseStrictString(raw json.RawMessage) (string, bool) {
	b := bytes.TrimSpace(raw)
	if len(b) < 2 || b[0] != '"' || !mesh.ValidStrictJSONUTF8(b) {
		return "", false
	}
	var s string
	if json.Unmarshal(b, &s) != nil {
		return "", false
	}
	return s, true
}

func parseStrictBool(raw json.RawMessage) (bool, bool) {
	b := bytes.TrimSpace(raw)
	if bytes.Equal(b, []byte("true")) {
		return true, true
	}
	if bytes.Equal(b, []byte("false")) {
		return false, true
	}
	return false, false
}

// parseExactJSONObject decodes a single JSON object rejecting invalid raw UTF-8,
// unpaired UTF-16 surrogates, duplicate keys (including escaped duplicates),
// non-objects, and trailing tokens.
func parseExactJSONObject(line []byte) (map[string]json.RawMessage, bool) {
	if !mesh.ValidStrictJSONUTF8(line) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, false
	}
	fields := make(map[string]json.RawMessage, 8)
	for dec.More() {
		ktok, err := dec.Token()
		key, ok := ktok.(string)
		if err != nil || !ok {
			return nil, false
		}
		if _, dup := fields[key]; dup {
			return nil, false
		}
		var raw json.RawMessage
		if dec.Decode(&raw) != nil {
			return nil, false
		}
		fields[key] = raw
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') || dec.Decode(new(any)) != io.EOF {
		return nil, false
	}
	return fields, true
}

func parseC2CDialRequest(line []byte) (c2cDialRequest, bool) {
	fields, ok := parseExactJSONObject(line)
	if !ok || len(fields) != 5 {
		return c2cDialRequest{}, false
	}
	var req c2cDialRequest
	ver, ok := parseStrictInt64(fields["version"])
	if !ok || ver != 1 {
		return c2cDialRequest{}, false
	}
	req.Version = 1
	op, ok := parseStrictString(fields["op"])
	if !ok || op != "c2c_dial" {
		return c2cDialRequest{}, false
	}
	req.Op = op
	grantID, ok := parseStrictString(fields["grant_id"])
	if !ok || !isCanonicalInstanceID(grantID) {
		return c2cDialRequest{}, false
	}
	req.GrantID = grantID
	srcThread, ok := parseStrictString(fields["source_thread_id"])
	if !ok || !mesh.IsValidContainerThreadID(srcThread) {
		return c2cDialRequest{}, false
	}
	req.SourceThreadID = srcThread
	gen, ok := parseStrictInt64(fields["source_generation"])
	if !ok || gen < 0 || gen > mesh.MaxSafeJSInt {
		return c2cDialRequest{}, false
	}
	req.SourceGeneration = gen
	return req, true
}

// ServeContainerC2C serves outbound broker-originated C2C connections on <control>.c2c.
func ServeContainerC2C(ctx context.Context, h c2cDialNode, listener net.Listener) error {
	handshakes := make(chan struct{}, maxC2CHandshakes)
	active := make(chan struct{}, maxC2CServerConns)
	overloadReplies := make(chan struct{}, maxC2COverloadReply)
	var (
		mu    sync.Mutex
		conns = make(map[net.Conn]struct{})
		wg    sync.WaitGroup
	)
	stopCtx, cancel := context.WithCancel(ctx)
	defer func() {
		cancel()
		mu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	}()
	go func() {
		<-stopCtx.Done()
		_ = listener.Close()
	}()

	replyBusy := func(c net.Conn) {
		select {
		case overloadReplies <- struct{}{}:
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-overloadReplies }()
				defer c.Close()
				_ = c.SetWriteDeadline(time.Now().Add(250 * time.Millisecond))
				_ = controlReply(c, nil, mesh.ErrContainerBusy)
			}()
		default:
			_ = c.Close()
		}
	}

	for {
		conn, err := listener.Accept()
		if err != nil {
			if stopCtx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case active <- struct{}{}:
		default:
			replyBusy(conn)
			continue
		}
		select {
		case handshakes <- struct{}{}:
		default:
			<-active
			replyBusy(conn)
			continue
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer func() { <-active }()
			hsHeld := true
			releaseHS := func() {
				if hsHeld {
					hsHeld = false
					<-handshakes
				}
			}
			defer releaseHS()
			defer c.Close()

			if err := verifyAcceptedPeer(c); err != nil {
				return
			}
			mu.Lock()
			if stopCtx.Err() != nil {
				mu.Unlock()
				return
			}
			conns[c] = struct{}{}
			mu.Unlock()
			defer func() {
				mu.Lock()
				delete(conns, c)
				mu.Unlock()
			}()

			_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
			reader := bufio.NewReaderSize(c, 4096)
			line, err := readLine(reader, maxBrokerLine)
			if err != nil {
				_ = controlReply(c, nil, errors.New("invalid c2c dial request"))
				return
			}
			req, ok := parseC2CDialRequest(line)
			clear(line)
			if !ok {
				_ = controlReply(c, nil, errors.New("invalid c2c dial request"))
				return
			}
			_ = c.SetReadDeadline(time.Time{})

			stream, err := h.DialC2C(stopCtx, req.GrantID, req.SourceThreadID, req.SourceGeneration)
			if err != nil {
				_ = controlReply(c, nil, err)
				return
			}
			defer stream.Close()

			// Respond only AFTER target ACK (broker dial_local succeeded).
			if err := controlReply(c, struct {
				C2CAPI int `json:"c2c_api"`
			}{C2CAPI: mesh.ContainerC2CAPI}, nil); err != nil {
				return
			}
			_ = c.SetDeadline(time.Time{})
			releaseHS()
			mesh.BridgeC2C(unwrapBufferedConn(c, reader), stream)
		}(conn)
	}
}
