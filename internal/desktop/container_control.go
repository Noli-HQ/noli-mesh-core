package desktop

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/Noli-HQ/noli-mesh-core/mesh"
)

const (
	maxPolicyMutationLine   = 16 << 10 // 16 KiB
	defaultPolicyWriteLimit = 5 * time.Second
)

// policyWriteTimeout is overridable in tests for deterministic slow-reader checks.
var policyWriteTimeout = defaultPolicyWriteLimit

// containerControlNode is an optional interface implemented by *mesh.Node.
// Legacy controlNode test fakes remain compatible without changes.
type containerControlNode interface {
	ContainerCapabilities() mesh.ContainerCapabilities
	OpenContainerPolicy() (*mesh.ContainerPolicySession, error)
	DialContainerSSH(targetInstanceID, targetSlug string) (net.Conn, error)
	ServeLocalContainerSSH(parent context.Context, conn net.Conn, reader *bufio.Reader, targetSlug string, onAck func(instanceID, slug string) error) error
	IsLocalOnly() bool
}

var _ containerControlNode = (*mesh.Node)(nil)

// containerSupervisor tracks upgraded container_policy sessions and active
// local container SSH connections so ServeControl shutdown closes all of them
// cleanly alongside forwardManager.
type containerSupervisor struct {
	shutdownCtx    context.Context
	shutdownCancel context.CancelFunc

	mu         sync.Mutex
	closed     bool
	policyConn net.Conn
	policySess *mesh.ContainerPolicySession
	localSSH   map[net.Conn]struct{}
}

func newContainerSupervisor() *containerSupervisor {
	ctx, cancel := context.WithCancel(context.Background())
	return &containerSupervisor{
		shutdownCtx:    ctx,
		shutdownCancel: cancel,
		localSSH:       make(map[net.Conn]struct{}),
	}
}

func (s *containerSupervisor) registerPolicy(conn net.Conn, sess *mesh.ContainerPolicySession) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.policyConn = conn
	s.policySess = sess
	return true
}

func (s *containerSupervisor) unregisterPolicy(conn net.Conn, sess *mesh.ContainerPolicySession) {
	s.mu.Lock()
	if s.policyConn == conn && s.policySess == sess {
		s.policyConn = nil
		s.policySess = nil
	}
	s.mu.Unlock()
}

func (s *containerSupervisor) trackLocalSSH(conn net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.localSSH[conn] = struct{}{}
	return true
}

func (s *containerSupervisor) untrackLocalSSH(conn net.Conn) {
	s.mu.Lock()
	delete(s.localSSH, conn)
	s.mu.Unlock()
}

func (s *containerSupervisor) closePermanent() {
	s.shutdownCancel()
	s.mu.Lock()
	s.closed = true
	pConn := s.policyConn
	pSess := s.policySess
	s.policyConn = nil
	s.policySess = nil
	conns := make([]net.Conn, 0, len(s.localSSH))
	for c := range s.localSSH {
		conns = append(conns, c)
	}
	clear(s.localSSH)
	s.mu.Unlock()

	if pSess != nil {
		pSess.Close()
	}
	if pConn != nil {
		_ = pConn.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
}

// Strict exact-key JSON validators for IPC 10 control ops.

func validEmptyControlOpJSON(line []byte, op string) bool {
	fields, ok := parseExactJSONObject(line)
	if !ok || len(fields) != 1 {
		return false
	}
	got, ok := parseStrictString(fields["op"])
	return ok && got == op
}

func parseSSHContainerDialJSON(line []byte) (instanceID, targetSlug string, ok bool) {
	fields, ok := parseExactJSONObject(line)
	if !ok || len(fields) != 3 {
		return "", "", false
	}
	op, ok := parseStrictString(fields["op"])
	if !ok || op != "ssh_container_dial" {
		return "", "", false
	}
	instanceID, ok = parseStrictString(fields["instance_id"])
	if !ok || !isCanonicalInstanceID(instanceID) {
		return "", "", false
	}
	payloadFields, ok := parseExactJSONObject(fields["payload"])
	if !ok || len(payloadFields) != 1 {
		return "", "", false
	}
	targetSlug, ok = parseStrictString(payloadFields["target_slug"])
	if !ok || !mesh.IsValidContainerThreadSlug(targetSlug) {
		return "", "", false
	}
	return instanceID, targetSlug, true
}

type sshContainerDialAck struct {
	ContainerSSHAPI int    `json:"container_ssh_api"`
	InstanceID      string `json:"instance_id"`
	TargetSlug      string `json:"target_slug"`
}

func handleSSHContainerDial(
	h controlNode,
	cn containerControlNode,
	sup *containerSupervisor,
	conn net.Conn,
	reader *bufio.Reader,
	instanceID, targetSlug string,
	tunnels chan struct{},
	releaseRequest func(),
) {
	if cn == nil {
		_ = controlReply(conn, nil, mesh.ErrContainerUnsupported)
		return
	}
	if instanceID == h.Status().InstanceID {
		// Guard 3: Local container SSH uses sshhost.ReserveSSH() (never double-charging
		// tunnels), immediately releases requests after the IPC ACK, and tracks conn
		// on ServeControl shutdown as well as grant/Node teardown.
		if !sup.trackLocalSSH(conn) {
			_ = controlReply(conn, nil, mesh.ErrClosed)
			return
		}
		defer sup.untrackLocalSSH(conn)

		acked := false
		err := cn.ServeLocalContainerSSH(sup.shutdownCtx, conn, reader, targetSlug, func(id, slug string) error {
			if err := controlReply(conn, sshContainerDialAck{
				ContainerSSHAPI: mesh.ContainerSSHAPI,
				InstanceID:      id,
				TargetSlug:      slug,
			}, nil); err != nil {
				return err
			}
			_ = conn.SetDeadline(time.Time{})
			acked = true
			releaseRequest()
			return nil
		})
		if err != nil && !acked {
			_ = controlReply(conn, nil, err)
		}
		return
	}

	// Remote container SSH: reserve a source tunnel permit, dial and wait for target
	// bind ACK before sending the IPC binding ACK, then immediately release requests.
	select {
	case tunnels <- struct{}{}:
		defer func() { <-tunnels }()
	default:
		_ = controlReply(conn, nil, errors.New("active tunnel limit reached"))
		return
	}
	tunnel, err := cn.DialContainerSSH(instanceID, targetSlug)
	if err != nil {
		_ = controlReply(conn, nil, err)
		return
	}
	defer tunnel.Close()

	if err := controlReply(conn, sshContainerDialAck{
		ContainerSSHAPI: mesh.ContainerSSHAPI,
		InstanceID:      instanceID,
		TargetSlug:      targetSlug,
	}, nil); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	releaseRequest()
	bridge(unwrapBufferedConn(conn, reader), tunnel)
}

// --- Single-owner container_policy session ---

func serveContainerPolicy(
	cn containerControlNode,
	sup *containerSupervisor,
	conn net.Conn,
	reader *bufio.Reader,
	releaseRequest func(),
) {
	if cn == nil {
		_ = controlReply(conn, nil, mesh.ErrContainerUnsupported)
		return
	}
	sess, err := cn.OpenContainerPolicy()
	if err != nil {
		_ = controlReply(conn, nil, err)
		return
	}
	if !sup.registerPolicy(conn, sess) {
		sess.Close()
		_ = controlReply(conn, nil, mesh.ErrClosed)
		return
	}
	defer func() {
		sup.unregisterPolicy(conn, sess)
		sess.Close()
		_ = conn.Close()
	}()

	if err := controlReply(conn, struct {
		PolicyEpoch uint64 `json:"policy_epoch"`
	}{PolicyEpoch: sess.Epoch()}, nil); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	// Dedicated policy permit: immediately release ordinary control request slot.
	releaseRequest()

	type policyWriteItem struct {
		frame []byte
		done  chan struct{}
	}
	writeCh := make(chan policyWriteItem, 4)
	writerStop := make(chan struct{})
	writerDone := make(chan struct{})

	writeRawFrame := func(frame []byte) bool {
		_ = conn.SetWriteDeadline(time.Now().Add(policyWriteTimeout))
		_, werr := conn.Write(frame)
		if werr != nil {
			sess.Close()
			_ = conn.Close()
			return false
		}
		return true
	}

	go func() {
		defer close(writerDone)
		drainEvents := func() bool {
			events, overflow := sess.DrainEvents()
			if overflow {
				sess.Close()
				_ = conn.Close()
				return false
			}
			for _, ev := range events {
				data, err := json.Marshal(ev)
				if err != nil {
					continue
				}
				data = append(data, '\n')
				if !writeRawFrame(data) {
					return false
				}
			}
			return true
		}

		for {
			select {
			case <-writerStop:
				return
			case <-sess.Fenced():
				sess.Close()
				_ = conn.Close()
				return
			case item := <-writeCh:
				ok := writeRawFrame(item.frame)
				if item.done != nil {
					close(item.done)
				}
				if !ok {
					return
				}
				if !drainEvents() {
					return
				}
			case <-sess.Events():
				if !drainEvents() {
					return
				}
			}
		}
	}()
	defer func() {
		close(writerStop)
		_ = conn.Close()
		<-writerDone
	}()

	sendReply := func(value any, replyErr error, waitFlush bool) bool {
		buf := controlReplyPool.Get().(*bytes.Buffer)
		buf.Reset()
		overflow := encodeControlFrame(buf, value, replyErr)
		var frame []byte
		if overflow {
			frame = controlReplySizeExceeded
		} else {
			frame = bytes.Clone(buf.Bytes())
		}
		buf.Reset()
		if buf.Cap() <= controlReplyMaxPoolCap {
			controlReplyPool.Put(buf)
		}
		var flushDone chan struct{}
		if waitFlush {
			flushDone = make(chan struct{})
		}
		select {
		case writeCh <- policyWriteItem{frame: frame, done: flushDone}:
			if flushDone != nil {
				select {
				case <-flushDone:
				case <-writerDone:
				case <-sess.Fenced():
				}
			}
			return true
		case <-writerDone:
			return false
		case <-sess.Fenced():
			return false
		}
	}

	bufp := controlLinePool.Get().(*[]byte)
	defer func() {
		clear(*bufp)
		if cap(*bufp) <= controlLineMaxPoolCap {
			*bufp = (*bufp)[:0]
			controlLinePool.Put(bufp)
		}
	}()

	for {
		line, err := readLineInto(reader, *bufp, maxPolicyMutationLine)
		if err != nil {
			// EOF or oversized/incomplete frame immediately fences the policy epoch.
			return
		}
		*bufp = line
		val, mutErr, fatalFrame := dispatchPolicyMutation(sess, line)
		clear(line)
		*bufp = line[:0]
		if fatalFrame {
			// Malformed framing flushes an error frame synchronously before fencing.
			_ = sendReply(nil, errors.New("invalid policy mutation"), true)
			return
		}
		if !sendReply(val, mutErr, false) {
			return
		}
	}
}

func parseOptionalStringSlice(raw json.RawMessage) ([]string, bool) {
	b := bytes.TrimSpace(raw)
	if len(b) < 2 || b[0] != '[' {
		return nil, false
	}
	var rawElems []json.RawMessage
	if json.Unmarshal(b, &rawElems) != nil || len(rawElems) > 32 {
		return nil, false
	}
	out := make([]string, 0, len(rawElems))
	for _, elem := range rawElems {
		s, ok := parseStrictString(elem)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func dispatchPolicyMutation(sess *mesh.ContainerPolicySession, line []byte) (value any, err error, fatalFrame bool) {
	fields, ok := parseExactJSONObject(line)
	if !ok {
		return nil, nil, true
	}
	op, ok := parseStrictString(fields["op"])
	if !ok {
		return nil, nil, true
	}
	seq, ok := parseStrictUint64(fields["seq"])
	if !ok {
		return nil, nil, true
	}

	switch op {
	case "broker_state":
		allowed := map[string]bool{"op": true, "seq": true, "ready": true, "mesh_broker_api": true, "c2c": true, "container_ssh": true, "ops": true}
		for k := range fields {
			if !allowed[k] {
				return nil, nil, true
			}
		}
		ready, ok1 := parseStrictBool(fields["ready"])
		if !ok1 {
			return nil, nil, true
		}
		var (
			api   int64
			c2c   bool
			sshOK bool
		)
		if rawAPI, has := fields["mesh_broker_api"]; has {
			v, ok := parseStrictInt64(rawAPI)
			if !ok || v < 0 || v > 1<<30 {
				return nil, nil, true
			}
			api = v
		} else if ready {
			return nil, nil, true
		}
		if rawC2C, has := fields["c2c"]; has {
			v, ok := parseStrictBool(rawC2C)
			if !ok {
				return nil, nil, true
			}
			c2c = v
		} else if ready {
			return nil, nil, true
		}
		if rawSSH, has := fields["container_ssh"]; has {
			v, ok := parseStrictBool(rawSSH)
			if !ok {
				return nil, nil, true
			}
			sshOK = v
		} else if ready {
			return nil, nil, true
		}
		var ops []string
		if rawOps, hasOps := fields["ops"]; hasOps {
			var opsOK bool
			ops, opsOK = parseOptionalStringSlice(rawOps)
			if !opsOK {
				return nil, nil, true
			}
		}
		v, e := sess.ApplyBrokerState(seq, mesh.BrokerStateRequest{
			Ready:         ready,
			MeshBrokerAPI: int(api),
			C2C:           c2c,
			ContainerSSH:  sshOK,
			Ops:           ops,
		})
		return v, e, false

	case "c2c_register":
		allowed := map[string]bool{"op": true, "seq": true, "direction": true, "target_peer_id": true, "source_generation": true, "target_generation": true, "grant": true}
		for k := range fields {
			if !allowed[k] {
				return nil, nil, true
			}
		}
		dir, ok1 := parseStrictString(fields["direction"])
		targetPeer, ok2 := parseStrictString(fields["target_peer_id"])
		grantFields, ok3 := parseExactJSONObject(fields["grant"])
		if !ok1 || !ok2 || !ok3 {
			return nil, nil, true
		}
		var srcGen, dstGen *int64
		if raw, has := fields["source_generation"]; has {
			v, ok := parseStrictInt64(raw)
			if !ok {
				return nil, nil, true
			}
			srcGen = &v
		}
		if raw, has := fields["target_generation"]; has {
			v, ok := parseStrictInt64(raw)
			if !ok {
				return nil, nil, true
			}
			dstGen = &v
		}
		grantAllowed := map[string]bool{"grant_id": true, "source_peer_id": true, "source_thread_id": true, "target_thread_id": true, "target_port": true, "expires_at": true, "ttl_ms": true}
		for k := range grantFields {
			if !grantAllowed[k] {
				return nil, nil, true
			}
		}
		grantID, g1 := parseStrictString(grantFields["grant_id"])
		srcPeer, g2 := parseStrictString(grantFields["source_peer_id"])
		srcThread, g3 := parseStrictString(grantFields["source_thread_id"])
		dstThread, g4 := parseStrictString(grantFields["target_thread_id"])
		portInt, g5 := parseStrictInt64(grantFields["target_port"])
		if !g1 || !g2 || !g3 || !g4 || !g5 || portInt < 0 || portInt > 65535 {
			return nil, nil, true
		}
		var expiresAt int64
		hasExp := false
		if raw, has := grantFields["expires_at"]; has {
			v, ok := parseStrictInt64(raw)
			if !ok {
				return nil, nil, true
			}
			expiresAt = v
			hasExp = true
		}
		var ttlMS *int64
		if raw, has := grantFields["ttl_ms"]; has {
			v, ok := parseStrictInt64(raw)
			if !ok {
				return nil, nil, true
			}
			ttlMS = &v
		}
		if !hasExp && ttlMS == nil {
			return nil, nil, true
		}
		if hasExp && expiresAt <= 0 {
			return nil, errors.New("expires_at must be a positive Unix millisecond timestamp"), false
		}
		v, e := sess.RegisterC2C(seq, mesh.C2CRegisterRequest{
			Direction:        dir,
			TargetPeerID:     targetPeer,
			SourceGeneration: srcGen,
			TargetGeneration: dstGen,
			Grant: mesh.C2CGrantSpec{
				GrantID:        grantID,
				SourcePeerID:   srcPeer,
				SourceThreadID: srcThread,
				TargetThreadID: dstThread,
				TargetPort:     uint16(portInt),
				ExpiresAt:      expiresAt,
				TTLMS:          ttlMS,
			},
		})
		return v, e, false

	case "editor_register":
		allowed := map[string]bool{
			"op": true, "seq": true, "grant_id": true, "direction": true,
			"source_peer_id": true, "target_peer_id": true, "target_thread_id": true,
			"target_slug": true, "target_generation": true, "expires_at": true, "ttl_ms": true,
		}
		for k := range fields {
			if !allowed[k] {
				return nil, nil, true
			}
		}
		grantID, ok1 := parseStrictString(fields["grant_id"])
		dir, ok2 := parseStrictString(fields["direction"])
		srcPeer, ok3 := parseStrictString(fields["source_peer_id"])
		dstPeer, ok4 := parseStrictString(fields["target_peer_id"])
		dstThread, ok5 := parseStrictString(fields["target_thread_id"])
		if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
			return nil, nil, true
		}
		var targetSlug string
		if raw, has := fields["target_slug"]; has {
			s, ok := parseStrictString(raw)
			if !ok {
				return nil, nil, true
			}
			targetSlug = s
		}
		var dstGen *int64
		if raw, has := fields["target_generation"]; has {
			v, ok := parseStrictInt64(raw)
			if !ok {
				return nil, nil, true
			}
			dstGen = &v
		}
		var expiresAt int64
		hasExp := false
		if raw, has := fields["expires_at"]; has {
			v, ok := parseStrictInt64(raw)
			if !ok {
				return nil, nil, true
			}
			expiresAt = v
			hasExp = true
		}
		var ttlMS *int64
		if raw, has := fields["ttl_ms"]; has {
			v, ok := parseStrictInt64(raw)
			if !ok {
				return nil, nil, true
			}
			ttlMS = &v
		}
		if !hasExp && ttlMS == nil {
			return nil, nil, true
		}
		if hasExp && expiresAt <= 0 {
			return nil, errors.New("expires_at must be a positive Unix millisecond timestamp"), false
		}
		v, e := sess.RegisterEditor(seq, mesh.EditorRegisterRequest{
			GrantID:          grantID,
			Direction:        dir,
			SourcePeerID:     srcPeer,
			TargetPeerID:     dstPeer,
			TargetThreadID:   dstThread,
			TargetSlug:       targetSlug,
			TargetGeneration: dstGen,
			ExpiresAt:        expiresAt,
			TTLMS:            ttlMS,
		})
		return v, e, false

	case "grant_renew":
		allowed := map[string]bool{"op": true, "seq": true, "grant_id": true, "expires_at": true, "ttl_ms": true}
		for k := range fields {
			if !allowed[k] {
				return nil, nil, true
			}
		}
		grantID, ok1 := parseStrictString(fields["grant_id"])
		if !ok1 {
			return nil, nil, true
		}
		var expiresAt int64
		hasExp := false
		if raw, has := fields["expires_at"]; has {
			v, ok := parseStrictInt64(raw)
			if !ok {
				return nil, nil, true
			}
			expiresAt = v
			hasExp = true
		}
		var ttlMS *int64
		if raw, has := fields["ttl_ms"]; has {
			v, ok := parseStrictInt64(raw)
			if !ok {
				return nil, nil, true
			}
			ttlMS = &v
		}
		if !hasExp && ttlMS == nil {
			return nil, nil, true
		}
		if hasExp && expiresAt <= 0 {
			return nil, errors.New("expires_at must be a positive Unix millisecond timestamp"), false
		}
		v, e := sess.RenewGrant(seq, mesh.GrantRenewRequest{
			GrantID:   grantID,
			ExpiresAt: expiresAt,
			TTLMS:     ttlMS,
		})
		return v, e, false

	case "grant_revoke":
		if len(fields) != 3 {
			return nil, nil, true
		}
		grantID, ok := parseStrictString(fields["grant_id"])
		if !ok {
			return nil, nil, true
		}
		v, e := sess.RevokeGrant(seq, grantID)
		return v, e, false

	case "attachment_invalidate":
		if len(fields) != 4 {
			return nil, nil, true
		}
		threadID, ok1 := parseStrictString(fields["thread_id"])
		gen, ok2 := parseStrictInt64(fields["generation"])
		if !ok1 || !ok2 {
			return nil, nil, true
		}
		v, e := sess.InvalidateAttachment(seq, threadID, gen)
		return v, e, false

	default:
		return nil, nil, true
	}
}
