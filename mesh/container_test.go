//go:build !ios && !android

package mesh

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type mockContainerHost struct {
	Host
	configured atomic.Bool

	dialLocalFn func(ctx context.Context, purpose, threadID string, generation int64, targetPort uint16) (net.Conn, error)
	serveSSHFn  func(ctx context.Context, conn net.Conn, key crypto.PrivateKey, threadID string, generation int64)

	mu            sync.Mutex
	dialCalls     int
	sshServed     int
	activeSSH     int
	lastSSHThread string
	lastSSHGen    int64
}

func newMockContainerHost(base Host) *mockContainerHost {
	m := &mockContainerHost{Host: base}
	m.configured.Store(true)
	return m
}

func (m *mockContainerHost) ReserveSSH() (func(), bool) {
	if m.Host != nil {
		return m.Host.ReserveSSH()
	}
	return func() {}, true
}

func (m *mockContainerHost) ContainerBrokerConfigured() bool {
	return m.configured.Load()
}

func (m *mockContainerHost) DialContainerLocal(ctx context.Context, purpose, threadID string, generation int64, targetPort uint16) (net.Conn, error) {
	m.mu.Lock()
	m.dialCalls++
	fn := m.dialLocalFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, purpose, threadID, generation, targetPort)
	}
	// Default: framed Data(1)/EOF(6) echo peer.
	c1, c2 := net.Pipe()
	go serveFramedEchoPeer(c2)
	return c1, nil
}

func (m *mockContainerHost) ServeContainerSSH(ctx context.Context, conn net.Conn, key crypto.PrivateKey, threadID string, generation int64) {
	m.mu.Lock()
	m.sshServed++
	m.activeSSH++
	m.lastSSHThread = threadID
	m.lastSSHGen = generation
	fn := m.serveSSHFn
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.activeSSH--
		m.mu.Unlock()
		_ = conn.Close()
	}()
	if fn != nil {
		fn(ctx, conn, key, threadID, generation)
		return
	}
	// Minimal real SSH server handshake using node's key so client verifies pinned Ed25519 host key.
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return
	}
	cfg := &ssh.ServerConfig{
		NoClientAuth:  true,
		ServerVersion: "SSH-2.0-NoliContainerTest",
	}
	cfg.AddHostKey(signer)
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()
	srv, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer srv.Close()
	go ssh.DiscardRequests(reqs)
	for ch := range chans {
		if ch.ChannelType() != "session" {
			_ = ch.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}
		c, r, err := ch.Accept()
		if err != nil {
			continue
		}
		go func(c ssh.Channel, r <-chan *ssh.Request) {
			defer c.Close()
			for req := range r {
				if req.Type == "exec" {
					if req.WantReply {
						_ = req.Reply(true, nil)
					}
					_, _ = fmt.Fprintf(c, "thread=%s gen=%d", threadID, generation)
					_, _ = c.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
					_ = c.CloseWrite()
					return
				}
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
			}
		}(c, r)
	}
}

func serveFramedEchoPeer(conn net.Conn) {
	defer conn.Close()
	var hdr [5]byte
	for {
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}
		kind := hdr[0]
		length := binary.BigEndian.Uint32(hdr[1:5])
		if kind == ContainerFrameEOF {
			_, _ = conn.Write([]byte{ContainerFrameEOF, 0, 0, 0, 0})
			return
		}
		if kind != ContainerFrameData || length == 0 || length > MaxC2CDataPayload {
			return
		}
		buf := make([]byte, 5+length)
		copy(buf[:5], hdr[:])
		if _, err := io.ReadFull(conn, buf[5:]); err != nil {
			return
		}
		if _, err := conn.Write(buf); err != nil {
			return
		}
	}
}

func writeTestFrame(w io.Writer, kind byte, payload []byte) error {
	var hdr [5]byte
	hdr[0] = kind
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		_, err := w.Write(payload)
		return err
	}
	return nil
}

func readTestFrame(r io.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	length := binary.BigEndian.Uint32(hdr[1:5])
	if length == 0 {
		return hdr[0], nil, nil
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return hdr[0], payload, nil
}

func requireUnprivilegedContainerTest(t *testing.T) {
	t.Helper()
	if privilegedProcess() {
		if os.Getenv(standardUserRun) != "" {
			t.Fatal("the standard-user run is still privileged")
		}
		t.Skip("container operations intentionally refuse privileged helpers")
	}
}

func attachMockContainerHost(t *testing.T, n *testNode) *mockContainerHost {
	t.Helper()
	n.Node.mu.Lock()
	m := newMockContainerHost(n.Node.host)
	n.Node.host = m
	n.Node.containerBrokerConfigured = true
	reg := n.Node.ensureContainersLocked()
	reg.allowWindows = true
	n.Node.mu.unlockQuiet()
	return m
}

func openReadyPolicy(t *testing.T, n *Node, c2c, sshOK bool) *ContainerPolicySession {
	t.Helper()
	p, err := n.OpenContainerPolicy()
	if err != nil {
		t.Fatalf("OpenContainerPolicy: %v", err)
	}
	t.Cleanup(func() { p.Close() })
	_, err = p.ApplyBrokerState(1, BrokerStateRequest{
		Ready:         true,
		MeshBrokerAPI: 1,
		C2C:           c2c,
		ContainerSSH:  sshOK,
		Ops:           []string{"dial_local", "exec_stdio", "sftp_stdio"},
	})
	if err != nil {
		t.Fatalf("ApplyBrokerState: %v", err)
	}
	return p
}

func int64Ptr(v int64) *int64 { return &v }

func makeGrantHex(ch byte) string {
	return strings.Repeat(string(ch), 64)
}

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcpPair: %v", err)
	}
	defer ln.Close()
	srvCh := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			srvCh <- c
		}
		close(srvCh)
	}()
	cli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial tcpPair: %v", err)
	}
	srv, ok := <-srvCh
	if !ok {
		cli.Close()
		t.Fatal("accept tcpPair failed")
	}
	t.Cleanup(func() {
		_ = cli.Close()
		_ = srv.Close()
	})
	return cli, srv
}

func TestContainerRegistryLeasesAndValidation(t *testing.T) {
	network := newNetwork()
	a := startNode(t, network, "reg-a", "", "")
	b := startNode(t, network, "reg-b", "", "")
	pairNodes(t, a, b)
	attachMockContainerHost(t, a)
	attachMockContainerHost(t, b)

	pa := openReadyPolicy(t, a.Node, true, true)
	now := time.Now().Truncate(time.Millisecond)
	a.Node.mu.Lock()
	a.Node.containers.nowFn = func() time.Time { return now }
	a.Node.mu.unlockQuiet()

	// 1. Exact 24h lease accepted (both C2C and editor), returning expires_at + ttl_ms.
	exp24h := now.Add(24 * time.Hour).UnixMilli()
	threadWithPct := "delegated%3Aworkspace%2Fmain%251"
	slug := ContainerThreadSlug(threadWithPct)
	if !IsValidContainerThreadSlug(slug) {
		t.Fatalf("invalid generated slug %q", slug)
	}

	c2cRep, err := pa.RegisterC2C(2, C2CRegisterRequest{
		Direction:        "outbound",
		TargetPeerID:     b.Node.id,
		SourceGeneration: int64Ptr(3),
		Grant: C2CGrantSpec{
			GrantID:        makeGrantHex('1'),
			SourcePeerID:   a.Node.id,
			SourceThreadID: threadWithPct,
			TargetThreadID: "target%3Athread%2F1",
			TargetPort:     3000,
			ExpiresAt:      exp24h,
		},
	})
	if err != nil {
		t.Fatalf("24h C2C register failed: %v", err)
	}
	if c2cRep.ExpiresAt != exp24h || c2cRep.TTLMS != (24*time.Hour).Milliseconds() {
		t.Fatalf("unexpected C2C lease reply: %+v", c2cRep)
	}

	edRep, err := pa.RegisterEditor(3, EditorRegisterRequest{
		GrantID:        "editor-grant-24h",
		Direction:      "outbound",
		SourcePeerID:   a.Node.id,
		TargetPeerID:   b.Node.id,
		TargetThreadID: threadWithPct,
		TargetSlug:     slug,
		ExpiresAt:      exp24h,
	})
	if err != nil {
		t.Fatalf("24h editor register failed: %v", err)
	}
	if edRep.ExpiresAt != exp24h || edRep.TTLMS != (24*time.Hour).Milliseconds() || edRep.TargetSlug != slug {
		t.Fatalf("unexpected editor lease reply: %+v", edRep)
	}

	// 2. Over-24h lease REJECTED (never clamped!) via both expires_at and ttl_ms.
	expOver := now.Add(24*time.Hour + time.Millisecond).UnixMilli()
	if _, err := pa.RegisterC2C(4, C2CRegisterRequest{
		Direction:        "outbound",
		TargetPeerID:     b.Node.id,
		SourceGeneration: int64Ptr(3),
		Grant: C2CGrantSpec{
			GrantID:        makeGrantHex('2'),
			SourcePeerID:   a.Node.id,
			SourceThreadID: "t-a",
			TargetThreadID: "t-b",
			TargetPort:     3001,
			ExpiresAt:      expOver,
		},
	}); !errors.Is(err, ErrContainerLeaseTooLong) {
		t.Fatalf("expected ErrContainerLeaseTooLong for >24h C2C expires_at, got %v", err)
	}

	overTTL := (24 * time.Hour).Milliseconds() + 1
	if _, err := pa.RegisterEditor(5, EditorRegisterRequest{
		GrantID:        "editor-over-ttl",
		Direction:      "outbound",
		SourcePeerID:   a.Node.id,
		TargetPeerID:   b.Node.id,
		TargetThreadID: "t-over",
		TTLMS:          &overTTL,
	}); !errors.Is(err, ErrContainerLeaseTooLong) {
		t.Fatalf("expected ErrContainerLeaseTooLong for >24h editor ttl_ms, got %v", err)
	}

	// 3. Reserved ports (4096, 18080, 18081, 18082, 0) ALL rejected!
	seq := uint64(6)
	for _, port := range []uint16{0, 4096, 18080, 18081, 18082} {
		seq++
		_, err := pa.RegisterC2C(seq, C2CRegisterRequest{
			Direction:        "outbound",
			TargetPeerID:     b.Node.id,
			SourceGeneration: int64Ptr(1),
			Grant: C2CGrantSpec{
				GrantID:        makeGrantHex('3'),
				SourcePeerID:   a.Node.id,
				SourceThreadID: "t-a",
				TargetThreadID: "t-b",
				TargetPort:     port,
				ExpiresAt:      now.Add(time.Hour).UnixMilli(),
			},
		})
		if !errors.Is(err, ErrContainerValidation) {
			t.Fatalf("port %d should fail validation, got %v", port, err)
		}
	}

	// 4. Thread ID validation: reject control chars, empty, >512 bytes, invalid UTF-8; accept %.
	for _, badThread := range []string{"", "bad\x00id", "bad\nid", "bad\x7fid", strings.Repeat("a", 513), string([]byte{0xff, 0xfe})} {
		if IsValidContainerThreadID(badThread) {
			t.Fatalf("bad thread ID %q accepted", badThread)
		}
	}
	if !IsValidContainerThreadID("a%20b%3Ac%2Fd") {
		t.Fatal("valid thread ID with % rejected")
	}

	// 5. Missing explicit grant_id or mismatched target_slug on editor_register rejected.
	seq++
	if _, err := pa.RegisterEditor(seq, EditorRegisterRequest{
		GrantID:          "",
		Direction:        "local",
		SourcePeerID:     a.Node.id,
		TargetPeerID:     a.Node.id,
		TargetThreadID:   "local-1",
		TargetGeneration: int64Ptr(1),
		ExpiresAt:        now.Add(time.Hour).UnixMilli(),
	}); !errors.Is(err, ErrContainerValidation) {
		t.Fatalf("missing editor grant_id should fail validation, got %v", err)
	}
	seq++
	if _, err := pa.RegisterEditor(seq, EditorRegisterRequest{
		GrantID:          "ed-bad-slug",
		Direction:        "local",
		SourcePeerID:     a.Node.id,
		TargetPeerID:     a.Node.id,
		TargetThreadID:   "local-1",
		TargetSlug:       strings.Repeat("0", 24),
		TargetGeneration: int64Ptr(1),
		ExpiresAt:        now.Add(time.Hour).UnixMilli(),
	}); !errors.Is(err, ErrContainerValidation) {
		t.Fatalf("mismatched target_slug should fail validation, got %v", err)
	}

	// 6. Renewal within 24h succeeds; renewal >24h from now fails (never clamps!).
	seq++
	shortGrant := makeGrantHex('4')
	_, err = pa.RegisterC2C(seq, C2CRegisterRequest{
		Direction:        "outbound",
		TargetPeerID:     b.Node.id,
		SourceGeneration: int64Ptr(1),
		Grant: C2CGrantSpec{
			GrantID:        shortGrant,
			SourcePeerID:   a.Node.id,
			SourceThreadID: "s",
			TargetThreadID: "t",
			TargetPort:     8080,
			ExpiresAt:      now.Add(time.Hour).UnixMilli(),
		},
	})
	if err != nil {
		t.Fatalf("register short grant: %v", err)
	}
	seq++
	renewRep, err := pa.RenewGrant(seq, GrantRenewRequest{
		GrantID:   shortGrant,
		ExpiresAt: now.Add(2 * time.Hour).UnixMilli(),
	})
	if err != nil {
		t.Fatalf("renew grant: %v", err)
	}
	if renewRep.ExpiresAt != now.Add(2*time.Hour).UnixMilli() || renewRep.TTLMS != (2*time.Hour).Milliseconds() {
		t.Fatalf("unexpected renew reply: %+v", renewRep)
	}
	seq++
	if _, err := pa.RenewGrant(seq, GrantRenewRequest{
		GrantID:   shortGrant,
		ExpiresAt: now.Add(25 * time.Hour).UnixMilli(),
	}); !errors.Is(err, ErrContainerLeaseTooLong) {
		t.Fatalf("expected ErrContainerLeaseTooLong on >24h renew, got %v", err)
	}

	// 7. TTL-only registration & renewal strip monotonic clock so sleep-safe wall-clock
	// checks never fall back to monotonic subtraction, and conflicting expires_at + ttl_ms fail.
	realNow := time.Now()
	oneMinMS := time.Minute.Milliseconds()
	expTTL, _, err := resolveLease(realNow, 0, &oneMinMS)
	if err != nil {
		t.Fatalf("TTL-only resolveLease failed: %v", err)
	}
	if strings.Contains(expTTL.String(), "m=") {
		t.Fatalf("TTL-only expiresAt retained monotonic reading: %s", expTTL.String())
	}
	// Conflicting expires_at (+2h) and ttl_ms (1m) must be rejected.
	if _, _, err := resolveLease(realNow, realNow.Add(2*time.Hour).UnixMilli(), &oneMinMS); !errors.Is(err, ErrContainerValidation) {
		t.Fatalf("conflicting expires_at + ttl_ms should fail validation, got %v", err)
	}
	// Strict JSON UTF-8 validator rejects raw invalid UTF-8 and lone UTF-16 surrogates,
	// while accepting valid surrogate pairs, Unicode, and '%'.
	for _, badJSON := range [][]byte{
		[]byte(`{"id":"bad` + "\xff" + `utf8"}`),
		[]byte(`{"id":"lone-hi-\uD800"}`),
		[]byte(`{"id":"lone-lo-\uDC00"}`),
		[]byte(`{"id":"bad-pair-\uD800\u0041"}`),
	} {
		if ValidStrictJSONUTF8(badJSON) {
			t.Fatalf("ValidStrictJSONUTF8 unexpectedly accepted %q", badJSON)
		}
	}
	for _, okJSON := range [][]byte{
		[]byte(`{"id":"delegated%3Athread%2F1"}`),
		[]byte(`{"id":"emoji-\uD83D\uDE00-ok"}`),
		[]byte(`{"id":"utf8-日本語-ok"}`),
	} {
		if !ValidStrictJSONUTF8(okJSON) {
			t.Fatalf("ValidStrictJSONUTF8 rejected valid JSON %q", okJSON)
		}
	}

	// 8. Conflicting broker_state retry with omitted ops (nil) vs explicit ops:[] MUST fail
	// (never collide in runSeq fingerprint), AND sleep-then-shorter-TTL renewal succeeds!
	seq++
	if _, err := pa.ApplyBrokerState(seq, BrokerStateRequest{
		Ready: true, MeshBrokerAPI: 1, C2C: true, ContainerSSH: true, Ops: nil,
	}); err != nil {
		t.Fatalf("broker_state with nil ops failed: %v", err)
	}
	if _, err := pa.ApplyBrokerState(seq, BrokerStateRequest{
		Ready: true, MeshBrokerAPI: 1, C2C: true, ContainerSSH: true, Ops: []string{},
	}); !errors.Is(err, ErrContainerValidation) {
		t.Fatalf("same-seq retry with explicit ops:[] must conflict with omitted ops, got %v", err)
	}

	// Sleep-then-shorter-TTL renewal: register a 4h lease with real time.Now()
	// (so g.deadline carries real monotonic now+4h), then shift ONLY g.expiresAt
	// back by 3h (simulating 3h of host sleep where wall clock advanced 3h while
	// Go's monotonic clock paused, leaving 1h wall remaining vs 4h monotonic).
	// Renewing to wallNow+2h strictly advances expires_at while wallDeadline
	// (now+2h) is earlier than stale g.deadline (now+4h) -> MUST succeed!
	seq++
	sleepRenGID := makeGrantHex('7')
	a.Node.mu.Lock()
	a.Node.containers.nowFn = nil
	a.Node.mu.unlockQuiet()
	realBase := time.Now()
	fourHoursMS := (4 * time.Hour).Milliseconds()
	if _, err := pa.RegisterC2C(seq, C2CRegisterRequest{
		Direction: "outbound", TargetPeerID: b.Node.id, SourceGeneration: int64Ptr(1),
		Grant: C2CGrantSpec{GrantID: sleepRenGID, SourcePeerID: a.Node.id, SourceThreadID: "sr", TargetThreadID: "tr", TargetPort: 3099, TTLMS: &fourHoursMS},
	}); err != nil {
		t.Fatalf("register sleep-renew grant: %v", err)
	}
	a.Node.mu.Lock()
	sg := a.Node.containers.active[sleepRenGID]
	sg.expiresAt = sg.expiresAt.Add(-3 * time.Hour) // Wall now has ~1h left; monotonic g.deadline still has ~4h!
	oldMonoDeadline := sg.deadline
	a.Node.mu.unlockQuiet()
	seq++
	twoHoursMS := (2 * time.Hour).Milliseconds()
	rep, err := pa.RenewGrant(seq, GrantRenewRequest{
		GrantID: sleepRenGID,
		TTLMS:   &twoHoursMS,
	})
	if err != nil {
		t.Fatalf("post-sleep shorter-TTL renewal should succeed: err=%v", err)
	}
	a.Node.mu.Lock()
	newMonoDeadline := a.Node.containers.active[sleepRenGID].deadline
	a.Node.mu.unlockQuiet()
	if !newMonoDeadline.Before(oldMonoDeadline) || rep.ExpiresAt < realBase.Round(0).Add(119*time.Minute).UnixMilli() {
		t.Fatalf("expected post-sleep renewal to tighten stale monotonic deadline and advance expires_at: old=%v new=%v rep=%+v",
			oldMonoDeadline, newMonoDeadline, rep)
	}
}

func TestContainerRegistryTerminalVsFenced(t *testing.T) {
	network := newNetwork()
	a := startNode(t, network, "fence-a", "", "")
	b := startNode(t, network, "fence-b", "", "")
	pairNodes(t, a, b)
	attachMockContainerHost(t, a)
	attachMockContainerHost(t, b)

	pa := openReadyPolicy(t, a.Node, true, true)
	gid := makeGrantHex('a')
	exp := time.Now().Add(time.Hour).UnixMilli()
	req := C2CRegisterRequest{
		Direction:        "outbound",
		TargetPeerID:     b.Node.id,
		SourceGeneration: int64Ptr(2),
		Grant: C2CGrantSpec{
			GrantID:        gid,
			SourcePeerID:   a.Node.id,
			SourceThreadID: "src%2F1",
			TargetThreadID: "dst%2F1",
			TargetPort:     3000,
			ExpiresAt:      exp,
		},
	}
	if _, err := pa.RegisterC2C(2, req); err != nil {
		t.Fatalf("RegisterC2C: %v", err)
	}

	// 1. Policy disconnect fences (non-terminal): same grant_id can re-register
	// in a new policy epoch with unchanged binding, but NOT with a changed binding!
	pa.Close()

	pa2 := openReadyPolicy(t, a.Node, true, true)
	if pa2.Epoch() <= pa.Epoch() {
		t.Fatalf("expected monotonically increasing policy epoch: %d <= %d", pa2.Epoch(), pa.Epoch())
	}
	changedReq := req
	changedReq.Grant.TargetPort = 3001
	if _, err := pa2.RegisterC2C(2, changedReq); !errors.Is(err, ErrContainerValidation) {
		t.Fatalf("re-registering fenced grant_id with changed binding should fail, got %v", err)
	}
	if _, err := pa2.RegisterC2C(3, req); err != nil {
		t.Fatalf("re-registering fenced grant_id with unchanged binding failed: %v", err)
	}

	// 2. Broker loss fences (non-terminal) -> recovery allows re-registering same grant_id.
	if _, err := pa2.ApplyBrokerState(4, BrokerStateRequest{Ready: false, MeshBrokerAPI: 1}); err != nil {
		t.Fatalf("broker ready=false: %v", err)
	}
	if _, err := pa2.ApplyBrokerState(5, BrokerStateRequest{Ready: true, MeshBrokerAPI: 1, C2C: true, ContainerSSH: true}); err != nil {
		t.Fatalf("broker ready=true: %v", err)
	}
	if _, err := pa2.RegisterC2C(6, req); err != nil {
		t.Fatalf("re-register after broker fence failed: %v", err)
	}

	// 3. Explicit grant_revoke is TERMINAL: permanently blocks grant_id reuse even in a new epoch!
	if rep, err := pa2.RevokeGrant(7, gid); err != nil || rep.State != "revoked" {
		t.Fatalf("RevokeGrant: %+v %v", rep, err)
	}
	pa2.Close()
	pa3 := openReadyPolicy(t, a.Node, true, true)
	if _, err := pa3.RegisterC2C(2, req); !errors.Is(err, ErrContainerGrantRevoked) {
		t.Fatalf("re-registering terminally revoked grant_id must fail with ErrContainerGrantRevoked, got %v", err)
	}

	// 4. Role downgrade to RoleControlNoSSH + restore to RoleControl permanently retires incoming grants!
	pb := openReadyPolicy(t, b.Node, true, true)
	inGID := makeGrantHex('b')
	inReq := C2CRegisterRequest{
		Direction:        "inbound",
		TargetPeerID:     b.Node.id,
		TargetGeneration: int64Ptr(5),
		Grant: C2CGrantSpec{
			GrantID:        inGID,
			SourcePeerID:   a.Node.id,
			SourceThreadID: "s",
			TargetThreadID: "t",
			TargetPort:     3000,
			ExpiresAt:      time.Now().Add(time.Hour).UnixMilli(),
		},
	}
	if _, err := pb.RegisterC2C(2, inReq); err != nil {
		t.Fatalf("inbound RegisterC2C: %v", err)
	}
	if err := b.Node.SetRole(a.Node.id, RoleControlNoSSH); err != nil {
		t.Fatalf("SetRole no_ssh: %v", err)
	}
	events, overflow := pb.DrainEvents()
	if overflow || len(events) != 1 || events[0].State != "retired" || events[0].GrantID != inGID || events[0].Reason != "role_downgraded" {
		t.Fatalf("expected retired event on role downgrade, got overflow=%v events=%+v", overflow, events)
	}
	if err := b.Node.SetRole(a.Node.id, RoleControl); err != nil {
		t.Fatalf("SetRole restore: %v", err)
	}
	if _, err := pb.RegisterC2C(3, inReq); !errors.Is(err, ErrContainerGrantRevoked) {
		t.Fatalf("former grant must stay permanently retired after role restore, got %v", err)
	}

	// 5. Committed pairing replacement terminally retires existing grants on both peers!
	pairGID := makeGrantHex('5')
	if _, err := pa3.RegisterC2C(3, C2CRegisterRequest{
		Direction: "outbound", TargetPeerID: b.Node.id, SourceGeneration: int64Ptr(1),
		Grant: C2CGrantSpec{GrantID: pairGID, SourcePeerID: a.Node.id, SourceThreadID: "s", TargetThreadID: "t", TargetPort: 3000, ExpiresAt: time.Now().Add(time.Hour).UnixMilli()},
	}); err != nil {
		t.Fatalf("pre-repair outbound register: %v", err)
	}
	if _, err := pb.RegisterC2C(4, C2CRegisterRequest{
		Direction: "inbound", TargetPeerID: b.Node.id, TargetGeneration: int64Ptr(1),
		Grant: C2CGrantSpec{GrantID: pairGID, SourcePeerID: a.Node.id, SourceThreadID: "s", TargetThreadID: "t", TargetPort: 3000, ExpiresAt: time.Now().Add(time.Hour).UnixMilli()},
	}); err != nil {
		t.Fatalf("pre-repair inbound register: %v", err)
	}
	rp := beginPair(t, a, b)
	mustControl(t, b, controlRequest{Op: "pair_approve", RequestID: rp.RequestID}, nil)
	await(t, func() bool { return findPair(a.Node, rp.RequestID).State == "approved" })
	mustControl(t, a, controlRequest{Op: "pair_confirm", RequestID: rp.RequestID}, nil)
	await(t, func() bool {
		return findPair(a.Node, rp.RequestID).State == "complete" && findPair(b.Node, rp.RequestID).State == "complete"
	})
	if _, err := pa3.RegisterC2C(4, C2CRegisterRequest{
		Direction: "outbound", TargetPeerID: b.Node.id, SourceGeneration: int64Ptr(1),
		Grant: C2CGrantSpec{GrantID: pairGID, SourcePeerID: a.Node.id, SourceThreadID: "s", TargetThreadID: "t", TargetPort: 3000, ExpiresAt: time.Now().Add(time.Hour).UnixMilli()},
	}); !errors.Is(err, ErrContainerGrantRevoked) {
		t.Fatalf("outbound grant must be terminally retired after pairing replacement, got %v", err)
	}
	if _, err := pb.RegisterC2C(5, C2CRegisterRequest{
		Direction: "inbound", TargetPeerID: b.Node.id, TargetGeneration: int64Ptr(1),
		Grant: C2CGrantSpec{GrantID: pairGID, SourcePeerID: a.Node.id, SourceThreadID: "s", TargetThreadID: "t", TargetPort: 3000, ExpiresAt: time.Now().Add(time.Hour).UnixMilli()},
	}); !errors.Is(err, ErrContainerGrantRevoked) {
		t.Fatalf("inbound grant must be terminally retired after pairing replacement, got %v", err)
	}

	// 6. Expired fenced grant converts to terminal retired and cannot be re-registered!
	var clockMu sync.Mutex
	curNow := time.Now().Truncate(time.Millisecond)
	a.Node.mu.Lock()
	a.Node.containers.nowFn = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}
	a.Node.mu.unlockQuiet()

	fencedExpGID := makeGrantHex('6')
	fencedExpReq := C2CRegisterRequest{
		Direction: "outbound", TargetPeerID: b.Node.id, SourceGeneration: int64Ptr(1),
		Grant: C2CGrantSpec{GrantID: fencedExpGID, SourcePeerID: a.Node.id, SourceThreadID: "sf", TargetThreadID: "tf", TargetPort: 3005, ExpiresAt: curNow.Add(time.Minute).UnixMilli()},
	}
	if _, err := pa3.RegisterC2C(5, fencedExpReq); err != nil {
		t.Fatalf("register fencedExpGID: %v", err)
	}
	pa3.Close()
	// Advance clock past original expiry while fenced!
	clockMu.Lock()
	curNow = curNow.Add(2 * time.Minute)
	clockMu.Unlock()
	pa4 := openReadyPolicy(t, a.Node, true, true)
	fencedExpReq.Grant.ExpiresAt = curNow.Add(time.Hour).UnixMilli()
	if _, err := pa4.RegisterC2C(2, fencedExpReq); !errors.Is(err, ErrContainerGrantRevoked) {
		t.Fatalf("expired fenced grant must convert to terminal retired and block re-registration, got %v", err)
	}

	// 7. 256 expired idle active grants are lazily retired without exhausting active capacity,
	// AND terminal retired IDs stay permanently blocked at 4096 capacity while unknown revoke fails closed.
	seq := uint64(3)
	for i := range maxContainerActiveGrants {
		gid := fmt.Sprintf("idle-exp-%03d", i)
		if _, err := pa4.RegisterEditor(seq, EditorRegisterRequest{
			GrantID:          gid,
			Direction:        "local",
			SourcePeerID:     a.Node.id,
			TargetPeerID:     a.Node.id,
			TargetThreadID:   fmt.Sprintf("idle-thread-%d", i),
			TargetGeneration: int64Ptr(1),
			ExpiresAt:        curNow.Add(time.Minute).UnixMilli(),
		}); err != nil {
			t.Fatalf("register idle grant %d: %v", i, err)
		}
		seq++
	}
	clockMu.Lock()
	curNow = curNow.Add(2 * time.Minute)
	clockMu.Unlock()
	if _, err := pa4.RegisterEditor(seq, EditorRegisterRequest{
		GrantID:          "after-256-idle-expired",
		Direction:        "local",
		SourcePeerID:     a.Node.id,
		TargetPeerID:     a.Node.id,
		TargetThreadID:   "fresh-thread",
		TargetGeneration: int64Ptr(1),
		ExpiresAt:        curNow.Add(time.Hour).UnixMilli(),
	}); err != nil {
		t.Fatalf("registration after 256 idle expiries should succeed via lazy sweep, got %v", err)
	}
	seq++
	// Fill retired set up to maxContainerTotalGrantIDs and assert permanent non-eviction + fail-closed revoke.
	a.Node.mu.Lock()
	regA := a.Node.containers
	for i := 0; len(regA.active)+len(regA.retired)+len(regA.fenced) < maxContainerTotalGrantIDs; i++ {
		regA.retired[fmt.Sprintf("sat-%04d", i)] = retiredGrantRecord{
			reason:    "expired",
			expiresAt: curNow.Add(-time.Hour),
			retiredAt: curNow.Add(-time.Hour),
		}
	}
	a.Node.mu.unlockQuiet()
	if _, err := pa4.RevokeGrant(seq, "never-seen-at-capacity"); !errors.Is(err, ErrContainerBusy) {
		t.Fatalf("unknown grant_revoke at registry capacity must fail closed with ErrContainerBusy, got %v", err)
	}
	seq++
	// Previously retired ID must STILL be permanently blocked (never pruned!).
	if _, err := pa4.RegisterEditor(seq, EditorRegisterRequest{
		GrantID:          "idle-exp-000",
		Direction:        "local",
		SourcePeerID:     a.Node.id,
		TargetPeerID:     a.Node.id,
		TargetThreadID:   "idle-thread-0",
		TargetGeneration: int64Ptr(1),
		ExpiresAt:        curNow.Add(time.Hour).UnixMilli(),
	}); !errors.Is(err, ErrContainerGrantRevoked) {
		t.Fatalf("retired grant_id must never become reusable under capacity pressure, got %v", err)
	}

	// 8. Fencing preserves monotonic deadline even if wall clock rolls backward,
	// AND retiring a fenced grant while policy is live emits grant_state retired!
	a.Node.mu.Lock()
	a.Node.containers.nowFn = nil
	a.Node.mu.unlockQuiet()
	// Open a clean node so retired-ID saturation from step 7 doesn't interfere.
	cNode := startNode(t, network, "fence-mono", "", "")
	attachMockContainerHost(t, cNode)
	pc := openReadyPolicy(t, cNode.Node, true, true)
	shortTTL := int64(25)
	if _, err := pc.RegisterEditor(2, EditorRegisterRequest{
		GrantID:          "mono-fenced",
		Direction:        "local",
		SourcePeerID:     cNode.Node.id,
		TargetPeerID:     cNode.Node.id,
		TargetThreadID:   "mono-t",
		TargetGeneration: int64Ptr(1),
		TTLMS:            &shortTTL,
	}); err != nil {
		t.Fatalf("register mono-fenced: %v", err)
	}
	// Fence while policy stays live via broker_state ready:false!
	if _, err := pc.ApplyBrokerState(3, BrokerStateRequest{Ready: false}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(40 * time.Millisecond) // Monotonic deadline has elapsed!
	// Simulate wall clock rolling backward by pushing fenced.expiresAt +1h into the future;
	// monotonic deadline MUST still reject re-registration AND emit retired(expired)!
	cNode.Node.mu.Lock()
	frec := cNode.Node.containers.fenced["mono-fenced"]
	frec.expiresAt = time.Now().Round(0).Add(time.Hour)
	cNode.Node.containers.fenced["mono-fenced"] = frec
	cNode.Node.mu.unlockQuiet()
	if _, err := pc.ApplyBrokerState(4, BrokerStateRequest{Ready: true, MeshBrokerAPI: 1, C2C: true, ContainerSSH: true}); err != nil {
		t.Fatal(err)
	}
	oneHour := time.Hour.Milliseconds()
	if _, err := pc.RegisterEditor(5, EditorRegisterRequest{
		GrantID:          "mono-fenced",
		Direction:        "local",
		SourcePeerID:     cNode.Node.id,
		TargetPeerID:     cNode.Node.id,
		TargetThreadID:   "mono-t",
		TargetGeneration: int64Ptr(1),
		TTLMS:            &oneHour,
	}); !errors.Is(err, ErrContainerGrantRevoked) {
		t.Fatalf("fenced grant past monotonic deadline must fail with ErrContainerGrantRevoked even if wall clock rolled back, got %v", err)
	}
	fencedEvs, _ := pc.DrainEvents()
	sawFencedRetired := false
	for _, ev := range fencedEvs {
		if ev.GrantID == "mono-fenced" && ev.State == "retired" && ev.Reason == "expired" {
			sawFencedRetired = true
		}
	}
	if !sawFencedRetired {
		t.Fatalf("expected retired(expired) event when fenced grant retired under live policy, got %+v", fencedEvs)
	}
}

func TestContainerRegistrySleepSafeWallClockExpiry(t *testing.T) {
	dir := privateTemp(t)
	h, err := Open(filepath.Join(dir, "state"), "sleep-node", newMockContainerHost(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	var clockMu sync.Mutex
	curNow := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	h.mu.Lock()
	reg := h.ensureContainersLocked()
	reg.allowWindows = true
	reg.expirySlice = 20 * time.Millisecond
	reg.nowFn = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}
	h.mu.unlockQuiet()

	pol := openReadyPolicy(t, h, true, true)
	gid := "local-sleep-ed"
	if _, err := pol.RegisterEditor(2, EditorRegisterRequest{
		GrantID:          gid,
		Direction:        "local",
		SourcePeerID:     h.id,
		TargetPeerID:     h.id,
		TargetThreadID:   "thread%2Fsleep",
		TargetGeneration: int64Ptr(1),
		ExpiresAt:        curNow.Add(10 * time.Minute).UnixMilli(),
	}); err != nil {
		t.Fatalf("RegisterEditor: %v", err)
	}

	// Idle at rest: ZERO timers running!
	h.mu.Lock()
	g := h.containers.active[gid]
	if g == nil || g.timer != nil || g.liveAccessCount != 0 {
		h.mu.unlockQuiet()
		t.Fatalf("expected zero timers at rest, got g=%+v", g)
	}
	// Simulate live access attaching -> slice timer arms!
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	h.attachEditorTransportLocked(g, c1)
	hasTimer := g.timer != nil
	h.mu.unlockQuiet()
	if !hasTimer {
		t.Fatal("expected slice timer to arm when live access attached")
	}

	// Simulate host sleep: jump wall clock past expiresAt while monotonic time only advances ~20ms!
	clockMu.Lock()
	curNow = curNow.Add(15 * time.Minute)
	clockMu.Unlock()

	await(t, func() bool {
		h.mu.Lock()
		_, stillActive := h.containers.active[gid]
		_, isRetired := h.containers.retired[gid]
		h.mu.unlockQuiet()
		return !stillActive && isRetired
	})
	events, overflow := pol.DrainEvents()
	if overflow {
		t.Fatal("unexpected event overflow")
	}
	sawRetired := false
	for _, ev := range events {
		if ev.GrantID == gid && ev.State == "retired" && ev.Reason == "expired" {
			sawRetired = true
		}
	}
	if !sawRetired {
		t.Fatalf("expected retired(expired) event after wall-clock jump, got %+v", events)
	}
	// Terminal expiry permanently blocks re-registration of the same grant_id.
	if _, err := pol.RegisterEditor(3, EditorRegisterRequest{
		GrantID:          gid,
		Direction:        "local",
		SourcePeerID:     h.id,
		TargetPeerID:     h.id,
		TargetThreadID:   "thread%2Fsleep",
		TargetGeneration: int64Ptr(1),
		ExpiresAt:        curNow.Add(time.Hour).UnixMilli(),
	}); !errors.Is(err, ErrContainerGrantRevoked) {
		t.Fatalf("expired grant_id must be permanently blocked from reuse, got %v", err)
	}
}

func TestContainerPolicyEpochFencingAndEvents(t *testing.T) {
	dir := privateTemp(t)
	h, err := Open(filepath.Join(dir, "state"), "pol-node", newMockContainerHost(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	p1 := openReadyPolicy(t, h, true, true)
	// Competing opener returns ErrContainerBusy.
	if _, err := h.OpenContainerPolicy(); !errors.Is(err, ErrContainerBusy) {
		t.Fatalf("competing policy open: got %v, want ErrContainerBusy", err)
	}

	// Idempotent exact retry vs conflicting retry vs stale seq.
	req := EditorRegisterRequest{
		GrantID:          "ed-seq",
		Direction:        "local",
		SourcePeerID:     h.id,
		TargetPeerID:     h.id,
		TargetThreadID:   "thread-seq",
		TargetGeneration: int64Ptr(1),
		ExpiresAt:        time.Now().Add(time.Hour).UnixMilli(),
	}
	r1, err := p1.RegisterEditor(2, req)
	if err != nil {
		t.Fatalf("seq 2: %v", err)
	}
	r1Retry, err := p1.RegisterEditor(2, req)
	if err != nil || r1Retry != r1 {
		t.Fatalf("identical retry failed: %+v %v", r1Retry, err)
	}
	conflictReq := req
	conflictReq.GrantID = "ed-seq-conflict"
	if _, err := p1.RegisterEditor(2, conflictReq); !errors.Is(err, ErrContainerValidation) {
		t.Fatalf("conflicting retry should fail, got %v", err)
	}
	if _, err := p1.RevokeGrant(1, "ed-seq"); !errors.Is(err, ErrContainerValidation) {
		t.Fatalf("stale seq should fail, got %v", err)
	}

	// 256 distinct queued grants updating state (attached -> detached / retired)
	// must coalesce in-place without triggering a false overflow fence.
	for i := range maxPolicyEventQueue {
		p1.enqueueEvent(fmt.Sprintf("coalesce-%d", i), "attached", "ssh_connected")
	}
	p1.enqueueEvent("coalesce-0", "detached", "ssh_disconnected")
	p1.enqueueEvent("coalesce-1", "retired", "expired")
	select {
	case <-p1.Fenced():
		t.Fatal("in-place coalescing at 256 active grants caused false overflow fence")
	default:
	}
	drained, overflow := p1.DrainEvents()
	if overflow || len(drained) != maxPolicyEventQueue {
		t.Fatalf("unexpected drained events after in-place coalescing: overflow=%v len=%d", overflow, len(drained))
	}

	// Event overflow (257th distinct grant) cleanly fences policy session without blocking under Node.mu.
	for i := range maxPolicyEventQueue + 10 {
		p1.enqueueEvent(fmt.Sprintf("grant-%d", i), "retired", "expired")
	}
	select {
	case <-p1.Fenced():
	case <-time.After(time.Second):
		t.Fatal("overflowing event queue did not fence policy session")
	}
	if _, overflow := p1.DrainEvents(); !overflow {
		t.Fatal("expected DrainEvents to report overflow")
	}
}

func TestC2CEndToEndAndSecurity(t *testing.T) {
	requireUnprivilegedContainerTest(t)
	network := newNetwork()
	a := startNode(t, network, "c2c-a", "", "")
	b := startNode(t, network, "c2c-b", "", "")
	pairNodes(t, a, b)
	attachMockContainerHost(t, a)
	hostB := attachMockContainerHost(t, b)

	pa := openReadyPolicy(t, a.Node, true, true)
	pb := openReadyPolicy(t, b.Node, true, true)

	grantID := makeGrantHex('c')
	srcThread := "src%3Athread%2F1"
	dstThread := "dst%3Athread%2F2"
	exp := time.Now().Add(time.Hour).UnixMilli()

	if _, err := pa.RegisterC2C(2, C2CRegisterRequest{
		Direction:        "outbound",
		TargetPeerID:     b.Node.id,
		SourceGeneration: int64Ptr(4),
		Grant: C2CGrantSpec{
			GrantID:        grantID,
			SourcePeerID:   a.Node.id,
			SourceThreadID: srcThread,
			TargetThreadID: dstThread,
			TargetPort:     3000,
			ExpiresAt:      exp,
		},
	}); err != nil {
		t.Fatalf("outbound c2c_register: %v", err)
	}
	if _, err := pb.RegisterC2C(2, C2CRegisterRequest{
		Direction:        "inbound",
		TargetPeerID:     b.Node.id,
		TargetGeneration: int64Ptr(7),
		Grant: C2CGrantSpec{
			GrantID:        grantID,
			SourcePeerID:   a.Node.id,
			SourceThreadID: srcThread,
			TargetThreadID: dstThread,
			TargetPort:     3000,
			ExpiresAt:      exp,
		},
	}); err != nil {
		t.Fatalf("inbound c2c_register: %v", err)
	}

	// Open two concurrent streams over the single grant mux session with % thread IDs!
	s1, err := a.Node.DialC2C(context.Background(), grantID, srcThread, 4)
	if err != nil {
		t.Fatalf("DialC2C s1: %v", err)
	}
	s2, err := a.Node.DialC2C(context.Background(), grantID, srcThread, 4)
	if err != nil {
		t.Fatalf("DialC2C s2: %v", err)
	}

	// Guard 2 check: h.connections must NOT retain C2C hijacked *tls.Conn entries!
	a.Node.mu.Lock()
	aConns := len(a.Node.connections)
	aSessCount := len(a.Node.containers.c2cSessions)
	a.Node.mu.unlockQuiet()
	b.Node.mu.Lock()
	bConns := len(b.Node.connections)
	bSessCount := len(b.Node.containers.c2cSessions)
	b.Node.mu.unlockQuiet()
	if aConns != 0 || bConns != 0 {
		t.Fatalf("h.connections leaked C2C session sockets: a=%d b=%d", aConns, bConns)
	}
	if aSessCount != 1 || bSessCount != 1 {
		t.Fatalf("expected 1 multiplexed grant session per side, got a=%d b=%d", aSessCount, bSessCount)
	}

	// Transfer framed Data(1) + EOF(6) across s1 and s2!
	for i, s := range []net.Conn{s1, s2} {
		msg := fmt.Sprintf("hello-c2c-%d", i)
		if err := writeTestFrame(s, ContainerFrameData, []byte(msg)); err != nil {
			t.Fatalf("write s%d: %v", i, err)
		}
		kind, got, err := readTestFrame(s)
		if err != nil || kind != ContainerFrameData || string(got) != msg {
			t.Fatalf("read s%d: kind=%d got=%q err=%v", i, kind, got, err)
		}
		if err := writeTestFrame(s, ContainerFrameEOF, nil); err != nil {
			t.Fatalf("eof s%d: %v", i, err)
		}
		kind, _, err = readTestFrame(s)
		if err != nil || kind != ContainerFrameEOF {
			t.Fatalf("read eof s%d: kind=%d err=%v", i, kind, err)
		}
		_ = s.Close()
	}

	// Broker refusal on target maps to ErrContainerUnavailable (NEVER ErrDenied!)
	// AND keeps the grant mux session alive for a subsequent healthy stream!
	hostB.mu.Lock()
	hostB.dialLocalFn = func(context.Context, string, string, int64, uint16) (net.Conn, error) {
		return nil, errors.New("connection refused")
	}
	hostB.mu.Unlock()

	_, err = a.Node.DialC2C(context.Background(), grantID, srcThread, 4)
	if !errors.Is(err, ErrContainerUnavailable) || errors.Is(err, ErrDenied) {
		t.Fatalf("broker refusal should return ErrContainerUnavailable (not ErrDenied), got %v", err)
	}

	// Restore healthy broker: SAME grant mux session is still alive and serves s3!
	hostB.mu.Lock()
	hostB.dialLocalFn = nil
	hostB.mu.Unlock()
	s3, err := a.Node.DialC2C(context.Background(), grantID, srcThread, 4)
	if err != nil {
		t.Fatalf("grant mux session should stay alive after broker refusal: %v", err)
	}
	_ = s3.Close()

	// Offline target revoke -> source reconnect gets terminal ErrContainerGrantRevoked
	// and emits grant_state retired(peer_revoked) on source policy!
	if _, err := pb.RevokeGrant(3, grantID); err != nil {
		t.Fatalf("target RevokeGrant: %v", err)
	}
	await(t, func() bool {
		a.Node.mu.Lock()
		defer a.Node.mu.unlockQuiet()
		return len(a.Node.containers.c2cSessions) == 0
	})
	if _, err := a.Node.DialC2C(context.Background(), grantID, srcThread, 4); !errors.Is(err, ErrContainerGrantRevoked) {
		t.Fatalf("expected ErrContainerGrantRevoked after target revoke, got %v", err)
	}
	if errors.Is(err, ErrDenied) {
		t.Fatal("C2C grant revocation must never wrap pairing ErrDenied")
	}
	events, _ := pa.DrainEvents()
	sawPeerRevoked := false
	for _, ev := range events {
		if ev.GrantID == grantID && ev.State == "retired" && ev.Reason == "peer_revoked" {
			sawPeerRevoked = true
		}
	}
	if !sawPeerRevoked {
		t.Fatalf("expected source grant_state retired(peer_revoked), got %+v", events)
	}

	// Guard 1 explicit check: if a remote mux peer rejects a C2C OpenStream with
	// muxStatusDenied (which mux.go surfaces as ErrDenied), DialC2C MUST translate it
	// into ErrContainerGrantDenied and NEVER leak pairing ErrDenied!
	denyGID := makeGrantHex('9')
	if _, err := pa.RegisterC2C(3, C2CRegisterRequest{
		Direction: "outbound", TargetPeerID: b.Node.id, SourceGeneration: int64Ptr(4),
		Grant: C2CGrantSpec{GrantID: denyGID, SourcePeerID: a.Node.id, SourceThreadID: srcThread, TargetThreadID: dstThread, TargetPort: 3000, ExpiresAt: exp},
	}); err != nil {
		t.Fatalf("register denyGID: %v", err)
	}
	cliPipe, srvPipe := tcpPair(t)
	srvSess := allocMuxSession(srvPipe, false, a.Node.c2cMuxConfig(false, func(st *muxStream) (bool, bool) {
		st.rejectWithStatus(muxStatusDenied)
		return false, true
	}))
	srvSess.start()
	defer srvSess.Close()

	cliCfg := a.Node.c2cMuxConfig(true, nil)
	a.Node.mu.Lock()
	rA := a.Node.run
	var activeTransport TransportKind
	var activeSlotGen uint64
	if a.Node.tsOnlineLocked(rA, 0) {
		activeTransport = TransportTailscale
		activeSlotGen = rA.ts.gen
	} else if a.Node.lanOnlineLocked(rA, 0) {
		activeTransport = TransportLAN
		activeSlotGen = rA.lan.gen
	}
	cliSess := allocMuxSession(cliPipe, true, cliCfg)
	cliSess.transport = activeTransport
	cliSess.slotGen = activeSlotGen
	denyG := a.Node.containers.active[denyGID]
	a.Node.containers.c2cSessions[cliSess] = c2cSessionMeta{
		grantID:     denyGID,
		regID:       denyG.regID,
		peerID:      b.Node.id,
		direction:   grantDirOutbound,
		policyEpoch: denyG.policyEpoch,
		transport:   activeTransport,
		slotGen:     activeSlotGen,
	}
	a.Node.containers.c2cOutboundByID[denyGID] = []*muxSession{cliSess}
	a.Node.containers.c2cSessionsPeer[b.Node.id]++
	denyG.c2cSessions[cliSess] = struct{}{}
	a.Node.retainGrantLiveAccessLocked(denyG)
	a.Node.mu.unlockQuiet()
	cliSess.start()
	defer cliSess.Close()

	_, err = a.Node.DialC2C(context.Background(), denyGID, srcThread, 4)
	if !errors.Is(err, ErrContainerGrantDenied) || errors.Is(err, ErrDenied) {
		t.Fatalf("Guard 1 violated: expected ErrContainerGrantDenied without pairing ErrDenied, got %v", err)
	}
}

func TestC2CDelayedACKBlockingAndRebuild(t *testing.T) {
	requireUnprivilegedContainerTest(t)
	network := newNetwork()
	a := startNode(t, network, "ack-a", "", "")
	b := startNode(t, network, "ack-b", "", "")
	pairNodes(t, a, b)
	attachMockContainerHost(t, a)
	hostB := attachMockContainerHost(t, b)

	pa := openReadyPolicy(t, a.Node, true, true)
	pb := openReadyPolicy(t, b.Node, true, true)

	gid := makeGrantHex('d')
	exp := time.Now().Add(time.Hour).UnixMilli()
	if _, err := pa.RegisterC2C(2, C2CRegisterRequest{
		Direction: "outbound", TargetPeerID: b.Node.id, SourceGeneration: int64Ptr(1),
		Grant: C2CGrantSpec{GrantID: gid, SourcePeerID: a.Node.id, SourceThreadID: "sa", TargetThreadID: "tb", TargetPort: 5000, ExpiresAt: exp},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := pb.RegisterC2C(2, C2CRegisterRequest{
		Direction: "inbound", TargetPeerID: b.Node.id, TargetGeneration: int64Ptr(2),
		Grant: C2CGrantSpec{GrantID: gid, SourcePeerID: a.Node.id, SourceThreadID: "sa", TargetThreadID: "tb", TargetPort: 5000, ExpiresAt: exp},
	}); err != nil {
		t.Fatal(err)
	}

	// Block first broker dial while second dial succeeds immediately -> proves mux
	// reader is NOT blocked by target broker dial and source waits for target ACK!
	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})
	var callNum atomic.Int32
	hostB.mu.Lock()
	hostB.dialLocalFn = func(ctx context.Context, _ string, _ string, _ int64, _ uint16) (net.Conn, error) {
		n := callNum.Add(1)
		if n == 1 {
			close(firstEntered)
			select {
			case <-releaseFirst:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		c1, c2 := net.Pipe()
		go serveFramedEchoPeer(c2)
		return c1, nil
	}
	hostB.mu.Unlock()

	s1Done := make(chan error, 1)
	var s1 net.Conn
	go func() {
		var err error
		s1, err = a.Node.DialC2C(context.Background(), gid, "sa", 1)
		s1Done <- err
	}()
	select {
	case <-firstEntered:
	case err := <-s1Done:
		t.Fatalf("DialC2C s1 returned before reaching target broker: %v", err)
	}

	// While s1 is still waiting for target broker dial, s2 MUST succeed over the same session!
	s2, err := a.Node.DialC2C(context.Background(), gid, "sa", 1)
	if err != nil {
		t.Fatalf("second stream blocked behind slow broker dial: %v", err)
	}
	// s1 must STILL not have returned yet (delayed ACK invariant!).
	select {
	case err := <-s1Done:
		t.Fatalf("s1 returned before target broker connected: %v", err)
	default:
	}

	// Now invalidate attachment (container rebuild) BEFORE releasing first broker dial!
	if _, err := pb.InvalidateAttachment(3, "tb", 2); err != nil {
		t.Fatalf("InvalidateAttachment: %v", err)
	}
	close(releaseFirst)
	if err := <-s1Done; err == nil {
		s1.Close()
		t.Fatal("late broker connection after attachment rebuild must be discarded")
	}
	_ = s2.Close()
}

func TestC2CFramingHalfCloseAndNoIdleCutoff(t *testing.T) {
	// 1. Open C2C stream survives > 3x halfCloseTimeout (simulating >5m idle) with NO idle kill,
	// while half-closed stream DOES time out cleanly when peer fails to send EOF(6).
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	defer a1.Close()
	defer b2.Close()

	bridgeDone := make(chan struct{})
	go func() {
		defer close(bridgeDone)
		bridgeFramedC2C(a2, b1, 80*time.Millisecond)
	}()

	// Stay fully open and idle for 220ms (> 2.5x halfCloseTimeout): MUST stay alive!
	time.Sleep(220 * time.Millisecond)
	if err := writeTestFrame(a1, ContainerFrameData, []byte("still-alive")); err != nil {
		t.Fatalf("open stream killed while idle: %v", err)
	}
	kind, got, err := readTestFrame(b2)
	if err != nil || kind != ContainerFrameData || string(got) != "still-alive" {
		t.Fatalf("read after idle: kind=%d got=%q err=%v", kind, got, err)
	}

	// Now half-close A -> B cleanly; B still sends two chunks before EOF(6)!
	if err := writeTestFrame(a1, ContainerFrameEOF, nil); err != nil {
		t.Fatalf("write EOF: %v", err)
	}
	kind, _, err = readTestFrame(b2)
	if err != nil || kind != ContainerFrameEOF {
		t.Fatalf("expected EOF on B: kind=%d err=%v", kind, err)
	}
	for _, chunk := range []string{"resp-1", "resp-2"} {
		time.Sleep(30 * time.Millisecond) // Progress refreshes half-close timer!
		if err := writeTestFrame(b2, ContainerFrameData, []byte(chunk)); err != nil {
			t.Fatalf("write half-closed resp: %v", err)
		}
		k, p, err := readTestFrame(a1)
		if err != nil || k != ContainerFrameData || string(p) != chunk {
			t.Fatalf("read half-closed resp: k=%d p=%q err=%v", k, p, err)
		}
	}
	if err := writeTestFrame(b2, ContainerFrameEOF, nil); err != nil {
		t.Fatalf("write B EOF: %v", err)
	}
	kind, _, err = readTestFrame(a1)
	if err != nil || kind != ContainerFrameEOF {
		t.Fatalf("expected EOF on A: kind=%d err=%v", kind, err)
	}
	select {
	case <-bridgeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("clean half-closed C2C bridge did not exit")
	}

	// 2. Wedged half-closed stream DOES abort cleanly after halfCloseTimeout!
	c1, c2 := net.Pipe()
	d1, d2 := net.Pipe()
	defer c1.Close()
	defer d2.Close()
	wedgedDone := make(chan struct{})
	go func() {
		defer close(wedgedDone)
		bridgeFramedC2C(c2, d1, 60*time.Millisecond)
	}()
	if err := writeTestFrame(c1, ContainerFrameEOF, nil); err != nil {
		t.Fatal(err)
	}
	if k, _, err := readTestFrame(d2); err != nil || k != ContainerFrameEOF {
		t.Fatalf("expected EOF on d2: %d %v", k, err)
	}
	// Peer D never sends EOF(6) -> half-close timeout must abort cleanly!
	select {
	case <-wedgedDone:
	case <-time.After(2 * time.Second):
		t.Fatal("wedged half-closed C2C stream did not time out")
	}

	// 3. Data after EOF(6) and oversized payload (>32 KiB) abort immediately!
	e1, e2 := net.Pipe()
	f1, f2 := net.Pipe()
	defer e1.Close()
	defer f2.Close()
	badDone := make(chan struct{})
	go func() {
		defer close(badDone)
		bridgeFramedC2C(e2, f1, 5*time.Second)
	}()
	if err := writeTestFrame(e1, ContainerFrameEOF, nil); err != nil {
		t.Fatal(err)
	}
	if k, _, err := readTestFrame(f2); err != nil || k != ContainerFrameEOF {
		t.Fatal(err)
	}
	_ = writeTestFrame(e1, ContainerFrameData, []byte("illegal-after-eof"))
	select {
	case <-badDone:
	case <-time.After(2 * time.Second):
		t.Fatal("data after EOF did not abort bridge")
	}
}

func TestC2CPerPeerStreamCapIs64AndDiscoveryValidation(t *testing.T) {
	requireUnprivilegedContainerTest(t)
	// Verify per-peer cap = 64 lets two sibling grants each hold 32 streams without starving each other.
	network := newNetwork()
	a := startNode(t, network, "cap-a", "", "")
	b := startNode(t, network, "cap-b", "", "")
	pairNodes(t, a, b)
	attachMockContainerHost(t, a)
	attachMockContainerHost(t, b)
	pa := openReadyPolicy(t, a.Node, true, true)
	pb := openReadyPolicy(t, b.Node, true, true)

	exp := time.Now().Add(time.Hour).UnixMilli()
	g1 := makeGrantHex('1')
	g2 := makeGrantHex('2')
	for i, gid := range []string{g1, g2} {
		seq := uint64(2 + i)
		if _, err := pa.RegisterC2C(seq, C2CRegisterRequest{
			Direction: "outbound", TargetPeerID: b.Node.id, SourceGeneration: int64Ptr(1),
			Grant: C2CGrantSpec{GrantID: gid, SourcePeerID: a.Node.id, SourceThreadID: "s", TargetThreadID: "t", TargetPort: uint16(4100 + i), ExpiresAt: exp},
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := pb.RegisterC2C(seq, C2CRegisterRequest{
			Direction: "inbound", TargetPeerID: b.Node.id, TargetGeneration: int64Ptr(1),
			Grant: C2CGrantSpec{GrantID: gid, SourcePeerID: a.Node.id, SourceThreadID: "s", TargetThreadID: "t", TargetPort: uint16(4100 + i), ExpiresAt: exp},
		}); err != nil {
			t.Fatal(err)
		}
	}

	var opened []net.Conn
	defer func() {
		for _, c := range opened {
			_ = c.Close()
		}
	}()
	for _, gid := range []string{g1, g2} {
		for range maxC2CStreamsPerGrant {
			s, err := a.Node.DialC2C(context.Background(), gid, "s", 1)
			if err != nil {
				t.Fatalf("grant %s failed before 32 streams (opened=%d): %v", gid[:4], len(opened), err)
			}
			opened = append(opened, s)
		}
	}
	if len(opened) != maxC2CStreamsPerPeer {
		t.Fatalf("opened %d streams, want %d", len(opened), maxC2CStreamsPerPeer)
	}
	// 33rd stream on g1 hits per-grant cap (32) cleanly.
	if extra, err := a.Node.DialC2C(context.Background(), g1, "s", 1); !errors.Is(err, ErrContainerBusy) {
		if extra != nil {
			extra.Close()
		}
		t.Fatalf("expected ErrContainerBusy over per-grant cap, got %v", err)
	}

	// Persistent discovery parser validation: malformed/duplicate/chunked/close responses fail closed.
	r, err := a.Node.currentRun()
	if err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"version":1,"instance_id":%q,"name":"B"}`, b.Node.id)
	badResponses := []struct {
		name string
		raw  string
	}{
		{"missing_header", fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)},
		{"duplicate_header", fmt.Sprintf("HTTP/1.1 200 OK\r\nNoli-C2C: 1\r\nNoli-C2C: 1\r\nContent-Length: %d\r\n\r\n%s", len(body), body)},
		{"chunked", "HTTP/1.1 200 OK\r\nNoli-C2C: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"},
		{"connection_close", fmt.Sprintf("HTTP/1.1 200 OK\r\nNoli-C2C: 1\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", len(body), body)},
		{"wrong_version", fmt.Sprintf("HTTP/1.1 200 OK\r\nNoli-C2C: 2\r\nContent-Length: %d\r\n\r\n%s", len(body), body)},
	}
	for _, tc := range badResponses {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				tcConn := tls.Server(c, b.Node.run.serverTLS())
				if tcConn.Handshake() != nil {
					return
				}
				_, _ = readBoundedHTTPHeader(bufio.NewReader(tcConn))
				_, _ = io.WriteString(tcConn, tc.raw)
			}()
			raw, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			tlsConn := tls.Client(raw, r.clientTLS(b.Node.identity.Leaf.RawSubjectPublicKeyInfo))
			defer tlsConn.Close()
			if err := tlsConn.Handshake(); err != nil {
				t.Fatal(err)
			}
			if _, err := persistentDiscoveryAndConnect(tlsConn, b.Node.id, headerNoliC2C, "/v1/container-c2c"); err == nil {
				t.Fatalf("%s unexpectedly accepted", tc.name)
			}
		})
	}
}

func TestSSHContainerLocalRemoteAndLocalOnly(t *testing.T) {
	requireUnprivilegedContainerTest(t)
	// 1. Remote container SSH with % thread ID (via 24-hex target_slug) and 0->1 / 1->0 grant_state events!
	network := newNetwork()
	a := startNode(t, network, "sshc-a", "", "")
	b := startNode(t, network, "sshc-b", "", "")
	pairNodes(t, a, b)
	attachMockContainerHost(t, a)
	attachMockContainerHost(t, b)

	pa := openReadyPolicy(t, a.Node, false, false) // Outbound editor works WITHOUT local broker readiness!
	pb := openReadyPolicy(t, b.Node, false, true)

	threadID := "delegated%3Aeditor%2Fworkspace%2542"
	slug := ContainerThreadSlug(threadID)
	exp := time.Now().Add(time.Hour).UnixMilli()

	if _, err := pa.RegisterEditor(2, EditorRegisterRequest{
		GrantID:        "ed-out-1",
		Direction:      "outbound",
		SourcePeerID:   a.Node.id,
		TargetPeerID:   b.Node.id,
		TargetThreadID: threadID,
		TargetSlug:     slug,
		ExpiresAt:      exp,
	}); err != nil {
		t.Fatalf("outbound editor_register: %v", err)
	}
	if _, err := pb.RegisterEditor(2, EditorRegisterRequest{
		GrantID:          "ed-in-1",
		Direction:        "inbound",
		SourcePeerID:     a.Node.id,
		TargetPeerID:     b.Node.id,
		TargetThreadID:   threadID,
		TargetSlug:       slug,
		TargetGeneration: int64Ptr(9),
		ExpiresAt:        exp,
	}); err != nil {
		t.Fatalf("inbound editor_register: %v", err)
	}

	// Verify SSHInfo for self works offline too!
	selfInfo, err := b.Node.SSHInfo(b.Node.id)
	if err != nil || !strings.HasPrefix(selfInfo.HostKey, "ssh-ed25519 ") {
		t.Fatalf("self SSHInfo failed: %+v %v", selfInfo, err)
	}
	bPubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(selfInfo.HostKey))
	if err != nil {
		t.Fatal(err)
	}

	conn1, err := a.Node.DialContainerSSH(b.Node.id, slug)
	if err != nil {
		t.Fatalf("DialContainerSSH: %v", err)
	}
	cc, chans, reqs, err := ssh.NewClientConn(conn1, "noli-test", &ssh.ClientConfig{
		User:            "noli",
		HostKeyCallback: ssh.FixedHostKey(bPubKey),
	})
	if err != nil {
		conn1.Close()
		t.Fatalf("NewClientConn: %v", err)
	}
	client := ssh.NewClient(cc, chans, reqs)
	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, err := sess.Output("id")
	if err != nil {
		t.Fatalf("remote container ssh exec: %v", err)
	}
	if want := fmt.Sprintf("thread=%s gen=9", threadID); string(out) != want {
		t.Fatalf("got %q, want %q", out, want)
	}
	_ = sess.Close()

	// Verify 0 -> 1 attached event emitted on BOTH source and target policy sessions!
	await(t, func() bool {
		ev, _ := pb.DrainEvents()
		for _, e := range ev {
			if e.GrantID == "ed-in-1" && e.State == "attached" {
				return true
			}
		}
		return false
	})
	await(t, func() bool {
		ev, _ := pa.DrainEvents()
		for _, e := range ev {
			if e.GrantID == "ed-out-1" && e.State == "attached" {
				return true
			}
		}
		return false
	})

	// Close SSH client -> verify 1 -> 0 detached event emitted!
	_ = client.Close()
	await(t, func() bool {
		ev, _ := pb.DrainEvents()
		for _, e := range ev {
			if e.GrantID == "ed-in-1" && e.State == "detached" {
				return true
			}
		}
		return false
	})
	await(t, func() bool {
		ev, _ := pa.DrainEvents()
		for _, e := range ev {
			if e.GrantID == "ed-out-1" && e.State == "detached" {
				return true
			}
		}
		return false
	})

	// 2. Disconnect and Suspend MUST leave active local editor SSH & container_policy intact,
	// while Logout tears down active local editor SSH and preserves retired(logout) event!
	locThread := "local%3Asurvive%2Fdisconnect"
	locSlug := ContainerThreadSlug(locThread)
	if _, err := pb.RegisterEditor(3, EditorRegisterRequest{
		GrantID:          "ed-local-survive",
		Direction:        "local",
		SourcePeerID:     b.Node.id,
		TargetPeerID:     b.Node.id,
		TargetThreadID:   locThread,
		TargetSlug:       locSlug,
		TargetGeneration: int64Ptr(11),
		ExpiresAt:        exp,
	}); err != nil {
		t.Fatalf("local editor_register on b: %v", err)
	}
	locCli, locSrv := tcpPair(t)
	locServeDone := make(chan error, 1)
	go func() {
		locServeDone <- b.Node.ServeLocalContainerSSH(context.Background(), locSrv, bufio.NewReader(locSrv), locSlug, nil)
	}()
	lccSurv, lchansSurv, lreqsSurv, err := ssh.NewClientConn(locCli, "local-survive", &ssh.ClientConfig{
		User:            "noli",
		HostKeyCallback: ssh.FixedHostKey(bPubKey),
	})
	if err != nil {
		t.Fatalf("local SSH before disconnect: %v", err)
	}
	lclientSurv := ssh.NewClient(lccSurv, lchansSurv, lreqsSurv)

	// Disconnect networking on b -> local editor SSH and container_policy MUST remain alive!
	if err := b.Node.Disconnect(); err != nil {
		t.Fatalf("Disconnect on b: %v", err)
	}
	select {
	case <-pb.Fenced():
		t.Fatal("Disconnect fenced container_policy and broke local editor access")
	default:
	}
	sSurv, err := lclientSurv.NewSession()
	if err != nil {
		t.Fatalf("local SSH NewSession after Disconnect failed: %v", err)
	}
	outSurv, err := sSurv.Output("ok")
	if err != nil || string(outSurv) != fmt.Sprintf("thread=%s gen=11", locThread) {
		t.Fatalf("local SSH exec after Disconnect: out=%q err=%v", outSurv, err)
	}
	_ = sSurv.Close()

	// Suspend on b -> local editor SSH and container_policy MUST still remain alive!
	if err := b.Node.Suspend(context.Background()); err != nil {
		t.Fatalf("Suspend on b: %v", err)
	}
	sSurv2, err := lclientSurv.NewSession()
	if err != nil {
		t.Fatalf("local SSH NewSession after Suspend failed: %v", err)
	}
	outSurv2, err := sSurv2.Output("ok2")
	if err != nil || string(outSurv2) != fmt.Sprintf("thread=%s gen=11", locThread) {
		t.Fatalf("local SSH exec after Suspend: out=%q err=%v", outSurv2, err)
	}
	_ = sSurv2.Close()

	// Logout on b WITH active local SSH -> closes local SSH immediately AND preserves retired(logout) event!
	if err := b.Node.Logout(); err != nil {
		t.Fatalf("Logout on b: %v", err)
	}
	select {
	case <-locServeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Logout did not close active local SSH session")
	}
	_ = lclientSurv.Close()
	logoutEvents, overflow := pb.DrainEvents()
	if overflow {
		t.Fatal("unexpected overflow on Logout")
	}
	sawLogoutRetired := false
	for _, ev := range logoutEvents {
		if ev.GrantID == "ed-local-survive" && ev.State == "retired" && ev.Reason == "logout" {
			sawLogoutRetired = true
		}
	}
	if !sawLogoutRetired {
		t.Fatalf("Logout wiped retired(logout) policy event before flush: got %+v", logoutEvents)
	}

	// 3. --local-only mode enforced directly inside mesh.Node!
	dir := privateTemp(t)
	statePath := filepath.Join(dir, "state")
	// Seed saved disk state with Enabled: true to prove --local-only preserves it without activating.
	seed, err := Open(statePath, "local-only", nil)
	if err != nil {
		t.Fatal(err)
	}
	seed.mu.Lock()
	seed.disk.Enabled = true
	seed.disk.TailscaleEnabled = true
	if err := seed.store.save(seed.disk); err != nil {
		seed.mu.unlockQuiet()
		t.Fatal(err)
	}
	seedID := seed.id
	seed.mu.unlockQuiet()
	seed.Close()

	localMock := newMockContainerHost(nil)
	lo, err := Open(statePath, "local-only", localMock, WithLocalOnly())
	if err != nil {
		t.Fatalf("Open WithLocalOnly: %v", err)
	}
	defer lo.Close()
	lo.mu.Lock()
	lo.ensureContainersLocked().allowWindows = true
	lo.mu.unlockQuiet()

	st := lo.Status()
	if st.Enabled || st.State != "disabled" || st.InstanceID != seedID {
		t.Fatalf("local-only status should report disabled with preserved identity, got %+v", st)
	}
	loCaps := lo.ContainerCapabilities()
	if loCaps.DesktopIPC != DesktopIPCVersion || loCaps.C2CAPI != 0 || loCaps.ContainerSSHAPI != ContainerSSHAPI {
		t.Fatalf("local-only capabilities should omit C2CAPI and advertise ContainerSSHAPI: %+v", loCaps)
	}

	// Verify ALL remote RPCs fail closed with ErrLocalOnly!
	otherID := makeGrantHex('f')
	pubName := "testname"
	remoteCalls := []struct {
		name string
		err  error
	}{
		{"Enable", lo.Enable(true)},
		{"Disconnect", lo.Disconnect()},
		{"EnableWithAuthKey", lo.EnableWithAuthKey("tskey-auth-123")},
		{"SetControlServer", lo.SetControlServer("https://hs.example.com")},
		{"TailscaleSignOut", lo.TailscaleSignOut()},
		{"SetLANEnabled", lo.SetLANEnabled(true)},
		{"TrustLANNetwork", lo.TrustLANNetwork(otherID, "home")},
		{"ForgetLANNetwork", lo.ForgetLANNetwork(otherID)},
		{"OpenPairingWindow", func() error { _, e := lo.OpenPairingWindow(time.Minute); return e }()},
		{"ClosePairingWindow", lo.ClosePairingWindow()},
		{"SetLANPeers", lo.SetLANPeers([]byte("[]"))},
		{"DiscoverLAN", lo.DiscoverLAN()},
		{"Discover", lo.Discover()},
		{"StartPair", func() error { _, e := lo.StartPair(otherID); return e }()},
		{"DecidePair", lo.DecidePair(otherID, "confirm")},
		{"ApprovePair", lo.ApprovePair(otherID, RoleControl)},
		{"SetFriends", lo.SetFriends(true, &pubName)},
		{"Dial", func() error { _, e := lo.Dial(otherID); return e }()},
		{"DialBulk", func() error { _, e := lo.DialBulk(otherID); return e }()},
		{"DialForwarded", func() error { _, e := lo.DialForwarded(otherID); return e }()},
		{"DialSSH", func() error { _, e := lo.DialSSH(otherID); return e }()},
		{"DialShare", func() error { _, e := lo.DialShare(otherID); return e }()},
		{"ContextRequest", func() error {
			_, e := lo.ContextRequest(context.Background(), otherID, []byte(`{"op":"inspect","reference_id":"r"}`))
			return e
		}()},
		{"WaitServer", lo.WaitServer(context.Background(), otherID)},
		{"Resume", lo.Resume()},
		{"RemoteSSHInfo", func() error { _, e := lo.SSHInfo(otherID); return e }()},
		{"DialC2C", func() error { _, e := lo.DialC2C(context.Background(), makeGrantHex('e'), "t", 1); return e }()},
		{"RemoteDialContainerSSH", func() error { _, e := lo.DialContainerSSH(otherID, slug); return e }()},
	}
	for _, tc := range remoteCalls {
		if !errors.Is(tc.err, ErrLocalOnly) {
			t.Errorf("local-only %s: got %v, want ErrLocalOnly", tc.name, tc.err)
		}
	}

	// Self SSHInfo and local editor SSH MUST SUCCEED in --local-only mode (h.run == nil)!
	loInfo, err := lo.SSHInfo(lo.id)
	if err != nil || !strings.HasPrefix(loInfo.HostKey, "ssh-ed25519 ") {
		t.Fatalf("local-only self SSHInfo failed: %+v %v", loInfo, err)
	}
	loPol := openReadyPolicy(t, lo, false, true)
	// Remote c2c_register and remote editor_register must fail with ErrLocalOnly!
	if _, err := loPol.RegisterC2C(2, C2CRegisterRequest{
		Direction: "outbound", TargetPeerID: otherID, SourceGeneration: int64Ptr(1),
		Grant: C2CGrantSpec{GrantID: makeGrantHex('9'), SourcePeerID: lo.id, SourceThreadID: "s", TargetThreadID: "t", TargetPort: 3000, ExpiresAt: exp},
	}); !errors.Is(err, ErrLocalOnly) {
		t.Fatalf("local-only c2c_register: got %v, want ErrLocalOnly", err)
	}
	if _, err := loPol.RegisterEditor(3, EditorRegisterRequest{
		GrantID: "ed-remote", Direction: "outbound", SourcePeerID: lo.id, TargetPeerID: otherID, TargetThreadID: "t", ExpiresAt: exp,
	}); !errors.Is(err, ErrLocalOnly) {
		t.Fatalf("local-only remote editor_register: got %v, want ErrLocalOnly", err)
	}
	// Local editor_register + ServeLocalContainerSSH succeeds!
	if _, err := loPol.RegisterEditor(4, EditorRegisterRequest{
		GrantID: "ed-local", Direction: "local", SourcePeerID: lo.id, TargetPeerID: lo.id,
		TargetThreadID: threadID, TargetSlug: slug, TargetGeneration: int64Ptr(3), ExpiresAt: exp,
	}); err != nil {
		t.Fatalf("local-only local editor_register: %v", err)
	}
	cClient, cServer := tcpPair(t)
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- lo.ServeLocalContainerSSH(context.Background(), cServer, bufio.NewReader(cServer), slug, func(id, gotSlug string) error {
			if id != lo.id || gotSlug != slug {
				return errors.New("ack mismatch")
			}
			return nil
		})
	}()
	loKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(loInfo.HostKey))
	if err != nil {
		t.Fatal(err)
	}
	lcc, lchans, lreqs, err := ssh.NewClientConn(cClient, "local", &ssh.ClientConfig{
		User:            "noli",
		HostKeyCallback: ssh.FixedHostKey(loKey),
	})
	if err != nil {
		t.Fatalf("local container SSH handshake failed: %v", err)
	}
	lclient := ssh.NewClient(lcc, lchans, lreqs)
	lsess, err := lclient.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	lout, err := lsess.Output("echo hi")
	if err != nil || string(lout) != fmt.Sprintf("thread=%s gen=3", threadID) {
		t.Fatalf("local container SSH exec: out=%q err=%v", lout, err)
	}
	_ = lsess.Close()
	_ = lclient.Close()
	if err := <-serveErr; err != nil {
		t.Fatalf("ServeLocalContainerSSH: %v", err)
	}

	// Verify saved disk state preserved Enabled: true untouched!
	rawState, err := os.ReadFile(filepath.Join(statePath, "state.json"))
	if err != nil || !bytes.Contains(rawState, []byte(`"enabled":true`)) {
		t.Fatalf("local-only mode corrupted saved remote config: err=%v", err)
	}

	// Logout rotates identity and terminally retires local editor grants.
	if err := lo.Logout(); err != nil {
		t.Fatalf("local-only Logout: %v", err)
	}
	if lo.Status().InstanceID == seedID {
		t.Fatal("Logout did not rotate local identity")
	}
}

func TestSSHContainerRemoteBindSlugAndSetupCancel(t *testing.T) {
	requireUnprivilegedContainerTest(t)
	network := newNetwork()
	a := startNode(t, network, "bind-a", "", "")
	b := startNode(t, network, "bind-b", "", "")
	pairNodes(t, a, b)
	attachMockContainerHost(t, a)
	attachMockContainerHost(t, b)
	pa := openReadyPolicy(t, a.Node, true, true)
	pb := openReadyPolicy(t, b.Node, true, true)

	threadID := "remote%3Aslug%2Fcheck"
	slug := ContainerThreadSlug(threadID)
	exp := time.Now().Add(time.Hour).UnixMilli()

	// 1. Remote SSH ACK missing or mismatched target_slug MUST be rejected by DialContainerSSH!
	a.Node.mu.Lock()
	origAddr := ""
	outPair := a.Node.disk.Outgoing[b.Node.id]
	a.Node.mu.unlockQuiet()
	network.mu.Lock()
	origAddr = network.addresses[outPair.PeerID]
	network.mu.Unlock()
	if _, err := pa.RegisterEditor(2, EditorRegisterRequest{
		GrantID:        "ed-slug-check",
		Direction:      "outbound",
		SourcePeerID:   a.Node.id,
		TargetPeerID:   b.Node.id,
		TargetThreadID: threadID,
		TargetSlug:     slug,
		ExpiresAt:      exp,
	}); err != nil {
		t.Fatalf("register ed-slug-check: %v", err)
	}
	for _, tc := range []struct {
		name string
		ack  string
	}{
		{"missing_slug", `{"version":1,"ok":true}` + "\n"},
		{"mismatched_slug", fmt.Sprintf(`{"version":1,"ok":true,"target_slug":%q}`+"\n", strings.Repeat("0", 24))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				tcConn := tls.Server(c, b.Node.run.serverTLS())
				if tcConn.Handshake() != nil {
					return
				}
				br := bufio.NewReader(tcConn)
				_, _ = readBoundedHTTPHeader(br)
				body := fmt.Sprintf(`{"version":1,"instance_id":%q,"name":"B"}`+"\n", b.Node.id)
				_, _ = fmt.Fprintf(tcConn, "HTTP/1.1 200 OK\r\nNoli-Container-SSH: 1\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
				_, _ = readBoundedHTTPHeader(br)
				_, _ = io.WriteString(tcConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				_, _ = readLine(br, maxWireLine)
				_, _ = io.WriteString(tcConn, tc.ack)
			}()
			network.mu.Lock()
			network.addresses[outPair.PeerID] = ln.Addr().String()
			network.mu.Unlock()
			c, err := a.Node.DialContainerSSH(b.Node.id, slug)
			if c != nil {
				c.Close()
			}
			if !errors.Is(err, ErrContainerValidation) {
				t.Fatalf("DialContainerSSH(%s): got %v, want ErrContainerValidation", tc.name, err)
			}
		})
	}
	network.mu.Lock()
	network.addresses[outPair.PeerID] = origAddr
	network.mu.Unlock()

	// 2. Concurrent inbound C2C binds respect maxC2CSessionsPerGrant = 2 without overshooting!
	gid := makeGrantHex('7')
	if _, err := pa.RegisterC2C(3, C2CRegisterRequest{
		Direction: "outbound", TargetPeerID: b.Node.id, SourceGeneration: int64Ptr(1),
		Grant: C2CGrantSpec{GrantID: gid, SourcePeerID: a.Node.id, SourceThreadID: "s", TargetThreadID: "t", TargetPort: 3123, ExpiresAt: exp},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := pb.RegisterC2C(2, C2CRegisterRequest{
		Direction: "inbound", TargetPeerID: b.Node.id, TargetGeneration: int64Ptr(1),
		Grant: C2CGrantSpec{GrantID: gid, SourcePeerID: a.Node.id, SourceThreadID: "s", TargetThreadID: "t", TargetPort: 3123, ExpiresAt: exp},
	}); err != nil {
		t.Fatal(err)
	}
	rA, err := a.Node.currentRun()
	if err != nil {
		t.Fatal(err)
	}

	const parallelBinds = 6
	var (
		wg       sync.WaitGroup
		okCount  atomic.Int32
		busyCnt  atomic.Int32
		holdMu   sync.Mutex
		heldConn []net.Conn
	)
	for range parallelBinds {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, _, _, err := a.Node.dialCandidateRoutes(context.Background(), rA, b.Node.id, outPair.PeerID, outPair.SPKI, false)
			if err != nil {
				return
			}
			br, err := persistentDiscoveryAndConnect(c, b.Node.id, headerNoliC2C, "/v1/container-c2c")
			if err != nil {
				c.Close()
				return
			}
			_ = writeBoundedWireJSON(c, c2cBindRequest{
				Protocol:       ContainerC2CProto,
				GrantID:        gid,
				SourceThreadID: "s",
				TargetThreadID: "t",
				TargetPort:     3123,
			})
			ack, err := readContainerBindAck(br)
			if err != nil {
				c.Close()
				return
			}
			if ack.OK {
				okCount.Add(1)
				holdMu.Lock()
				heldConn = append(heldConn, c)
				holdMu.Unlock()
			} else {
				if ack.Code == "busy" {
					busyCnt.Add(1)
				}
				c.Close()
			}
		}()
	}
	wg.Wait()
	// Wait briefly for server goroutines to finish transferring post-ACK pending slots
	// into active mux sessions while continuously checking the combined cap.
	var inSessions, pendingGlobal int
	capDeadline := time.Now().Add(2 * time.Second)
	for {
		b.Node.mu.Lock()
		inSessions = len(b.Node.containers.c2cInboundByID[gid])
		pendingGlobal = b.Node.containers.c2cPendingSessionsGlobal
		b.Node.mu.unlockQuiet()
		if inSessions+pendingGlobal > maxC2CSessionsPerGrant {
			t.Fatalf("inbound C2C session cap overshot: inSessions=%d pendingGlobal=%d (max=%d) ok=%d busy=%d",
				inSessions, pendingGlobal, maxC2CSessionsPerGrant, okCount.Load(), busyCnt.Load())
		}
		if pendingGlobal == 0 || !time.Now().Before(capDeadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if inSessions > maxC2CSessionsPerGrant || pendingGlobal != 0 {
		t.Fatalf("inbound C2C session cap overshot: inSessions=%d (max=%d) pendingGlobal=%d ok=%d busy=%d",
			inSessions, maxC2CSessionsPerGrant, pendingGlobal, okCount.Load(), busyCnt.Load())
	}
	holdMu.Lock()
	for _, c := range heldConn {
		_ = c.Close()
	}
	holdMu.Unlock()

	// 3. Renewal keeps an active C2C stream open past its initial expires_at!
	var clockMu sync.Mutex
	curNow := time.Date(2027, 2, 1, 12, 0, 0, 0, time.UTC)
	for _, n := range []*Node{a.Node, b.Node} {
		n.mu.Lock()
		n.containers.expirySlice = 20 * time.Millisecond
		n.containers.nowFn = func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return curNow
		}
		n.mu.unlockQuiet()
	}
	renGID := makeGrantHex('8')
	initExp := curNow.Add(5 * time.Minute).UnixMilli()
	if _, err := pa.RegisterC2C(4, C2CRegisterRequest{
		Direction: "outbound", TargetPeerID: b.Node.id, SourceGeneration: int64Ptr(1),
		Grant: C2CGrantSpec{GrantID: renGID, SourcePeerID: a.Node.id, SourceThreadID: "rs", TargetThreadID: "rt", TargetPort: 3200, ExpiresAt: initExp},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := pb.RegisterC2C(3, C2CRegisterRequest{
		Direction: "inbound", TargetPeerID: b.Node.id, TargetGeneration: int64Ptr(1),
		Grant: C2CGrantSpec{GrantID: renGID, SourcePeerID: a.Node.id, SourceThreadID: "rs", TargetThreadID: "rt", TargetPort: 3200, ExpiresAt: initExp},
	}); err != nil {
		t.Fatal(err)
	}
	rs, err := a.Node.DialC2C(context.Background(), renGID, "rs", 1)
	if err != nil {
		t.Fatalf("DialC2C before renewal: %v", err)
	}
	defer rs.Close()
	extExp := curNow.Add(30 * time.Minute).UnixMilli()
	if _, err := pa.RenewGrant(5, GrantRenewRequest{GrantID: renGID, ExpiresAt: extExp}); err != nil {
		t.Fatalf("source renew: %v", err)
	}
	if _, err := pb.RenewGrant(4, GrantRenewRequest{GrantID: renGID, ExpiresAt: extExp}); err != nil {
		t.Fatalf("target renew: %v", err)
	}
	// Jump wall clock past initial 5m expiry (but before 30m renewed expiry) -> stream stays alive!
	clockMu.Lock()
	curNow = curNow.Add(10 * time.Minute)
	clockMu.Unlock()
	time.Sleep(60 * time.Millisecond)
	if err := writeTestFrame(rs, ContainerFrameData, []byte("post-renew")); err != nil {
		t.Fatalf("active stream closed despite renewal: %v", err)
	}
	kind, got, err := readTestFrame(rs)
	if err != nil || kind != ContainerFrameData || string(got) != "post-renew" {
		t.Fatalf("post-renew echo: kind=%d got=%q err=%v", kind, got, err)
	}
	// Now jump past 30m renewed expiry -> stream closes automatically via wall-clock slice timer!
	clockMu.Lock()
	curNow = curNow.Add(25 * time.Minute)
	clockMu.Unlock()
	await(t, func() bool {
		a.Node.mu.Lock()
		_, active := a.Node.containers.active[renGID]
		a.Node.mu.unlockQuiet()
		return !active
	})
	_ = rs.Close()

	// 4. Stalled discovery peer during DialContainerSSH is interrupted immediately on grant revoke!
	stallLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stallLn.Close()
	stallAccepted := make(chan struct{}, 1)
	stallRelease := make(chan struct{})
	defer close(stallRelease)
	go func() {
		c, err := stallLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		tcConn := tls.Server(c, b.Node.run.serverTLS())
		if tcConn.Handshake() != nil {
			return
		}
		select {
		case stallAccepted <- struct{}{}:
		default:
		}
		<-stallRelease
	}()
	stallSlug := ContainerThreadSlug("stall%3Atest")
	if _, err := pa.RegisterEditor(6, EditorRegisterRequest{
		GrantID:        "ed-stall-revoke",
		Direction:      "outbound",
		SourcePeerID:   a.Node.id,
		TargetPeerID:   b.Node.id,
		TargetThreadID: "stall%3Atest",
		TargetSlug:     stallSlug,
		ExpiresAt:      curNow.Add(time.Hour).UnixMilli(),
	}); err != nil {
		t.Fatal(err)
	}
	// Redirect b's peer address on the test network to our stalling TLS listener!
	network.mu.Lock()
	network.addresses[outPair.PeerID] = stallLn.Addr().String()
	network.mu.Unlock()
	dialDone := make(chan error, 1)
	go func() {
		c, err := a.Node.DialContainerSSH(b.Node.id, stallSlug)
		if c != nil {
			c.Close()
		}
		dialDone <- err
	}()
	select {
	case <-stallAccepted:
	case <-time.After(3 * time.Second):
		t.Fatal("stalling TLS listener did not receive DialContainerSSH")
	}
	startRevoke := time.Now()
	if _, err := pa.RevokeGrant(7, "ed-stall-revoke"); err != nil {
		t.Fatalf("RevokeGrant during stalled discovery: %v", err)
	}
	select {
	case err := <-dialDone:
		if err == nil {
			t.Fatal("DialContainerSSH unexpectedly succeeded against stalling peer")
		}
		if elapsed := time.Since(startRevoke); elapsed > 2*time.Second {
			t.Fatalf("stalled DialContainerSSH took %v to cancel after grant revoke", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stalled DialContainerSSH did not interrupt on grant revoke")
	}

	// 5. Blocked source local broker write during BridgeC2C MUST tear down immediately on grant
	// revocation and recover all C2C stream permits (C2 R2 #1)!
	network.mu.Lock()
	network.addresses[outPair.PeerID] = origAddr
	network.mu.Unlock()
	for _, n := range []*Node{a.Node, b.Node} {
		n.mu.Lock()
		n.containers.nowFn = nil
		n.mu.unlockQuiet()
	}
	// Make target broker proactively push a frame into the C2C stream so source BridgeC2C
	// blocks writing to the stalled local broker pipe while the reverse pump blocks reading it.
	mockDone := make(chan struct{})
	t.Cleanup(func() { close(mockDone) })
	hostB := attachMockContainerHost(t, b)
	hostB.dialLocalFn = func(_ context.Context, _, _ string, _ int64, _ uint16) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			_ = writeTestFrame(c2, ContainerFrameData, []byte("block-source-broker-write"))
			<-mockDone
		}()
		return c1, nil
	}
	stallBrkGID := makeGrantHex('a')
	freshExp := time.Now().Add(time.Hour).UnixMilli()
	if _, err := pa.RegisterC2C(8, C2CRegisterRequest{
		Direction: "outbound", TargetPeerID: b.Node.id, SourceGeneration: int64Ptr(1),
		Grant: C2CGrantSpec{GrantID: stallBrkGID, SourcePeerID: a.Node.id, SourceThreadID: "sb", TargetThreadID: "tb", TargetPort: 3333, ExpiresAt: freshExp},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := pb.RegisterC2C(5, C2CRegisterRequest{
		Direction: "inbound", TargetPeerID: b.Node.id, TargetGeneration: int64Ptr(1),
		Grant: C2CGrantSpec{GrantID: stallBrkGID, SourcePeerID: a.Node.id, SourceThreadID: "sb", TargetThreadID: "tb", TargetPort: 3333, ExpiresAt: freshExp},
	}); err != nil {
		t.Fatal(err)
	}
	stBlocked, err := a.Node.DialC2C(context.Background(), stallBrkGID, "sb", 1)
	if err != nil {
		t.Fatalf("DialC2C stallBrkGID: %v", err)
	}
	// Unbuffered net.Pipe whose peer side NEVER reads or writes -> BridgeC2C blocks on write AND read!
	localBrokerSide, stalledPeer := net.Pipe()
	defer stalledPeer.Close()
	bridgeFinished := make(chan struct{})
	go func() {
		defer close(bridgeFinished)
		defer stBlocked.Close()
		defer localBrokerSide.Close()
		BridgeC2C(localBrokerSide, stBlocked)
	}()
	time.Sleep(40 * time.Millisecond)

	if _, err := pa.RevokeGrant(9, stallBrkGID); err != nil {
		t.Fatalf("RevokeGrant stallBrkGID: %v", err)
	}
	select {
	case <-bridgeFinished:
	case <-time.After(2 * time.Second):
		t.Fatal("BridgeC2C hung on stalled local broker socket after source grant revocation")
	}
	await(t, func() bool {
		a.Node.mu.Lock()
		defer a.Node.mu.unlockQuiet()
		return a.Node.containers.c2cStreamsGlobal == 0 && a.Node.containers.c2cStreamsPeer[b.Node.id] == 0
	})
}
