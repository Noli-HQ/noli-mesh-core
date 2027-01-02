package desktop

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Noli-HQ/noli-mesh-core/internal/sshhost"
	"github.com/Noli-HQ/noli-mesh-core/mesh"
	"golang.org/x/crypto/ssh"
)

func startMockRestrictedBroker(t *testing.T, dir string) (string, *atomic.Int32) {
	t.Helper()
	path := filepath.Join(dir, "broker.sock")
	ln, err := listenControl(path)
	if err != nil {
		t.Fatalf("listen mock broker: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	var calls atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				reader := bufio.NewReader(conn)
				line, err := readLine(reader, maxBrokerExecReqLine)
				if err != nil {
					return
				}
				var req struct {
					Version    int      `json:"version"`
					Op         string   `json:"op"`
					Purpose    string   `json:"purpose"`
					Framed     bool     `json:"framed"`
					ThreadID   string   `json:"thread_id"`
					Generation int64    `json:"generation"`
					TargetPort uint16   `json:"target_port"`
					Shell      bool     `json:"shell"`
					Command    string   `json:"command"`
					TTY        bool     `json:"tty"`
					Cols       uint16   `json:"cols"`
					Rows       uint16   `json:"rows"`
					Env        []string `json:"env"`
				}
				if json.Unmarshal(line, &req) != nil || req.Version != 1 {
					_, _ = io.WriteString(conn, `{"ok":false,"error":"bad request"}`+"\n")
					return
				}
				calls.Add(1)
				switch req.Op {
				case "capabilities":
					_, _ = io.WriteString(conn, `{"ok":true,"mesh_broker_api":1,"ops":["dial_local","exec_stdio","sftp_stdio"]}`+"\n")
				case "dial_local":
					if !req.Framed || mesh.IsReservedContainerPort(req.TargetPort) {
						_, _ = io.WriteString(conn, `{"ok":false,"error":"forbidden"}`+"\n")
						return
					}
					_, _ = io.WriteString(conn, `{"ok":true}`+"\n")
					// Echo framed Data(1)/EOF(6) records.
					var hdr [5]byte
					for {
						if _, err := io.ReadFull(reader, hdr[:]); err != nil {
							return
						}
						if hdr[0] == mesh.ContainerFrameEOF {
							_, _ = conn.Write([]byte{mesh.ContainerFrameEOF, 0, 0, 0, 0})
							return
						}
						n := binary.BigEndian.Uint32(hdr[1:5])
						buf := make([]byte, 5+n)
						copy(buf[:5], hdr[:])
						if _, err := io.ReadFull(reader, buf[5:]); err != nil {
							return
						}
						if _, err := conn.Write(buf); err != nil {
							return
						}
					}
				case "exec_stdio":
					_, _ = io.WriteString(conn, `{"ok":true}`+"\n")
					out := fmt.Sprintf("exec:%s:tty=%v:%dx%d:%s", req.ThreadID, req.TTY, req.Cols, req.Rows, req.Command)
					var hdr [5]byte
					hdr[0] = mesh.ContainerFrameStdout
					binary.BigEndian.PutUint32(hdr[1:5], uint32(len(out)))
					_, _ = conn.Write(hdr[:])
					_, _ = io.WriteString(conn, out)
					var exitFrame [9]byte
					exitFrame[0] = mesh.ContainerFrameExit
					binary.BigEndian.PutUint32(exitFrame[1:5], 4)
					_, _ = conn.Write(exitFrame[:])
				case "sftp_stdio":
					_, _ = io.WriteString(conn, `{"ok":true}`+"\n")
					var exitFrame [9]byte
					exitFrame[0] = mesh.ContainerFrameExit
					binary.BigEndian.PutUint32(exitFrame[1:5], 4)
					_, _ = conn.Write(exitFrame[:])
				default:
					_, _ = io.WriteString(conn, `{"ok":false,"error":"unknown op"}`+"\n")
				}
			}(c)
		}
	}()
	return path, &calls
}

func makePrivateScratchDir(t *testing.T) string {
	t.Helper()
	var dir string
	var err error
	if runtime.GOOS == "windows" {
		dir = t.TempDir()
		runDir := filepath.Join(dir, "r")
		if err := privateDir(runDir); err != nil {
			t.Fatal(err)
		}
		return runDir
	}
	dir, err = os.MkdirTemp("/tmp", "noli-c-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func controlJSONCall(t *testing.T, controlPath, line string) (ok bool, value json.RawMessage, errMsg string) {
	t.Helper()
	conn, err := dialControl(context.Background(), controlPath)
	if err != nil {
		t.Fatalf("dialControl: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, line+"\n"); err != nil {
		t.Fatal(err)
	}
	replyLine, err := readLine(bufio.NewReader(conn), maxControlLine)
	if err != nil {
		t.Fatal(err)
	}
	var env struct {
		OK    bool            `json:"ok"`
		Value json.RawMessage `json:"value"`
		Error string          `json:"error"`
	}
	if err := json.Unmarshal(replyLine, &env); err != nil {
		t.Fatalf("invalid reply JSON %q: %v", replyLine, err)
	}
	return env.OK, env.Value, env.Error
}

func TestContainerPolicyControlAndSlowReader(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("container capability advertisement disabled on Windows")
	}
	dir := makePrivateScratchDir(t)
	brokerPath, _ := startMockRestrictedBroker(t, dir)
	controlPath := filepath.Join(dir, "control.sock")
	ingressPath := filepath.Join(dir, "ingress.sock")

	host := NewHostWithContainerBroker(ingressPath, NewRestrictedBrokerClient(brokerPath))
	node, err := mesh.Open(filepath.Join(dir, "state"), "ipc10-node", host)
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()

	ln, err := listenControl(controlPath)
	if err != nil {
		t.Fatal(err)
	}
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = ServeControl(node, ln)
	}()
	t.Cleanup(func() {
		ln.Close()
		<-serveDone
	})

	// 1. container_capabilities before policy reports desktop_ipc=10, broker_ready=false.
	ok, rawVal, errMsg := controlJSONCall(t, controlPath, `{"op":"container_capabilities"}`)
	if !ok {
		t.Fatalf("container_capabilities failed: %s", errMsg)
	}
	var caps mesh.ContainerCapabilities
	if err := json.Unmarshal(rawVal, &caps); err != nil {
		t.Fatal(err)
	}
	if caps.DesktopIPC != 10 || caps.C2CAPI != 1 || caps.ContainerSSHAPI != 1 || caps.BrokerReady {
		t.Fatalf("unexpected initial capabilities: %+v", caps)
	}

	// Reject malformed / duplicate / extra keys on container_capabilities and container_policy.
	for _, bad := range []string{
		`{"op":"container_capabilities","extra":1}`,
		`{"op":"container_capabilities","op":"container_capabilities"}`,
		`{"op":"container_policy","extra":true}`,
		`{"op":"ssh_container_dial","instance_id":"` + node.Status().InstanceID + `","payload":{"target_slug":"not-hex"}}`,
		`{"op":"ssh_container_dial","instance_id":"` + node.Status().InstanceID + `","payload":{"thread_id":"raw-not-allowed"}}`,
	} {
		ok, _, _ := controlJSONCall(t, controlPath, bad)
		if ok {
			t.Fatalf("invalid IPC 10 request accepted: %s", bad)
		}
	}

	// 2. Open single-owner container_policy session!
	polConn, err := dialControl(context.Background(), controlPath)
	if err != nil {
		t.Fatal(err)
	}
	defer polConn.Close()
	_, _ = io.WriteString(polConn, `{"op":"container_policy"}`+"\n")
	polReader := bufio.NewReader(polConn)
	line, err := readLine(polReader, maxControlLine)
	if err != nil {
		t.Fatal(err)
	}
	var openReply struct {
		OK    bool `json:"ok"`
		Value struct {
			PolicyEpoch uint64 `json:"policy_epoch"`
		} `json:"value"`
	}
	if json.Unmarshal(line, &openReply) != nil || !openReply.OK || openReply.Value.PolicyEpoch != 1 {
		t.Fatalf("unexpected policy open reply: %s", line)
	}

	// Competing policy session MUST fail with busy.
	if ok, _, _ := controlJSONCall(t, controlPath, `{"op":"container_policy"}`); ok {
		t.Fatal("competing container_policy session was accepted")
	}

	// Publish broker_state -> capabilities now reports broker_ready: true!
	_, _ = io.WriteString(polConn, `{"op":"broker_state","seq":1,"ready":true,"mesh_broker_api":1,"c2c":true,"container_ssh":true,"ops":["dial_local","exec_stdio","sftp_stdio"]}`+"\n")
	line, err = readLine(polReader, maxControlLine)
	if err != nil || !strings.Contains(string(line), `"ready":true`) {
		t.Fatalf("broker_state reply: %q %v", line, err)
	}
	ok, rawVal, _ = controlJSONCall(t, controlPath, `{"op":"container_capabilities"}`)
	if !ok || json.Unmarshal(rawVal, &caps) != nil || !caps.BrokerReady {
		t.Fatalf("expected broker_ready=true, got %+v", caps)
	}

	// Probe restricted broker capabilities directly (no pty_stdio!).
	brkClient := NewRestrictedBrokerClient(brokerPath)
	api, ops, err := brkClient.ProbeCapabilities(context.Background())
	if err != nil || api != 1 || len(ops) != 3 {
		t.Fatalf("ProbeCapabilities: api=%d ops=%v err=%v", api, ops, err)
	}

	// Verify OpenExec supports >4 KiB (16 KiB) VS Code Remote / Cursor bootstrap commands!
	bigCmd := strings.Repeat("echo bootstrap;", 1100) // ~16.5 KiB
	execConn, err := brkClient.OpenExec(context.Background(), sshhost.ContainerExecRequest{
		ThreadID:   "vscode%3Athread%2F1",
		Generation: 2,
		Command:    bigCmd,
	})
	if err != nil {
		t.Fatalf("OpenExec 16 KiB bootstrap command failed: %v", err)
	}
	var hdr [5]byte
	if _, err := io.ReadFull(execConn, hdr[:]); err != nil || hdr[0] != mesh.ContainerFrameStdout {
		t.Fatalf("OpenExec big command stdout hdr: %v %v", hdr, err)
	}
	outBytes := make([]byte, binary.BigEndian.Uint32(hdr[1:5]))
	if _, err := io.ReadFull(execConn, outBytes); err != nil || !strings.Contains(string(outBytes), bigCmd) {
		t.Fatalf("OpenExec big command output mismatch: len=%d err=%v", len(outBytes), err)
	}
	_ = execConn.Close()

	// Verify broker_state rejects explicit empty ops:[] when c2c/container_ssh true,
	// and accepts ready:false with omitted optional fields without fencing policy!
	_, _ = io.WriteString(polConn, `{"op":"broker_state","seq":2,"ready":true,"mesh_broker_api":1,"c2c":true,"container_ssh":true,"ops":[]}`+"\n")
	line, err = readLine(polReader, maxControlLine)
	if err != nil || !strings.Contains(string(line), `"ok":false`) {
		t.Fatalf("explicit empty ops:[] should fail validation: %q %v", line, err)
	}
	_, _ = io.WriteString(polConn, `{"op":"broker_state","seq":3,"ready":false}`+"\n")
	line, err = readLine(polReader, maxControlLine)
	if err != nil || !strings.Contains(string(line), `"ready":false`) {
		t.Fatalf("ready:false with omitted optional fields failed: %q %v", line, err)
	}
	_, _ = io.WriteString(polConn, `{"op":"broker_state","seq":4,"ready":true,"mesh_broker_api":1,"c2c":true,"container_ssh":true,"ops":["dial_local","exec_stdio","sftp_stdio"]}`+"\n")
	line, err = readLine(polReader, maxControlLine)
	if err != nil || !strings.Contains(string(line), `"ready":true`) {
		t.Fatalf("re-enabling broker_state failed: %q %v", line, err)
	}

	// Register local editor grant, test explicit expires_at:0 rejection, and read real
	// grant_state attached/detached events directly over the container_policy socket!
	exp := time.Now().Add(time.Hour).UnixMilli()
	threadID := "local%3Athread%2F1"
	slug := mesh.ContainerThreadSlug(threadID)
	_, _ = io.WriteString(polConn, fmt.Sprintf(
		`{"op":"editor_register","seq":5,"grant_id":"ed-zero-exp","direction":"local","source_peer_id":%q,"target_peer_id":%q,"target_thread_id":%q,"target_slug":%q,"target_generation":5,"expires_at":0,"ttl_ms":60000}`+"\n",
		node.Status().InstanceID, node.Status().InstanceID, threadID, slug))
	line, err = readLine(polReader, maxControlLine)
	if err != nil || !strings.Contains(string(line), `"ok":false`) {
		t.Fatalf("explicit expires_at:0 should be rejected: %q %v", line, err)
	}

	edMut := fmt.Sprintf(`{"op":"editor_register","seq":6,"grant_id":"ed-ipc-1","direction":"local","source_peer_id":%q,"target_peer_id":%q,"target_thread_id":%q,"target_slug":%q,"target_generation":5,"expires_at":%d}`,
		node.Status().InstanceID, node.Status().InstanceID, threadID, slug, exp)
	_, _ = io.WriteString(polConn, edMut+"\n")
	line, err = readLine(polReader, maxControlLine)
	if err != nil || !strings.Contains(string(line), `"ok":true`) || !strings.Contains(string(line), `"ttl_ms":`) {
		t.Fatalf("editor_register reply: %q %v", line, err)
	}

	// Dial local SSH for ed-ipc-1 -> observe real grant_state attached & detached on polReader!
	sshConn, err := dialControl(context.Background(), controlPath)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(sshConn, fmt.Sprintf(`{"op":"ssh_container_dial","instance_id":%q,"payload":{"target_slug":%q}}`+"\n", node.Status().InstanceID, slug))
	if ackLine, err := readLine(bufio.NewReader(sshConn), maxControlLine); err != nil || !strings.Contains(string(ackLine), `"ok":true`) {
		t.Fatalf("ssh_container_dial ack: %q %v", ackLine, err)
	}
	_ = polConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	evLine, err := readLine(polReader, maxControlLine)
	if err != nil || !strings.Contains(string(evLine), `"event":"grant_state"`) || !strings.Contains(string(evLine), `"state":"attached"`) {
		t.Fatalf("expected attached grant_state event on socket, got %q %v", evLine, err)
	}
	_ = sshConn.Close()
	evLine, err = readLine(polReader, maxControlLine)
	if err != nil || !strings.Contains(string(evLine), `"event":"grant_state"`) || !strings.Contains(string(evLine), `"state":"detached"`) {
		t.Fatalf("expected detached grant_state event on socket, got %q %v", evLine, err)
	}
	_ = polConn.SetReadDeadline(time.Time{})

	// Malformed policy frame flushes error JSON reliably before closing!
	_, _ = io.WriteString(polConn, `{"op":"bogus_op","seq":99}`+"\n")
	_ = polConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	errLine, err := readLine(polReader, maxControlLine)
	if err != nil || !strings.Contains(string(errLine), `"ok":false`) {
		t.Fatalf("fatal policy frame dropped error reply: %q %v", errLine, err)
	}

	// 3. Slow-reader policy fencing: a stalled client that stops reading replies/events
	// must hit policyWriteTimeout, fence its epoch, and allow a fresh policy owner to connect.
	polConn.Close()
	prevWriteTimeout := policyWriteTimeout
	policyWriteTimeout = 60 * time.Millisecond
	t.Cleanup(func() { policyWriteTimeout = prevWriteTimeout })

	var slowConn net.Conn
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		c, err := dialControl(context.Background(), controlPath)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(c, `{"op":"container_policy"}`+"\n")
		r := bufio.NewReader(c)
		l, err := readLine(r, maxControlLine)
		if err == nil && strings.Contains(string(l), `"policy_epoch":2`) {
			slowConn = c
			break
		}
		_ = c.Close()
		time.Sleep(10 * time.Millisecond)
	}
	if slowConn == nil {
		t.Fatal("failed to open epoch 2 policy session after closing epoch 1")
	}
	defer slowConn.Close()
	if uc, ok := slowConn.(*net.UnixConn); ok {
		_ = uc.SetReadBuffer(4096)
	}
	// Flood mutation replies without reading until the kernel socket buffer fills
	// (Linux defaults to ~212-425 KiB vs macOS 8 KiB) and policyWriteTimeout fences
	// the slow reader. Reusing one grant_id avoids hitting active grant limits.
	bigThread := strings.Repeat("x", 400)
	bigSlug := mesh.ContainerThreadSlug(bigThread)
	floodDeadline := time.Now().Add(2 * time.Second)
	for seq := 1; seq <= 32768 && time.Now().Before(floodDeadline); seq++ {
		msg := fmt.Sprintf(`{"op":"editor_register","seq":%d,"grant_id":"slow-flood","direction":"local","source_peer_id":%q,"target_peer_id":%q,"target_thread_id":%q,"target_slug":%q,"target_generation":1,"expires_at":%d}`+"\n",
			seq, node.Status().InstanceID, node.Status().InstanceID, bigThread, bigSlug, exp)
		_ = slowConn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		if _, err := io.WriteString(slowConn, msg); err != nil {
			break
		}
	}
	// Once fenced by slow write timeout or event overflow, epoch 3 must be claimable!
	var pol3 net.Conn
	var pol3Reader *bufio.Reader
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, err := dialControl(context.Background(), controlPath)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(c, `{"op":"container_policy"}`+"\n")
		r := bufio.NewReader(c)
		l, err := readLine(r, maxControlLine)
		if err == nil && strings.Contains(string(l), `"policy_epoch":3`) {
			pol3 = c
			pol3Reader = r
			break
		}
		_ = c.Close()
		time.Sleep(20 * time.Millisecond)
	}
	if pol3 == nil {
		t.Fatal("slow reader policy session was not fenced")
	}
	defer pol3.Close()

	// Verify ServeControl shutdown immediately closes upgraded policy session!
	ln.Close()
	<-serveDone
	_ = pol3.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := pol3Reader.ReadByte(); err == nil {
		t.Fatal("policy connection remained open after ServeControl shutdown")
	}
}

func TestSSHContainerControlPermitReleaseAndShutdown(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("container SSH disabled on Windows")
	}
	dir := makePrivateScratchDir(t)
	brokerPath, _ := startMockRestrictedBroker(t, dir)
	controlPath := filepath.Join(dir, "control.sock")
	ingressPath := filepath.Join(dir, "ingress.sock")

	host := NewHostWithContainerBroker(ingressPath, NewRestrictedBrokerClient(brokerPath))
	node, err := mesh.Open(filepath.Join(dir, "state"), "local-ssh", host, mesh.WithLocalOnly())
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()

	ln, err := listenControl(controlPath)
	if err != nil {
		t.Fatal(err)
	}
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = ServeControl(node, ln)
	}()
	t.Cleanup(func() {
		ln.Close()
		<-serveDone
	})

	// Verify --local-only rejects forward_open, login, lan_set_enabled over control IPC!
	for _, badOp := range []string{
		`{"op":"login"}`,
		`{"op":"lan_set_enabled","enabled":true}`,
		`{"op":"forward_open","instance_id":"` + strings.Repeat("b", 64) + `"}`,
	} {
		ok, _, errMsg := controlJSONCall(t, controlPath, badOp)
		if ok || !strings.Contains(errMsg, "local-only") {
			t.Fatalf("local-only op %s: ok=%v err=%q", badOp, ok, errMsg)
		}
	}

	// Open policy session and register local editor grant with % in thread_id.
	polConn, err := dialControl(context.Background(), controlPath)
	if err != nil {
		t.Fatal(err)
	}
	defer polConn.Close()
	polReader := bufio.NewReader(polConn)
	_, _ = io.WriteString(polConn, `{"op":"container_policy"}`+"\n")
	if _, err := readLine(polReader, maxControlLine); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(polConn, `{"op":"broker_state","seq":1,"ready":true,"mesh_broker_api":1,"c2c":false,"container_ssh":true}`+"\n")
	if _, err := readLine(polReader, maxControlLine); err != nil {
		t.Fatal(err)
	}

	selfID := node.Status().InstanceID
	threadID := "delegated%3Alocal%2F1"
	slug := mesh.ContainerThreadSlug(threadID)
	exp := time.Now().Add(time.Hour).UnixMilli()
	_, _ = io.WriteString(polConn, fmt.Sprintf(
		`{"op":"editor_register","seq":2,"grant_id":"ed-local-permits","direction":"local","source_peer_id":%q,"target_peer_id":%q,"target_thread_id":%q,"target_slug":%q,"target_generation":1,"expires_at":%d}`+"\n",
		selfID, selfID, threadID, slug, exp))
	if line, err := readLine(polReader, maxControlLine); err != nil || !strings.Contains(string(line), `"ok":true`) {
		t.Fatalf("editor_register failed: %q %v", line, err)
	}

	// Verify local ssh_info returns local host key.
	ok, rawInfo, errMsg := controlJSONCall(t, controlPath, fmt.Sprintf(`{"op":"ssh_info","instance_id":%q}`, selfID))
	if !ok {
		t.Fatalf("local ssh_info failed: %s", errMsg)
	}
	var sshInfo mesh.SSHInfo
	if err := json.Unmarshal(rawInfo, &sshInfo); err != nil {
		t.Fatal(err)
	}
	pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(sshInfo.HostKey))
	if err != nil {
		t.Fatal(err)
	}

	// Guard 3 test: Open ALL 64 (maxControlRequests == maxSSHTunnels) concurrent local
	// ssh_container_dial sessions! Because requests permit is released immediately
	// after IPC ACK (and tunnels is not double-charged), status MUST still succeed!
	dialReq := fmt.Sprintf(`{"op":"ssh_container_dial","instance_id":%q,"payload":{"target_slug":%q}}`+"\n", selfID, slug)
	conns := make([]net.Conn, 0, maxControlRequests)
	for i := range maxControlRequests {
		c, err := dialControl(context.Background(), controlPath)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(c, dialReq); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		r := bufio.NewReader(c)
		ackLine, err := readLine(r, maxControlLine)
		if err != nil || !strings.Contains(string(ackLine), `"container_ssh_api":1`) {
			t.Fatalf("ack %d failed: %q %v", i, ackLine, err)
		}
		_ = c.SetDeadline(time.Time{})
		conns = append(conns, unwrapBufferedConn(c, r))
	}

	// With all 64 local SSH permits active, ordinary status MUST remain completely responsive!
	if ok, _, errMsg := controlJSONCall(t, controlPath, `{"op":"status"}`); !ok {
		t.Fatalf("status starved by 64 local ssh_container_dial sessions: %s", errMsg)
	}

	// Verify 1 real SSH session on conn[0] executes against container broker (exec_stdio)!
	cc, chans, reqs, err := ssh.NewClientConn(conns[0], "local", &ssh.ClientConfig{
		User:            "noli",
		HostKeyCallback: ssh.FixedHostKey(pubKey),
	})
	if err != nil {
		t.Fatalf("local SSH handshake failed: %v", err)
	}
	client := ssh.NewClient(cc, chans, reqs)
	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, err := sess.Output("whoami")
	if err != nil {
		t.Fatalf("local container ssh exec: %v", err)
	}
	if !strings.Contains(string(out), "exec:"+threadID) {
		t.Fatalf("unexpected exec output: %q", out)
	}
	_ = sess.Close()

	// Verify ServeControl shutdown immediately closes active local SSH connections!
	ln.Close()
	<-serveDone
	_ = conns[1].SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadAll(conns[1]); err != nil {
		t.Fatalf("active local SSH connection was not closed cleanly on ServeControl shutdown: %v", err)
	}
	_ = client.Close()
	for _, c := range conns {
		_ = c.Close()
	}
}

func TestSSHContainerStdioCLIAndMixedIPC(t *testing.T) {
	id := strings.Repeat("a", 64)
	slug := mesh.ContainerThreadSlug("thread%3A1")

	// Reject duplicate --container flags (including mixed --container=x --container y),
	// empty selector, raw thread IDs, uppercase hex, invalid instance IDs.
	for _, args := range [][]string{
		{"--control", "/tmp/c.sock", "--container", "", id},
		{"--control", "/tmp/c.sock", "--container=" + slug, "--container", slug, id},
		{"--control", "/tmp/c.sock", "--container", slug, "--container=" + slug, id},
		{"--control", "/tmp/c.sock", "--container", "raw-thread-id", id},
		{"--control", "/tmp/c.sock", "--container", strings.ToUpper(slug), id},
		{"--control", "/tmp/c.sock", "--container", slug[:23], id},
		{"--control", "/tmp/c.sock", "--container", slug, "bad-id"},
		{"--control", "/tmp/c.sock", "--container", slug, id, "extra"},
	} {
		if err := runSSHStdio(args, strings.NewReader(""), io.Discard); err == nil {
			t.Fatalf("runSSHStdio(%v) unexpectedly succeeded", args)
		}
	}

	// Mixed IPC 9/10: an IPC 9 helper replies "unknown control operation" ->
	// handshakeSSHContainerStdio MUST fail cleanly (never fall back to ssh_dial!).
	c1, c2 := net.Pipe()
	go func() {
		defer c2.Close()
		line, err := readLine(bufio.NewReader(c2), maxControlLine)
		if err != nil {
			return
		}
		if !strings.Contains(string(line), `"op":"ssh_container_dial"`) {
			return
		}
		_, _ = io.WriteString(c2, `{"ok":false,"error":"unknown control operation"}`+"\n")
	}()
	if _, err := handshakeSSHContainerStdio(context.Background(), c1, id, slug); err == nil || !strings.Contains(err.Error(), "unknown control operation") {
		t.Fatalf("expected unknown control operation error, got %v", err)
	}
	_ = c1.Close()

	// Mismatched binding ACK MUST be rejected before bridging!
	c3, c4 := net.Pipe()
	go func() {
		defer c4.Close()
		_, _ = readLine(bufio.NewReader(c4), maxControlLine)
		_, _ = io.WriteString(c4, fmt.Sprintf(`{"ok":true,"value":{"container_ssh_api":1,"instance_id":%q,"target_slug":%q}}`+"\n", id, strings.Repeat("0", 24)))
	}()
	if _, err := handshakeSSHContainerStdio(context.Background(), c3, id, slug); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("expected binding mismatch error, got %v", err)
	}
	_ = c3.Close()

	// Matching binding ACK preserves prefetched SSH banner bytes!
	c5, c6 := net.Pipe()
	go func() {
		defer c6.Close()
		_, _ = readLine(bufio.NewReader(c6), maxControlLine)
		_, _ = io.WriteString(c6, fmt.Sprintf(`{"ok":true,"value":{"container_ssh_api":1,"instance_id":%q,"target_slug":%q}}`+"\nSSH-2.0-Noli\r\n", id, slug))
	}()
	stream, err := handshakeSSHContainerStdio(context.Background(), c5, id, slug)
	if err != nil {
		t.Fatalf("valid handshakeSSHContainerStdio failed: %v", err)
	}
	banner := make([]byte, len("SSH-2.0-Noli\r\n"))
	if _, err := io.ReadFull(stream, banner); err != nil || string(banner) != "SSH-2.0-Noli\r\n" {
		t.Fatalf("prefetched banner lost: %q %v", banner, err)
	}
	_ = stream.Close()
}

type fakeC2CDialNode struct {
	mu      sync.Mutex
	grantID string
	thread  string
	gen     int64
}

func (f *fakeC2CDialNode) DialC2C(_ context.Context, grantID, sourceThreadID string, sourceGeneration int64) (net.Conn, error) {
	f.mu.Lock()
	f.grantID = grantID
	f.thread = sourceThreadID
	f.gen = sourceGeneration
	f.mu.Unlock()
	c1, c2 := net.Pipe()
	go func() {
		defer c2.Close()
		var hdr [5]byte
		for {
			if _, err := io.ReadFull(c2, hdr[:]); err != nil {
				return
			}
			if hdr[0] == mesh.ContainerFrameEOF {
				_, _ = c2.Write([]byte{mesh.ContainerFrameEOF, 0, 0, 0, 0})
				return
			}
			n := binary.BigEndian.Uint32(hdr[1:5])
			buf := make([]byte, 5+n)
			copy(buf[:5], hdr[:])
			if _, err := io.ReadFull(c2, buf[5:]); err != nil {
				return
			}
			_, _ = c2.Write(buf)
		}
	}()
	return c1, nil
}

func TestContainerEndpointValidationAndC2CListener(t *testing.T) {
	dir := makePrivateScratchDir(t)
	ctrl := filepath.Join(dir, "control.sock")
	ing := filepath.Join(dir, "ingress.sock")
	brk := filepath.Join(dir, "broker.sock")

	// Valid non-local-only and local-only (omitted ingress!) configurations pass.
	if err := validateServeEndpoints(ctrl, ing, brk, false); err != nil {
		t.Fatalf("valid endpoints rejected: %v", err)
	}
	if err := validateServeEndpoints(ctrl, "", brk, true); err != nil {
		t.Fatalf("valid local-only endpoints without ingress rejected: %v", err)
	}
	// Missing ingress without --local-only rejected.
	if err := validateServeEndpoints(ctrl, "", brk, false); err == nil {
		t.Fatal("missing ingress without --local-only accepted")
	}
	// Collisions rejected (including derived .c2c and .context suffixes!).
	for _, bad := range [][3]string{
		{ctrl, ctrl, brk},
		{ctrl, ing, ctrl + ".c2c"},
		{ctrl, ing, ing + ".context"},
		{ctrl, ing, ctrl},
	} {
		if err := validateServeEndpoints(bad[0], bad[1], bad[2], false); err == nil {
			t.Fatalf("colliding endpoints %v accepted", bad)
		}
	}

	if runtime.GOOS != "windows" {
		// Unix SUN_LEN boundary check: control + ".c2c" must fit within maxUnixSocketPath()
		// when remote C2C is enabled, while --local-only allows full maxUnixSocketPath() for control.
		maxLen := maxUnixSocketPath()
		prefix := "/tmp/"
		exactCtrl := prefix + strings.Repeat("a", maxLen-len(prefix)-4)
		if err := validateServeEndpoints(exactCtrl, ing, brk, false); err != nil {
			t.Fatalf("exact SUN_LEN boundary rejected (len=%d, max=%d): %v", len(exactCtrl+".c2c"), maxLen, err)
		}
		overCtrl := exactCtrl + "a"
		if err := validateServeEndpoints(overCtrl, ing, brk, false); err == nil {
			t.Fatalf("over-SUN_LEN control+.c2c accepted (len=%d, max=%d)", len(overCtrl+".c2c"), maxLen)
		}
		fullLocalCtrl := prefix + strings.Repeat("b", maxLen-len(prefix))
		if err := validateServeEndpoints(fullLocalCtrl, "", brk, true); err != nil {
			t.Fatalf("local-only full SUN_LEN control path rejected: %v", err)
		}
	}

	// Verify invalid UTF-8 / lone UTF-16 surrogate in C2C JSON is rejected before decode!
	if _, ok := parseC2CDialRequest([]byte(fmt.Sprintf(
		`{"version":1,"op":"c2c_dial","grant_id":%q,"source_thread_id":"bad\uD800id","source_generation":1}`,
		strings.Repeat("7", 64)))); ok {
		t.Fatal("lone UTF-16 surrogate accepted in parseC2CDialRequest")
	}

	// Verify RestrictedBrokerClient rejects reserved port 4096 before dialing.
	brkClient := NewRestrictedBrokerClient(brk)
	if _, err := brkClient.DialContainerLocal(context.Background(), "c2c", "t", 1, 4096); !errors.Is(err, mesh.ErrContainerValidation) {
		t.Fatalf("expected validation error for reserved port 4096, got %v", err)
	}

	// Exercise ServeContainerC2C over real private endpoint!
	c2cPath := filepath.Join(dir, "control.sock.c2c")
	ln, err := listenControl(c2cPath)
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeC2CDialNode{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ServeContainerC2C(ctx, fake, ln) }()
	t.Cleanup(func() {
		cancel()
		ln.Close()
		<-done
	})

	conn, err := dialControl(context.Background(), c2cPath)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	gid := strings.Repeat("7", 64)
	threadID := "src%3Ac2c%2F9"
	_, _ = io.WriteString(conn, fmt.Sprintf(`{"version":1,"op":"c2c_dial","grant_id":%q,"source_thread_id":%q,"source_generation":4}`+"\n", gid, threadID))
	reader := bufio.NewReader(conn)
	ackLine, err := readLine(reader, maxControlLine)
	if err != nil || !strings.Contains(string(ackLine), `"c2c_api":1`) {
		t.Fatalf("c2c_dial ack: %q %v", ackLine, err)
	}
	// Send framed Data(1) + EOF(6) and read echo back!
	msg := []byte("broker-to-c2c-data")
	var hdr [5]byte
	hdr[0] = mesh.ContainerFrameData
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(msg)))
	_, _ = conn.Write(append(hdr[:], msg...))
	var respHdr [5]byte
	if _, err := io.ReadFull(reader, respHdr[:]); err != nil || respHdr[0] != mesh.ContainerFrameData {
		t.Fatalf("resp hdr: %v %v", respHdr, err)
	}
	respBody := make([]byte, binary.BigEndian.Uint32(respHdr[1:5]))
	if _, err := io.ReadFull(reader, respBody); err != nil || !bytes.Equal(respBody, msg) {
		t.Fatalf("resp body: %q %v", respBody, err)
	}
	_, _ = conn.Write([]byte{mesh.ContainerFrameEOF, 0, 0, 0, 0})
	if _, err := io.ReadFull(reader, respHdr[:]); err != nil || respHdr[0] != mesh.ContainerFrameEOF {
		t.Fatalf("resp EOF: %v %v", respHdr, err)
	}
	fake.mu.Lock()
	if fake.grantID != gid || fake.thread != threadID || fake.gen != 4 {
		t.Fatalf("recorded c2c dial mismatch: %+v", fake)
	}
	fake.mu.Unlock()
}
