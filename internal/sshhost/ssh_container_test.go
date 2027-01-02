package sshhost

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type recordedBroker struct {
	mu           sync.Mutex
	execReqs     []ContainerExecRequest
	sftpCalls    int
	dialPorts    []uint16
	resizes      [][4]byte
	signals      []string
	sftpErr      error
	dialErr      error
	openConns    []net.Conn
	blockExec    chan struct{}
	execEntered  chan struct{}
}

func (b *recordedBroker) OpenExec(ctx context.Context, req ContainerExecRequest) (net.Conn, error) {
	b.mu.Lock()
	b.execReqs = append(b.execReqs, req)
	block := b.blockExec
	entered := b.execEntered
	b.mu.Unlock()

	c1, c2 := net.Pipe()
	b.mu.Lock()
	b.openConns = append(b.openConns, c1, c2)
	b.mu.Unlock()

	go func() {
		defer c2.Close()
		if entered != nil {
			select {
			case entered <- struct{}{}:
			default:
			}
		}
		if block != nil {
			// Read resize/signal frames while open until cancelled or released.
			var hdr [5]byte
			for {
				if _, err := io.ReadFull(c2, hdr[:]); err != nil {
					return
				}
				kind := hdr[0]
				length := binary.BigEndian.Uint32(hdr[1:5])
				payload := make([]byte, length)
				if length > 0 {
					if _, err := io.ReadFull(c2, payload); err != nil {
						return
					}
				}
				switch kind {
				case ContainerFrameResize:
					if len(payload) == 4 {
						var r [4]byte
						copy(r[:], payload)
						b.mu.Lock()
						b.resizes = append(b.resizes, r)
						b.mu.Unlock()
						_ = WriteContainerFrame(c2, ContainerFrameStdout, []byte("resized"))
					}
				case ContainerFrameSignal:
					b.mu.Lock()
					b.signals = append(b.signals, string(payload))
					b.mu.Unlock()
					var code [4]byte
					binary.BigEndian.PutUint32(code[:], 143)
					_ = WriteContainerFrame(c2, ContainerFrameExit, code[:])
					return
				case ContainerFrameEOF:
					var code [4]byte
					binary.BigEndian.PutUint32(code[:], 0)
					_ = WriteContainerFrame(c2, ContainerFrameExit, code[:])
					return
				}
			}
		}
		// Standard test exec: read stdin until EOF, echo stdout & stderr separately, exit 7.
		var stdin bytes.Buffer
		var hdr [5]byte
		for {
			if _, err := io.ReadFull(c2, hdr[:]); err != nil {
				return
			}
			kind := hdr[0]
			length := binary.BigEndian.Uint32(hdr[1:5])
			payload := make([]byte, length)
			if length > 0 {
				if _, err := io.ReadFull(c2, payload); err != nil {
					return
				}
			}
			if kind == ContainerFrameStdin {
				stdin.Write(payload)
			} else if kind == ContainerFrameEOF {
				break
			}
		}
		_ = WriteContainerFrame(c2, ContainerFrameStdout, []byte("OUT:"+req.Command+":"+stdin.String()))
		_ = WriteContainerFrame(c2, ContainerFrameStderr, []byte("ERR:separate"))
		var code [4]byte
		binary.BigEndian.PutUint32(code[:], 7)
		_ = WriteContainerFrame(c2, ContainerFrameExit, code[:])
	}()
	return c1, nil
}

func (b *recordedBroker) OpenSFTP(_ context.Context, _ string, _ int64) (net.Conn, error) {
	b.mu.Lock()
	b.sftpCalls++
	err := b.sftpErr
	b.mu.Unlock()
	if err != nil {
		return nil, err
	}
	c1, c2 := net.Pipe()
	go func() {
		defer c2.Close()
		var hdr [5]byte
		if _, err := io.ReadFull(c2, hdr[:]); err != nil {
			return
		}
		length := binary.BigEndian.Uint32(hdr[1:5])
		payload := make([]byte, length)
		if _, err := io.ReadFull(c2, payload); err != nil {
			return
		}
		_ = WriteContainerFrame(c2, ContainerFrameStdout, append([]byte("SFTP:"), payload...))
		var code [4]byte
		_ = WriteContainerFrame(c2, ContainerFrameExit, code[:])
	}()
	return c1, nil
}

func (b *recordedBroker) DialLocal(_ context.Context, _ string, _ int64, targetPort uint16) (net.Conn, error) {
	b.mu.Lock()
	b.dialPorts = append(b.dialPorts, targetPort)
	err := b.dialErr
	b.mu.Unlock()
	if err != nil {
		return nil, err
	}
	c1, c2 := net.Pipe()
	// Framed Data(1)/EOF(6) loopback echo server.
	go func() {
		defer c2.Close()
		var hdr [5]byte
		for {
			if _, err := io.ReadFull(c2, hdr[:]); err != nil {
				return
			}
			kind := hdr[0]
			length := binary.BigEndian.Uint32(hdr[1:5])
			if kind == ContainerFrameEOF {
				_ = WriteContainerFrame(c2, ContainerFrameData, []byte("after-eof"))
				_ = WriteContainerFrame(c2, ContainerFrameEOF, nil)
				return
			}
			if kind != ContainerFrameData {
				return
			}
			payload := make([]byte, length)
			if _, err := io.ReadFull(c2, payload); err != nil {
				return
			}
			_ = WriteContainerFrame(c2, ContainerFrameData, payload)
		}
	}()
	return c1, nil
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

func startContainerSSHFixture(t *testing.T, broker *recordedBroker) (*Host, *ssh.Client, context.CancelFunc) {
	t.Helper()
	if privilegedProcess() {
		t.Skip("SSH refuses privileged processes")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	host := New()
	ctx, cancel := context.WithCancel(context.Background())
	clientConn, serverConn := tcpPair(t)
	go host.ServeContainerSSH(ctx, serverConn, priv, broker, "thread%3A1", 7)

	cc, chans, reqs, err := ssh.NewClientConn(clientConn, "container", &ssh.ClientConfig{
		User:            "noli",
		HostKeyCallback: ssh.FixedHostKey(sshPub),
	})
	if err != nil {
		cancel()
		t.Fatalf("NewClientConn: %v", err)
	}
	client := ssh.NewClient(cc, chans, reqs)
	t.Cleanup(func() {
		_ = client.Close()
		cancel()
	})
	return host, client, cancel
}

func TestSSHContainerResizeBoundsAndEncoding(t *testing.T) {
	cases := []struct {
		inCols, inRows     uint32
		wantCols, wantRows uint16
	}{
		{0, 0, 1, 1},
		{80, 24, 80, 24},
		{1000, 500, 1000, 500},
		{2500, 999, 1000, 500},
		{1, 1, 1, 1},
	}
	for _, tc := range cases {
		c, r := ClampContainerPTYSize(tc.inCols, tc.inRows)
		if c != tc.wantCols || r != tc.wantRows {
			t.Errorf("ClampContainerPTYSize(%d,%d) = (%d,%d), want (%d,%d)", tc.inCols, tc.inRows, c, r, tc.wantCols, tc.wantRows)
		}
		enc := EncodeContainerResizePayload(c, r)
		if len(enc) != 4 {
			t.Fatalf("Frame 7 payload must be 4 bytes, got %d", len(enc))
		}
		if binary.BigEndian.Uint16(enc[0:2]) != tc.wantCols || binary.BigEndian.Uint16(enc[2:4]) != tc.wantRows {
			t.Fatalf("Frame 7 uint16 BE mismatch: %x", enc)
		}
	}
	for _, port := range []uint16{0, 4096, 18080, 18081, 18082} {
		if !IsReservedContainerPort(port) {
			t.Errorf("port %d should be reserved", port)
		}
	}
	for _, port := range []uint16{80, 3000, 4095, 4097, 18079, 18083, 65535} {
		if IsReservedContainerPort(port) {
			t.Errorf("port %d should NOT be reserved", port)
		}
	}
}

func TestSSHContainerBackendExecPTYResizeSignalSFTPForward(t *testing.T) {
	broker := &recordedBroker{}
	host, client, cancel := startContainerSSHFixture(t, broker)

	// 1. Exec with allowed & forbidden env vars, stdin, separate stdout/stderr, and exit code 7.
	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Setenv("LANG", "C.UTF-8"); err != nil {
		t.Fatalf("allowed env LANG rejected: %v", err)
	}
	for _, badEnv := range []string{"HTTP_PROXY", "LD_PRELOAD", "GIT_SSH_COMMAND", "PATH"} {
		if err := sess.Setenv(badEnv, "evil"); err == nil {
			t.Fatalf("forbidden env %s was accepted", badEnv)
		}
	}
	var stdout, stderr bytes.Buffer
	sess.Stdin = bytes.NewReader([]byte("hello-in"))
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	err = sess.Run("echo test")
	var exitErr *ssh.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitStatus() != 7 {
		t.Fatalf("expected exit status 7, got %v", err)
	}
	if stdout.String() != "OUT:echo test:hello-in" || stderr.String() != "ERR:separate" {
		t.Fatalf("stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
	_ = sess.Close()

	// 2. Interactive PTY shell via unified exec_stdio (tty:true) + 4-byte uint16 BE Frame 7 resize + signal!
	broker.mu.Lock()
	broker.blockExec = make(chan struct{})
	broker.execEntered = make(chan struct{}, 1)
	broker.mu.Unlock()

	ptySess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	// Request out-of-bounds PTY (2000x800) -> must clamp to (1000x500)!
	if err := ptySess.RequestPty("xterm-256color", 800, 2000, ssh.TerminalModes{}); err != nil {
		t.Fatalf("RequestPty: %v", err)
	}
	ptyIn, err := ptySess.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer ptyIn.Close()
	ptyOut, err := ptySess.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := ptySess.Shell(); err != nil {
		t.Fatalf("Shell: %v", err)
	}
	<-broker.execEntered

	broker.mu.Lock()
	lastReq := broker.execReqs[len(broker.execReqs)-1]
	broker.mu.Unlock()
	if !lastReq.TTY || !lastReq.Shell || lastReq.Cols != 1000 || lastReq.Rows != 500 || lastReq.ThreadID != "thread%3A1" || lastReq.Generation != 7 {
		t.Fatalf("unexpected PTY exec_stdio request: %+v", lastReq)
	}

	// Send window-change (rows=600 -> 500, cols=120 -> 120) -> verify exact 4-byte uint16 BE Frame 7!
	if err := ptySess.WindowChange(600, 120); err != nil {
		t.Fatalf("WindowChange: %v", err)
	}
	buf := make([]byte, 7)
	if _, err := io.ReadFull(ptyOut, buf); err != nil || string(buf) != "resized" {
		t.Fatalf("did not observe resized ack: %q %v", buf, err)
	}
	broker.mu.Lock()
	resizes := append([][4]byte(nil), broker.resizes...)
	broker.mu.Unlock()
	wantResize := EncodeContainerResizePayload(120, 500)
	if len(resizes) != 1 || resizes[0] != wantResize {
		t.Fatalf("Frame 7 resize payload = %x, want %x", resizes, wantResize)
	}

	// Signal delivery -> Frame 4 ("TERM") -> exits cleanly with 143!
	if err := ptySess.Signal(ssh.SIGTERM); err != nil {
		t.Fatalf("Signal: %v", err)
	}
	if err := ptySess.Wait(); !errors.As(err, &exitErr) || exitErr.ExitStatus() != 143 {
		t.Fatalf("expected exit 143 on TERM signal, got %v", err)
	}
	_ = ptySess.Close()

	// 3. SFTP subsystem uses dedicated broker OpenSFTP (no host fallback).
	sftpCh, sftpReqs, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(sftpReqs)
	ok, err := sftpCh.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"sftp"}))
	if err != nil || !ok {
		t.Fatalf("sftp subsystem failed: ok=%v err=%v", ok, err)
	}
	_, _ = sftpCh.Write([]byte("ping"))
	gotSFTP := make([]byte, 9)
	if _, err := io.ReadFull(sftpCh, gotSFTP); err != nil || string(gotSFTP) != "SFTP:ping" {
		t.Fatalf("sftp reply: %q %v", gotSFTP, err)
	}
	_ = sftpCh.Close()

	// If broker refuses SFTP, subsystem MUST fail closed (no host sftp.NewServer fallback!).
	broker.mu.Lock()
	broker.sftpErr = errors.New("sftp unavailable")
	broker.mu.Unlock()
	sftpCh2, sftpReqs2, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(sftpReqs2)
	ok, err = sftpCh2.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"sftp"}))
	if err != nil || ok {
		t.Fatalf("sftp should be refused when broker denies it, ok=%v err=%v", ok, err)
	}
	_ = sftpCh2.Close()

	// 4. Dynamic direct-tcpip forwarding: allowed on localhost/127.0.0.1/::1 with framed half-close!
	for _, addr := range []string{"localhost:34567", "127.0.0.1:45678", "[::1]:56789"} {
		conn, err := client.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("allowed container loopback forward %s failed: %v", addr, err)
		}
		if _, err := conn.Write([]byte("fwd-ping")); err != nil {
			t.Fatal(err)
		}
		echo := make([]byte, 8)
		if _, err := io.ReadFull(conn, echo); err != nil || string(echo) != "fwd-ping" {
			t.Fatalf("forward %s echo: %q %v", addr, echo, err)
		}
		// Verify half-close propagation (SSH CloseWrite -> EOF(6) -> container trailing data + EOF(6)).
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
			tail, err := io.ReadAll(conn)
			if err != nil || string(tail) != "after-eof" {
				t.Fatalf("half-close tail on %s: %q %v", addr, tail, err)
			}
		}
		_ = conn.Close()
	}

	// 5. Reserved ports (4096, 18080, 18081, 18082), non-loopback hosts, Unix sockets, agent/X11, reverse forward ALL rejected!
	broker.mu.Lock()
	dialCountBefore := len(broker.dialPorts)
	broker.mu.Unlock()
	for _, forbidden := range []string{
		"127.0.0.1:4096", "localhost:4096", "[::1]:4096",
		"127.0.0.1:18080", "127.0.0.1:18081", "127.0.0.1:18082",
		"127.0.0.2:3000", "example.com:3000", "192.0.2.1:3000", "0.0.0.0:3000",
	} {
		if c, err := client.Dial("tcp", forbidden); err == nil {
			c.Close()
			t.Fatalf("forbidden container forward accepted: %s", forbidden)
		}
	}
	broker.mu.Lock()
	dialCountAfter := len(broker.dialPorts)
	broker.mu.Unlock()
	if dialCountAfter != dialCountBefore {
		t.Fatalf("forbidden destinations reached broker DialLocal (%d -> %d)", dialCountBefore, dialCountAfter)
	}

	if l, err := client.Listen("tcp", "127.0.0.1:0"); err == nil {
		l.Close()
		t.Fatal("reverse forwarding accepted on container SSH")
	}
	for _, chType := range []string{"direct-streamlocal@openssh.com", "auth-agent@openssh.com", "x11", "forwarded-tcpip"} {
		if ch, _, err := client.OpenChannel(chType, nil); err == nil {
			ch.Close()
			t.Fatalf("forbidden channel %s accepted on container SSH", chType)
		}
	}

	// 6. Context cancellation (revocation) closes all channels and releases ActiveChannels to 0.
	cancel()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if host.ActiveChannels() == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("ActiveChannels leaked: %d", host.ActiveChannels())
}
