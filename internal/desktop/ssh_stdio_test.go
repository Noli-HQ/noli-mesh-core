package desktop

import (
	"bufio"
	"bytes"
	"context"
	"errors"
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

	"github.com/Noli-HQ/noli-mesh-core/mesh"
)

type flushSpyWriter struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	flushes atomic.Int64
	failErr error
}

func (w *flushSpyWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.failErr != nil {
		return 0, w.failErr
	}
	return w.buf.Write(p)
}

func (w *flushSpyWriter) Flush() error {
	w.flushes.Add(1)
	return nil
}

func (w *flushSpyWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

type customCloseErrConn struct {
	net.Conn
	closeErr error
	closed   atomic.Bool
}

func (c *customCloseErrConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func (c *customCloseErrConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil && c.closed.Load() {
		return n, c.closeErr
	}
	return n, err
}

type writeFailConn struct {
	customCloseErrConn
	writeErr error
}

func (c *writeFailConn) Write([]byte) (int, error) { return 0, c.writeErr }

type halfCloseEOFConn struct {
	net.Conn
	closeWriteCalls atomic.Int32
}

func (c *halfCloseEOFConn) CloseWrite() error {
	c.closeWriteCalls.Add(1)
	return nil
}

func (c *halfCloseEOFConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil {
		// Simulate remote EOF arriving cleanly right as local Close() runs.
		return n, io.EOF
	}
	return n, nil
}

type failingReader struct {
	err error
}

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

type blockingWriter struct {
	entered chan struct{}
	once    sync.Once
	release chan struct{}
}

func (w *blockingWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.entered) })
	<-w.release
	return 0, io.ErrClosedPipe
}

func TestSSHStdioArgValidation(t *testing.T) {
	id := hexID('a')
	for _, args := range [][]string{
		{},
		{"--control", "/tmp/x"},
		{"--control", "", id},
		{"--control", "/tmp/x", "not-64-hex"},
		{"--control", "/tmp/x", strings.ToUpper(id)},
		{"--control", "/tmp/x", id, "extra"},
	} {
		if err := runSSHStdio(args, strings.NewReader(""), io.Discard); err == nil {
			t.Fatalf("runSSHStdio(%v) unexpectedly succeeded", args)
		}
	}
}

func TestSSHStdioNonHalfCloseFallbackAndWriteError(t *testing.T) {
	t.Run("stdin_eof_on_non_halfclose_conn_exits_cleanly_despite_custom_close_error", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c2.Close()
		// Simulates go-winio returning winio.ErrFileClosed (distinct from net.ErrClosed).
		wrapped := &customCloseErrConn{Conn: c1, closeErr: errors.New("simulated winio ErrFileClosed")}
		peerDone := make(chan struct{})
		go func() {
			defer close(peerDone)
			_, _ = io.Copy(io.Discard, c2)
		}()

		var out flushSpyWriter
		err := bridgeStdio(context.Background(), strings.NewReader("client-data"), &out, wrapped)
		if err != nil {
			t.Fatalf("expected nil exit on local close after stdin EOF, got %v", err)
		}
		<-peerDone
	})

	t.Run("stdin_write_failure_on_non_halfclose_conn_does_not_mask_transport_error", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		// Write fails immediately (broken pipe); Read blocks until Close and then
		// returns a transport error. Because stdin copy failed (err != nil),
		// localClosed must stay false so the transport error surfaces!
		readErr := errors.New("simulated transport reset")
		writeErr := errors.New("simulated broken write")
		wrapped := &writeFailConn{
			customCloseErrConn: customCloseErrConn{Conn: c1, closeErr: readErr},
			writeErr:           writeErr,
		}
		var out flushSpyWriter
		err := bridgeStdio(context.Background(), strings.NewReader("client-data"), &out, wrapped)
		if !errors.Is(err, readErr) {
			t.Fatalf("got %v, want %v", err, readErr)
		}
	})

	t.Run("remote_eof_exits_promptly_while_stdin_stays_open", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		stdinR, stdinW := io.Pipe()
		t.Cleanup(func() { stdinW.Close(); stdinR.Close() })

		go func() {
			_, _ = c2.Write([]byte("SSH-2.0-Noli\r\n"))
			c2.Close()
		}()

		var out flushSpyWriter
		done := make(chan error, 1)
		go func() {
			done <- bridgeStdio(context.Background(), stdinR, &out, c1)
		}()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("bridgeStdio: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("bridgeStdio did not exit promptly after remote EOF while stdin remained open")
		}
		if out.String() != "SSH-2.0-Noli\r\n" || out.flushes.Load() == 0 {
			t.Fatalf("stdout=%q flushes=%d", out.String(), out.flushes.Load())
		}
	})

	t.Run("cancel_exits_promptly_even_when_stdout_is_blocked", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		stdinR, stdinW := io.Pipe()
		t.Cleanup(func() { stdinW.Close(); stdinR.Close() })

		out := &blockingWriter{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		t.Cleanup(func() { close(out.release) })

		peerClosed := make(chan struct{})
		go func() {
			defer close(peerClosed)
			_, _ = c2.Write([]byte("BLOCK-STDOUT"))
			_, _ = io.Copy(io.Discard, c2)
		}()

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- bridgeStdio(ctx, stdinR, out, c1)
		}()
		// Deterministically wait until bridgeStdio is blocked inside stdout.Write.
		<-out.entered
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("bridgeStdio cancel with blocked stdout: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("bridgeStdio hung after cancellation while stdout was blocked")
		}
		select {
		case <-peerClosed:
		case <-time.After(2 * time.Second):
			t.Fatal("bridgeStdio cancel did not close stream")
		}
	})

	t.Run("stdout_write_error_is_returned", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		stdinR, stdinW := io.Pipe()
		t.Cleanup(func() { stdinW.Close(); stdinR.Close() })
		go func() {
			_, _ = c2.Write([]byte("hello"))
		}()
		wantErr := errors.New("broken pipe")
		out := &flushSpyWriter{failErr: wantErr}
		if err := bridgeStdio(context.Background(), stdinR, out, c1); !errors.Is(err, wantErr) {
			t.Fatalf("got %v, want %v", err, wantErr)
		}
	})

	t.Run("stdin_read_error_on_halfclose_conn_is_returned", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		go func() { _, _ = io.Copy(io.Discard, c2) }()

		wrapped := &halfCloseEOFConn{Conn: c1}
		wantErr := errors.New("stdin read failure")
		var out flushSpyWriter
		err := bridgeStdio(context.Background(), failingReader{err: wantErr}, &out, wrapped)
		if !errors.Is(err, wantErr) {
			t.Fatalf("got %v, want %v", err, wantErr)
		}
		if got := wrapped.closeWriteCalls.Load(); got != 0 {
			t.Fatalf("CloseWrite called %d times on stdin error, want 0", got)
		}
	})
}

func TestDesktopPrefixConnConcurrentReads(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	prefix := bytes.Repeat([]byte("A"), 2048)
	tail := bytes.Repeat([]byte("B"), 2048)
	pc := &prefixConn{Conn: c1, prefix: append([]byte(nil), prefix...)}
	go func() {
		_, _ = c2.Write(tail)
		c2.Close()
	}()

	var (
		mu     sync.Mutex
		aCount int
		bCount int
		wg     sync.WaitGroup
	)
	wg.Add(6)
	for range 6 {
		go func() {
			defer wg.Done()
			buf := make([]byte, 29)
			for {
				n, err := pc.Read(buf)
				if n > 0 {
					var la, lb int
					for _, ch := range buf[:n] {
						if ch == 'A' {
							la++
						} else if ch == 'B' {
							lb++
						}
					}
					mu.Lock()
					aCount += la
					bCount += lb
					mu.Unlock()
				}
				if err != nil {
					return
				}
			}
		}()
	}
	wg.Wait()
	if aCount != len(prefix) || bCount != len(tail) || !pc.drained.Load() {
		t.Fatalf("got A=%d B=%d drained=%v", aCount, bCount, pc.drained.Load())
	}
}

func TestSSHStdioHandshakePiggybackAndAdditiveFields(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	id := hexID('b')
	go func() {
		line, err := readLine(bufio.NewReader(c2), maxControlLine)
		if err != nil {
			return
		}
		if !strings.Contains(string(line), `"op":"ssh_dial"`) || !strings.Contains(string(line), id) {
			return
		}
		// Additive future field + piggybacked SSH banner in one write!
		_, _ = c2.Write([]byte("{\"ok\":true,\"value\":null,\"future_field\":1}\nSSH-2.0-Noli\r\n"))
		_, _ = c2.Write([]byte("TAIL"))
	}()

	stream, err := handshakeSSHStdio(context.Background(), c1, id)
	if err != nil {
		t.Fatalf("handshakeSSHStdio: %v", err)
	}
	got := make([]byte, len("SSH-2.0-Noli\r\nTAIL"))
	if _, err := io.ReadFull(stream, got); err != nil || string(got) != "SSH-2.0-Noli\r\nTAIL" {
		t.Fatalf("got=%q err=%v", got, err)
	}
}

func TestSSHStdioCancelDuringStalledHandshake(t *testing.T) {
	t.Run("handshake_unblocks_promptly_on_cancel", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		reqSeen := make(chan struct{})
		go func() {
			if _, err := readLine(bufio.NewReader(c2), maxControlLine); err == nil {
				close(reqSeen)
			}
			// Stall without replying until client closes on cancel.
			_, _ = io.Copy(io.Discard, c2)
		}()

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			_, err := handshakeSSHStdio(ctx, c1, hexID('b'))
			done <- err
		}()
		<-reqSeen
		cancel()

		select {
		case err := <-done:
			if err == nil {
				t.Fatal("expected handshake error on cancel")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("handshakeSSHStdio did not unblock promptly after context cancel")
		}
	})

	t.Run("runSSHStdioContext_exits_cleanly_on_stalled_handshake_cancel", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Unix socket stalled-handshake test")
		}
		base, err := os.MkdirTemp("/tmp", "noli-stall-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(base) })

		sockPath := filepath.Join(base, "run", "control.sock")
		ln, err := listenControl(sockPath)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		reqSeen := make(chan struct{})
		peerClosed := make(chan struct{})
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() {
				conn.Close()
				close(peerClosed)
			}()
			if _, err := readLine(bufio.NewReader(conn), maxControlLine); err == nil {
				close(reqSeen)
			}
			// Never reply; wait for cancelled client to disconnect.
			_, _ = io.Copy(io.Discard, conn)
		}()

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- runSSHStdioContext(ctx, sockPath, hexID('d'), strings.NewReader(""), io.Discard)
		}()
		<-reqSeen
		cancel()

		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("runSSHStdioContext stalled cancel returned %v, want nil", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("runSSHStdioContext hung during stalled handshake after cancel")
		}
		select {
		case <-peerClosed:
		case <-time.After(2 * time.Second):
			t.Fatal("cancelled ssh-stdio did not close stalled control connection")
		}
	})
}

func TestSSHStdioEndToEndUnixAndHalfClose(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix socket ssh-stdio test")
	}

	srvID := hexID('c')
	base, err := os.MkdirTemp("/tmp", "noli-ssh-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })

	// Hold an exclusive mesh state lock in stateDir to prove ssh-stdio never opens state-dir.
	stateDir := filepath.Join(base, "state")
	lockedNode, err := mesh.Open(stateDir, "locked", nil)
	if err != nil {
		t.Fatalf("mesh.Open: %v", err)
	}
	defer lockedNode.Close()

	sockPath := filepath.Join(base, "run", "control.sock")
	ln, err := listenControl(sockPath)
	if err != nil {
		t.Fatalf("listenControl: %v", err)
	}

	node := newFakeControlNode(srvID)
	tunnelClosed := make(chan struct{}, 2)
	node.dialSSHFn = func(id string) (net.Conn, error) {
		if id != srvID {
			return nil, errors.New("wrong server")
		}
		c1, c2 := net.Pipe()
		go func() {
			defer func() {
				c2.Close()
				tunnelClosed <- struct{}{}
			}()
			_, _ = c2.Write([]byte("SSH-2.0-Noli\r\n"))
			buf := make([]byte, 32)
			n, err := c2.Read(buf)
			if err != nil {
				return
			}
			_, _ = c2.Write([]byte("ECHO:" + string(buf[:n])))
			// Close remote side immediately to test prompt exit with open stdin.
		}()
		return c1, nil
	}

	serveDone := make(chan struct{})
	go func() {
		_ = serveControl(node, ln)
		close(serveDone)
	}()
	t.Cleanup(func() {
		ln.Close()
		<-serveDone
	})

	// 1. Remote EOF exits promptly even while stdin stays open, and piggybacked banner arrives intact.
	stdinR, stdinW := io.Pipe()
	t.Cleanup(func() { stdinW.Close(); stdinR.Close() })
	var out flushSpyWriter
	runDone := make(chan error, 1)
	go func() {
		runDone <- runSSHStdio([]string{"--control", sockPath, srvID}, stdinR, &out)
	}()
	_, _ = stdinW.Write([]byte("hi-ssh"))
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("runSSHStdio remote EOF: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("runSSHStdio did not exit promptly after remote EOF with open stdin")
	}
	if want := "SSH-2.0-Noli\r\nECHO:hi-ssh"; out.String() != want {
		t.Fatalf("stdout=%q, want %q", out.String(), want)
	}
	<-tunnelClosed

	// 2. Stdin EOF under real ServeControl tears down session cleanly and exits 0.
	node.setDialSSH(func(string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer func() {
				c2.Close()
				tunnelClosed <- struct{}{}
			}()
			_, _ = io.Copy(io.Discard, c2)
		}()
		return c1, nil
	})
	var out2 flushSpyWriter
	if err := runSSHStdio([]string{"--control", sockPath, srvID}, strings.NewReader("bye"), &out2); err != nil {
		t.Fatalf("runSSHStdio stdin EOF: %v", err)
	}
	select {
	case <-tunnelClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("ServeControl did not tear down SSH tunnel on stdin EOF")
	}

	// 3. Relay-level Unix CloseWrite() half-close drains delayed peer stdout after stdin EOF.
	halfSock := filepath.Join(base, "run2", "half.sock")
	halfLn, err := listenControl(halfSock)
	if err != nil {
		t.Fatal(err)
	}
	defer halfLn.Close()
	go func() {
		conn, err := halfLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		_, _ = readLine(reader, maxControlLine)
		_, _ = conn.Write([]byte("{\"ok\":true,\"value\":null}\n"))
		// Wait until client half-closes write on stdin EOF!
		data, _ := io.ReadAll(reader)
		time.Sleep(30 * time.Millisecond)
		_, _ = conn.Write([]byte("DELAYED-AFTER-EOF:" + string(data)))
	}()

	var out3 flushSpyWriter
	if err := runSSHStdio([]string{"--control", halfSock, srvID}, strings.NewReader("payload"), &out3); err != nil {
		t.Fatalf("runSSHStdio half-close drain: %v", err)
	}
	if want := "DELAYED-AFTER-EOF:payload"; out3.String() != want {
		t.Fatalf("half-close stdout=%q, want %q", out3.String(), want)
	}
}
