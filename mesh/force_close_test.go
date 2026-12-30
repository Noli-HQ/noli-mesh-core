package mesh

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var errUnexpectedTCPFin = errors.New("strict TLS: TCP EOF without TLS close_notify")

// strictTLSCloseNotifyConn emulates strict RFC 8446 / OpenSSL 3.x TLS clients
// that fail with an unexpected-EOF truncation error when TCP closes without a
// preceding TLS close_notify alert. When the peer sends alertCloseNotify before
// TCP FIN, (*tls.Conn).Read observes the alert record and returns io.EOF before
// reading raw (0, io.EOF) from the underlying transport.
type strictTLSCloseNotifyConn struct {
	net.Conn
}

func (c *strictTLSCloseNotifyConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n == 0 && errors.Is(err, io.EOF) {
		return 0, errUnexpectedTCPFin
	}
	return n, err
}

// blockingCloseNotifyConn delegates normally while unarmed so a real TLS 1.3
// handshake and initial application traffic succeed with c.out.err == nil.
// Once armed, subsequent Write calls (such as (*tls.Conn).Close()'s
// close_notify alert) block until Close() or the configured write deadline.
type blockingCloseNotifyConn struct {
	net.Conn
	armed              atomic.Bool
	closed             atomic.Bool
	writeCallsAfterArm atomic.Int64

	enterOnce    sync.Once
	writeEntered chan struct{}

	unblockOnce sync.Once
	unblockCh   chan struct{}

	mu            sync.Mutex
	writeDeadline time.Time
	seenDeadline  time.Time
}

func newBlockingCloseNotifyConn(base net.Conn) *blockingCloseNotifyConn {
	return &blockingCloseNotifyConn{
		Conn:         base,
		writeEntered: make(chan struct{}),
		unblockCh:    make(chan struct{}),
	}
}

func (c *blockingCloseNotifyConn) arm() {
	c.armed.Store(true)
}

func (c *blockingCloseNotifyConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.mu.Unlock()
	return c.Conn.SetDeadline(t)
}

func (c *blockingCloseNotifyConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.mu.Unlock()
	return c.Conn.SetWriteDeadline(t)
}

func (c *blockingCloseNotifyConn) lastSeenDeadline() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.seenDeadline
}

func (c *blockingCloseNotifyConn) Write(p []byte) (int, error) {
	if !c.armed.Load() {
		return c.Conn.Write(p)
	}
	c.writeCallsAfterArm.Add(1)
	c.mu.Lock()
	dl := c.writeDeadline
	c.seenDeadline = dl
	c.mu.Unlock()
	c.enterOnce.Do(func() { close(c.writeEntered) })

	if dl.IsZero() {
		<-c.unblockCh
		return 0, net.ErrClosed
	}
	wait := time.Until(dl)
	if wait <= 0 {
		return 0, os.ErrDeadlineExceeded
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-c.unblockCh:
		return 0, net.ErrClosed
	case <-timer.C:
		return 0, os.ErrDeadlineExceeded
	}
}

func (c *blockingCloseNotifyConn) Close() error {
	c.closed.Store(true)
	c.unblockOnce.Do(func() { close(c.unblockCh) })
	return c.Conn.Close()
}

func testSelfSignedTLSCert(t *testing.T) tls.Certificate {
	t.Helper()
	keyPEM, certPEM, err := makeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	st := diskState{Key: keyPEM, Certificate: certPEM}
	cert, _, err := loadIdentity(&st)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// handshakedLoopbackTLS builds a real TLS 1.3 pair over loopback TCP, wraps the
// client transport in blockingCloseNotifyConn, completes the handshake and an
// application round-trip so tls.Conn.out.err == nil, and leaves no Write in flight.
func handshakedLoopbackTLS(t *testing.T, cert tls.Certificate) (*tls.Conn, *tls.Conn, *blockingCloseNotifyConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvCh := make(chan *tls.Conn, 1)
	srvErrCh := make(chan error, 1)
	go func() {
		rawSrv, err := ln.Accept()
		if err != nil {
			srvErrCh <- err
			return
		}
		srvTLS := tls.Server(rawSrv, &tls.Config{
			MinVersion:             tls.VersionTLS13,
			SessionTicketsDisabled: true,
			Certificates:           []tls.Certificate{cert},
		})
		if err := srvTLS.Handshake(); err != nil {
			rawSrv.Close()
			srvErrCh <- err
			return
		}
		var buf [4]byte
		if _, err := io.ReadFull(srvTLS, buf[:]); err != nil {
			rawSrv.Close()
			srvErrCh <- err
			return
		}
		if _, err := srvTLS.Write(buf[:]); err != nil {
			rawSrv.Close()
			srvErrCh <- err
			return
		}
		srvCh <- srvTLS
	}()

	rawTCP, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	wrapped := newBlockingCloseNotifyConn(rawTCP)
	cliTLS := tls.Client(wrapped, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
	})
	if err := cliTLS.Handshake(); err != nil {
		wrapped.Close()
		t.Fatal(err)
	}
	if _, err := cliTLS.Write([]byte("ping")); err != nil {
		wrapped.Close()
		t.Fatal(err)
	}
	var pong [4]byte
	if _, err := io.ReadFull(cliTLS, pong[:]); err != nil || string(pong[:]) != "ping" {
		wrapped.Close()
		t.Fatalf("handshake echo = %q err=%v", pong[:], err)
	}

	var srvTLS *tls.Conn
	select {
	case srvTLS = <-srvCh:
	case err := <-srvErrCh:
		wrapped.Close()
		t.Fatalf("server TLS handshake failed: %v", err)
	case <-time.After(5 * time.Second):
		wrapped.Close()
		t.Fatal("timed out waiting for loopback TLS server")
	}
	t.Cleanup(func() {
		_ = wrapped.Close()
		_ = srvTLS.NetConn().Close()
	})
	return cliTLS, srvTLS, wrapped
}

func TestForceCloseConnAvoidsTLSCloseNotifyStall(t *testing.T) {
	cert := testSelfSignedTLSCert(t)

	t.Run("raw_tls_close_blocks_on_close_notify", func(t *testing.T) {
		cliTLS, _, wrapped := handshakedLoopbackTLS(t, cert)
		wrapped.arm()

		done := make(chan error, 1)
		go func() {
			done <- cliTLS.Close()
		}()

		select {
		case <-wrapped.writeEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("raw (*tls.Conn).Close() did not attempt close_notify write")
		}
		if dl := wrapped.lastSeenDeadline(); dl.IsZero() || time.Until(dl) < time.Second {
			t.Fatalf("expected ~5 s close_notify write deadline, got %v", dl)
		}
		select {
		case err := <-done:
			t.Fatalf("raw (*tls.Conn).Close() returned early without blocking on close_notify: %v", err)
		case <-time.After(150 * time.Millisecond):
		}

		// Unblock the negative-control goroutine cleanly without sleeping 5 s.
		_ = wrapped.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("raw (*tls.Conn).Close() goroutine did not exit after underlying close")
		}
	})

	t.Run("force_close_conn_completes_immediately", func(t *testing.T) {
		cliTLS, _, wrapped := handshakedLoopbackTLS(t, cert)
		wrapped.arm()

		start := time.Now()
		if err := forceCloseConn(cliTLS); err != nil {
			t.Fatalf("forceCloseConn: %v", err)
		}
		if elapsed := time.Since(start); elapsed >= 2*time.Second {
			t.Fatalf("forceCloseConn stalled: %v", elapsed)
		}
		if !wrapped.closed.Load() {
			t.Fatal("underlying transport was not closed")
		}
		if got := wrapped.writeCallsAfterArm.Load(); got != 0 {
			t.Fatalf("forceCloseConn attempted %d close_notify writes, want 0", got)
		}
	})

	for _, mode := range []string{"closeConnectionsLocked", "Forget", "Revoke", "SetRole"} {
		t.Run("node_"+mode+"_with_four_stalled_tls_conns", func(t *testing.T) {
			h, err := Open(privateTemp(t), "node", nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(h.Close)

			const count = 4
			conns := make([]*tls.Conn, count)
			raws := make([]*blockingCloseNotifyConn, count)
			for i := range count {
				cliTLS, _, wrapped := handshakedLoopbackTLS(t, cert)
				wrapped.arm()
				conns[i] = cliTLS
				raws[i] = wrapped
			}
			pairTLS, _, pairRaw := handshakedLoopbackTLS(t, cert)
			pairRaw.arm()

			peerKey := []byte("peer-spki-" + mode)
			peerID := fingerprint(peerKey)
			reqID, err := newRequestID()
			if err != nil {
				t.Fatal(err)
			}
			genID, err := newRequestID()
			if err != nil {
				t.Fatal(err)
			}

			h.mu.Lock()
			switch mode {
			case "closeConnectionsLocked":
				for _, c := range conns {
					h.connections[c] = connMeta{transport: TransportTailscale}
				}
				h.pairs[reqID] = &pendingPair{
					view: Pairing{RequestID: reqID, Direction: "outgoing", InstanceID: peerID, State: "pending"},
					conn: pairTLS,
				}
			case "Forget":
				h.disk.Outgoing[peerID] = outgoingGrant{
					PairedServer: PairedServer{InstanceID: peerID, PeerID: "peer-1", Name: "srv"},
					SPKI:         peerKey,
				}
				h.outbound[peerID] = make(map[net.Conn]struct{}, count)
				for _, c := range conns {
					h.connections[c] = connMeta{transport: TransportTailscale}
					h.outbound[peerID][c] = struct{}{}
				}
				h.pairs[reqID] = &pendingPair{
					view: Pairing{RequestID: reqID, Direction: "outgoing", InstanceID: peerID, State: "pending"},
					conn: pairTLS,
				}
			case "Revoke", "SetRole":
				h.disk.Incoming[peerID] = incomingGrant{
					Controller: Controller{
						ControllerID: peerID,
						Name:         "ctrl",
						CreatedMS:    time.Now().UnixMilli(),
						Generation:   genID,
						RequestID:    reqID,
						Role:         RoleControl,
					},
					SPKI: peerKey,
				}
				h.inbound[peerID] = make(map[net.Conn]struct{}, count)
				for _, c := range conns {
					h.connections[c] = connMeta{transport: TransportTailscale}
					h.inbound[peerID][c] = struct{}{}
				}
				if mode == "Revoke" {
					h.pairs[reqID] = &pendingPair{
						view: Pairing{RequestID: reqID, Direction: "incoming", InstanceID: peerID, State: "pending"},
						conn: pairTLS,
					}
				}
			}
			h.mu.unlockQuiet()

			start := time.Now()
			switch mode {
			case "closeConnectionsLocked":
				h.mu.Lock()
				h.closeConnectionsLocked()
				h.mu.Unlock()
			case "Forget":
				err = h.Forget(peerID)
			case "Revoke":
				err = h.Revoke(peerID)
			case "SetRole":
				err = h.SetRole(peerID, RoleControlNoSSH)
			}
			elapsed := time.Since(start)
			if err != nil {
				t.Fatalf("%s failed: %v", mode, err)
			}
			if elapsed >= 2*time.Second {
				t.Fatalf("%s with %d stalled TLS conns took %v (limit 2s; unpatched stalls ~20s)", mode, count, elapsed)
			}
			for i, raw := range raws {
				if !raw.closed.Load() {
					t.Fatalf("%s did not close underlying conn %d", mode, i)
				}
				if got := raw.writeCallsAfterArm.Load(); got != 0 {
					t.Fatalf("%s conn %d attempted %d close_notify writes, want 0", mode, i, got)
				}
			}
			if mode != "SetRole" {
				if !pairRaw.closed.Load() || pairRaw.writeCallsAfterArm.Load() != 0 {
					t.Fatalf("%s did not force-close pending pair conn cleanly (closed=%v writes=%d)",
						mode, pairRaw.closed.Load(), pairRaw.writeCallsAfterArm.Load())
				}
			}
		})
	}
}

func TestForceCloseConnPrefixConnZeroesAndClosesUnderlying(t *testing.T) {
	if err := forceCloseConn(nil); err != nil {
		t.Fatalf("forceCloseConn(nil) = %v, want nil", err)
	}
	var typedNilTLS *tls.Conn
	if err := forceCloseConn(typedNilTLS); err != nil {
		t.Fatalf("forceCloseConn((*tls.Conn)(nil)) = %v, want nil", err)
	}
	cert := testSelfSignedTLSCert(t)

	for _, viaMethod := range []bool{false, true} {
		name := "via_forceCloseConn"
		if viaMethod {
			name = "via_prefixConn_Close"
		}
		t.Run(name, func(t *testing.T) {
			cliTLS, _, wrapped := handshakedLoopbackTLS(t, cert)
			wrapped.arm()

			innerBuf := []byte("inner-secret-bytes-12345")
			outerBuf := []byte("outer-secret-bytes-67890")
			inner := &prefixConn{Conn: cliTLS, prefix: innerBuf}
			outer := &prefixConn{Conn: inner, prefix: outerBuf}

			start := time.Now()
			var err error
			if viaMethod {
				err = outer.Close()
			} else {
				err = forceCloseConn(outer)
			}
			if err != nil {
				t.Fatalf("close failed: %v", err)
			}
			if elapsed := time.Since(start); elapsed >= 2*time.Second {
				t.Fatalf("prefixConn close stalled: %v", elapsed)
			}
			if !wrapped.closed.Load() {
				t.Fatal("underlying TLS NetConn was not closed")
			}
			if got := wrapped.writeCallsAfterArm.Load(); got != 0 {
				t.Fatalf("attempted %d close_notify writes, want 0", got)
			}
			for _, pc := range []*prefixConn{outer, inner} {
				if !pc.drained.Load() || pc.prefix != nil {
					t.Fatalf("prefixConn not cleared/drained: drained=%v prefix=%v", pc.drained.Load(), pc.prefix)
				}
			}
			for i, b := range innerBuf {
				if b != 0 {
					t.Fatalf("inner prefix byte %d not zeroed: %#x", i, b)
				}
			}
			for i, b := range outerBuf {
				if b != 0 {
					t.Fatalf("outer prefix byte %d not zeroed: %#x", i, b)
				}
			}
		})
	}
}

func TestForceCloseConnDeliversFinalPayloadAndCleanEOF(t *testing.T) {
	cert := testSelfSignedTLSCert(t)
	payload := bytes.Repeat([]byte("final-tls-payload-line\n"), 2048)

	t.Run("force_close_conn_eof", func(t *testing.T) {
		cliTLS, srvTLS, _ := handshakedLoopbackTLS(t, cert)
		srvDone := make(chan []byte, 1)
		srvErr := make(chan error, 1)
		go func() {
			got, err := io.ReadAll(srvTLS)
			if err != nil {
				srvErr <- err
				return
			}
			srvDone <- got
		}()

		if _, err := cliTLS.Write(payload); err != nil {
			t.Fatalf("client write: %v", err)
		}
		if err := forceCloseConn(cliTLS); err != nil {
			t.Fatalf("forceCloseConn: %v", err)
		}
		select {
		case got := <-srvDone:
			if !bytes.Equal(got, payload) {
				t.Fatalf("received %d bytes (want %d), payload mismatch", len(got), len(payload))
			}
		case err := <-srvErr:
			t.Fatalf("peer read expected clean io.EOF, got %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for peer EOF")
		}
	})

	t.Run("tunnel_conn_close_untracks_and_delivers_eof", func(t *testing.T) {
		h, err := Open(privateTemp(t), "node", nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(h.Close)

		cliTLS, srvTLS, _ := handshakedLoopbackTLS(t, cert)
		const targetID = "srv-target-1"
		h.mu.Lock()
		h.connections[cliTLS] = connMeta{transport: TransportTailscale}
		h.outbound[targetID] = map[net.Conn]struct{}{cliTLS: {}}
		h.mu.Unlock()

		prefixData := []byte("piggybacked-buffered-data")
		pc := &prefixConn{Conn: cliTLS, prefix: prefixData}
		tc := &tunnelConn{Conn: pc, Node: h, raw: cliTLS, id: targetID}

		srvDone := make(chan []byte, 1)
		srvErr := make(chan error, 1)
		go func() {
			got, err := io.ReadAll(srvTLS)
			if err != nil {
				srvErr <- err
				return
			}
			srvDone <- got
		}()

		if _, err := tc.Write(payload); err != nil {
			t.Fatalf("tunnelConn write: %v", err)
		}
		if err := tc.Close(); err != nil {
			t.Fatalf("tunnelConn close: %v", err)
		}

		h.mu.Lock()
		_, stillConn := h.connections[cliTLS]
		_, stillOut := h.outbound[targetID]
		h.mu.unlockQuiet()
		if stillConn || stillOut {
			t.Fatalf("tunnelConn.Close left tracked entries: connections=%v outbound=%v", stillConn, stillOut)
		}
		for i, b := range prefixData {
			if b != 0 {
				t.Fatalf("prefix byte %d not zeroed on tunnelConn.Close: %#x", i, b)
			}
		}

		select {
		case got := <-srvDone:
			if !bytes.Equal(got, payload) {
				t.Fatalf("received %d bytes (want %d), payload mismatch", len(got), len(payload))
			}
		case err := <-srvErr:
			t.Fatalf("peer read expected clean io.EOF, got %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for peer EOF")
		}
	})

	t.Run("bridge_with_tunnel_conn_untracks_and_delivers_eof", func(t *testing.T) {
		h, err := Open(privateTemp(t), "node", nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(h.Close)

		cliTLS, srvTLS, _ := handshakedLoopbackTLS(t, cert)
		const targetID = "srv-target-bridge"
		h.mu.Lock()
		h.connections[cliTLS] = connMeta{transport: TransportTailscale}
		h.outbound[targetID] = map[net.Conn]struct{}{cliTLS: {}}
		h.mu.Unlock()

		tc := &tunnelConn{Conn: cliTLS, Node: h, raw: cliTLS, id: targetID}
		localA, localB := net.Pipe()
		defer localA.Close()
		defer localB.Close()

		srvDone := make(chan []byte, 1)
		srvErr := make(chan error, 1)
		go func() {
			got, err := io.ReadAll(srvTLS)
			if err != nil {
				srvErr <- err
				return
			}
			srvDone <- got
		}()

		bridgeDone := make(chan struct{})
		go func() {
			defer close(bridgeDone)
			bridge(tc, localA)
		}()

		if _, err := localB.Write(payload); err != nil {
			t.Fatalf("local pipe write: %v", err)
		}
		_ = localB.Close()

		select {
		case <-bridgeDone:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for bridge to finish")
		}

		// Critically, forceCloseConn must NOT unwrap *tunnelConn directly, so
		// bridge(tc, ...) calls (*tunnelConn).Close() and untracks cliTLS.
		h.mu.Lock()
		_, stillConn := h.connections[cliTLS]
		_, stillOut := h.outbound[targetID]
		h.mu.unlockQuiet()
		if stillConn || stillOut {
			t.Fatalf("bridge(tunnelConn, ...) failed to untrack raw conn: connections=%v outbound=%v", stillConn, stillOut)
		}

		select {
		case got := <-srvDone:
			if !bytes.Equal(got, payload) {
				t.Fatalf("received %d bytes (want %d), payload mismatch", len(got), len(payload))
			}
		case err := <-srvErr:
			t.Fatalf("peer read expected clean io.EOF, got %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for peer EOF")
		}

		// Verify (*tunnelConn).Close() is safe if called again after bridge().
		if err := tc.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Fatalf("second tunnelConn.Close unexpected error: %v", err)
		}
	})
}

func TestCloseTLSGracefullyStrictClientAndBoundedFallback(t *testing.T) {
	cert := testSelfSignedTLSCert(t)
	body := bytes.Repeat([]byte("close-delimited-friends-body\n"), 256)
	rawHTTPResp := append([]byte("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n"), body...)

	runStrictCloseDelimited := func(t *testing.T, closeFn func(*tls.Conn) error) ([]byte, error) {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		srvErr := make(chan error, 1)
		go func() {
			rawSrv, err := ln.Accept()
			if err != nil {
				srvErr <- err
				return
			}
			srvTLS := tls.Server(rawSrv, &tls.Config{
				MinVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{cert},
			})
			if err := srvTLS.Handshake(); err != nil {
				_ = rawSrv.Close()
				srvErr <- err
				return
			}
			req, err := http.ReadRequest(bufio.NewReader(srvTLS))
			if err != nil {
				_ = rawSrv.Close()
				srvErr <- err
				return
			}
			_ = req.Body.Close()
			if _, err := srvTLS.Write(rawHTTPResp); err != nil {
				_ = rawSrv.Close()
				srvErr <- err
				return
			}
			srvErr <- closeFn(srvTLS)
		}()

		rawCli, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		strictCli := &strictTLSCloseNotifyConn{Conn: rawCli}
		cliTLS := tls.Client(strictCli, &tls.Config{
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true,
		})
		defer cliTLS.Close()
		if err := cliTLS.Handshake(); err != nil {
			t.Fatalf("client handshake: %v", err)
		}
		req, err := http.NewRequest(http.MethodGet, "https://friends.invalid/join", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := req.Write(cliTLS); err != nil {
			t.Fatalf("write request: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(cliTLS), req)
		if err != nil {
			return nil, err
		}
		got, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		select {
		case err := <-srvErr:
			if err != nil {
				t.Fatalf("server close returned error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for server close")
		}
		return got, readErr
	}

	t.Run("negative_control_force_close_triggers_strict_truncation_error", func(t *testing.T) {
		_, err := runStrictCloseDelimited(t, func(c *tls.Conn) error {
			return forceCloseConn(c)
		})
		if !errors.Is(err, errUnexpectedTCPFin) {
			t.Fatalf("forceCloseConn read err = %v, want %v", err, errUnexpectedTCPFin)
		}
	})

	t.Run("graceful_close_delivers_close_notify_for_close_delimited_http", func(t *testing.T) {
		got, err := runStrictCloseDelimited(t, func(c *tls.Conn) error {
			return closeTLSGracefully(context.Background(), c, time.Second)
		})
		if err != nil {
			t.Fatalf("strict TLS client failed on graceful close: %v", err)
		}
		if !bytes.Equal(got, body) {
			t.Fatalf("body length = %d, want %d", len(got), len(body))
		}
	})

	t.Run("stalled_close_notify_falls_back_within_timeout", func(t *testing.T) {
		cliTLS, _, wrapped := handshakedLoopbackTLS(t, cert)
		wrapped.arm()

		start := time.Now()
		_ = closeTLSGracefully(context.Background(), cliTLS, 50*time.Millisecond)
		elapsed := time.Since(start)
		if elapsed >= 2*time.Second {
			t.Fatalf("closeTLSGracefully stalled past bound: %v", elapsed)
		}
		if !wrapped.closed.Load() {
			t.Fatal("underlying transport was not closed after graceful timeout")
		}
	})

	t.Run("internal_out_lock_contention_falls_back_within_timeout", func(t *testing.T) {
		cliTLS, _, wrapped := handshakedLoopbackTLS(t, cert)
		wrapped.arm()

		// Hold cliTLS.out.Lock() inside closeNotify() without incrementing
		// activeCall, reproducing the same internal TLS lock contention as
		// handleKeyUpdate where a write deadline alone cannot unblock Close().
		holderDone := make(chan error, 1)
		go func() {
			holderDone <- cliTLS.CloseWrite()
		}()
		select {
		case <-wrapped.writeEntered:
		case <-time.After(time.Second):
			t.Fatal("CloseWrite did not enter blocked transport write")
		}

		start := time.Now()
		_ = closeTLSGracefully(context.Background(), cliTLS, 50*time.Millisecond)
		elapsed := time.Since(start)
		if elapsed >= 2*time.Second {
			t.Fatalf("closeTLSGracefully stalled on c.out lock contention: %v", elapsed)
		}
		if !wrapped.closed.Load() {
			t.Fatal("underlying transport was not closed under c.out lock contention")
		}
		select {
		case <-holderDone:
		case <-time.After(time.Second):
			t.Fatal("c.out lock holder did not unblock after raw.Close()")
		}
	})

	t.Run("canceled_context_aborts_immediately_without_close_notify", func(t *testing.T) {
		cliTLS, _, wrapped := handshakedLoopbackTLS(t, cert)
		wrapped.arm()

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		start := time.Now()
		if err := closeTLSGracefully(ctx, cliTLS, time.Second); err != nil {
			t.Fatalf("closeTLSGracefully with canceled ctx: %v", err)
		}
		if elapsed := time.Since(start); elapsed >= 2*time.Second {
			t.Fatalf("closeTLSGracefully with canceled ctx stalled: %v", elapsed)
		}
		if !wrapped.closed.Load() {
			t.Fatal("underlying transport was not closed")
		}
		if got := wrapped.writeCallsAfterArm.Load(); got != 0 {
			t.Fatalf("canceled ctx attempted %d close_notify writes, want 0", got)
		}
	})
}
