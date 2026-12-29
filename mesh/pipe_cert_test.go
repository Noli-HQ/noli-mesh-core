package mesh

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRequestWithUnwrapAndHeaderBounds(t *testing.T) {
	t.Run("connect_no_piggyback_returns_raw_conn", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()

		go func() {
			buf := make([]byte, 512)
			_, _ = server.Read(buf)
			_, _ = server.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			// Wait for client probe before writing tunnel bytes so Buffered() == 0 during header parse.
			n, _ := server.Read(buf)
			_, _ = server.Write(buf[:n])
		}()

		resp, stream, err := requestWith(client, "CONNECT", "/v1/rpc", nil, "")
		if err != nil {
			t.Fatalf("requestWith: %v", err)
		}
		if resp.StatusCode != 200 {
			t.Fatalf("status=%d, want 200", resp.StatusCode)
		}
		if stream != client {
			t.Fatalf("expected raw net.Conn when Buffered()==0, got %T", stream)
		}
		if _, err := stream.Write([]byte("ping")); err != nil {
			t.Fatalf("write: %v", err)
		}
		got := make([]byte, 4)
		if _, err := io.ReadFull(stream, got); err != nil || string(got) != "ping" {
			t.Fatalf("echo=%q err=%v", got, err)
		}
	})

	t.Run("connect_piggybacked_banner_preserves_and_unwraps", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()

		banner := "SSH-2.0-Noli\r\n"
		follow := "NEXT-FRAME"
		go func() {
			buf := make([]byte, 512)
			_, _ = server.Read(buf)
			_, _ = server.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n" + banner))
			_, _ = server.Write([]byte(follow))
		}()

		resp, stream, err := requestWith(client, "CONNECT", "/v1/ssh", nil, "")
		if err != nil {
			t.Fatalf("requestWith: %v", err)
		}
		if resp.StatusCode != 200 {
			t.Fatalf("status=%d, want 200", resp.StatusCode)
		}
		pc, ok := stream.(*prefixConn)
		if !ok {
			t.Fatalf("expected *prefixConn for piggybacked bytes, got %T", stream)
		}
		backing := pc.prefix[:len(pc.prefix)]
		gotBanner := make([]byte, len(banner))
		if _, err := io.ReadFull(stream, gotBanner); err != nil || string(gotBanner) != banner {
			t.Fatalf("banner=%q err=%v", gotBanner, err)
		}
		if pc.prefix != nil {
			t.Fatalf("prefix slice not released after drain: len=%d", len(pc.prefix))
		}
		for i, b := range backing {
			if b != 0 {
				t.Fatalf("consumed prefix byte %d not cleared: %#x", i, b)
			}
		}
		gotFollow := make([]byte, len(follow))
		if _, err := io.ReadFull(stream, gotFollow); err != nil || string(gotFollow) != follow {
			t.Fatalf("follow=%q err=%v", gotFollow, err)
		}
	})

	t.Run("exact_8192_header_with_piggybacked_payload_succeeds", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()

		prefix := "HTTP/1.1 200 Connection Established\r\nX-Pad: "
		suffix := "\r\n\r\n"
		padLen := maxMeshResponseHeader - len(prefix) - len(suffix)
		hdr := prefix + strings.Repeat("P", padLen) + suffix
		if len(hdr) != maxMeshResponseHeader {
			t.Fatalf("header len=%d, want %d", len(hdr), maxMeshResponseHeader)
		}
		payload := "SSH-2.0-Exact8192\r\n"

		go func() {
			buf := make([]byte, 512)
			_, _ = server.Read(buf)
			_, _ = server.Write([]byte(hdr + payload))
		}()

		resp, stream, err := requestWith(client, "CONNECT", "/v1/ssh", nil, "")
		if err != nil {
			t.Fatalf("exact 8192 header failed: %v", err)
		}
		if resp.StatusCode != 200 {
			t.Fatalf("status=%d, want 200", resp.StatusCode)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(stream, got); err != nil || string(got) != payload {
			t.Fatalf("payload=%q err=%v", got, err)
		}
	})

	t.Run("oversized_8193_single_line_rejected", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()

		prefix := "HTTP/1.1 200 Connection Established\r\nX-Pad: "
		suffix := "\r\n\r\n"
		padLen := maxMeshResponseHeader + 1 - len(prefix) - len(suffix)
		hdr := prefix + strings.Repeat("O", padLen) + suffix
		if len(hdr) != maxMeshResponseHeader+1 {
			t.Fatalf("header len=%d, want %d", len(hdr), maxMeshResponseHeader+1)
		}

		go func() {
			buf := make([]byte, 512)
			_, _ = server.Read(buf)
			_, _ = server.Write([]byte(hdr))
			server.Close()
		}()

		if _, _, err := requestWith(client, "CONNECT", "/v1/rpc", nil, ""); err == nil {
			t.Fatal("accepted 8193-byte single-line response header")
		}
	})

	t.Run("oversized_8193_many_small_lines_rejected", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()

		var b strings.Builder
		b.WriteString("HTTP/1.1 200 OK\r\n")
		for b.Len()+len("X-H: 0123456789\r\n")+2 <= maxMeshResponseHeader+1 {
			b.WriteString("X-H: 0123456789\r\n")
		}
		for b.Len()+2 <= maxMeshResponseHeader {
			b.WriteString("A: b\r\n")
		}
		b.WriteString("\r\n")
		hdr := b.String()
		if len(hdr) <= maxMeshResponseHeader {
			t.Fatalf("header len=%d, want > %d", len(hdr), maxMeshResponseHeader)
		}

		go func() {
			buf := make([]byte, 512)
			_, _ = server.Read(buf)
			_, _ = server.Write([]byte(hdr))
			server.Close()
		}()

		if _, _, err := requestWith(client, "GET", "/v1/discovery", nil, ""); err == nil {
			t.Fatal("accepted >8192-byte multi-line response header")
		}
	})

	t.Run("bare_lf_header_smuggling_rejected", func(t *testing.T) {
		usedLineBufs := capturePoolBuffers(t, meshLinePool)
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()

		go func() {
			buf := make([]byte, 512)
			_, _ = server.Read(buf)
			_, _ = server.Write([]byte("HTTP/1.1 200 Connection Established\r\n\nSMUGGLED\r\n\r\n"))
			server.Close()
		}()

		if _, _, err := requestWith(client, "CONNECT", "/v1/rpc", nil, ""); err == nil {
			t.Fatal("accepted bare LF inside response headers")
		}
		assertCapturedPoolBuffersZeroed(t, "meshLinePool after bare LF rejection", usedLineBufs())
	})

	t.Run("post_pair_piggybacked_json_line_preserved", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()

		go func() {
			buf := make([]byte, 1024)
			_, _ = server.Read(buf)
			_, _ = server.Write([]byte("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"state\":\"approved\"}\n"))
			_, _ = server.Write([]byte("{\"state\":\"complete\"}\n"))
			server.Close()
		}()

		resp, stream, err := request(client, "POST", "/v1/pair", []byte(`{"version":1}`))
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		if stream != nil {
			t.Fatalf("non-CONNECT request returned non-nil stream: %T", stream)
		}
		reader := bufio.NewReader(resp.Body)
		var m1, m2 pairMessage
		if err := readJSON(reader, &m1); err != nil || m1.State != "approved" {
			t.Fatalf("first pair message: %+v err=%v", m1, err)
		}
		if err := readJSON(reader, &m2); err != nil || m2.State != "complete" {
			t.Fatalf("second pair message: %+v err=%v", m2, err)
		}
	})
}

func TestPrefixConnConcurrentReads(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	prefix := bytes.Repeat([]byte("P"), 4096)
	tail := bytes.Repeat([]byte("T"), 4096)
	pc := &prefixConn{Conn: c1, prefix: append([]byte(nil), prefix...)}

	go func() {
		_, _ = c2.Write(tail)
		c2.Close()
	}()

	const readers = 8
	var (
		mu       sync.Mutex
		pCount   int
		tCount   int
		otherCnt int
		wg       sync.WaitGroup
	)
	wg.Add(readers)
	for range readers {
		go func() {
			defer wg.Done()
			buf := make([]byte, 37)
			for {
				n, err := pc.Read(buf)
				if n > 0 {
					var lp, lt, lo int
					for _, b := range buf[:n] {
						switch b {
						case 'P':
							lp++
						case 'T':
							lt++
						default:
							lo++
						}
					}
					mu.Lock()
					pCount += lp
					tCount += lt
					otherCnt += lo
					mu.Unlock()
				}
				if err != nil {
					return
				}
			}
		}()
	}
	wg.Wait()
	if pCount != len(prefix) || tCount != len(tail) || otherCnt != 0 || !pc.drained.Load() {
		t.Fatalf("concurrent reads got P=%d T=%d other=%d drained=%v, want P=%d T=%d other=0 drained=true",
			pCount, tCount, otherCnt, pc.drained.Load(), len(prefix), len(tail))
	}
}

type writeCountingConn struct {
	net.Conn
	writes  atomic.Int64
	failErr error
}

func (c *writeCountingConn) Write(p []byte) (int, error) {
	c.writes.Add(1)
	if c.failErr != nil {
		return 0, c.failErr
	}
	return c.Conn.Write(p)
}

type tlsRecordCountingConn struct {
	net.Conn
	mu       sync.Mutex
	counting bool
	pending  []byte
	appRecs  int
}

func (c *tlsRecordCountingConn) startCounting() {
	c.mu.Lock()
	c.counting = true
	c.mu.Unlock()
}

func (c *tlsRecordCountingConn) appRecords() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.appRecs
}

func (c *tlsRecordCountingConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.counting {
		c.pending = append(c.pending, p...)
		for len(c.pending) >= 5 {
			recType := c.pending[0]
			recLen := int(binary.BigEndian.Uint16(c.pending[3:5]))
			if len(c.pending) < 5+recLen {
				break
			}
			if recType == 0x17 { // TLS application_data
				c.appRecs++
			}
			c.pending = c.pending[5+recLen:]
		}
	}
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func TestRequestWithCoalescedSingleWriteAndSingleTLSRecord(t *testing.T) {
	t.Run("single_app_write_small_and_max_context", func(t *testing.T) {
		cases := []struct {
			name string
			body []byte
		}{
			{name: "small", body: []byte(`{"op":"check","reference_id":"secret-ref-small"}`)},
			{name: "max_context", body: []byte(`{"op":"read","reference_id":"ref","before":"` + strings.Repeat("x", maxContextRequest-64) + `"}`)},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				body := tc.body
				client, server := net.Pipe()
				counted := &writeCountingConn{Conn: client}
				gotReq := make(chan []byte, 1)
				go func() {
					defer server.Close()
					reader := bufio.NewReader(server)
					// Read HTTP request and verify full body arrives cleanly.
					var buf bytes.Buffer
					for {
						line, err := reader.ReadBytes('\n')
						if err != nil {
							return
						}
						buf.Write(line)
						if bytes.Equal(line, []byte("\r\n")) {
							break
						}
					}
					payload := make([]byte, len(body))
					if _, err := io.ReadFull(reader, payload); err != nil {
						return
					}
					gotReq <- payload
					_, _ = server.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"))
				}()

				usedReqBufs := capturePoolBuffers(t, meshRequestPool)
				resp, _, err := request(counted, "POST", "/v1/context", body)
				client.Close()
				if err != nil || resp.StatusCode != 200 {
					t.Fatalf("request len=%d: resp=%v err=%v", len(body), resp, err)
				}
				if got := counted.writes.Load(); got != 1 {
					t.Fatalf("POST /v1/context len=%d issued %d Write calls, want 1", len(body), got)
				}
				if got := <-gotReq; !bytes.Equal(got, body) {
					t.Fatalf("server received mismatched body len=%d want=%d", len(got), len(body))
				}

				assertCapturedPoolBuffersZeroed(t, "meshRequestPool after write", usedReqBufs())
			})
		}
	})

	t.Run("request_pool_cleared_on_write_error", func(t *testing.T) {
		usedReqBufs := capturePoolBuffers(t, meshRequestPool)
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		failing := &writeCountingConn{Conn: client, failErr: errors.New("boom")}
		if _, _, err := request(failing, "POST", "/v1/context", []byte(`{"op":"check","reference_id":"secret-err"}`)); err == nil {
			t.Fatal("expected write error")
		}
		assertCapturedPoolBuffersZeroed(t, "meshRequestPool after write error", usedReqBufs())
	})

	t.Run("single_tls13_record_for_small_context_post", func(t *testing.T) {
		serverID := mustTestIdentity(t)
		clientID := mustTestIdentity(t)
		serverRun := &networkRun{identity: serverID}
		clientRun := &networkRun{identity: clientID}

		rawClient, rawServer := net.Pipe()
		defer rawClient.Close()
		defer rawServer.Close()

		counted := &tlsRecordCountingConn{Conn: rawClient}
		tlsServer := tls.Server(rawServer, serverRun.serverTLS())
		tlsClient := tls.Client(counted, clientRun.clientTLS(serverID.Leaf.RawSubjectPublicKeyInfo))

		errCh := make(chan error, 1)
		go func() {
			if err := tlsServer.Handshake(); err != nil {
				errCh <- err
				return
			}
			reader := bufio.NewReader(tlsServer)
			for {
				line, err := reader.ReadBytes('\n')
				if err != nil {
					errCh <- err
					return
				}
				if bytes.Equal(line, []byte("\r\n")) {
					break
				}
			}
			body := make([]byte, len(`{"op":"check","reference_id":"small-ref"}`))
			if _, err := io.ReadFull(reader, body); err != nil {
				errCh <- err
				return
			}
			_, err := tlsServer.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"))
			errCh <- err
		}()

		if err := tlsClient.Handshake(); err != nil {
			t.Fatalf("client handshake: %v", err)
		}
		counted.startCounting()
		resp, _, err := request(tlsClient, "POST", "/v1/context", []byte(`{"op":"check","reference_id":"small-ref"}`))
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("POST /v1/context over TLS: resp=%v err=%v", resp, err)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("server error: %v", err)
		}
		if got := counted.appRecords(); got != 1 {
			t.Fatalf("small POST /v1/context emitted %d TLS 1.3 application_data records, want 1", got)
		}
	})
}

type bypassTrapConn struct {
	net.Conn
	maxReadBuf atomic.Int64
	bypassed   atomic.Bool
}

func (c *bypassTrapConn) Read(p []byte) (int, error) {
	for {
		cur := c.maxReadBuf.Load()
		if int64(len(p)) <= cur || c.maxReadBuf.CompareAndSwap(cur, int64(len(p))) {
			break
		}
	}
	return c.Conn.Read(p)
}

func (c *bypassTrapConn) WriteTo(w io.Writer) (int64, error) {
	c.bypassed.Store(true)
	return io.Copy(w, onlyReader{c.Conn})
}

func (c *bypassTrapConn) ReadFrom(r io.Reader) (int64, error) {
	c.bypassed.Store(true)
	return io.Copy(onlyWriter{c.Conn}, r)
}

func capturePoolBuffers(t *testing.T, pool *bufPool) func() []*[]byte {
	t.Helper()
	orig := pool.p.Load()
	origNew := orig.New
	var (
		mu   sync.Mutex
		used []*[]byte
	)
	pool.p.Store(&sync.Pool{
		New: func() any {
			bp := origNew().(*[]byte)
			mu.Lock()
			used = append(used, bp)
			mu.Unlock()
			return bp
		},
	})
	t.Cleanup(func() {
		pool.p.Store(orig)
	})
	return func() []*[]byte {
		mu.Lock()
		defer mu.Unlock()
		return append([]*[]byte(nil), used...)
	}
}

func assertCapturedPoolBuffersZeroed(t *testing.T, label string, bufs []*[]byte) {
	t.Helper()
	if len(bufs) == 0 {
		t.Fatalf("%s: expected at least 1 pooled buffer allocation, got 0", label)
	}
	for idx, bufp := range bufs {
		backing := (*bufp)[:cap(*bufp)]
		for i, b := range backing {
			if b != 0 {
				t.Fatalf("%s: buffer %d byte %d not cleared: %#x", label, idx, i, b)
			}
		}
	}
}

func TestBridgePooled128KiBExecutesAndClears(t *testing.T) {
	usedBridgeBufs := capturePoolBuffers(t, bridgeBufPool)
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	defer a1.Close()
	defer a2.Close()
	defer b1.Close()
	defer b2.Close()

	leftTrap := &bypassTrapConn{Conn: a2}
	rightTrap := &bypassTrapConn{Conn: b1}

	done := make(chan struct{})
	go func() {
		bridge(leftTrap, rightTrap)
		close(done)
	}()

	payload := bytes.Repeat([]byte("N"), 512<<10)
	go func() {
		_, _ = a1.Write(payload)
		a1.Close()
	}()
	received, err := io.ReadAll(b2)
	if err != nil {
		t.Fatalf("read bridged payload: %v", err)
	}
	b2.Close()
	<-done

	if !bytes.Equal(received, payload) {
		t.Fatalf("bridged payload len=%d, want %d", len(received), len(payload))
	}
	if leftTrap.bypassed.Load() || rightTrap.bypassed.Load() {
		t.Fatal("bridge() bypassed pooled 128 KiB buffer via WriterTo/ReaderFrom")
	}
	if got := leftTrap.maxReadBuf.Load(); got != bridgeBufferSize {
		t.Fatalf("bridge() read buffer size=%d, want %d", got, bridgeBufferSize)
	}
	assertCapturedPoolBuffersZeroed(t, "bridgeBufPool after bridge return", usedBridgeBufs())
}

// onlyConn wraps a net.Conn without implementing WriterTo/ReaderFrom (like
// *tls.Conn), forcing *net.TCPConn.ReadFrom in unpooled io.Copy to fail splice
// and fall back to an unpooled 32 KiB allocation.
type onlyConn struct{ net.Conn }

func benchmarkBridgeThroughput(b *testing.B, fn func(net.Conn, net.Conn)) {
	const transferSize = 4 << 20
	payload := bytes.Repeat([]byte("A"), 128<<10)

	ln1, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln1.Close()
	ln2, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln2.Close()

	b.SetBytes(transferSize)
	b.ReportAllocs()
	b.ResetTimer()

	for range b.N {
		var leftSrv, rightSrv net.Conn
		var acceptWG sync.WaitGroup
		acceptWG.Add(2)
		go func() { defer acceptWG.Done(); leftSrv, _ = ln1.Accept() }()
		go func() { defer acceptWG.Done(); rightSrv, _ = ln2.Accept() }()

		leftCli, err := net.Dial("tcp4", ln1.Addr().String())
		if err != nil {
			b.Fatal(err)
		}
		rightCli, err := net.Dial("tcp4", ln2.Addr().String())
		if err != nil {
			b.Fatal(err)
		}
		acceptWG.Wait()

		done := make(chan struct{})
		go func() {
			// Real *net.TCPConn (implements ReaderFrom) <-> opaque onlyConn (like *tls.Conn).
			fn(leftSrv, onlyConn{rightSrv})
			close(done)
		}()

		go func() {
			rem := transferSize
			for rem > 0 {
				chunk := payload
				if rem < len(chunk) {
					chunk = chunk[:rem]
				}
				if _, err := leftCli.Write(chunk); err != nil {
					break
				}
				rem -= len(chunk)
			}
			leftCli.Close()
		}()

		n, err := io.Copy(io.Discard, rightCli)
		rightCli.Close()
		<-done
		if err != nil || n != transferSize {
			b.Fatalf("transferred %d bytes (err=%v), want %d", n, err, transferSize)
		}
	}
}

func BenchmarkBridgePooled128KiB(b *testing.B) {
	benchmarkBridgeThroughput(b, bridge)
}

func BenchmarkBridgeBaselineUnpooled(b *testing.B) {
	benchmarkBridgeThroughput(b, func(left, right net.Conn) {
		done := make(chan struct{}, 1)
		go func() { io.Copy(left, right); left.Close(); right.Close(); done <- struct{}{} }()
		io.Copy(right, left)
		left.Close()
		right.Close()
		<-done
	})
}

func mustTestIdentity(t *testing.T) tls.Certificate {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := issueCertificate(key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

type invalidCertCase struct {
	name string
	make func(t *testing.T) tls.Certificate
}

func invalidCertCases() []invalidCertCase {
	baseTemplate := func() *x509.Certificate {
		serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		return &x509.Certificate{
			SerialNumber:          serial,
			Subject:               pkix.Name{CommonName: "Noli test"},
			NotBefore:             time.Now().Add(-5 * time.Minute),
			NotAfter:              time.Now().Add(time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
		}
	}
	makeEd := func(t *testing.T, mutate func(*x509.Certificate), signer crypto.Signer) tls.Certificate {
		t.Helper()
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := baseTemplate()
		if mutate != nil {
			mutate(tmpl)
		}
		if signer == nil {
			signer = key
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), signer)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	}

	return []invalidCertCase{
		{
			name: "two_cert_chain",
			make: func(t *testing.T) tls.Certificate {
				c1 := mustTestIdentity(t)
				c2 := mustTestIdentity(t)
				c1.Certificate = append(c1.Certificate, c2.Certificate[0])
				return c1
			},
		},
		{
			name: "expired",
			make: func(t *testing.T) tls.Certificate {
				return makeEd(t, func(c *x509.Certificate) {
					c.NotBefore = time.Now().Add(-2 * time.Hour)
					c.NotAfter = time.Now().Add(-time.Minute)
				}, nil)
			},
		},
		{
			name: "not_yet_valid",
			make: func(t *testing.T) tls.Certificate {
				return makeEd(t, func(c *x509.Certificate) {
					c.NotBefore = time.Now().Add(time.Hour)
					c.NotAfter = time.Now().Add(2 * time.Hour)
				}, nil)
			},
		},
		{
			name: "non_ed25519_ecdsa",
			make: func(t *testing.T) tls.Certificate {
				key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				tmpl := baseTemplate()
				der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
				if err != nil {
					t.Fatal(err)
				}
				leaf, err := x509.ParseCertificate(der)
				if err != nil {
					t.Fatal(err)
				}
				return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
			},
		},
		{
			name: "missing_key_usage_digital_signature",
			make: func(t *testing.T) tls.Certificate {
				return makeEd(t, func(c *x509.Certificate) {
					c.KeyUsage = x509.KeyUsageKeyEncipherment
				}, nil)
			},
		},
		{
			name: "missing_ext_key_usage_client_auth",
			make: func(t *testing.T) tls.Certificate {
				return makeEd(t, func(c *x509.Certificate) {
					c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
				}, nil)
			},
		},
		{
			name: "missing_ext_key_usage_server_auth",
			make: func(t *testing.T) tls.Certificate {
				return makeEd(t, func(c *x509.Certificate) {
					c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
				}, nil)
			},
		},
		{
			name: "unhandled_critical_extension",
			make: func(t *testing.T) tls.Certificate {
				return makeEd(t, func(c *x509.Certificate) {
					c.ExtraExtensions = []pkix.Extension{{
						Id:       []int{1, 2, 840, 113549, 1, 9, 99},
						Critical: true,
						Value:    []byte{0x05, 0x00},
					}}
				}, nil)
			},
		},
		{
			name: "invalid_self_signature",
			make: func(t *testing.T) tls.Certificate {
				_, otherKey, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				return makeEd(t, nil, otherKey)
			},
		},
	}
}

func TestVerifyConnectionStateNegativeParity(t *testing.T) {
	// Zero certificates rejected directly.
	if err := verifyConnectionState(tls.ConnectionState{}, nil); err == nil {
		t.Fatal("verifyConnectionState accepted 0 peer certificates")
	}

	validServer := mustTestIdentity(t)
	validClient := mustTestIdentity(t)
	serverRun := &networkRun{identity: validServer}
	clientRun := &networkRun{identity: validClient}

	// Positive control over real TLS 1.3 handshake on loopback TCP (buffered
	// socket avoids unbuffered net.Pipe alert stalls).
	runHandshake := func(sCfg, cCfg *tls.Config) (error, error) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		sErrCh := make(chan error, 1)
		go func() {
			rawS, err := ln.Accept()
			if err != nil {
				sErrCh <- err
				return
			}
			defer rawS.Close()
			_ = rawS.SetDeadline(time.Now().Add(3 * time.Second))
			srv := tls.Server(rawS, sCfg)
			err = srv.Handshake()
			if err == nil {
				_, _ = srv.Read(make([]byte, 1))
			}
			sErrCh <- err
		}()
		rawC, err := net.DialTimeout("tcp4", ln.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = rawC.SetDeadline(time.Now().Add(3 * time.Second))
		cli := tls.Client(rawC, cCfg)
		cErr := cli.Handshake()
		if cErr == nil {
			_, _ = cli.Write([]byte("x"))
		}
		rawC.Close()
		return <-sErrCh, cErr
	}

	if sErr, cErr := runHandshake(serverRun.serverTLS(), clientRun.clientTLS(validServer.Leaf.RawSubjectPublicKeyInfo)); sErr != nil || cErr != nil {
		t.Fatalf("positive control failed: server=%v client=%v", sErr, cErr)
	}

	// Wrong SPKI pin rejected on clientTLS.
	other := mustTestIdentity(t)
	if _, cErr := runHandshake(serverRun.serverTLS(), clientRun.clientTLS(other.Leaf.RawSubjectPublicKeyInfo)); cErr == nil {
		t.Fatal("clientTLS accepted wrong SPKI pin")
	}

	// Every invalid cert rejected by BOTH clientTLS (server presents bad cert)
	// AND serverTLS (client presents bad cert).
	for _, tc := range invalidCertCases() {
		t.Run("clientTLS_"+tc.name, func(t *testing.T) {
			bad := tc.make(t)
			sCfg := &tls.Config{
				MinVersion:   tls.VersionTLS13,
				MaxVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{bad},
				NextProtos:   []string{"http/1.1"},
			}
			if _, cErr := runHandshake(sCfg, clientRun.clientTLS(bad.Leaf.RawSubjectPublicKeyInfo)); cErr == nil {
				t.Fatalf("clientTLS accepted invalid server cert (%s)", tc.name)
			}
		})
		t.Run("serverTLS_"+tc.name, func(t *testing.T) {
			bad := tc.make(t)
			cCfg := &tls.Config{
				MinVersion:         tls.VersionTLS13,
				MaxVersion:         tls.VersionTLS13,
				Certificates:       []tls.Certificate{bad},
				NextProtos:         []string{"http/1.1"},
				InsecureSkipVerify: true,
			}
			if sErr, _ := runHandshake(serverRun.serverTLS(), cCfg); sErr == nil {
				t.Fatalf("serverTLS accepted invalid client cert (%s)", tc.name)
			}
		})
	}
}
