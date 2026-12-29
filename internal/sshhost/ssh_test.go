package sshhost

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"net"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestHostSSHSignerCacheAndRotation(t *testing.T) {
	host := New()

	pub1, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub2, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	s1a, err := host.sshSigner(priv1)
	if err != nil {
		t.Fatalf("first sshSigner: %v", err)
	}
	s1b, err := host.sshSigner(ed25519.PrivateKey(bytes.Clone(priv1)))
	if err != nil {
		t.Fatalf("second sshSigner: %v", err)
	}
	if s1a != s1b {
		t.Fatalf("expected cached ssh.Signer hit for equal ed25519.PrivateKey")
	}

	// Mutating/zeroing the caller's original slice must NOT corrupt the cached signer.
	priv1Copy := ed25519.PrivateKey(bytes.Clone(priv1))
	clear(priv1)

	s1c, err := host.sshSigner(priv1Copy)
	if err != nil {
		t.Fatalf("lookup after caller mutation: %v", err)
	}
	if s1c != s1a {
		t.Fatalf("expected cache hit after caller mutated original slice")
	}
	payload := []byte("verify-signature-after-caller-slice-zeroed")
	sig, err := s1c.Sign(rand.Reader, payload)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	sshPub1, err := ssh.NewPublicKey(pub1)
	if err != nil {
		t.Fatal(err)
	}
	if err := sshPub1.Verify(payload, sig); err != nil {
		t.Fatalf("Verify failed against original public key after caller mutation: %v", err)
	}

	// Key rotation (e.g. Node.Logout) rebuilds the signer cleanly.
	s2, err := host.sshSigner(priv2)
	if err != nil {
		t.Fatalf("rotated sshSigner: %v", err)
	}
	if s2 == s1a {
		t.Fatalf("expected new ssh.Signer after key rotation")
	}
	sig2, err := s2.Sign(rand.Reader, payload)
	if err != nil {
		t.Fatalf("rotated Sign failed: %v", err)
	}
	sshPub2, err := ssh.NewPublicKey(pub2)
	if err != nil {
		t.Fatal(err)
	}
	if err := sshPub2.Verify(payload, sig2); err != nil {
		t.Fatalf("rotated Verify failed: %v", err)
	}

	// *ed25519.PrivateKey pointer inputs must normalize into the same clone-and-cache path.
	pub3, priv3, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	priv3Copy := ed25519.PrivateKey(bytes.Clone(priv3))
	s3Ptr, err := host.sshSigner(&priv3)
	if err != nil {
		t.Fatalf("pointer sshSigner: %v", err)
	}
	if s3Ptr == s2 {
		t.Fatal("expected new signer after rotating to pointer ed25519 key")
	}
	// Value lookup for the same key must hit the cache populated by the pointer input.
	s3Val, err := host.sshSigner(priv3Copy)
	if err != nil || s3Val != s3Ptr {
		t.Fatalf("expected value lookup to hit pointer-cached signer: err=%v same=%v", err, s3Val == s3Ptr)
	}
	// Mutating/zeroing the caller's backing slice behind &priv3 must NOT corrupt the cached signer.
	clear(priv3)
	s3PtrAgain, err := host.sshSigner(&priv3Copy)
	if err != nil || s3PtrAgain != s3Ptr {
		t.Fatalf("expected pointer cache hit after caller zeroed original slice: err=%v same=%v", err, s3PtrAgain == s3Ptr)
	}
	sig3, err := s3PtrAgain.Sign(rand.Reader, payload)
	if err != nil {
		t.Fatalf("pointer Sign failed: %v", err)
	}
	sshPub3, err := ssh.NewPublicKey(pub3)
	if err != nil {
		t.Fatal(err)
	}
	if err := sshPub3.Verify(payload, sig3); err != nil {
		t.Fatalf("pointer Verify failed after caller mutated original slice: %v", err)
	}
}

func TestHostSSHSignerEdgeCases(t *testing.T) {
	host := New()
	_, validEd, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cachedSigner, err := host.sshSigner(validEd)
	if err != nil {
		t.Fatal(err)
	}

	// Invalid inputs must return an error without panicking or evicting the valid cache.
	var nilEdPtr *ed25519.PrivateKey
	shortEd := ed25519.PrivateKey(make([]byte, 32))
	invalidKeys := []struct {
		name string
		key  crypto.PrivateKey
	}{
		{"nil", nil},
		{"empty ed25519", ed25519.PrivateKey{}},
		{"short ed25519", shortEd},
		{"nil *ed25519.PrivateKey", nilEdPtr},
		{"short *ed25519.PrivateKey", &shortEd},
		{"typed-nil *ecdsa.PrivateKey", (*ecdsa.PrivateKey)(nil)},
		{"typed-nil *rsa.PrivateKey", (*rsa.PrivateKey)(nil)},
		{"unsupported type", struct{}{}},
	}
	for _, tc := range invalidKeys {
		if _, err := host.sshSigner(tc.key); err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		}
	}
	// Rejected keys must not evict the valid cached ed25519 signer.
	got, err := host.sshSigner(validEd)
	if err != nil || got != cachedSigner {
		t.Fatalf("expected valid cached signer to survive rejected key calls: err=%v same=%v", err, got == cachedSigner)
	}

	// Valid non-ed25519 key succeeds and clears the stale ed25519 cache.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecSigner, err := host.sshSigner(ecKey)
	if err != nil {
		t.Fatalf("ecdsa sshSigner: %v", err)
	}
	if ecSigner == nil {
		t.Fatal("expected non-nil ecdsa signer")
	}
	if host.signer.Load() != nil {
		t.Fatal("expected stale ed25519 cache to be cleared after non-ed25519 key")
	}
}

func TestHostSSHSignerConcurrentRotation(t *testing.T) {
	host := New()
	keys := make([]ed25519.PrivateKey, 4)
	pubs := make([]ssh.PublicKey, 4)
	for i := range keys {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = priv
		pubs[i], err = ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
	}

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			msg := []byte("concurrent-rotation-check")
			for i := range 200 {
				idx := (id + i) % len(keys)
				signer, err := host.sshSigner(keys[idx])
				if err != nil {
					t.Errorf("sshSigner(%d): %v", idx, err)
					return
				}
				if !bytes.Equal(signer.PublicKey().Marshal(), pubs[idx].Marshal()) {
					t.Errorf("mismatched public key for index %d", idx)
					return
				}
				if i%25 == 0 {
					sig, err := signer.Sign(rand.Reader, msg)
					if err != nil || pubs[idx].Verify(msg, sig) != nil {
						t.Errorf("sign/verify failed for index %d: %v", idx, err)
						return
					}
				}
			}
		}(g)
	}
	wg.Wait()
}

type recordingWriter struct {
	mu     sync.Mutex
	writes [][]byte
	failAt int // 1-based write index to fail, 0 = never
	failN  int // partial byte count returned on failAt
	err    error
}

func (w *recordingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	call := len(w.writes) + 1
	if w.failAt > 0 && call == w.failAt {
		n := min(w.failN, len(p))
		if n > 0 {
			w.writes = append(w.writes, bytes.Clone(p[:n]))
		}
		return n, w.err
	}
	w.writes = append(w.writes, bytes.Clone(p))
	return len(p), nil
}

func (w *recordingWriter) snapshot() [][]byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([][]byte, len(w.writes))
	copy(out, w.writes)
	return out
}

func (w *recordingWriter) allBytes() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	var buf bytes.Buffer
	for _, chunk := range w.writes {
		buf.Write(chunk)
	}
	return buf.Bytes()
}

func TestChunkedWriterBoundsAndPartialFailure(t *testing.T) {
	dst := &recordingWriter{}
	cw := chunkedWriter{w: dst, maxChunk: sshChannelDataChunkSize}

	payload := bytes.Repeat([]byte("A"), sshChannelDataChunkSize*2+123)
	n, err := cw.Write(payload)
	if err != nil || n != len(payload) {
		t.Fatalf("Write: n=%d err=%v, want %d nil", n, err, len(payload))
	}
	writes := dst.snapshot()
	if len(writes) != 3 || len(writes[0]) != sshChannelDataChunkSize || len(writes[1]) != sshChannelDataChunkSize || len(writes[2]) != 123 {
		t.Fatalf("unexpected chunk sizes: %d %d %d", len(writes[0]), len(writes[1]), len(writes[2]))
	}
	if !bytes.Equal(dst.allBytes(), payload) {
		t.Fatal("payload mismatch")
	}

	// Partial failure on chunk 2 reports exact accepted bytes (chunk 1 + partial chunk 2).
	boom := errors.New("boom")
	dst2 := &recordingWriter{failAt: 2, failN: 500, err: boom}
	n, err = (chunkedWriter{w: dst2, maxChunk: sshChannelDataChunkSize}).Write(payload)
	if !errors.Is(err, boom) || n != sshChannelDataChunkSize+500 {
		t.Fatalf("partial fail: n=%d err=%v, want %d %v", n, err, sshChannelDataChunkSize+500, boom)
	}
}

type forbiddenWriterToReader struct {
	t   *testing.T
	src *bytes.Reader
}

func (r *forbiddenWriterToReader) Read(p []byte) (int, error) {
	return r.src.Read(p)
}

func (r *forbiddenWriterToReader) WriteTo(io.Writer) (int64, error) {
	r.t.Fatal("copyForwardOutbound unexpectedly delegated to io.WriterTo")
	return 0, errors.New("WriteTo must not be called")
}

func TestCopyForwardOutboundSuppressesWriterToAndAlignsTCP(t *testing.T) {
	// 1. Deterministic check: a source implementing io.WriterTo must NOT have WriteTo called.
	data := make([]byte, sshChannelDataChunkSize*4+17)
	for i := range data {
		data[i] = byte(i * 31)
	}
	dst := &recordingWriter{}
	src := &forbiddenWriterToReader{t: t, src: bytes.NewReader(data)}
	n, err := copyForwardOutbound(dst, src)
	if err != nil || n != int64(len(data)) {
		t.Fatalf("copyForwardOutbound (WriterTo): n=%d err=%v", n, err)
	}
	if !bytes.Equal(dst.allBytes(), data) {
		t.Fatal("payload mismatch")
	}
	writes := dst.snapshot()
	if len(writes) != 5 {
		t.Fatalf("expected 5 aligned writes, got %d", len(writes))
	}
	for i, w := range writes {
		if len(w) > sshChannelDataChunkSize {
			t.Fatalf("write %d exceeded max chunk: %d > %d", i, len(w), sshChannelDataChunkSize)
		}
		if i < 4 && len(w) != sshChannelDataChunkSize {
			t.Fatalf("write %d = %d, want %d (no 48 B runt split)", i, len(w), sshChannelDataChunkSize)
		}
	}

	// 2. Real *net.TCPConn check: preserves every byte and caps every write <= 32,720 B.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	tcpPayload := make([]byte, 512*1024)
	for i := range tcpPayload {
		tcpPayload[i] = byte(i)
	}
	sendErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			sendErr <- err
			return
		}
		defer conn.Close()
		_, err = conn.Write(tcpPayload)
		sendErr <- err
	}()

	clientConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()

	tcpDst := &recordingWriter{}
	copied, err := copyForwardOutbound(tcpDst, clientConn)
	if err != nil || copied != int64(len(tcpPayload)) {
		t.Fatalf("copyForwardOutbound (TCP): n=%d err=%v", copied, err)
	}
	if err := <-sendErr; err != nil {
		t.Fatalf("tcp sender: %v", err)
	}
	if !bytes.Equal(tcpDst.allBytes(), tcpPayload) {
		t.Fatal("tcp payload mismatch")
	}
	for i, w := range tcpDst.snapshot() {
		if len(w) > sshChannelDataChunkSize {
			t.Fatalf("tcp write %d exceeded %d: got %d", i, sshChannelDataChunkSize, len(w))
		}
	}
}
