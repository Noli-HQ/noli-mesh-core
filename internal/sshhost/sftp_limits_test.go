package sshhost

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
)

type memStream struct {
	r io.Reader
	w *recordingWriter
}

func (m *memStream) Read(p []byte) (int, error)  { return m.r.Read(p) }
func (m *memStream) Write(p []byte) (int, error) { return m.w.Write(p) }
func (m *memStream) Close() error                { return nil }

func makeVersionPacket(version uint32, exts ...string) []byte {
	body := []byte{sshFxpVersion}
	body = binary.BigEndian.AppendUint32(body, version)
	for _, s := range exts {
		body = binary.BigEndian.AppendUint32(body, uint32(len(s)))
		body = append(body, s...)
	}
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
}

func makeLimitsRequest(reqID uint32, trailing ...byte) []byte {
	body := []byte{sshFxpExtended}
	body = binary.BigEndian.AppendUint32(body, reqID)
	body = binary.BigEndian.AppendUint32(body, uint32(len(sftpLimitsExtName)))
	body = append(body, sftpLimitsExtName...)
	body = append(body, trailing...)
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
}

func parseSFTPFrames(t *testing.T, wire []byte) [][]byte {
	t.Helper()
	var frames [][]byte
	for len(wire) > 0 {
		if len(wire) < 4 {
			t.Fatalf("truncated frame length: %d bytes remaining", len(wire))
		}
		l := binary.BigEndian.Uint32(wire[:4])
		if uint64(len(wire)-4) < uint64(l) {
			t.Fatalf("truncated frame body: need %d, have %d", l, len(wire)-4)
		}
		frames = append(frames, wire[:4+l])
		wire = wire[4+l:]
	}
	return frames
}

func assertLimitsReply(t *testing.T, frame []byte, wantReqID uint32) {
	t.Helper()
	if len(frame) != sftpLimitsReplyWireLen {
		t.Fatalf("limits reply length = %d, want %d", len(frame), sftpLimitsReplyWireLen)
	}
	if got := binary.BigEndian.Uint32(frame[0:4]); got != sftpLimitsReplyBodyLen {
		t.Fatalf("reply body len = %d, want %d", got, sftpLimitsReplyBodyLen)
	}
	if frame[4] != sshFxpExtendedReply {
		t.Fatalf("reply type = %d, want %d", frame[4], sshFxpExtendedReply)
	}
	if got := binary.BigEndian.Uint32(frame[5:9]); got != wantReqID {
		t.Fatalf("reply reqID = %d, want %d", got, wantReqID)
	}
	if got := binary.BigEndian.Uint64(frame[9:17]); got != sftpMaxMsgLength {
		t.Fatalf("max-packet-length = %d, want %d", got, sftpMaxMsgLength)
	}
	if got := binary.BigEndian.Uint64(frame[17:25]); got != sftpMaxTxPacket {
		t.Fatalf("max-read-length = %d, want %d", got, sftpMaxTxPacket)
	}
	if got := binary.BigEndian.Uint64(frame[25:33]); got != sftpMaxTxPacket {
		t.Fatalf("max-write-length = %d, want %d", got, sftpMaxTxPacket)
	}
	if got := binary.BigEndian.Uint64(frame[33:41]); got != 0 {
		t.Fatalf("max-open-handles = %d, want 0", got)
	}
}

func TestSFTPLimitsShimVersionRewriteSplitsAndEdgeCases(t *testing.T) {
	want := makeVersionPacket(3, "hardlink@openssh.com", "1", sftpLimitsExtName, sftpLimitsExtVersion)
	base := makeVersionPacket(3, "hardlink@openssh.com", "1")

	// 1. 1-byte split writes of SSH_FXP_VERSION.
	t.Run("one_byte_splits", func(t *testing.T) {
		w := &recordingWriter{}
		shim := newSFTPLimitsShim(&memStream{r: bytes.NewReader(nil), w: w})
		for i := range base {
			if n, err := shim.Write(base[i : i+1]); err != nil || n != 1 {
				t.Fatalf("byte %d: n=%d err=%v", i, n, err)
			}
		}
		if !bytes.Equal(w.allBytes(), want) {
			t.Fatalf("got %x, want %x", w.allBytes(), want)
		}
	})

	// 2. pkg/sftp 2-write split (header + extensions).
	t.Run("two_write_split", func(t *testing.T) {
		w := &recordingWriter{}
		shim := newSFTPLimitsShim(&memStream{r: bytes.NewReader(nil), w: w})
		if _, err := shim.Write(base[:9]); err != nil {
			t.Fatal(err)
		}
		if len(w.snapshot()) != 0 {
			t.Fatal("expected version packet to wait until complete")
		}
		if _, err := shim.Write(base[9:]); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(w.allBytes(), want) {
			t.Fatalf("got %x, want %x", w.allBytes(), want)
		}
	})

	// 3. Already advertises limits@openssh.com -> no duplicate.
	t.Run("already_present", func(t *testing.T) {
		w := &recordingWriter{}
		shim := newSFTPLimitsShim(&memStream{r: bytes.NewReader(nil), w: w})
		if _, err := shim.Write(want); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(w.allBytes(), want) {
			t.Fatalf("duplicate extension added: got %x, want %x", w.allBytes(), want)
		}
	})

	// 4. Write containing end of VERSION + multiple subsequent frames with queued limits replies.
	t.Run("version_plus_trailing_frames_and_queued_replies", func(t *testing.T) {
		w := &recordingWriter{}
		in := append(makeLimitsRequest(11), makeLimitsRequest(22)...)
		shim := newSFTPLimitsShim(&memStream{r: bytes.NewReader(in), w: w})

		// Client pipelines two limits requests before VERSION is written.
		buf := make([]byte, 16)
		if _, err := shim.Read(buf); err != io.EOF {
			t.Fatalf("expected EOF after consuming limits requests, got %v", err)
		}
		if len(w.snapshot()) != 0 {
			t.Fatal("limits replies must defer until SSH_FXP_VERSION is emitted")
		}

		pkt2 := sftpPacket(101, 1, 0, "", "")
		pkt3 := sftpPacket(101, 2, 0, "", "")
		// Split halfway through VERSION, then write end of VERSION + pkt2 + pkt3 together.
		if _, err := shim.Write(base[:6]); err != nil {
			t.Fatal(err)
		}
		combined := append(append(bytes.Clone(base[6:]), pkt2...), pkt3...)
		if n, err := shim.Write(combined); err != nil || n != len(combined) {
			t.Fatalf("combined Write: n=%d err=%v", n, err)
		}

		frames := parseSFTPFrames(t, w.allBytes())
		if len(frames) != 5 {
			t.Fatalf("expected 5 frames (VERSION, reply 11, reply 22, pkt2, pkt3), got %d", len(frames))
		}
		if !bytes.Equal(frames[0], want) {
			t.Fatalf("frame 0 mismatch")
		}
		assertLimitsReply(t, frames[1], 11)
		assertLimitsReply(t, frames[2], 22)
		if !bytes.Equal(frames[3], pkt2) || !bytes.Equal(frames[4], pkt3) {
			t.Fatalf("trailing frames mismatch")
		}
	})

	// 5. Non-version initial packet with length == 1 (must flush immediately + queued replies).
	t.Run("non_version_length_1", func(t *testing.T) {
		w := &recordingWriter{}
		shim := newSFTPLimitsShim(&memStream{r: bytes.NewReader(makeLimitsRequest(7)), w: w})
		if _, err := shim.Read(make([]byte, 16)); err != io.EOF {
			t.Fatalf("Read: %v", err)
		}
		raw := []byte{0, 0, 0, 1, 99}
		// Split 4 + 1 bytes to exercise Stage B boundary.
		if n, err := shim.Write(raw[:4]); err != nil || n != 4 {
			t.Fatalf("Write[:4]: n=%d err=%v", n, err)
		}
		if n, err := shim.Write(raw[4:5]); err != nil || n != 1 {
			t.Fatalf("Write[4:5]: n=%d err=%v", n, err)
		}
		frames := parseSFTPFrames(t, w.allBytes())
		if len(frames) != 2 || !bytes.Equal(frames[0], raw) {
			t.Fatalf("unexpected frames: %x", frames)
		}
		assertLimitsReply(t, frames[1], 7)
	})

	// 6. Non-version initial packet in single Write with len(p) > 5 + second packet.
	t.Run("non_version_coalesced_with_next", func(t *testing.T) {
		w := &recordingWriter{}
		shim := newSFTPLimitsShim(&memStream{r: bytes.NewReader(nil), w: w})
		pkt1 := sftpPacket(101, 5, 0, "", "")
		pkt2 := sftpPacket(101, 6, 0, "", "")
		all := append(bytes.Clone(pkt1), pkt2...)
		if n, err := shim.Write(all); err != nil || n != len(all) {
			t.Fatalf("Write: n=%d err=%v", n, err)
		}
		if !bytes.Equal(w.allBytes(), all) {
			t.Fatalf("non-version passthrough corrupted bytes")
		}
	})

	// 7. Malformed extension trailer in VERSION is left untouched (not corrupted).
	t.Run("malformed_version_extensions", func(t *testing.T) {
		w := &recordingWriter{}
		shim := newSFTPLimitsShim(&memStream{r: bytes.NewReader(nil), w: w})
		// Valid 5-byte header + truncated 2-byte extension length.
		malformed := []byte{0, 0, 0, 7, sshFxpVersion, 0, 0, 0, 3, 0, 1}
		if _, err := shim.Write(malformed); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(w.allBytes(), malformed) {
			t.Fatalf("malformed version modified: got %x, want %x", w.allBytes(), malformed)
		}
	})
}

func TestSFTPLimitsShimInboundProtocolAndErrors(t *testing.T) {
	// 1. Interleaved limits request, trailing-byte limits request, non-limits extension, and normal packet.
	w := &recordingWriter{}
	nonLimits := sftpPacket(sshFxpExtended, 10, "posix-rename@openssh.com", "a", "b")
	statPkt := sftpPacket(17, 11, "/tmp/x")
	stream := bytes.Join([][]byte{
		makeLimitsRequest(100),
		nonLimits,
		makeLimitsRequest(200, 0xde, 0xad, 0xbe, 0xef), // extra trailing bytes discarded
		statPkt,
	}, nil)

	shim := newSFTPLimitsShim(&memStream{r: bytes.NewReader(stream), w: w})
	// Emit VERSION first so limits replies flush immediately.
	if _, err := shim.Write(makeVersionPacket(3)); err != nil {
		t.Fatal(err)
	}

	gotIn, err := io.ReadAll(shim)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	wantIn := append(bytes.Clone(nonLimits), statPkt...)
	if !bytes.Equal(gotIn, wantIn) {
		t.Fatalf("inbound passthrough mismatch:\ngot  %x\nwant %x", gotIn, wantIn)
	}

	frames := parseSFTPFrames(t, w.allBytes())
	if len(frames) != 3 {
		t.Fatalf("expected VERSION + 2 limits replies, got %d frames", len(frames))
	}
	assertLimitsReply(t, frames[1], 100)
	assertLimitsReply(t, frames[2], 200)

	// 2. Truncated limits request with trailing bytes returns io.ErrUnexpectedEOF (NOT clean io.EOF)
	// and sends NO reply.
	t.Run("truncated_limits_trailing_bytes", func(t *testing.T) {
		w := &recordingWriter{}
		req := makeLimitsRequest(300, 1, 2, 3, 4)
		trunc := req[:len(req)-2]
		shim := newSFTPLimitsShim(&memStream{r: bytes.NewReader(trunc), w: w})
		if _, err := shim.Write(makeVersionPacket(3)); err != nil {
			t.Fatal(err)
		}
		_, err := shim.Read(make([]byte, 64))
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("truncated limits err = %v, want %v", err, io.ErrUnexpectedEOF)
		}
		if len(parseSFTPFrames(t, w.allBytes())) != 1 {
			t.Fatal("must not reply to truncated limits request")
		}
	})

	// 3. One-shot partial-read error is preserved even after buffered bytes drain.
	t.Run("one_shot_partial_read_error", func(t *testing.T) {
		boom := errors.New("one-shot-boom")
		src := &dataAndErrReader{
			chunks: []struct {
				data []byte
				err  error
			}{
				{[]byte{0, 0}, boom}, // 2 bytes + one-shot error; next Read would return EOF if re-called!
			},
		}
		shim := newSFTPLimitsShim(&memStream{r: src, w: &recordingWriter{}})
		buf := make([]byte, 16)
		n, err := shim.Read(buf)
		if err != nil || n != 2 || !bytes.Equal(buf[:2], []byte{0, 0}) {
			t.Fatalf("first read: n=%d err=%v data=%x", n, err, buf[:n])
		}
		_, err = shim.Read(buf)
		if !errors.Is(err, boom) {
			t.Fatalf("second read: err=%v, want %v", err, boom)
		}
	})

	// 4. Pending limits reply cap bounds memory.
	t.Run("pending_reply_cap", func(t *testing.T) {
		var spam bytes.Buffer
		for i := range maxPendingLimitsReplies + 1 {
			spam.Write(makeLimitsRequest(uint32(i + 1)))
		}
		shim := newSFTPLimitsShim(&memStream{r: bytes.NewReader(spam.Bytes()), w: &recordingWriter{}})
		_, err := shim.Read(make([]byte, 16))
		if !errors.Is(err, errTooManyPendingLimitsReplies) {
			t.Fatalf("expected %v, got %v", errTooManyPendingLimitsReplies, err)
		}
	})
}

func TestSFTPLimitsShimMidPacketDeferralAndStickyWriteErr(t *testing.T) {
	// 1. Mid-packet limits reply must never interleave between pkg/sftp's header and payload writes.
	w := &recordingWriter{}
	shim := newSFTPLimitsShim(&memStream{r: bytes.NewReader(makeLimitsRequest(42)), w: w})
	if _, err := shim.Write(makeVersionPacket(3)); err != nil {
		t.Fatal(err)
	}

	// Start a 255 KiB DATA packet with a 13-byte header write (just like pkg/sftp sendPacket).
	payload := bytes.Repeat([]byte("D"), sftpMaxTxPacket)
	hdr := make([]byte, 13)
	binary.BigEndian.PutUint32(hdr[0:4], uint32(9+len(payload)))
	hdr[4] = 103 // SSH_FXP_DATA
	binary.BigEndian.PutUint32(hdr[5:9], 77)
	binary.BigEndian.PutUint32(hdr[9:13], uint32(len(payload)))

	if _, err := shim.Write(hdr); err != nil {
		t.Fatal(err)
	}
	// Header alone must be held in outBuf (coalesced with payload; no tiny 13-byte write!).
	if len(w.snapshot()) != 1 {
		t.Fatalf("expected header to coalesce with payload, got %d writes", len(w.snapshot()))
	}

	// Inbound limits request arrives while DATA packet is mid-frame -> MUST defer!
	if _, err := shim.Read(make([]byte, 16)); err != io.EOF {
		t.Fatalf("Read: %v", err)
	}
	if len(w.snapshot()) != 1 {
		t.Fatal("limits reply interleaved mid-packet!")
	}

	// Finish the DATA payload -> chunks aligned <= 32,720 B, followed cleanly by the deferred limits reply.
	if _, err := shim.Write(payload); err != nil {
		t.Fatal(err)
	}
	for i, chunk := range w.snapshot() {
		if len(chunk) > sshChannelDataChunkSize {
			t.Fatalf("wire write %d = %d > %d", i, len(chunk), sshChannelDataChunkSize)
		}
	}
	frames := parseSFTPFrames(t, w.allBytes())
	if len(frames) != 3 {
		t.Fatalf("expected 3 frames (VERSION, DATA, limits reply), got %d", len(frames))
	}
	if frames[1][4] != 103 || len(frames[1]) != 4+9+len(payload) {
		t.Fatalf("DATA frame corrupted: type=%d len=%d", frames[1][4], len(frames[1]))
	}
	assertLimitsReply(t, frames[2], 42)

	// 2. Sticky writeErr: mid-packet write failure latches so subsequent pkg/sftp writes cannot desync.
	boom := errors.New("channel broken")
	wFail := &recordingWriter{failAt: 2, failN: 100, err: boom}
	shimFail := newSFTPLimitsShim(&memStream{r: bytes.NewReader(makeLimitsRequest(9)), w: wFail})
	if _, err := shimFail.Write(makeVersionPacket(3)); err != nil {
		t.Fatal(err)
	}
	if _, err := shimFail.Write(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := shimFail.Write(payload); !errors.Is(err, boom) {
		t.Fatalf("expected %v, got %v", boom, err)
	}
	writesBefore := len(wFail.snapshot())
	if _, err := shimFail.Write(sftpPacket(101, 88, 0, "", "")); !errors.Is(err, boom) {
		t.Fatalf("subsequent Write must return sticky %v, got %v", boom, err)
	}
	if _, err := shimFail.Read(make([]byte, 16)); !errors.Is(err, boom) {
		t.Fatalf("subsequent limits reply must return sticky %v, got %v", boom, err)
	}
	if len(wFail.snapshot()) != writesBefore {
		t.Fatal("destination received writes after sticky writeErr")
	}
}

func TestSFTPLimitsShimReceiveBoundParityOpenPipeUnixAndWindows(t *testing.T) {
	cases := []struct {
		name  string
		bytes []byte
	}{
		{"zero_length_4B", []byte{0, 0, 0, 0}},
		{"oversized_4B", []byte{0xff, 0xff, 0xff, 0xff}},
		{"over_256KiB_by_1", []byte{0x00, 0x04, 0x00, 0x01}},
		{"zero_length_with_5th_byte", []byte{0, 0, 0, 0, 17}},
	}

	for _, stack := range []string{"unix_shim_only", "windows_drive_over_shim"} {
		for _, tc := range cases {
			t.Run(stack+"/"+tc.name, func(t *testing.T) {
				serverEnd, clientEnd := net.Pipe()
				defer serverEnd.Close()
				defer clientEnd.Close()

				var stream io.ReadWriteCloser = newSFTPLimitsShim(serverEnd)
				if stack == "windows_drive_over_shim" {
					stream = newSFTPDrivePaths(stream)
				}

				// Write malformed length on an OPEN pipe (no EOF, and for 4B cases no 5th byte).
				writeDone := make(chan error, 1)
				go func() {
					_, err := clientEnd.Write(tc.bytes)
					writeDone <- err
				}()

				// pkg/sftp.NewServer -> Serve MUST immediately reject without blocking.
				srv, err := sftp.NewServer(stream, sftp.WithServerWorkingDirectory(t.TempDir()), sftp.WithMaxTxPacket(sftpMaxTxPacket))
				if err != nil {
					t.Fatal(err)
				}
				served := make(chan error, 1)
				go func() { served <- srv.Serve() }()

				select {
				case err := <-served:
					if err == nil {
						t.Fatal("expected pkg/sftp error on malformed length, got nil")
					}
				case <-time.After(2 * time.Second):
					t.Fatalf("hung waiting on %s (receive-bound parity broken)", tc.name)
				}
				if err := <-writeDone; err != nil {
					t.Fatalf("client write failed: %v", err)
				}
			})
		}
	}

	// Verify trailing bytes after length == 0 (e.g. a spoofed limits@openssh.com packet)
	// stay in raw passthrough and NEVER trigger a limits reply.
	t.Run("no_spoofed_limits_after_zero_length", func(t *testing.T) {
		w := &recordingWriter{}
		raw := append([]byte{0, 0, 0, 0}, makeLimitsRequest(999)...)
		shim := newSFTPLimitsShim(&memStream{r: bytes.NewReader(raw), w: w})
		if _, err := shim.Write(makeVersionPacket(3)); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(shim)
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("passthrough bytes mismatch: len=%d err=%v", len(got), err)
		}
		if len(parseSFTPFrames(t, w.allBytes())) != 1 {
			t.Fatal("spoofed limits request after zero-length frame must not generate a reply")
		}
	})
}

func TestSFTPLimitsShimConcurrentNoInterleaving(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	clientEnd, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer clientEnd.Close()
	serverEnd := <-accepted
	if serverEnd == nil {
		t.Fatal("accept failed")
	}
	defer serverEnd.Close()

	var mu sync.Mutex
	var maxWrite int
	shim := newSFTPLimitsShim(&maxWriteConn{
		ReadWriteCloser: serverEnd,
		onWrite: func(n int) {
			mu.Lock()
			if n > maxWrite {
				maxWrite = n
			}
			mu.Unlock()
		},
	})

	// Feed 32 limits requests while concurrently writing 32 large outbound frames.
	var clientBuf bytes.Buffer
	clientDone := make(chan error, 1)
	go func() {
		_, err := io.Copy(&clientBuf, clientEnd)
		clientDone <- err
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 32 {
			if _, err := clientEnd.Write(makeLimitsRequest(uint32(i + 1))); err != nil {
				t.Errorf("client write %d: %v", i, err)
				return
			}
		}
		if tc, ok := clientEnd.(interface{ CloseWrite() error }); ok {
			tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		if _, err := shim.Write(makeVersionPacket(3)); err != nil {
			t.Errorf("write version: %v", err)
			return
		}
		payload := bytes.Repeat([]byte("Z"), 40*1024)
		for i := range 32 {
			hdr := make([]byte, 13)
			binary.BigEndian.PutUint32(hdr[0:4], uint32(9+len(payload)))
			hdr[4] = 103
			binary.BigEndian.PutUint32(hdr[5:9], uint32(1000+i))
			binary.BigEndian.PutUint32(hdr[9:13], uint32(len(payload)))
			if _, err := shim.Write(hdr); err != nil {
				t.Errorf("write hdr %d: %v", i, err)
				return
			}
			if _, err := shim.Write(payload); err != nil {
				t.Errorf("write payload %d: %v", i, err)
				return
			}
		}
	}()

	// Drain shim.Read until clientEnd.CloseWrite() delivers EOF after all 32 limits requests.
	readDone := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, shim)
		readDone <- err
	}()

	wg.Wait()
	if err := <-readDone; err != nil {
		t.Fatalf("shim read drain: %v", err)
	}
	serverEnd.Close()
	if err := <-clientDone; err != nil {
		t.Fatalf("client read drain: %v", err)
	}

	mu.Lock()
	gotMax := maxWrite
	mu.Unlock()
	if gotMax > sshChannelDataChunkSize {
		t.Fatalf("max wire write = %d > %d", gotMax, sshChannelDataChunkSize)
	}

	frames := parseSFTPFrames(t, clientBuf.Bytes())
	if len(frames) != 1+32+32 {
		t.Fatalf("expected 65 complete non-interleaved frames, got %d", len(frames))
	}
	if frames[0][4] != sshFxpVersion {
		t.Fatalf("frame 0 type = %d, want SSH_FXP_VERSION", frames[0][4])
	}
	dataCount, replyCount := 0, 0
	for _, f := range frames[1:] {
		switch f[4] {
		case 103:
			dataCount++
		case sshFxpExtendedReply:
			replyCount++
			if len(f) != sftpLimitsReplyWireLen {
				t.Fatalf("bad limits reply length %d", len(f))
			}
		default:
			t.Fatalf("unexpected frame type %d", f[4])
		}
	}
	if dataCount != 32 || replyCount != 32 {
		t.Fatalf("counts: data=%d replies=%d, want 32/32", dataCount, replyCount)
	}
}

type maxWriteConn struct {
	io.ReadWriteCloser
	onWrite func(int)
}

func (c *maxWriteConn) Write(p []byte) (int, error) {
	c.onWrite(len(p))
	return c.ReadWriteCloser.Write(p)
}

func FuzzSFTPLimitsShim(f *testing.F) {
	f.Add(byte(0), makeLimitsRequest(1), makeVersionPacket(3), uint16(7), uint16(13))
	f.Add(byte(0), append(makeLimitsRequest(2), sftpPacket(17, 3, "C:/a")...), append(makeVersionPacket(3, "a", "b"), sftpPacket(101, 3, 0, "", "")...), uint16(1), uint16(1))
	f.Add(byte(1), []byte{0, 0, 0, 0, 17}, []byte{0, 0, 0, 1, 99}, uint16(4), uint16(1))
	f.Add(byte(1), []byte{0xff, 0xff, 0xff, 0xff, 200}, []byte{0, 0, 0, 0}, uint16(2), uint16(2))
	f.Add(byte(0), sftpPacket(sshFxpExtended, 9, "posix-rename@openssh.com", "a", "b"), makeVersionPacket(3, sftpLimitsExtName, "1"), uint16(3), uint16(5))

	f.Fuzz(func(t *testing.T, mode byte, inData, outData []byte, inStep, outStep uint16) {
		if len(inData) > 8192 || len(outData) > 8192 {
			return
		}
		if inStep == 0 {
			inStep = 1
		}
		if outStep == 0 {
			outStep = 1
		}

		if mode&1 == 0 {
			// Mode 0: Structured valid-frame invariant fuzzing.
			// Build valid SFTP inbound/outbound frame sequences from fuzz bytes and assert:
			//   - no panics or deadlocks
			//   - every wire write <= sshChannelDataChunkSize (32,720 B)
			//   - exact non-interleaved SFTP framing on the wire
			//   - every limits@openssh.com request produces an exact 41-byte reply
			var inWire, wantIn, outWire bytes.Buffer
			outWire.Write(makeVersionPacket(3, "hardlink@openssh.com", "1"))
			var expectedReplyIDs []uint32
			for i := 0; i < len(inData) && len(expectedReplyIDs) < maxPendingLimitsReplies; i += 2 {
				op := inData[i] % 3
				b := byte(0)
				if i+1 < len(inData) {
					b = inData[i+1]
				}
				switch op {
				case 0:
					reqID := uint32(i + 1)
					inWire.Write(makeLimitsRequest(reqID))
					expectedReplyIDs = append(expectedReplyIDs, reqID)
				case 1:
					pkt := sftpPacket(17, i+1, string(bytes.Repeat([]byte{'a' + b%26}, int(b%32))))
					inWire.Write(pkt)
					wantIn.Write(pkt)
				case 2:
					pkt := sftpPacket(sshFxpExtended, i+1, "statvfs@openssh.com", "/tmp")
					inWire.Write(pkt)
					wantIn.Write(pkt)
				}
			}
			var expectedDataFrames [][]byte
			for i := 0; i < len(outData); i += 4 {
				sz := int(outData[i]) * 256
				if sz == 0 {
					sz = 1
				}
				body := make([]byte, 9+sz)
				body[0] = 103
				binary.BigEndian.PutUint32(body[1:5], uint32(i+1))
				binary.BigEndian.PutUint32(body[5:9], uint32(sz))
				for j := range sz {
					body[9+j] = byte((i + j) & 0xff)
				}
				frame := append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
				outWire.Write(frame)
				expectedDataFrames = append(expectedDataFrames, frame)
				if len(expectedDataFrames) >= 11 {
					break
				}
			}
			expectedOutFrames := 1 + len(expectedReplyIDs) + len(expectedDataFrames)

			w := &recordingWriter{}
			shim := newSFTPLimitsShim(&memStream{r: bytes.NewReader(inWire.Bytes()), w: w})

			outBytes := outWire.Bytes()
			var gotIn bytes.Buffer
			readBuf := make([]byte, int(inStep)%257+1)
			outPos := 0
			inDone := false
			for !inDone || outPos < len(outBytes) {
				if outPos < len(outBytes) {
					end := min(len(outBytes), outPos+int(outStep)%1024+1)
					n, err := shim.Write(outBytes[outPos:end])
					if err != nil || n != end-outPos {
						t.Fatalf("structured Write failed: n=%d err=%v", n, err)
					}
					outPos = end
				}
				if !inDone {
					n, err := shim.Read(readBuf)
					if n > 0 {
						gotIn.Write(readBuf[:n])
					}
					if err == io.EOF {
						inDone = true
					} else if err != nil {
						t.Fatalf("structured Read failed: %v", err)
					}
				}
			}
			if !bytes.Equal(gotIn.Bytes(), wantIn.Bytes()) {
				t.Fatal("structured inbound passthrough mismatch")
			}
			for _, chunk := range w.snapshot() {
				if len(chunk) > sshChannelDataChunkSize {
					t.Fatalf("structured wire write %d > %d", len(chunk), sshChannelDataChunkSize)
				}
			}
			frames := parseSFTPFrames(t, w.allBytes())
			if len(frames) != expectedOutFrames {
				t.Fatalf("structured frame count = %d, want %d", len(frames), expectedOutFrames)
			}
			wantVersion := makeVersionPacket(3, "hardlink@openssh.com", "1", sftpLimitsExtName, sftpLimitsExtVersion)
			if !bytes.Equal(frames[0], wantVersion) {
				t.Fatal("structured SSH_FXP_VERSION rewrite mismatch")
			}
			replyIdx, dataIdx := 0, 0
			for _, f := range frames[1:] {
				if len(f) < 5 {
					t.Fatalf("short frame len %d", len(f))
				}
				switch f[4] {
				case sshFxpExtendedReply:
					if replyIdx >= len(expectedReplyIDs) {
						t.Fatalf("unexpected extra limits reply #%d", replyIdx)
					}
					assertLimitsReply(t, f, expectedReplyIDs[replyIdx])
					replyIdx++
				case 103:
					if dataIdx >= len(expectedDataFrames) {
						t.Fatalf("unexpected extra DATA frame #%d", dataIdx)
					}
					if !bytes.Equal(f, expectedDataFrames[dataIdx]) {
						t.Fatalf("DATA frame #%d payload mismatch", dataIdx)
					}
					dataIdx++
				default:
					t.Fatalf("unexpected outbound frame type %d", f[4])
				}
			}
			if replyIdx != len(expectedReplyIDs) || dataIdx != len(expectedDataFrames) {
				t.Fatalf("counts: replies=%d/%d data=%d/%d", replyIdx, len(expectedReplyIDs), dataIdx, len(expectedDataFrames))
			}
			return
		}

		// Mode 1: Arbitrary/malformed-input robustness fuzzing (no panics, no deadlocks,
		// every wire write <= sshChannelDataChunkSize, and Windows layering safe).
		w := &recordingWriter{}
		shim := newSFTPLimitsShim(&memStream{r: bytes.NewReader(inData), w: w})
		var stream io.ReadWriteCloser = shim
		if mode&2 != 0 {
			stream = newSFTPDrivePaths(shim)
		}
		for pos := 0; pos < len(outData); {
			end := min(len(outData), pos+int(outStep)%64+1)
			n, err := stream.Write(outData[pos:end])
			if n < 0 || n > end-pos {
				t.Fatalf("Write returned invalid count %d for len %d", n, end-pos)
			}
			if err != nil {
				break
			}
			pos = end
		}
		readBuf := make([]byte, int(inStep)%64+1)
		for range 20000 {
			_, err := stream.Read(readBuf)
			if err != nil {
				break
			}
		}
		for _, chunk := range w.snapshot() {
			if len(chunk) > sshChannelDataChunkSize {
				t.Fatalf("malformed-mode wire write %d > %d", len(chunk), sshChannelDataChunkSize)
			}
		}
	})
}

func BenchmarkSFTPTransferWithShimAndAlignment(b *testing.B) {
	const transferSize = 4 * 1024 * 1024 // 4 MiB file
	payload := bytes.Repeat([]byte("0123456789abcdef"), transferSize/16)

	runBench := func(b *testing.B, maxTx uint32, useShim bool) {
		dir := b.TempDir()
		filePath := filepath.Join(dir, "bench.bin")
		if err := os.WriteFile(filePath, payload, 0o600); err != nil {
			b.Fatal(err)
		}

		b.ResetTimer()
		b.SetBytes(int64(len(payload)))
		var statsMu sync.Mutex
		var totalServerWrites int64
		var maxServerWrite int

		for range b.N {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				b.Fatal(err)
			}
			served := make(chan error, 1)
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					served <- err
					return
				}
				defer conn.Close()
				var stream io.ReadWriteCloser = &maxWriteConn{
					ReadWriteCloser: conn,
					onWrite: func(n int) {
						statsMu.Lock()
						totalServerWrites++
						if n > maxServerWrite {
							maxServerWrite = n
						}
						statsMu.Unlock()
					},
				}
				opts := []sftp.ServerOption{sftp.WithServerWorkingDirectory(dir)}
				if maxTx > 0 {
					opts = append(opts, sftp.WithMaxTxPacket(maxTx))
				}
				if useShim {
					stream = newSFTPLimitsShim(stream)
				}
				srv, err := sftp.NewServer(stream, opts...)
				if err == nil {
					err = srv.Serve()
				}
				served <- err
			}()

			conn, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				b.Fatal(err)
			}
			var clientOpts []sftp.ClientOption
			if maxTx > 0 {
				clientOpts = append(clientOpts, sftp.MaxPacketUnchecked(int(maxTx)))
			}
			client, err := sftp.NewClientPipe(conn, conn, clientOpts...)
			if err != nil {
				b.Fatal(err)
			}
			f, err := client.Open("bench.bin")
			if err != nil {
				b.Fatal(err)
			}
			n, err := io.Copy(io.Discard, f)
			if err != nil || n != int64(len(payload)) {
				b.Fatalf("download: n=%d err=%v", n, err)
			}
			f.Close()
			client.Close()
			ln.Close()
			if err := <-served; err != nil && err != io.EOF {
				b.Fatal(err)
			}
		}
		statsMu.Lock()
		writesPerOp := float64(totalServerWrites) / float64(b.N)
		maxWrite := float64(maxServerWrite)
		statsMu.Unlock()
		b.ReportMetric(writesPerOp, "srv_writes/op")
		b.ReportMetric(maxWrite, "max_write_B")
	}

	b.Run("baseline_32KiB_no_shim", func(b *testing.B) { runBench(b, 0, false) })
	b.Run("unaligned_255KiB_no_shim", func(b *testing.B) { runBench(b, sftpMaxTxPacket, false) })
	b.Run("aligned_255KiB_with_shim", func(b *testing.B) { runBench(b, sftpMaxTxPacket, true) })
}
