package sshhost

import (
	"bytes"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func TestStreamCoalescerIdleZeroWaitAndBurstBatching(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1000, 0)}
	dst := &recordingWriter{}
	c := newStreamCoalescerWithConfig(dst, sshChannelDataChunkSize, 50*time.Millisecond, clk.Now)

	// 0-byte write while idle must NOT set lastFlush or delay the first keystroke.
	if n, err := c.Write(nil); err != nil || n != 0 {
		t.Fatalf("Write(nil): n=%d err=%v", n, err)
	}

	// First write when idle flushes immediately with 0 ms wait.
	if _, err := c.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	if got := dst.snapshot(); len(got) != 1 || string(got[0]) != "a" {
		t.Fatalf("expected immediate idle flush of 'a', got %q", got)
	}

	// Rapid follow-up writes within the coalesce window buffer instead of flushing each write.
	clk.Advance(100 * time.Microsecond)
	for range 20 {
		if _, err := c.Write([]byte("xy")); err != nil {
			t.Fatal(err)
		}
	}
	if got := len(dst.snapshot()); got != 1 {
		t.Fatalf("expected follow-up burst to buffer, got %d writes", got)
	}

	// Synchronous Close flushes all buffered bytes in a single write.
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	writes := dst.snapshot()
	if len(writes) != 2 {
		t.Fatalf("expected 2 total writes (idle + coalesced burst), got %d", len(writes))
	}
	if string(writes[1]) != string(bytes.Repeat([]byte("xy"), 20)) {
		t.Fatalf("coalesced payload mismatch: %q", writes[1])
	}
}

func TestStreamCoalescerIdleResetAndChunkCap(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1000, 0)}
	dst := &recordingWriter{}
	const capSize = sshChannelExtendedDataChunkSize // 32,716 B for stderr
	c := newStreamCoalescerWithConfig(dst, capSize, 20*time.Millisecond, clk.Now)

	// Idle flush.
	if _, err := c.Write([]byte("1")); err != nil {
		t.Fatal(err)
	}
	// Advance past window -> next write hits idle fast path again.
	clk.Advance(25 * time.Millisecond)
	if _, err := c.Write([]byte("2")); err != nil {
		t.Fatal(err)
	}
	if got := len(dst.snapshot()); got != 2 {
		t.Fatalf("expected second idle write to flush immediately, got %d writes", got)
	}

	// Burst exceeding capSize flushes exact capSize chunks and updates lastFlush,
	// so immediate follow-up writes coalesce rather than hitting the idle path.
	clk.Advance(1 * time.Millisecond)
	big := bytes.Repeat([]byte("B"), capSize+100)
	if _, err := c.Write(big); err != nil {
		t.Fatal(err)
	}
	// Next tiny write immediately after full-chunk flush must stay buffered (lastFlush updated).
	if _, err := c.Write([]byte("tail")); err != nil {
		t.Fatal(err)
	}
	writes := dst.snapshot()
	if len(writes) != 3 || len(writes[2]) != capSize {
		t.Fatalf("expected 3 writes with writes[2]=%d, got %d writes (last=%d)", capSize, len(writes), len(writes[len(writes)-1]))
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	writes = dst.snapshot()
	if len(writes) != 4 || len(writes[3]) != 104 {
		t.Fatalf("expected final flush of 104 bytes, got %d writes (last=%d)", len(writes), len(writes[len(writes)-1]))
	}
	for i, w := range writes {
		if len(w) > capSize {
			t.Fatalf("write %d exceeded cap %d: %d", i, capSize, len(w))
		}
	}
}

func TestStreamCoalescerStickyErrorAndPostClose(t *testing.T) {
	boom := errors.New("write failed")
	clk := &fakeClock{now: time.Unix(1000, 0)}
	dst := &recordingWriter{failAt: 2, failN: 0, err: boom}
	c := newStreamCoalescerWithConfig(dst, 64, 50*time.Millisecond, clk.Now)

	if _, err := c.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	// Fill buffer to trigger flush #2 which fails.
	if _, err := c.Write(bytes.Repeat([]byte("x"), 64)); !errors.Is(err, boom) {
		t.Fatalf("expected %v, got %v", boom, err)
	}
	// Subsequent writes must immediately return sticky error without hitting dst.
	if _, err := c.Write([]byte("more")); !errors.Is(err, boom) {
		t.Fatalf("expected sticky %v, got %v", boom, err)
	}
	// Close returns sticky error without retrying the failed write.
	if err := c.Close(); !errors.Is(err, boom) {
		t.Fatalf("Close: expected sticky %v, got %v", boom, err)
	}
	// Idempotent second Close.
	if err := c.Close(); !errors.Is(err, boom) {
		t.Fatalf("second Close: expected sticky %v, got %v", boom, err)
	}

	// Clean close rejects subsequent writes with io.ErrClosedPipe.
	clean := newStreamCoalescer(&recordingWriter{}, 64)
	if err := clean.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := clean.Write([]byte("after-close")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Write after Close: got %v, want %v", err, io.ErrClosedPipe)
	}
}

type barrierWriter struct {
	mu          sync.Mutex
	writes      [][]byte
	entered     chan struct{}
	release     chan struct{}
	blockOnCall int
	afterClose  atomic.Bool
	writeAfter  atomic.Bool
}

func (b *barrierWriter) Write(p []byte) (int, error) {
	if b.afterClose.Load() {
		b.writeAfter.Store(true)
	}
	b.mu.Lock()
	call := len(b.writes) + 1
	b.mu.Unlock()
	if call == b.blockOnCall {
		close(b.entered)
		<-b.release
	}
	if b.afterClose.Load() {
		b.writeAfter.Store(true)
	}
	b.mu.Lock()
	b.writes = append(b.writes, bytes.Clone(p))
	b.mu.Unlock()
	return len(p), nil
}

func TestStreamCoalescerCloseJoinsInFlightTimer(t *testing.T) {
	// Use a deterministic fake clock for idle detection while retaining the real
	// 2 ms time.AfterFunc timer so scheduling jitter between writes cannot make
	// the second write synchronous and block on the barrier before release.
	clk := &fakeClock{now: time.Unix(1000, 0)}
	bw := &barrierWriter{
		entered:     make(chan struct{}),
		release:     make(chan struct{}),
		blockOnCall: 2, // timer flush blocks here
	}
	c := newStreamCoalescerWithConfig(bw, 1024, 2*time.Millisecond, clk.Now)

	// Idle flush (call 1).
	if _, err := c.Write([]byte("first")); err != nil {
		t.Fatal(err)
	}
	// Buffered burst that arms timer (call 2 will be onTimer -> flushLocked).
	if _, err := c.Write([]byte("second")); err != nil {
		t.Fatal(err)
	}

	// Wait deterministically until onTimer is inside dst.Write.
	select {
	case <-bw.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for timer flush to start")
	}

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- c.Close()
	}()

	// Close MUST NOT return while onTimer is still writing.
	select {
	case err := <-closeDone:
		t.Fatalf("Close returned before in-flight timer finished (err=%v)", err)
	case <-time.After(20 * time.Millisecond):
	}

	close(bw.release)
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not return after timer released")
	}
	bw.afterClose.Store(true)
	if bw.writeAfter.Load() {
		t.Fatal("observed write after Close returned")
	}
	bw.mu.Lock()
	defer bw.mu.Unlock()
	if len(bw.writes) != 2 || string(bw.writes[0]) != "first" || string(bw.writes[1]) != "second" {
		t.Fatalf("unexpected writes: %q", bw.writes)
	}
}

type dataAndErrReader struct {
	chunks []struct {
		data []byte
		err  error
	}
	idx int
}

func (r *dataAndErrReader) Read(p []byte) (int, error) {
	if r.idx >= len(r.chunks) {
		return 0, io.EOF
	}
	c := r.chunks[r.idx]
	r.idx++
	n := copy(p, c.data)
	return n, c.err
}

func TestCopyCoalescedHandlesFinalDataWithError(t *testing.T) {
	eio := errors.New("input/output error")
	src := &dataAndErrReader{
		chunks: []struct {
			data []byte
			err  error
		}{
			{[]byte("hello "), nil},
			{[]byte("world!"), eio}, // simultaneous n > 0 and non-EOF error (Unix PTY EIO)
		},
	}
	dst := &recordingWriter{}
	err := copyCoalesced(dst, src, sshChannelDataChunkSize)
	if !errors.Is(err, eio) {
		t.Fatalf("copyCoalesced err=%v, want %v", err, eio)
	}
	if got := string(dst.allBytes()); got != "hello world!" {
		t.Fatalf("trailing data lost on (n>0, err!=nil): got %q, want %q", got, "hello world!")
	}

	// Same check with (n > 0, io.EOF) -> returns nil and flushes everything.
	srcEOF := &dataAndErrReader{
		chunks: []struct {
			data []byte
			err  error
		}{
			{[]byte("line1\n"), nil},
			{[]byte("line2\n"), io.EOF},
		},
	}
	dstEOF := &recordingWriter{}
	if err := copyCoalesced(dstEOF, srcEOF, sshChannelExtendedDataChunkSize); err != nil {
		t.Fatalf("copyCoalesced EOF err=%v", err)
	}
	if got := string(dstEOF.allBytes()); got != "line1\nline2\n" {
		t.Fatalf("EOF trailing data mismatch: %q", got)
	}
}

func BenchmarkStreamCoalescerBurst(b *testing.B) {
	line := bytes.Repeat([]byte("x"), 64)
	const linesPerBurst = 512 // 32 KiB total per burst

	b.Run("idle_sync_echo", func(b *testing.B) {
		clk := &fakeClock{now: time.Unix(1000, 0)}
		var syncFlushes int64
		dst := &recordingWriter{}
		c := newStreamCoalescerWithConfig(dst, sshChannelDataChunkSize, ptyCoalesceWindow, clk.Now)
		defer c.Close()

		b.ResetTimer()
		for range b.N {
			clk.Advance(ptyCoalesceWindow + time.Millisecond)
			before := len(dst.writes)
			if _, err := c.Write([]byte("k")); err != nil {
				b.Fatal(err)
			}
			if len(dst.writes) != before+1 {
				b.Fatal("expected synchronous immediate echo flush with no timer wait")
			}
			syncFlushes++
			dst.writes = dst.writes[:0]
		}
		b.ReportMetric(float64(syncFlushes)/float64(b.N), "sync_flushes/op")
	})

	b.Run("burst_64B_x_512", func(b *testing.B) {
		var totalWrites int64
		b.ResetTimer()
		for range b.N {
			clk := &fakeClock{now: time.Unix(1000, 0)}
			var writeCount int64
			dst := countWriter{count: &writeCount}
			c := newStreamCoalescerWithConfig(dst, sshChannelDataChunkSize, ptyCoalesceWindow, clk.Now)
			for range linesPerBurst {
				if _, err := c.Write(line); err != nil {
					b.Fatal(err)
				}
			}
			if err := c.Close(); err != nil {
				b.Fatal(err)
			}
			totalWrites += writeCount
		}
		b.ReportMetric(float64(totalWrites)/float64(b.N), "writes/burst")
		b.ReportMetric(float64(linesPerBurst)/(float64(totalWrites)/float64(b.N)), "coalesce_ratio")
	})
}

type countWriter struct{ count *int64 }

func (w countWriter) Write(p []byte) (int, error) {
	*w.count++
	return len(p), nil
}
