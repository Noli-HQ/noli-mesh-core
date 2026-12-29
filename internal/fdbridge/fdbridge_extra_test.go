//go:build unix

package fdbridge

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func awaitWatcherIdle(t *testing.T) {
	t.Helper()
	awaitTrue(t, "hangup watcher to become idle", watcherIsIdle)
}

func setTimeoutErr(fd int, d time.Duration) error {
	tv := unix.NsecToTimeval(d.Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return err
	}
	return unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &tv)
}

// expectClosed verifies that reading from fd reaches EOF, tolerating a single
// ECONNRESET first when the peer closed a Unix stream socket with unread data
// still queued in its receive buffer (standard Linux kernel behavior).
func expectClosed(t *testing.T, fd int) {
	t.Helper()
	tv := unix.NsecToTimeval((3 * time.Second).Nanoseconds())
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	var one [1]byte
	sawReset := false
	for {
		n, err := unix.Read(fd, one[:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.ECONNRESET) && !sawReset {
			sawReset = true
			continue
		}
		if err != nil || n != 0 {
			t.Fatalf("descriptor did not reach closed/EOF: n=%d err=%v (sawReset=%v)", n, err, sawReset)
		}
		return
	}
}

func TestShutdownWriteReleasesBlockedForwarding(t *testing.T) {
	awaitWatcherIdle(t)
	baseGoroutines, baseFDs := runtime.NumGoroutine(), openDescriptors(t)

	stuck := newStuckConn()
	fd, err := Bridge(stuck)
	if err != nil {
		t.Fatal(err)
	}
	closedFD := false
	defer func() {
		if !closedFD {
			_ = unix.Close(fd)
		}
	}()

	setTimeout(t, fd, 200*time.Millisecond)
	payload := make([]byte, 256<<10)
	for offset := 0; offset < len(payload); {
		n, err := unix.Write(fd, payload[offset:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			break // socket buffer full; forwarding is blocked in stuck.Write
		}
		offset += n
	}

	select {
	case <-stuck.writing:
	case <-time.After(3 * time.Second):
		t.Fatal("forwarding never reached the stream")
	}

	if err := unix.Shutdown(fd, unix.SHUT_WR); err != nil {
		t.Fatalf("shutdown(SHUT_WR) failed: %v", err)
	}

	select {
	case <-stuck.closed:
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown(SHUT_WR) left the blocked stream open")
	}

	expectClosed(t, fd)
	if err := unix.Close(fd); err != nil {
		t.Fatalf("close(fd) failed: %v", err)
	}
	closedFD = true

	awaitWatcherIdle(t)
	awaitTrue(t, "bridge goroutines to exit", func() bool { return runtime.NumGoroutine() <= baseGoroutines })
	awaitTrue(t, "descriptors to close", func() bool { return openDescriptors(t) <= baseFDs })
}

func TestBridgeFailureOnWatcherError(t *testing.T) {
	t.Run("idle", func(t *testing.T) {
		awaitWatcherIdle(t)
		baseGoroutines, baseFDs := runtime.NumGoroutine(), openDescriptors(t)
		orig := watchHangupFn
		t.Cleanup(func() { watchHangupFn = orig })
		watchHangupFn = func(net.Conn, func()) (hangupHandle, error) {
			return nil, errors.New("injected watcher error")
		}

		core, far := net.Pipe()
		defer far.Close()
		fd, err := Bridge(core)
		if err == nil {
			_ = unix.Close(fd)
			t.Fatal("expected Bridge to fail when watchHangup fails")
		}
		if fd != -1 {
			t.Fatalf("expected fd=-1 on error, got %d", fd)
		}
		far.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := far.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("failed Bridge leaked stream: %v", err)
		}
		awaitWatcherIdle(t)
		awaitTrue(t, "goroutines back to baseline", func() bool { return runtime.NumGoroutine() <= baseGoroutines })
		awaitTrue(t, "FDs back to baseline", func() bool { return openDescriptors(t) <= baseFDs })
	})

	t.Run("alongside_healthy_bridge", func(t *testing.T) {
		awaitWatcherIdle(t)
		baseGoroutines, baseFDs := runtime.NumGoroutine(), openDescriptors(t)
		core1, far1 := net.Pipe()
		defer far1.Close()
		fd1, err := Bridge(core1)
		if err != nil {
			t.Fatal(err)
		}
		closed1 := false
		defer func() {
			if !closed1 {
				_ = unix.Close(fd1)
			}
		}()

		orig := watchHangupFn
		t.Cleanup(func() { watchHangupFn = orig })
		watchHangupFn = func(net.Conn, func()) (hangupHandle, error) {
			return nil, errors.New("injected registration error")
		}

		core2, far2 := net.Pipe()
		defer far2.Close()
		fd2, err := Bridge(core2)
		if err == nil {
			_ = unix.Close(fd2)
			t.Fatal("expected second Bridge to fail")
		}
		if fd2 != -1 {
			t.Fatalf("expected fd=-1 on error, got %d", fd2)
		}
		far2.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := far2.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("failed second Bridge leaked stream: %v", err)
		}

		// Healthy first bridge must remain completely functional.
		msg := []byte("still-alive")
		go func() { _, _ = far1.Write(msg) }()
		got := make([]byte, len(msg))
		setTimeout(t, fd1, 3*time.Second)
		if err := readFull(fd1, got); err != nil {
			t.Fatalf("healthy bridge read failed: %v", err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("healthy bridge corrupted data: got %q want %q", got, msg)
		}

		_ = unix.Close(fd1)
		closed1 = true
		far1.Close()

		awaitWatcherIdle(t)
		awaitTrue(t, "goroutines back to baseline", func() bool { return runtime.NumGoroutine() <= baseGoroutines })
		awaitTrue(t, "FDs back to baseline", func() bool { return openDescriptors(t) <= baseFDs })
	})
}

type scriptedReader struct {
	chunks    [][]byte
	idx       int
	readSizes []int
	scratch   byte
	captured  [][]byte
}

func (r *scriptedReader) Read(p []byte) (int, error) {
	r.readSizes = append(r.readSizes, len(p))
	if r.scratch != 0 {
		for i := range p {
			p[i] = r.scratch
		}
		r.captured = append(r.captured, p[:cap(p)])
	}
	if r.idx >= len(r.chunks) {
		return 0, io.EOF
	}
	chunk := r.chunks[r.idx]
	r.idx++
	n := copy(p, chunk)
	return n, nil
}

type partialWriter struct {
	maxWrite int
	out      bytes.Buffer
}

func (w *partialWriter) Write(p []byte) (int, error) {
	n := min(len(p), w.maxWrite)
	w.out.Write(p[:n])
	return n, nil
}

type badWriteDst struct {
	nw  int
	err error
}

func (w badWriteDst) Write([]byte) (int, error) { return w.nw, w.err }

type fixedCountReader struct {
	remaining int
}

func (r *fixedCountReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	n := min(len(p), r.remaining)
	for i := range n {
		p[i] = byte(i)
	}
	r.remaining -= n
	return n, nil
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

func TestGrowingBufferPromotesOnSustainedReads(t *testing.T) {
	awaitWatcherIdle(t)

	t.Run("promotion_and_reset", func(t *testing.T) {
		makeChunk := func(n int) []byte {
			b := make([]byte, n)
			_, _ = rand.Read(b)
			return b
		}
		chunks := [][]byte{
			makeChunk(smallBufSize), // fullReads -> 1 (still 4 KiB)
			makeChunk(123),          // short read -> fullReads resets to 0
			makeChunk(smallBufSize), // fullReads -> 1 (still 4 KiB)
			makeChunk(smallBufSize), // fullReads -> 2 -> promotes to 32 KiB
			makeChunk(largeBufSize), // read into 32 KiB buffer
			makeChunk(777),          // tail read into 32 KiB buffer
		}
		var expected bytes.Buffer
		for _, c := range chunks {
			expected.Write(c)
		}

		r := &scriptedReader{chunks: chunks}
		w := &partialWriter{maxWrite: 1777}
		copyStream(w, r)

		wantSizes := []int{
			smallBufSize,
			smallBufSize,
			smallBufSize,
			smallBufSize,
			largeBufSize,
			largeBufSize,
			largeBufSize, // final EOF read
		}
		if len(r.readSizes) != len(wantSizes) {
			t.Fatalf("read sizes = %v, want %v", r.readSizes, wantSizes)
		}
		for i, want := range wantSizes {
			if r.readSizes[i] != want {
				t.Fatalf("read[%d] buf size = %d, want %d (all=%v)", i, r.readSizes[i], want, r.readSizes)
			}
		}
		if !bytes.Equal(w.out.Bytes(), expected.Bytes()) {
			t.Fatal("copied bytes mismatch after buffer promotion")
		}
	})

	t.Run("wipes_full_scratch_space_before_pool_return", func(t *testing.T) {
		// Small buffer path: reader dirties full 4 KiB slice as scratch space
		// while returning only 16 bytes.
		rSmall := &scriptedReader{
			chunks:  [][]byte{bytes.Repeat([]byte{0x11}, 16)},
			scratch: 0x5A,
		}
		copyStream(discardWriter{}, rSmall)
		if len(rSmall.captured) == 0 {
			t.Fatal("expected small buffer capture")
		}
		for i, b := range rSmall.captured[0] {
			if b != 0 {
				t.Fatalf("small pooled buffer not zeroed at byte %d: got 0x%02x", i, b)
			}
		}

		// Promoted large buffer path: verify both the promoted-away small buffer
		// and the returned 32 KiB buffer are completely zeroed.
		rLarge := &scriptedReader{
			chunks: [][]byte{
				bytes.Repeat([]byte{0x22}, smallBufSize),
				bytes.Repeat([]byte{0x33}, smallBufSize),
				bytes.Repeat([]byte{0x44}, 64),
			},
			scratch: 0xA5,
		}
		copyStream(discardWriter{}, rLarge)
		if len(rLarge.captured) == 0 || len(rLarge.captured[0]) != smallBufSize {
			t.Fatal("expected small buffer capture prior to promotion")
		}
		for i, b := range rLarge.captured[0] {
			if b != 0 {
				t.Fatalf("small buffer not zeroed on promotion at byte %d: got 0x%02x", i, b)
			}
		}
		var largeCap []byte
		for _, c := range rLarge.captured {
			if len(c) == largeBufSize {
				largeCap = c
				break
			}
		}
		if largeCap == nil {
			t.Fatal("expected large buffer capture after promotion")
		}
		for i, b := range largeCap {
			if b != 0 {
				t.Fatalf("large pooled buffer not zeroed at byte %d: got 0x%02x", i, b)
			}
		}
	})

	t.Run("invalid_and_short_write_guards", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			nw   int
		}{
			{"negative", -1},
			{"overflow", smallBufSize + 1},
			{"zero_short_write", 0},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r := &fixedCountReader{remaining: 64}
				copyStream(badWriteDst{nw: tc.nw}, r)
			})
		}
	})

	if !raceEnabled {
		t.Run("pool_reuse_zero_alloc_steady_state", func(t *testing.T) {
			r := &fixedCountReader{}
			var w discardWriter
			// Warm both small and large pools.
			r.remaining = smallBufSize*2 + 128
			copyStream(w, r)

			allocsSmall := testing.AllocsPerRun(50, func() {
				r.remaining = 256
				copyStream(w, r)
			})
			if allocsSmall > 0 {
				t.Fatalf("expected 0 allocs on warmed small buffer pool, got %.2f", allocsSmall)
			}

			allocsLarge := testing.AllocsPerRun(50, func() {
				r.remaining = smallBufSize*2 + largeBufSize
				copyStream(w, r)
			})
			if allocsLarge > 0 {
				t.Fatalf("expected 0 allocs on warmed large buffer pool, got %.2f", allocsLarge)
			}
		})
	}
}

func TestFDReuseRaceImmunity(t *testing.T) {
	awaitWatcherIdle(t)
	baseGoroutines, baseFDs := runtime.NumGoroutine(), openDescriptors(t)

	// Open long-lived healthy canary bridges that must survive intense churn
	// and OS FD recycling by worker goroutines.
	const numCanaries = 8
	type pair struct {
		fd  int
		far net.Conn
	}
	canaries := make([]pair, numCanaries)
	defer func() {
		for _, c := range canaries {
			if c.far != nil {
				_ = unix.Close(c.fd)
				_ = c.far.Close()
			}
		}
	}()
	for i := range numCanaries {
		core, far := net.Pipe()
		fd, err := Bridge(core)
		if err != nil {
			_ = far.Close()
			t.Fatal(err)
		}
		setTimeout(t, fd, 5*time.Second)
		canaries[i] = pair{fd: fd, far: far}
	}

	const workers = 16
	const itersPerWorker = 40
	var errCount atomic.Int64
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := range workers {
		go func(workerID int) {
			defer wg.Done()
			for i := range itersPerWorker {
				core, far := net.Pipe()
				fd, err := Bridge(core)
				if err != nil {
					far.Close()
					errCount.Add(1)
					continue
				}
				// Race remote teardown vs core teardown so OS FD numbers recycle rapidly.
				var closeWG sync.WaitGroup
				closeWG.Add(1)
				go func() {
					defer closeWG.Done()
					_ = far.Close()
				}()
				switch (workerID + i) % 3 {
				case 0:
					_ = unix.Close(fd)
				case 1:
					_ = unix.Shutdown(fd, unix.SHUT_WR)
					_ = unix.Close(fd)
				case 2:
					_, _ = unix.Write(fd, []byte("x"))
					_ = unix.Close(fd)
				}
				closeWG.Wait()

				// Immediately open a replacement bridge (likely reusing the same FD
				// number) and verify it stays healthy and carries bytes both ways.
				core2, far2 := net.Pipe()
				fd2, err := Bridge(core2)
				if err != nil {
					far2.Close()
					errCount.Add(1)
					continue
				}
				if err := setTimeoutErr(fd2, 5*time.Second); err != nil {
					_ = unix.Close(fd2)
					_ = far2.Close()
					errCount.Add(1)
					continue
				}
				ping := []byte("ok")
				writeDone := make(chan error, 1)
				go func() {
					_, werr := far2.Write(ping)
					writeDone <- werr
				}()
				buf := make([]byte, len(ping))
				if err := readFull(fd2, buf); err != nil || !bytes.Equal(buf, ping) {
					errCount.Add(1)
				}
				if werr := <-writeDone; werr != nil {
					errCount.Add(1)
				}
				_ = unix.Close(fd2)
				_ = far2.Close()
			}
		}(w)
	}
	wg.Wait()
	if n := errCount.Load(); n != 0 {
		t.Fatalf("FD reuse stress encountered %d bridge/IO failures", n)
	}

	// Verify every canary bridge stayed healthy throughout the entire churn.
	for i, c := range canaries {
		msg := fmt.Appendf(nil, "canary-%d", i)
		done := make(chan error, 1)
		go func(conn net.Conn) {
			_, err := conn.Write(msg)
			done <- err
		}(c.far)
		got := make([]byte, len(msg))
		if err := readFull(c.fd, got); err != nil {
			t.Fatalf("canary %d read failed: %v", i, err)
		}
		if err := <-done; err != nil {
			t.Fatalf("canary %d write failed: %v", i, err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("canary %d data mismatch: got %q want %q", i, got, msg)
		}
	}

	for _, c := range canaries {
		_ = unix.Close(c.fd)
		_ = c.far.Close()
	}
	canaries = nil

	awaitWatcherIdle(t)
	awaitTrue(t, "goroutines back to baseline", func() bool { return runtime.NumGoroutine() <= baseGoroutines })
	awaitTrue(t, "FDs back to baseline", func() bool { return openDescriptors(t) <= baseFDs })
}

func TestConcurrentStreamsAndSoak(t *testing.T) {
	t.Run("120_concurrent_streams", func(t *testing.T) {
		awaitWatcherIdle(t)
		baseGoroutines, baseFDs := runtime.NumGoroutine(), openDescriptors(t)
		const nStreams = 120
		fds := make([]int, 0, nStreams)
		fars := make([]net.Conn, 0, nStreams)
		cleanup := func() {
			for _, fd := range fds {
				_ = unix.Close(fd)
			}
			for _, far := range fars {
				_ = far.Close()
			}
			fds = nil
			fars = nil
		}
		defer cleanup()

		for i := range nStreams {
			core, far := net.Pipe()
			fd, err := Bridge(core)
			if err != nil {
				far.Close()
				t.Fatalf("Bridge #%d failed: %v", i, err)
			}
			setTimeout(t, fd, 5*time.Second)
			fds = append(fds, fd)
			fars = append(fars, far)
		}

		// Carry bidirectional traffic simultaneously across all 120 streams.
		var wg sync.WaitGroup
		errCh := make(chan error, nStreams*2)
		for i := range nStreams {
			wg.Add(2)
			msg := fmt.Appendf(nil, "stream-%03d-payload", i)
			go func(idx int, payload []byte) {
				defer wg.Done()
				got := make([]byte, len(payload))
				if _, err := io.ReadFull(fars[idx], got); err != nil {
					errCh <- err
					return
				}
				if !bytes.Equal(got, payload) {
					errCh <- fmt.Errorf("stream %d core mismatch", idx)
					return
				}
				if _, err := fars[idx].Write(payload); err != nil {
					errCh <- err
				}
			}(i, msg)
			go func(idx int, payload []byte) {
				defer wg.Done()
				if _, err := writeAll(fds[idx], payload); err != nil {
					errCh <- err
					return
				}
				echo := make([]byte, len(payload))
				if err := readFull(fds[idx], echo); err != nil {
					errCh <- err
					return
				}
				if !bytes.Equal(echo, payload) {
					errCh <- fmt.Errorf("stream %d fd mismatch", idx)
				}
			}(i, msg)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatal(err)
		}

		if watcherUsesShared {
			fdDelta := openDescriptors(t) - baseFDs
			if fdDelta > nStreams*2+4 {
				t.Fatalf("FD delta too high for %d streams: got %d, max %d", nStreams, fdDelta, nStreams*2+4)
			}
			awaitTrue(t, "120-stream goroutine delta to settle", func() bool {
				return runtime.NumGoroutine()-baseGoroutines <= nStreams*2+3
			})
			gDelta := runtime.NumGoroutine() - baseGoroutines
			t.Logf("120 concurrent streams: fdDelta=%d goroutineDelta=%d", fdDelta, gDelta)
		}

		cleanup()
		awaitWatcherIdle(t)
		awaitTrue(t, "goroutines back to baseline", func() bool { return runtime.NumGoroutine() <= baseGoroutines })
		awaitTrue(t, "FDs back to baseline", func() bool { return openDescriptors(t) <= baseFDs })
	})

	t.Run("500_cycle_soak", func(t *testing.T) {
		awaitWatcherIdle(t)
		baseGoroutines, baseFDs := runtime.NumGoroutine(), openDescriptors(t)
		for i := range 500 {
			core, far := net.Pipe()
			fd, err := Bridge(core)
			if err != nil {
				far.Close()
				t.Fatalf("cycle %d Bridge failed: %v", i, err)
			}
			switch i % 3 {
			case 0:
				_ = unix.Close(fd)
				_ = far.Close()
			case 1:
				_ = far.Close()
				_ = unix.Close(fd)
			case 2:
				_ = unix.Shutdown(fd, unix.SHUT_WR)
				_ = unix.Close(fd)
				_ = far.Close()
			}
			// Periodically force 1 -> 0 -> 1 watcher restarts during the soak.
			if i%50 == 49 {
				awaitWatcherIdle(t)
			}
		}
		awaitWatcherIdle(t)
		awaitTrue(t, "goroutines back to baseline", func() bool { return runtime.NumGoroutine() <= baseGoroutines })
		awaitTrue(t, "FDs back to baseline", func() bool { return openDescriptors(t) <= baseFDs })
	})
}

func exchangeOneByteEachWay(fd int, far net.Conn) error {
	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	wg.Add(1)
	go func() {
		defer wg.Done()
		var b [1]byte
		if _, err := io.ReadFull(far, b[:]); err != nil {
			errCh <- err
			return
		}
		if _, err := far.Write([]byte{'b'}); err != nil {
			errCh <- err
		}
	}()
	if _, err := writeAll(fd, []byte{'a'}); err != nil {
		return err
	}
	var got [1]byte
	if err := readFull(fd, got[:]); err != nil {
		return err
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		return err
	}
	return nil
}

func Test64StreamResourceBudget(t *testing.T) {
	// Warm up runtime netpoller and flush pools from prior tests.
	warmCore, warmFar := net.Pipe()
	warmFD, err := Bridge(warmCore)
	if err != nil {
		t.Fatal(err)
	}
	_ = unix.Close(warmFD)
	_ = warmFar.Close()
	awaitWatcherIdle(t)

	runtime.GC()
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	baseGoroutines := runtime.NumGoroutine()
	baseFDs := openDescriptors(t)

	const nStreams = 64
	fds := make([]int, 0, nStreams)
	fars := make([]net.Conn, 0, nStreams)
	cleanup := func() {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
		for _, far := range fars {
			_ = far.Close()
		}
		fds = nil
		fars = nil
	}
	defer cleanup()

	for i := range nStreams {
		core, far := net.Pipe()
		fd, err := Bridge(core)
		if err != nil {
			far.Close()
			t.Fatalf("Bridge #%d failed: %v", i, err)
		}
		setTimeout(t, fd, 5*time.Second)
		if err := exchangeOneByteEachWay(fd, far); err != nil {
			_ = unix.Close(fd)
			far.Close()
			t.Fatalf("handshake #%d failed: %v", i, err)
		}
		fds = append(fds, fd)
		fars = append(fars, far)
	}

	runtime.GC()
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	fdDelta := openDescriptors(t) - baseFDs
	goroutineDelta := runtime.NumGoroutine() - baseGoroutines
	var heapDelta int64
	if after.HeapAlloc >= before.HeapAlloc {
		heapDelta = int64(after.HeapAlloc - before.HeapAlloc)
	}

	t.Logf("64 idle streams: heapDelta=%.2f KiB (%.3f MiB), fdDelta=%d, goroutineDelta=%d (race=%v)",
		float64(heapDelta)/1024.0, float64(heapDelta)/(1024.0*1024.0), fdDelta, goroutineDelta, raceEnabled)

	if watcherUsesShared {
		if fdDelta > 132 {
			t.Fatalf("64-stream FD delta = %d, want <= 132 (expected 130 Linux/Android / 129 Darwin/iOS)", fdDelta)
		}
		if goroutineDelta > 131 {
			t.Fatalf("64-stream goroutine delta = %d, want <= 131 (expected 129)", goroutineDelta)
		}
	}
	if !raceEnabled {
		const maxHeapBytes = int64(1536 << 10) // 1.5 MiB ceiling; target ~0.67 MiB vs 4.38 MiB baseline
		if heapDelta > maxHeapBytes {
			t.Fatalf("64-stream live Go heap delta = %.2f KiB, want <= %.2f KiB",
				float64(heapDelta)/1024.0, float64(maxHeapBytes)/1024.0)
		}
	}

	cleanup()
	awaitWatcherIdle(t)
	awaitTrue(t, "goroutines back to baseline", func() bool { return runtime.NumGoroutine() <= baseGoroutines })
	awaitTrue(t, "FDs back to baseline", func() bool { return openDescriptors(t) <= baseFDs })
}

func Benchmark64IdleStreamsHeap(b *testing.B) {
	// Warm up Go's runtime netpoller so iteration 1 does not count netpoller init FDs.
	warmCore, warmFar := net.Pipe()
	warmFD, err := Bridge(warmCore)
	if err != nil {
		warmFar.Close()
		b.Fatal(err)
	}
	_ = unix.Close(warmFD)
	_ = warmFar.Close()
	for !watcherIsIdle() {
		time.Sleep(5 * time.Millisecond)
	}

	const nStreams = 64
	var totalHeap float64
	var totalFDs float64
	var totalGoroutines float64

	for b.Loop() {
		runtime.GC()
		runtime.GC()
		var before runtime.MemStats
		runtime.ReadMemStats(&before)
		baseG := runtime.NumGoroutine()
		baseFDs := countFDsBench(b)

		fds := make([]int, 0, nStreams)
		fars := make([]net.Conn, 0, nStreams)
		for range nStreams {
			core, far := net.Pipe()
			fd, err := Bridge(core)
			if err != nil {
				far.Close()
				b.Fatal(err)
			}
			if err := exchangeOneByteEachWay(fd, far); err != nil {
				_ = unix.Close(fd)
				far.Close()
				b.Fatal(err)
			}
			fds = append(fds, fd)
			fars = append(fars, far)
		}

		runtime.GC()
		runtime.GC()
		var after runtime.MemStats
		runtime.ReadMemStats(&after)
		if after.HeapAlloc >= before.HeapAlloc {
			totalHeap += float64(after.HeapAlloc - before.HeapAlloc)
		}
		totalFDs += float64(countFDsBench(b) - baseFDs)
		totalGoroutines += float64(runtime.NumGoroutine() - baseG)

		for _, fd := range fds {
			_ = unix.Close(fd)
		}
		for _, far := range fars {
			_ = far.Close()
		}
		deadline := time.Now().Add(5 * time.Second)
		for !watcherIsIdle() {
			if time.Now().After(deadline) {
				b.Fatal("timed out waiting for watcher idle")
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	n := float64(b.N)
	b.ReportMetric(totalHeap/n/1024.0, "heap-KiB/64streams")
	b.ReportMetric(totalFDs/n, "fds/64streams")
	b.ReportMetric(totalGoroutines/n, "goroutines/64streams")
}

func countFDsBench(b *testing.B) int {
	b.Helper()
	dir, err := os.Open("/dev/fd")
	if err != nil {
		b.Fatal(err)
	}
	defer dir.Close()
	names, err := dir.Readdirnames(-1)
	if err != nil {
		b.Fatal(err)
	}
	return len(names)
}
