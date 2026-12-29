//go:build linux || darwin

package fdbridge

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestWatcherZeroSpinWhileWriteBlocked(t *testing.T) {
	for _, mode := range []string{"close", "shutdown_wr"} {
		t.Run(mode, func(t *testing.T) {
			awaitWatcherIdle(t)
			baseGoroutines, baseFDs := runtime.NumGoroutine(), openDescriptors(t)
			preWriteWakeups := watcherWakeups.Load()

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
					break
				}
				offset += n
			}

			select {
			case <-stuck.writing:
			case <-time.After(3 * time.Second):
				t.Fatal("forwarding never reached the stream")
			}

			if runtime.GOOS == "linux" {
				// Linux registers EPOLLRDHUP|EPOLLONESHOT without EPOLLIN, so
				// even the 256 KiB write burst must produce 0 watcher wakeups.
				if got := watcherWakeups.Load(); got != preWriteWakeups {
					t.Fatalf("Linux epoll watcher woke %d times during write burst (expected 0)", got-preWriteWakeups)
				}
			} else {
				// Darwin EVFILT_READ with EV_CLEAR wakes once when unread data
				// first arrives, then must stay completely silent while writes
				// remain blocked and the unread queue is stable. Wait for that
				// initial edge to settle before sampling the 200ms zero-spin window.
				deadline := time.Now().Add(100 * time.Millisecond)
				for time.Now().Before(deadline) {
					if watcherWakeups.Load() > preWriteWakeups {
						break
					}
					time.Sleep(5 * time.Millisecond)
				}
				// Confirm wakeups have stabilized across consecutive samples.
				prev := watcherWakeups.Load()
				for range 5 {
					time.Sleep(10 * time.Millisecond)
					cur := watcherWakeups.Load()
					if cur == prev {
						break
					}
					prev = cur
				}
			}

			beforeWindow := watcherWakeups.Load()
			time.Sleep(200 * time.Millisecond)
			afterWindow := watcherWakeups.Load()
			if afterWindow != beforeWindow {
				t.Fatalf("watcher spun during blocked write: %d wakeups in 200ms", afterWindow-beforeWindow)
			}

			if mode == "close" {
				if err := unix.Close(fd); err != nil {
					t.Fatalf("close(fd) failed: %v", err)
				}
				closedFD = true
			} else {
				if err := unix.Shutdown(fd, unix.SHUT_WR); err != nil {
					t.Fatalf("shutdown(SHUT_WR) failed: %v", err)
				}
			}

			select {
			case <-stuck.closed:
			case <-time.After(3 * time.Second):
				t.Fatalf("%s left blocked stream open", mode)
			}

			if got := watcherWakeups.Load(); got <= afterWindow {
				t.Fatalf("expected hangup wakeup after %s: before=%d after=%d", mode, afterWindow, got)
			}

			if mode == "shutdown_wr" {
				expectClosed(t, fd)
				if err := unix.Close(fd); err != nil {
					t.Fatalf("close(fd) failed: %v", err)
				}
				closedFD = true
			}

			awaitWatcherIdle(t)
			awaitTrue(t, "goroutines back to baseline", func() bool { return runtime.NumGoroutine() <= baseGoroutines })
			awaitTrue(t, "FDs back to baseline", func() bool { return openDescriptors(t) <= baseFDs })
		})
	}
}

func TestBridgeFailureClosesStreamAtEveryFDBudget(t *testing.T) {
	// Warm up Go's runtime netpoller with one successful bridge before lowering RLIMIT_NOFILE.
	warmCore, warmFar := net.Pipe()
	warmFD, err := Bridge(warmCore)
	if err != nil {
		t.Fatal(err)
	}
	_ = unix.Close(warmFD)
	_ = warmFar.Close()
	awaitWatcherIdle(t)

	var limit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatalf("getrlimit: %v", err)
	}
	t.Cleanup(func() { _ = unix.Setrlimit(unix.RLIMIT_NOFILE, &limit) })

	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()

	for spare := 0; spare <= 4; spare++ {
		t.Run(fdBudgetName(spare), func(t *testing.T) {
			awaitWatcherIdle(t)
			baseGoroutines, baseFDs := runtime.NumGoroutine(), openDescriptors(t)
			core, far := net.Pipe()
			defer far.Close()

			target := uint64(openDescriptors(t) + 16)
			if target > limit.Cur {
				target = limit.Cur
			}
			lowered := unix.Rlimit{Cur: target, Max: limit.Max}
			if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &lowered); err != nil {
				t.Skipf("cannot lower RLIMIT_NOFILE: %v", err)
			}

			var fillers []int
			for {
				dupFD, err := unix.Dup(int(null.Fd()))
				if err != nil {
					break
				}
				fillers = append(fillers, dupFD)
			}
			if len(fillers) < spare {
				for _, f := range fillers {
					_ = unix.Close(f)
				}
				_ = unix.Setrlimit(unix.RLIMIT_NOFILE, &limit)
				t.Skipf("insufficient filler FDs (%d < %d)", len(fillers), spare)
			}
			for range spare {
				last := len(fillers) - 1
				_ = unix.Close(fillers[last])
				fillers = fillers[:last]
			}

			fd, bridgeErr := Bridge(core)

			// Always restore fillers and RLIMIT_NOFILE before assertions and FD counts.
			for _, f := range fillers {
				_ = unix.Close(f)
			}
			if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &limit); err != nil {
				t.Fatalf("restore RLIMIT_NOFILE: %v", err)
			}

			expectFail := spare <= 2 || (runtime.GOOS == "linux" && spare == 3)
			if expectFail {
				if bridgeErr == nil {
					_ = unix.Close(fd)
					t.Fatalf("spare=%d on %s: expected Bridge failure, got success", spare, runtime.GOOS)
				}
				if fd != -1 {
					t.Fatalf("spare=%d: expected fd=-1 on error, got %d", spare, fd)
				}
				far.SetReadDeadline(time.Now().Add(time.Second))
				if _, err := far.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
					t.Fatalf("spare=%d: failed Bridge leaked stream: %v", spare, err)
				}
			} else {
				if bridgeErr != nil {
					t.Fatalf("spare=%d on %s: expected Bridge success, got %v", spare, runtime.GOOS, bridgeErr)
				}
				_ = unix.Close(fd)
				_ = far.Close()
			}

			awaitWatcherIdle(t)
			awaitTrue(t, "goroutines back to baseline", func() bool { return runtime.NumGoroutine() <= baseGoroutines })
			awaitTrue(t, "FDs back to baseline", func() bool { return openDescriptors(t) <= baseFDs })
		})
	}
}

func fdBudgetName(spare int) string {
	return "spare_" + string(rune('0'+spare))
}

func TestWatcherCreateFailureAtZeroSpareFDs(t *testing.T) {
	// Warm up Go's runtime netpoller first.
	warmCore, warmFar := net.Pipe()
	warmFD, err := Bridge(warmCore)
	if err != nil {
		t.Fatal(err)
	}
	_ = unix.Close(warmFD)
	_ = warmFar.Close()
	awaitWatcherIdle(t)
	baseGoroutines, baseFDs := runtime.NumGoroutine(), openDescriptors(t)

	var limit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatalf("getrlimit: %v", err)
	}
	t.Cleanup(func() { _ = unix.Setrlimit(unix.RLIMIT_NOFILE, &limit) })

	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	nullClosed := false
	defer func() {
		if !nullClosed {
			_ = null.Close()
		}
	}()

	local, remote, err := socketPair()
	if err != nil {
		t.Fatal(err)
	}
	pairClosed := false
	defer func() {
		if !pairClosed {
			_ = local.Close()
			_ = unix.Close(remote)
		}
	}()

	target := uint64(openDescriptors(t) + 8)
	if target > limit.Cur {
		target = limit.Cur
	}
	lowered := unix.Rlimit{Cur: target, Max: limit.Max}
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &lowered); err != nil {
		t.Skipf("cannot lower RLIMIT_NOFILE: %v", err)
	}

	var fillers []int
	for {
		dupFD, err := unix.Dup(int(null.Fd()))
		if err != nil {
			break
		}
		fillers = append(fillers, dupFD)
	}

	h, watchErr := watchHangup(local, func() {})

	for _, f := range fillers {
		_ = unix.Close(f)
	}
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatalf("restore RLIMIT_NOFILE: %v", err)
	}

	if watchErr == nil {
		h.release()
		t.Fatal("expected watchHangup to fail at 0 spare FDs (epoll_create1 / kqueue failure)")
	}
	if h != nil {
		t.Fatal("expected nil handle on watchHangup failure")
	}
	if !watcherIsIdle() {
		t.Fatal("watcher must remain idle after creation failure")
	}

	_ = local.Close()
	_ = unix.Close(remote)
	pairClosed = true
	_ = null.Close()
	nullClosed = true

	awaitWatcherIdle(t)
	awaitTrue(t, "goroutines back to baseline", func() bool { return runtime.NumGoroutine() <= baseGoroutines })
	awaitTrue(t, "FDs back to baseline", func() bool { return openDescriptors(t) <= baseFDs })
}

type fakeRawConn struct {
	control func(func(uintptr)) error
}

func (f fakeRawConn) Control(fn func(uintptr)) error { return f.control(fn) }
func (f fakeRawConn) Read(func(uintptr) bool) error  { return nil }
func (f fakeRawConn) Write(func(uintptr) bool) error { return nil }

type fakeSyscallConn struct {
	net.Conn
	raw syscall.RawConn
}

func (f fakeSyscallConn) SyscallConn() (syscall.RawConn, error) { return f.raw, nil }

func TestWatcherAddFailureRollbackAndPreservation(t *testing.T) {
	badFDConn := fakeSyscallConn{
		raw: fakeRawConn{control: func(fn func(uintptr)) error {
			fn(^uintptr(0)) // FD -1 -> EBADF in EpollCtl / Kevent
			return nil
		}},
	}
	errControlConn := fakeSyscallConn{
		raw: fakeRawConn{control: func(func(uintptr)) error {
			return errors.New("raw control failed")
		}},
	}

	t.Run("idle_bad_fd_rolls_back_created_watcher", func(t *testing.T) {
		awaitWatcherIdle(t)
		baseGoroutines, baseFDs := runtime.NumGoroutine(), openDescriptors(t)
		h, err := watchHangup(badFDConn, func() {})
		if err == nil {
			h.release()
			t.Fatal("expected watchHangup to fail on invalid FD")
		}
		if h != nil {
			t.Fatal("expected nil handle on invalid FD")
		}
		if !watcherIsIdle() {
			t.Fatal("expected created watcher to be rolled back on first add failure")
		}
		awaitTrue(t, "goroutines back to baseline", func() bool { return runtime.NumGoroutine() <= baseGoroutines })
		awaitTrue(t, "FDs back to baseline", func() bool { return openDescriptors(t) <= baseFDs })
	})

	t.Run("existing_healthy_watcher_preserved_on_bad_fd", func(t *testing.T) {
		awaitWatcherIdle(t)
		baseGoroutines, baseFDs := runtime.NumGoroutine(), openDescriptors(t)
		core, far := net.Pipe()
		defer far.Close()
		fd, err := Bridge(core)
		if err != nil {
			t.Fatal(err)
		}
		closed := false
		defer func() {
			if !closed {
				_ = unix.Close(fd)
			}
		}()

		if got := watcherActiveCount(); got != 1 {
			t.Fatalf("expected active=1 before failed add, got %d", got)
		}
		h, err := watchHangup(badFDConn, func() {})
		if err == nil {
			h.release()
			t.Fatal("expected watchHangup to fail on invalid FD")
		}
		if got := watcherActiveCount(); got != 1 {
			t.Fatalf("expected active=1 preserved after failed add, got %d", got)
		}

		// Verify existing healthy bridge still transfers bytes cleanly.
		msg := []byte("preserved")
		go func() { _, _ = far.Write(msg) }()
		got := make([]byte, len(msg))
		setTimeout(t, fd, 3*time.Second)
		if err := readFull(fd, got); err != nil {
			t.Fatalf("healthy bridge read failed: %v", err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("healthy bridge mismatch: got %q want %q", got, msg)
		}

		_ = unix.Close(fd)
		closed = true
		far.Close()

		awaitWatcherIdle(t)
		awaitTrue(t, "goroutines back to baseline", func() bool { return runtime.NumGoroutine() <= baseGoroutines })
		awaitTrue(t, "FDs back to baseline", func() bool { return openDescriptors(t) <= baseFDs })
	})

	t.Run("control_error_without_callback", func(t *testing.T) {
		awaitWatcherIdle(t)
		h, err := watchHangup(errControlConn, func() {})
		if err == nil {
			h.release()
			t.Fatal("expected error when raw.Control fails")
		}
		if h != nil {
			t.Fatal("expected nil handle when raw.Control fails")
		}
		if !watcherIsIdle() {
			t.Fatal("watcher should stay idle after raw.Control error")
		}
	})

	t.Run("control_error_after_callback_rolls_back", func(t *testing.T) {
		awaitWatcherIdle(t)
		local, remote, err := socketPair()
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = local.Close()
			_ = unix.Close(remote)
		}()
		sc := local.(syscall.Conn)
		realRaw, err := sc.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		errAfterConn := fakeSyscallConn{
			raw: fakeRawConn{control: func(fn func(uintptr)) error {
				_ = realRaw.Control(fn)
				return errors.New("late control error")
			}},
		}
		h, err := watchHangup(errAfterConn, func() {})
		if err == nil {
			h.release()
			t.Fatal("expected error when raw.Control returns late error")
		}
		if !watcherIsIdle() {
			t.Fatal("expected handle rollback when raw.Control returns error after callback")
		}
	})
}

type gatedStuckConn struct {
	*stuckConn
	closeStarted chan struct{}
	allowClose   chan struct{}
	startOnce    sync.Once
	allowOnce    sync.Once
}

func newGatedStuckConn() *gatedStuckConn {
	return &gatedStuckConn{
		stuckConn:    newStuckConn(),
		closeStarted: make(chan struct{}),
		allowClose:   make(chan struct{}),
	}
}

func (c *gatedStuckConn) Close() error {
	c.startOnce.Do(func() { close(c.closeStarted) })
	<-c.allowClose
	return c.stuckConn.Close()
}

func (c *gatedStuckConn) releaseClose() {
	c.allowOnce.Do(func() { close(c.allowClose) })
}
