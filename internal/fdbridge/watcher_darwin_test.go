//go:build darwin

package fdbridge

import (
	"bytes"
	"errors"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	watcherUsesShared = true
	watcherUsesEpoll  = false
)

func watcherIsIdle() bool {
	globalKqueue.mu.Lock()
	defer globalKqueue.mu.Unlock()
	return globalKqueue.inst == nil && globalKqueue.active == 0
}

func watcherActiveCount() int {
	globalKqueue.mu.Lock()
	defer globalKqueue.mu.Unlock()
	return globalKqueue.active
}

func TestKqueueStaleEventIgnoredOnFDReuse(t *testing.T) {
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

	globalKqueue.mu.Lock()
	inst := globalKqueue.inst
	globalKqueue.mu.Unlock()
	if inst == nil {
		t.Fatal("expected active kqueue watcher")
	}

	inst.mu.Lock()
	var liveFD int
	for k := range inst.regs {
		liveFD = k
		break
	}
	staleEv := unix.Kevent_t{
		Ident:  uint64(liveFD),
		Filter: unix.EVFILT_READ,
		Flags:  unix.EV_EOF,
	}
	toStop := inst.dispatchLocked([]unix.Kevent_t{staleEv}, nil)
	regCount := len(inst.regs)
	inst.mu.Unlock()

	if len(toStop) != 0 {
		t.Fatalf("stale EV_EOF on live healthy FD triggered %d callbacks, want 0", len(toStop))
	}
	if regCount != 1 {
		t.Fatalf("expected live bridge registration to remain intact, got %d", regCount)
	}

	// Verify live bridge still transfers data cleanly.
	msg := []byte("live-after-stale-kevent")
	go func() { _, _ = far.Write(msg) }()
	got := make([]byte, len(msg))
	setTimeout(t, fd, 3*time.Second)
	if err := readFull(fd, got); err != nil {
		t.Fatalf("live bridge read failed: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("live bridge data mismatch: got %q want %q", got, msg)
	}

	_ = unix.Close(fd)
	closed = true
	far.Close()

	awaitWatcherIdle(t)
	awaitTrue(t, "goroutines back to baseline", func() bool { return runtime.NumGoroutine() <= baseGoroutines })
	awaitTrue(t, "FDs back to baseline", func() bool { return openDescriptors(t) <= baseFDs })
}

func TestKqueueFatalWaitFailsClosedAndRecovers(t *testing.T) {
	awaitWatcherIdle(t)
	baseGoroutines, baseFDs := runtime.NumGoroutine(), openDescriptors(t)

	gated := newGatedStuckConn()
	var failFlag atomic.Bool

	origWait := kqueueWaitFn
	t.Cleanup(func() {
		failFlag.Store(false)
		gated.releaseClose()
		kqueueWaitFn = origWait
		awaitWatcherIdle(t)
	})

	kqueueWaitFn = func(kq int, changes, events []unix.Kevent_t, timeout *unix.Timespec) (int, error) {
		if failFlag.Load() {
			return 0, unix.EBADF
		}
		n, err := origWait(kq, changes, events, timeout)
		if failFlag.Load() {
			return 0, unix.EBADF
		}
		return n, err
	}

	fd, err := Bridge(gated)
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
	_, _ = unix.Write(fd, []byte("block-me"))
	select {
	case <-gated.writing:
	case <-time.After(3 * time.Second):
		t.Fatal("forwarding never reached blocked Write")
	}

	globalKqueue.mu.Lock()
	inst := globalKqueue.inst
	globalKqueue.mu.Unlock()
	if inst == nil {
		t.Fatal("expected live kqueue watcher")
	}

	failFlag.Store(true)
	_ = inst.wake()

	select {
	case <-gated.closeStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("fatal kevent wait did not fail closed on blocked bridge")
	}

	core2, far2 := net.Pipe()
	defer far2.Close()
	fd2, err := Bridge(core2)
	if err == nil {
		_ = unix.Close(fd2)
		t.Fatal("expected Bridge to fail closed while dead watcher is still draining")
	}
	if fd2 != -1 {
		t.Fatalf("expected fd=-1 on dead watcher rejection, got %d", fd2)
	}
	far2.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := far2.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("rejected Bridge leaked stream: %v", err)
	}

	gated.releaseClose()
	_ = unix.Close(fd)
	closedFD = true
	awaitWatcherIdle(t)

	failFlag.Store(false)
	kqueueWaitFn = origWait

	core3, far3 := net.Pipe()
	defer far3.Close()
	fd3, err := Bridge(core3)
	if err != nil {
		t.Fatalf("Bridge after watcher recovery failed: %v", err)
	}
	setTimeout(t, fd3, 3*time.Second)
	msg := []byte("recovered")
	go func() { _, _ = far3.Write(msg) }()
	got := make([]byte, len(msg))
	if err := readFull(fd3, got); err != nil {
		t.Fatalf("recovered bridge read failed: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("recovered bridge mismatch: got %q want %q", got, msg)
	}
	_ = unix.Close(fd3)
	far3.Close()

	awaitWatcherIdle(t)
	awaitTrue(t, "goroutines back to baseline", func() bool { return runtime.NumGoroutine() <= baseGoroutines })
	awaitTrue(t, "FDs back to baseline", func() bool { return openDescriptors(t) <= baseFDs })
}

func TestKqueueShutdownWakeFailureStillJoins(t *testing.T) {
	awaitWatcherIdle(t)
	baseGoroutines, baseFDs := runtime.NumGoroutine(), openDescriptors(t)

	origWait := kqueueWaitFn
	origWake := kqueueWakeFn
	origTimeout := kqueueWaitTimeout
	t.Cleanup(func() {
		kqueueWaitFn = origWait
		kqueueWakeFn = origWake
		kqueueWaitTimeout = origTimeout
		awaitWatcherIdle(t)
	})

	waitEntered := make(chan struct{})
	var waitOnce sync.Once
	var wakeCalls atomic.Int64

	kqueueWaitTimeout = 20 * time.Millisecond
	kqueueWaitFn = func(kq int, changes, events []unix.Kevent_t, timeout *unix.Timespec) (int, error) {
		waitOnce.Do(func() { close(waitEntered) })
		return origWait(kq, changes, events, timeout)
	}
	kqueueWakeFn = func(int) error {
		wakeCalls.Add(1)
		return unix.EIO
	}

	core, far := net.Pipe()
	fd, err := Bridge(core)
	if err != nil {
		far.Close()
		t.Fatal(err)
	}
	select {
	case <-waitEntered:
	case <-time.After(3 * time.Second):
		_ = unix.Close(fd)
		_ = far.Close()
		t.Fatal("kqueue watcher loop never entered kernel wait")
	}

	_ = unix.Close(fd)
	_ = far.Close()

	awaitWatcherIdle(t)
	if wakeCalls.Load() < 1 {
		t.Fatalf("expected failing wakeFn to be called during shutdown, got %d calls", wakeCalls.Load())
	}
	awaitTrue(t, "goroutines back to baseline", func() bool { return runtime.NumGoroutine() <= baseGoroutines })
	awaitTrue(t, "FDs back to baseline", func() bool { return openDescriptors(t) <= baseFDs })
}
