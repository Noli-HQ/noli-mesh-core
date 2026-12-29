//go:build linux

package fdbridge

import (
	"bytes"
	"errors"
	"io"
	"math"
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
	watcherUsesEpoll  = true
)

func watcherIsIdle() bool {
	globalEpoll.mu.Lock()
	defer globalEpoll.mu.Unlock()
	return globalEpoll.inst == nil && globalEpoll.active == 0
}

func watcherActiveCount() int {
	globalEpoll.mu.Lock()
	defer globalEpoll.mu.Unlock()
	return globalEpoll.active
}

func TestEpollTokenPackUnpack(t *testing.T) {
	cases := []uint64{
		0,
		1,
		0x7fffffff,
		0x80000000,
		0xffffffff,
		0x0000000100000000,
		0x8000000180000002,
		math.MaxUint64,
	}
	for _, want := range cases {
		var ev unix.EpollEvent
		packEpollToken(&ev, want)
		if got := unpackEpollToken(&ev); got != want {
			t.Fatalf("token round-trip failed: want 0x%x, got 0x%x (Fd=%d Pad=%d)", want, got, ev.Fd, ev.Pad)
		}
	}
}

func TestEpollStaleTokenIgnoredOnFDReuse(t *testing.T) {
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

	globalEpoll.mu.Lock()
	inst := globalEpoll.inst
	globalEpoll.mu.Unlock()
	if inst == nil {
		t.Fatal("expected active epoll watcher")
	}

	// Inject a stale token that does not match the live bridge's token.
	var staleEv unix.EpollEvent
	staleEv.Events = unix.EPOLLRDHUP
	packEpollToken(&staleEv, 0xdeadbeefcafebabe)

	inst.mu.Lock()
	toStop := inst.dispatchLocked([]unix.EpollEvent{staleEv}, nil)
	regCount := len(inst.regs)
	inst.mu.Unlock()

	if len(toStop) != 0 {
		t.Fatalf("stale token triggered %d callbacks, want 0", len(toStop))
	}
	if regCount != 1 {
		t.Fatalf("expected live bridge registration to remain intact, got %d", regCount)
	}

	// Verify live bridge still works cleanly.
	msg := []byte("live-after-stale")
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

func TestEpollFatalWaitFailsClosedAndRecovers(t *testing.T) {
	awaitWatcherIdle(t)
	baseGoroutines, baseFDs := runtime.NumGoroutine(), openDescriptors(t)

	gated := newGatedStuckConn()
	var failFlag atomic.Bool

	origWait := epollWaitFn
	t.Cleanup(func() {
		failFlag.Store(false)
		gated.releaseClose()
		epollWaitFn = origWait
		awaitWatcherIdle(t)
	})

	epollWaitFn = func(epfd int, events []unix.EpollEvent, msec int) (int, error) {
		if failFlag.Load() {
			return 0, unix.EBADF
		}
		n, err := origWait(epfd, events, msec)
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

	globalEpoll.mu.Lock()
	inst := globalEpoll.inst
	globalEpoll.mu.Unlock()
	if inst == nil {
		t.Fatal("expected live epoll watcher")
	}

	failFlag.Store(true)
	_ = inst.wake()

	// failFatal() must trigger closeConns() immediately, while gated.Close()
	// holds active==1 so we can deterministically verify dead-watcher rejection.
	select {
	case <-gated.closeStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("fatal epoll wait did not fail closed on blocked bridge")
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

	// Release gated Close so active drops 1 -> 0 and the dead watcher resets.
	gated.releaseClose()
	_ = unix.Close(fd)
	closedFD = true
	awaitWatcherIdle(t)

	// Clear injected failure and verify a new healthy watcher starts cleanly.
	failFlag.Store(false)
	epollWaitFn = origWait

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

func TestEpollShutdownWakeFailureStillJoins(t *testing.T) {
	awaitWatcherIdle(t)
	baseGoroutines, baseFDs := runtime.NumGoroutine(), openDescriptors(t)

	origWait := epollWaitFn
	origWake := epollWakeFn
	origTimeout := epollWaitTimeout
	t.Cleanup(func() {
		epollWaitFn = origWait
		epollWakeFn = origWake
		epollWaitTimeout = origTimeout
		awaitWatcherIdle(t)
	})

	waitEntered := make(chan struct{})
	var waitOnce sync.Once
	var wakeCalls atomic.Int64

	epollWaitTimeout = 20 * time.Millisecond
	epollWaitFn = func(epfd int, events []unix.EpollEvent, msec int) (int, error) {
		waitOnce.Do(func() { close(waitEntered) })
		return origWait(epfd, events, msec)
	}
	epollWakeFn = func(int) error {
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
		t.Fatal("epoll watcher loop never entered kernel wait")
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
