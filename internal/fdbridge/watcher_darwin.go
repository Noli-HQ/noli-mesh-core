//go:build darwin

package fdbridge

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// EVFILT_USER has its own identifier namespace separate from file
	// descriptors, so this identifier can never collide with an open FD.
	kqueueWakeIdent          = uint64(0x6e6f6c6977616b65)
	defaultKqueueWaitTimeout = time.Second
)

var (
	// errWatcherClosed is returned when a watcher has failed or shut down;
	// new Bridge calls fail closed until active bridges drain and reset the
	// manager on 1 -> 0.
	errWatcherClosed = errors.New("hangup watcher is closed")

	// watcherWakeups counts kernel wait returns that delivered at least one
	// non-shutdown event. On Darwin, EV_CLEAR delivers a single edge when new
	// unread data arrives and zero repeated wakeups while a write stays blocked
	// with a stable unread queue.
	watcherWakeups atomic.Uint64

	// Package-private seams captured by newKqueueWatcher before starting loop().
	// Tests must wait for the watcher to be idle before modifying these.
	kqueueWaitFn      = unix.Kevent
	kqueueWakeFn      = defaultKqueueWake
	kqueueWaitTimeout = defaultKqueueWaitTimeout

	globalKqueue kqueueManager
)

// Lock ordering (strictly acyclic):
//
//	local RawConn.Control (FD ref) -> globalKqueue.mu -> kqueueWatcher.mu
//
// Invariants:
//   - loop(), failFatal(), and shutdown() NEVER acquire globalKqueue.mu.
//   - onHangup (closeConns / local.Close) is NEVER invoked while holding
//     globalKqueue.mu or kqueueWatcher.mu, because local.Close waits for
//     in-flight RawConn.Control calls.
//   - deregister (EV_DELETE) always completes under kqueueWatcher.mu before
//     local.Close() can release the OS descriptor number.
type kqueueManager struct {
	mu     sync.Mutex
	inst   *kqueueWatcher
	active int
}

type kqueueReg struct {
	fd        int
	onHangup  func()
	unwatched bool
}

type kqueueWatcher struct {
	kq          int
	waitFn      func(kq int, changes, events []unix.Kevent_t, timeout *unix.Timespec) (int, error)
	wakeFn      func(kq int) error
	waitTimeout time.Duration

	mu     sync.Mutex
	regs   map[int]*kqueueReg
	dead   bool
	closed atomic.Bool
	done   chan struct{}
}

type kqueueHandle struct {
	inst        *kqueueWatcher
	reg         *kqueueReg
	unwatchOnce sync.Once
	releaseOnce sync.Once
}

func kqueueChange(kq int, change unix.Kevent_t) error {
	changes := [1]unix.Kevent_t{change}
	for {
		_, err := unix.Kevent(kq, changes[:], nil, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return err
	}
}

func kqueueDelete(kq, fd int) error {
	return kqueueChange(kq, unix.Kevent_t{
		Ident:  uint64(fd),
		Filter: unix.EVFILT_READ,
		Flags:  unix.EV_DELETE,
	})
}

func defaultKqueueWake(kq int) error {
	return kqueueChange(kq, unix.Kevent_t{
		Ident:  kqueueWakeIdent,
		Filter: unix.EVFILT_USER,
		Fflags: unix.NOTE_TRIGGER,
	})
}

// kqueueHungUp checks whether fd's peer has closed or called shutdown(SHUT_WR)
// without consuming buffered data. On Darwin/XNU, poll maps EV_EOF on a stream
// socket to POLLHUP even while unread data is queued. Any unexpected poll error
// fails closed so an already-consumed EV_CLEAR edge is never dropped.
func kqueueHungUp(fd int) bool {
	fds := [1]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		n, err := unix.Poll(fds[:], 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return err != nil || (n > 0 && fds[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0)
	}
}

func newKqueueWatcher() (*kqueueWatcher, error) {
	syscall.ForkLock.RLock()
	kq, err := unix.Kqueue()
	if err == nil {
		unix.CloseOnExec(kq)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, errors.New("cannot create kqueue watcher")
	}
	if err := kqueueChange(kq, unix.Kevent_t{
		Ident:  kqueueWakeIdent,
		Filter: unix.EVFILT_USER,
		Flags:  unix.EV_ADD | unix.EV_CLEAR,
	}); err != nil {
		_ = unix.Close(kq)
		return nil, errors.New("cannot register kqueue wakeup event")
	}
	timeout := kqueueWaitTimeout
	if timeout < time.Millisecond {
		timeout = time.Millisecond
	}
	w := &kqueueWatcher{
		kq:          kq,
		waitFn:      kqueueWaitFn,
		wakeFn:      kqueueWakeFn,
		waitTimeout: timeout,
		regs:        make(map[int]*kqueueReg),
		done:        make(chan struct{}),
	}
	go w.loop()
	return w, nil
}

func watchHangup(local net.Conn, onHangup func()) (hangupHandle, error) {
	sc, ok := local.(syscall.Conn)
	if !ok {
		return nil, errors.New("stream socket does not expose syscall.Conn")
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return nil, errors.New("cannot access stream socket descriptor")
	}
	var (
		handle *kqueueHandle
		regErr error
	)
	if err := raw.Control(func(fd uintptr) {
		globalKqueue.mu.Lock()
		defer globalKqueue.mu.Unlock()

		inst := globalKqueue.inst
		createdNew := false
		if inst == nil {
			inst, regErr = newKqueueWatcher()
			if regErr != nil {
				return
			}
			createdNew = true
		}

		reg, err := inst.add(int(fd), onHangup)
		if err != nil {
			if createdNew {
				inst.shutdown()
			}
			regErr = err
			return
		}
		if createdNew {
			globalKqueue.inst = inst
		}
		globalKqueue.active++
		handle = &kqueueHandle{inst: inst, reg: reg}
	}); err != nil {
		if handle != nil {
			handle.release()
		}
		return nil, err
	}
	if regErr != nil {
		return nil, regErr
	}
	if handle == nil {
		return nil, errors.New("cannot register stream socket with hangup watcher")
	}
	return handle, nil
}

func (w *kqueueWatcher) add(fd int, onHangup func()) (*kqueueReg, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.dead || w.closed.Load() {
		return nil, errWatcherClosed
	}
	// Edge-triggered EV_CLEAR ensures unread data queued during a blocked
	// conn.Write does not re-fire continuously; Udata is intentionally left nil
	// because unix.Kevent_t.Udata is *byte on Darwin (storing integer tokens in
	// *byte crashes Go's stack copier).
	if err := kqueueChange(w.kq, unix.Kevent_t{
		Ident:  uint64(fd),
		Filter: unix.EVFILT_READ,
		Flags:  unix.EV_ADD | unix.EV_CLEAR,
	}); err != nil {
		return nil, errors.New("cannot watch stream socket for hangup")
	}
	reg := &kqueueReg{
		fd:       fd,
		onHangup: onHangup,
	}
	w.regs[fd] = reg
	return reg, nil
}

func (h *kqueueHandle) unwatch() {
	h.unwatchOnce.Do(func() {
		h.inst.mu.Lock()
		if !h.reg.unwatched {
			h.reg.unwatched = true
			if h.inst.regs[h.reg.fd] == h.reg {
				delete(h.inst.regs, h.reg.fd)
			}
			_ = kqueueDelete(h.inst.kq, h.reg.fd)
		}
		h.inst.mu.Unlock()
	})
}

func (h *kqueueHandle) release() {
	h.releaseOnce.Do(func() {
		h.unwatch()
		globalKqueue.mu.Lock()
		globalKqueue.active--
		if globalKqueue.active == 0 && globalKqueue.inst == h.inst {
			globalKqueue.inst = nil
			h.inst.shutdown()
		}
		globalKqueue.mu.Unlock()
	})
}

func (w *kqueueWatcher) loop() {
	defer close(w.done)

	var events [64]unix.Kevent_t
	var toStop []func()
	timeout := unix.NsecToTimespec(w.waitTimeout.Nanoseconds())

	for {
		if w.closed.Load() {
			return
		}
		// Bounded timeout (default 1s while at least one bridge is active;
		// watcher is shut down at 0 bridges) guarantees shutdown() can always
		// join loop() cleanly even if EVFILT_USER NOTE_TRIGGER fails.
		ts := timeout
		n, err := w.waitFn(w.kq, nil, events[:], &ts)
		if err != nil {
			// Darwin kevent may return ETIMEDOUT even on valid calls (Go issue #59679).
			if errors.Is(err, unix.EINTR) || errors.Is(err, unix.ETIMEDOUT) {
				continue
			}
			w.failFatal()
			return
		}
		if w.closed.Load() {
			return
		}
		if n == 0 {
			continue
		}

		hasNonWakeup := false
		hasEOF := false
		for i := range n {
			ev := &events[i]
			if ev.Filter == unix.EVFILT_USER && ev.Ident == kqueueWakeIdent {
				continue
			}
			hasNonWakeup = true
			if ev.Filter == unix.EVFILT_READ && ev.Flags&unix.EV_EOF != 0 {
				hasEOF = true
			}
		}
		if hasNonWakeup {
			watcherWakeups.Add(1)
		}
		if !hasEOF {
			continue
		}

		w.mu.Lock()
		toStop = w.dispatchLocked(events[:n], toStop[:0])
		w.mu.Unlock()

		for _, fn := range toStop {
			go fn()
		}
		clear(toStop)
	}
}

func (w *kqueueWatcher) dispatchLocked(events []unix.Kevent_t, toStop []func()) []func() {
	for i := range events {
		ev := &events[i]
		if ev.Filter == unix.EVFILT_USER && ev.Ident == kqueueWakeIdent {
			continue
		}
		if ev.Filter != unix.EVFILT_READ || ev.Flags&unix.EV_EOF == 0 {
			continue
		}
		fd := int(ev.Ident)
		reg, ok := w.regs[fd]
		if !ok || reg.unwatched {
			continue
		}
		// Re-verify live hangup under w.mu (where fd is guaranteed open) so a
		// stale EV_EOF delivered after fd was closed and recycled by a new
		// healthy bridge is safely ignored.
		if !kqueueHungUp(fd) {
			continue
		}
		reg.unwatched = true
		delete(w.regs, fd)
		_ = kqueueDelete(w.kq, fd)
		toStop = append(toStop, reg.onHangup)
	}
	return toStop
}

func (w *kqueueWatcher) failFatal() {
	w.mu.Lock()
	w.dead = true
	toStop := make([]func(), 0, len(w.regs))
	for fd, reg := range w.regs {
		if !reg.unwatched {
			reg.unwatched = true
			_ = kqueueDelete(w.kq, fd)
			toStop = append(toStop, reg.onHangup)
		}
		delete(w.regs, fd)
	}
	w.mu.Unlock()

	for _, fn := range toStop {
		go fn()
	}
}

func (w *kqueueWatcher) wake() error {
	return w.wakeFn(w.kq)
}

func (w *kqueueWatcher) shutdown() {
	w.closed.Store(true)
	select {
	case <-w.done:
	default:
		_ = w.wake()
		<-w.done
	}
	_ = unix.Close(w.kq)
}
