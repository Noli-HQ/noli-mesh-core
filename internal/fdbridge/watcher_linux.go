//go:build linux

package fdbridge

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const defaultEpollWaitTimeout = time.Second

var (
	// errWatcherClosed is returned when a watcher has failed or shut down;
	// new Bridge calls fail closed until active bridges drain and reset the
	// manager on 1 -> 0.
	errWatcherClosed = errors.New("hangup watcher is closed")

	// watcherWakeups counts kernel wait returns that delivered at least one
	// non-shutdown event (used by tests to prove zero spin while writes block).
	watcherWakeups atomic.Uint64

	// Package-private seams captured by newEpollWatcher before starting loop().
	// Tests must wait for the watcher to be idle before modifying these.
	epollWaitFn      = unix.EpollWait
	epollWakeFn      = defaultEpollWake
	epollWaitTimeout = defaultEpollWaitTimeout

	globalEpoll epollManager
)

// Lock ordering (strictly acyclic):
//
//	local RawConn.Control (FD ref) -> globalEpoll.mu -> epollWatcher.mu
//
// Invariants:
//   - loop(), failFatal(), and shutdown() NEVER acquire globalEpoll.mu.
//   - onHangup (closeConns / local.Close) is NEVER invoked while holding
//     globalEpoll.mu or epollWatcher.mu, because local.Close waits for
//     in-flight RawConn.Control calls.
//   - deregister (EPOLL_CTL_DEL) always completes under epollWatcher.mu
//     before local.Close() can release the OS descriptor number.
type epollManager struct {
	mu        sync.Mutex
	inst      *epollWatcher
	active    int
	nextToken uint64
}

type epollReg struct {
	fd        int
	token     uint64
	onHangup  func()
	unwatched bool
}

type epollWatcher struct {
	epfd        int
	evfd        int
	waitFn      func(epfd int, events []unix.EpollEvent, msec int) (int, error)
	wakeFn      func(evfd int) error
	waitTimeout time.Duration

	mu     sync.Mutex
	regs   map[uint64]*epollReg
	dead   bool
	closed atomic.Bool
	done   chan struct{}
}

type epollHandle struct {
	inst        *epollWatcher
	reg         *epollReg
	unwatchOnce sync.Once
	releaseOnce sync.Once
}

func packEpollToken(ev *unix.EpollEvent, token uint64) {
	ev.Fd = int32(uint32(token))
	ev.Pad = int32(uint32(token >> 32))
}

func unpackEpollToken(ev *unix.EpollEvent) uint64 {
	return uint64(uint32(ev.Fd)) | uint64(uint32(ev.Pad))<<32
}

func defaultEpollWake(evfd int) error {
	var one [8]byte
	binary.NativeEndian.PutUint64(one[:], 1)
	for {
		_, err := unix.Write(evfd, one[:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.EAGAIN) {
			return nil
		}
		return err
	}
}

func newEpollWatcher() (*epollWatcher, error) {
	epfd, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		return nil, errors.New("cannot create epoll watcher")
	}
	evfd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		_ = unix.Close(epfd)
		return nil, errors.New("cannot create watcher wakeup eventfd")
	}
	ev := unix.EpollEvent{Events: unix.EPOLLIN}
	packEpollToken(&ev, 0)
	if err := unix.EpollCtl(epfd, unix.EPOLL_CTL_ADD, evfd, &ev); err != nil {
		_ = unix.Close(evfd)
		_ = unix.Close(epfd)
		return nil, errors.New("cannot register watcher wakeup eventfd")
	}
	timeout := epollWaitTimeout
	if timeout < time.Millisecond {
		timeout = time.Millisecond
	}
	w := &epollWatcher{
		epfd:        epfd,
		evfd:        evfd,
		waitFn:      epollWaitFn,
		wakeFn:      epollWakeFn,
		waitTimeout: timeout,
		regs:        make(map[uint64]*epollReg),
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
		handle *epollHandle
		regErr error
	)
	if err := raw.Control(func(fd uintptr) {
		globalEpoll.mu.Lock()
		defer globalEpoll.mu.Unlock()

		inst := globalEpoll.inst
		createdNew := false
		if inst == nil {
			inst, regErr = newEpollWatcher()
			if regErr != nil {
				return
			}
			createdNew = true
		}

		globalEpoll.nextToken++
		if globalEpoll.nextToken == 0 {
			globalEpoll.nextToken = 1
		}
		token := globalEpoll.nextToken

		reg, err := inst.add(int(fd), token, onHangup)
		if err != nil {
			if createdNew {
				inst.shutdown()
			}
			regErr = err
			return
		}
		if createdNew {
			globalEpoll.inst = inst
		}
		globalEpoll.active++
		handle = &epollHandle{inst: inst, reg: reg}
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

func (w *epollWatcher) add(fd int, token uint64, onHangup func()) (*epollReg, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.dead || w.closed.Load() {
		return nil, errWatcherClosed
	}
	// Register EPOLLRDHUP | EPOLLONESHOT without EPOLLIN so unread bytes
	// queued during a blocked conn.Write never wake the shared watcher.
	ev := unix.EpollEvent{Events: unix.EPOLLRDHUP | unix.EPOLLONESHOT}
	packEpollToken(&ev, token)
	if err := unix.EpollCtl(w.epfd, unix.EPOLL_CTL_ADD, fd, &ev); err != nil {
		return nil, errors.New("cannot watch stream socket for hangup")
	}
	reg := &epollReg{
		fd:       fd,
		token:    token,
		onHangup: onHangup,
	}
	w.regs[token] = reg
	return reg, nil
}

func (h *epollHandle) unwatch() {
	h.unwatchOnce.Do(func() {
		h.inst.mu.Lock()
		if !h.reg.unwatched {
			h.reg.unwatched = true
			if h.inst.regs[h.reg.token] == h.reg {
				delete(h.inst.regs, h.reg.token)
			}
			_ = unix.EpollCtl(h.inst.epfd, unix.EPOLL_CTL_DEL, h.reg.fd, nil)
		}
		h.inst.mu.Unlock()
	})
}

func (h *epollHandle) release() {
	h.releaseOnce.Do(func() {
		h.unwatch()
		globalEpoll.mu.Lock()
		globalEpoll.active--
		if globalEpoll.active == 0 && globalEpoll.inst == h.inst {
			globalEpoll.inst = nil
			h.inst.shutdown()
		}
		globalEpoll.mu.Unlock()
	})
}

func (w *epollWatcher) loop() {
	defer close(w.done)

	var events [64]unix.EpollEvent
	var toStop []func()
	msec := max(1, int(w.waitTimeout/time.Millisecond))

	for {
		if w.closed.Load() {
			return
		}
		// Bounded timeout (default 1s while at least one bridge is active;
		// watcher is shut down at 0 bridges) guarantees shutdown() can always
		// join loop() cleanly even if the wakeup eventfd syscall fails.
		n, err := w.waitFn(w.epfd, events[:], msec)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			w.failFatal()
			return
		}
		if n == 0 {
			continue
		}

		hasWakeup := false
		hasNonWakeup := false
		for i := range n {
			if unpackEpollToken(&events[i]) == 0 {
				hasWakeup = true
			} else {
				hasNonWakeup = true
			}
		}
		if hasWakeup {
			var drain [8]byte
			_, _ = unix.Read(w.evfd, drain[:])
		}
		if w.closed.Load() {
			return
		}
		if !hasNonWakeup {
			continue
		}
		watcherWakeups.Add(1)

		w.mu.Lock()
		toStop = w.dispatchLocked(events[:n], toStop[:0])
		w.mu.Unlock()

		for _, fn := range toStop {
			go fn()
		}
		clear(toStop)
	}
}

func (w *epollWatcher) dispatchLocked(events []unix.EpollEvent, toStop []func()) []func() {
	for i := range events {
		ev := &events[i]
		token := unpackEpollToken(ev)
		if token == 0 {
			continue
		}
		if ev.Events&(unix.EPOLLRDHUP|unix.EPOLLHUP|unix.EPOLLERR) == 0 {
			continue
		}
		reg, ok := w.regs[token]
		if !ok || reg.unwatched {
			continue
		}
		reg.unwatched = true
		delete(w.regs, token)
		_ = unix.EpollCtl(w.epfd, unix.EPOLL_CTL_DEL, reg.fd, nil)
		toStop = append(toStop, reg.onHangup)
	}
	return toStop
}

func (w *epollWatcher) failFatal() {
	w.mu.Lock()
	w.dead = true
	toStop := make([]func(), 0, len(w.regs))
	for token, reg := range w.regs {
		if !reg.unwatched {
			reg.unwatched = true
			_ = unix.EpollCtl(w.epfd, unix.EPOLL_CTL_DEL, reg.fd, nil)
			toStop = append(toStop, reg.onHangup)
		}
		delete(w.regs, token)
	}
	w.mu.Unlock()

	for _, fn := range toStop {
		go fn()
	}
}

func (w *epollWatcher) wake() error {
	return w.wakeFn(w.evfd)
}

func (w *epollWatcher) shutdown() {
	w.closed.Store(true)
	select {
	case <-w.done:
	default:
		_ = w.wake()
		<-w.done
	}
	_ = unix.Close(w.epfd)
	_ = unix.Close(w.evfd)
}
