//go:build unix && !linux && !darwin

package fdbridge

import (
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

type fallbackHandle struct {
	watch          net.Conn
	unwatched      atomic.Bool
	closeWatchOnce sync.Once
	releaseOnce    sync.Once
	done           chan struct{}
}

func watchHangup(local net.Conn, onHangup func()) (hangupHandle, error) {
	sc, ok := local.(syscall.Conn)
	if !ok {
		return nil, errors.New("stream socket does not expose syscall.Conn")
	}
	rawLocal, err := sc.SyscallConn()
	if err != nil {
		return nil, errors.New("cannot access stream socket descriptor")
	}

	dupFD := -1
	var dupErr error
	if err := rawLocal.Control(func(fd uintptr) {
		syscall.ForkLock.RLock()
		dupFD, dupErr = unix.Dup(int(fd))
		if dupErr == nil {
			unix.CloseOnExec(dupFD)
		}
		syscall.ForkLock.RUnlock()
	}); err != nil {
		if dupFD >= 0 {
			_ = unix.Close(dupFD)
		}
		return nil, err
	}
	if dupErr != nil {
		return nil, errors.New("cannot duplicate watch socket descriptor")
	}
	if dupFD < 0 {
		return nil, errors.New("cannot duplicate watch socket descriptor")
	}

	file := os.NewFile(uintptr(dupFD), "noli-mesh-stream-watch")
	defer file.Close()
	watch, err := net.FileConn(file)
	if err != nil {
		return nil, errors.New("cannot wrap watch socket descriptor")
	}
	wsc, ok := watch.(syscall.Conn)
	if !ok {
		_ = watch.Close()
		return nil, errors.New("watch socket does not expose syscall.Conn")
	}
	rawWatch, err := wsc.SyscallConn()
	if err != nil {
		_ = watch.Close()
		return nil, errors.New("cannot access watch socket descriptor")
	}

	h := &fallbackHandle{
		watch: watch,
		done:  make(chan struct{}),
	}
	go func() {
		defer close(h.done)
		_ = rawWatch.Read(func(fd uintptr) bool { return fallbackHungUp(int(fd)) })
		wasUnwatched := h.unwatched.Swap(true)
		h.closeWatchOnce.Do(func() { _ = h.watch.Close() })
		if !wasUnwatched {
			onHangup()
		}
	}()
	return h, nil
}

func (h *fallbackHandle) unwatch() {
	h.unwatched.Store(true)
	h.closeWatchOnce.Do(func() { _ = h.watch.Close() })
}

func (h *fallbackHandle) release() {
	h.releaseOnce.Do(func() {
		h.unwatch()
		<-h.done
	})
}

func fallbackHungUp(fd int) bool {
	fds := [1]unix.PollFd{{Fd: int32(fd), Events: fallbackHangupEvents}}
	for {
		n, err := unix.Poll(fds[:], 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return err != nil || (n > 0 && fds[0].Revents&fallbackHangupMask != 0)
	}
}
