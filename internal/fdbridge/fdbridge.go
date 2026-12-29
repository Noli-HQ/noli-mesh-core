//go:build unix

// Package fdbridge hands a Go stream to native code as an owned socket
// descriptor, as libtailscale does for its connections: no listening socket,
// port or path exists, so nothing else on the device can reach the stream.
package fdbridge

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	smallBufSize          = 4 << 10
	largeBufSize          = 32 << 10
	promoteAfterFullReads = 2
)

var (
	errInvalidWrite = errors.New("invalid write result")

	smallBufPool = sync.Pool{
		New: func() any { return new([smallBufSize]byte) },
	}
	largeBufPool = sync.Pool{
		New: func() any { return new([largeBufSize]byte) },
	}

	// watchHangupFn is overridden only by tests to exercise Bridge's cleanup
	// when hangup watcher setup fails.
	watchHangupFn = watchHangup
)

type hangupHandle interface {
	unwatch()
	release()
}

// Bridge connects conn to one end of a new AF_UNIX stream socketpair and
// returns the other end. The caller owns the returned descriptor and must close
// it exactly once. Bridge owns conn from the moment it is called, including on
// error.
//
// The descriptor is blocking, close-on-exec and, on Darwin/iOS, SO_NOSIGPIPE.
// Each copy direction starts with a pooled 4 KiB buffer and promotes to a
// pooled 32 KiB buffer after sustained full reads (kept at 32 KiB until the
// stream closes, then wiped and returned to the pool). When either side stops
// reading, the kernel socket buffers fill and writers block, so backpressure
// reaches the peer. An end-of-stream on either side, including
// shutdown(SHUT_WR), closes both: half-close is not carried. Closing the
// descriptor closes conn; closing conn (revoke, forget, disconnect, reset)
// makes the descriptor read EOF and writes fail with EPIPE.
//
// Closing or shutting down the descriptor is noticed independently of the copy
// loops: when the peer has stopped reading, the outgoing loop can be blocked
// writing to conn and the incoming loop blocked reading from it, and neither
// would ever read the descriptor's EOF. On Linux/Android (epoll + eventfd) and
// Darwin/iOS (kqueue + EVFILT_USER), a shared refcounted watcher observes peer
// hangup without consuming buffered data, starting lazily on the first bridge
// and tearing down completely when the last bridge closes.
func Bridge(conn net.Conn) (int, error) {
	local, remote, err := socketPair()
	if err != nil {
		conn.Close()
		return -1, err
	}
	var closeOnce sync.Once
	closeConns := func() {
		closeOnce.Do(func() {
			local.Close()
			conn.Close()
		})
	}
	handle, err := watchHangupFn(local, closeConns)
	if err != nil {
		local.Close()
		unix.Close(remote)
		conn.Close()
		return -1, err
	}
	go runBridge(local, conn, handle, closeConns)
	return remote, nil
}

func runBridge(local, conn net.Conn, handle hangupHandle, closeConns func()) {
	stop := func() {
		handle.unwatch()
		closeConns()
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		copyStream(local, conn)
		stop()
	}()
	copyStream(conn, local)
	stop()
	wg.Wait()
	handle.release()
}

func copyStream(dst io.Writer, src io.Reader) {
	small := smallBufPool.Get().(*[smallBufSize]byte)
	var large *[largeBufSize]byte
	defer func() {
		if small != nil {
			clear(small[:])
			smallBufPool.Put(small)
		}
		if large != nil {
			clear(large[:])
			largeBufPool.Put(large)
		}
	}()

	buf := small[:]
	promoted := false
	fullReads := 0

	for {
		nr, er := src.Read(buf)
		if nr > 0 {
			remaining := buf[:nr]
			for len(remaining) > 0 {
				nw, ew := dst.Write(remaining)
				if nw < 0 || nw > len(remaining) {
					nw = 0
					if ew == nil {
						ew = errInvalidWrite
					}
				}
				if ew != nil {
					return
				}
				if nw == 0 {
					return
				}
				remaining = remaining[nw:]
			}
		}
		if er != nil {
			return
		}
		if !promoted {
			if nr == smallBufSize {
				fullReads++
				if fullReads >= promoteAfterFullReads {
					clear(small[:])
					smallBufPool.Put(small)
					small = nil
					large = largeBufPool.Get().(*[largeBufSize]byte)
					buf = large[:]
					promoted = true
				}
			} else {
				fullReads = 0
			}
		}
	}
}

// socketPair returns a Go-owned net.Conn for one end of an AF_UNIX stream
// socketpair and a raw descriptor for the caller's end.
func socketPair() (local net.Conn, remote int, err error) {
	// Hold ForkLock so a concurrent fork cannot inherit the pair before CLOEXEC.
	syscall.ForkLock.RLock()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err == nil {
		unix.CloseOnExec(fds[0])
		unix.CloseOnExec(fds[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, -1, errors.New("cannot create stream socket pair")
	}
	if err := noSigpipe(fds[1]); err != nil {
		unix.Close(fds[0])
		unix.Close(fds[1])
		return nil, -1, errors.New("cannot configure stream socket")
	}
	file := os.NewFile(uintptr(fds[0]), "noli-mesh-stream")
	defer file.Close()
	local, err = net.FileConn(file)
	if err != nil {
		unix.Close(fds[1])
		return nil, -1, errors.New("cannot wrap stream socket")
	}
	return local, fds[1], nil
}
