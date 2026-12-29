//go:build freebsd

package fdbridge

import "golang.org/x/sys/unix"

const (
	fallbackHangupEvents = unix.POLLIN | unix.POLLRDHUP
	fallbackHangupMask   = unix.POLLHUP | unix.POLLRDHUP | unix.POLLERR | unix.POLLNVAL
)
