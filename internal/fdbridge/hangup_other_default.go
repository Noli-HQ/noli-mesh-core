//go:build unix && !linux && !darwin && !freebsd

package fdbridge

import "golang.org/x/sys/unix"

const (
	fallbackHangupEvents = unix.POLLIN
	fallbackHangupMask   = unix.POLLHUP | unix.POLLERR | unix.POLLNVAL
)
