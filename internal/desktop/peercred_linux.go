//go:build linux

package desktop

import (
	"errors"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

func verifyPeerUID(conn net.Conn) error {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("not a Unix control connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return errors.New("cannot inspect control peer")
	}
	var (
		cred    *unix.Ucred
		sockErr error
	)
	if err := raw.Control(func(fd uintptr) {
		cred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil || sockErr != nil || cred == nil {
		return errors.New("cannot inspect control peer")
	}
	return checkPeerUID(cred.Uid, uint32(os.Getuid()))
}

func checkPeerUID(peerUID, selfUID uint32) error {
	if peerUID != selfUID {
		return errors.New("control socket is served by another user")
	}
	return nil
}
