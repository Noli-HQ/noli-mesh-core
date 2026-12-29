//go:build unix

package desktop

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Local IPC on Unix: Unix sockets in a private (0700) directory, mode 0600.

func secureProcess() error {
	// Socket creation must not have a mode-0777 exposure window.
	syscall.Umask(0077)
	return nil
}

func privateDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return errors.New("cannot create private directory")
	}
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != uint32(os.Getuid()) || st.Mode&0077 != 0 {
		return errors.New("directory must be owned by this user with mode 0700")
	}
	return nil
}

func dialLocal(ctx context.Context, path string) (net.Conn, error) {
	var dialer net.Dialer
	return dialer.DialContext(ctx, "unix", path)
}

func isTemporaryAcceptError(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR)
}

func validateUnixControlPath(path string) error {
	if path == "" || !filepath.IsAbs(path) || strings.HasSuffix(path, "/") {
		return errors.New("control socket path must be absolute")
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == ".." {
			return errors.New("control socket path must not contain parent traversal")
		}
	}
	return nil
}

func verifyControlEndpointStat(dirSt, sockSt unix.Stat_t, uid uint32) error {
	if dirSt.Mode&unix.S_IFMT != unix.S_IFDIR || dirSt.Uid != uid || dirSt.Mode&0777 != 0700 {
		return errors.New("control directory must be owned by this user with mode 0700")
	}
	if sockSt.Mode&unix.S_IFMT != unix.S_IFSOCK || sockSt.Uid != uid || sockSt.Mode&0077 != 0 {
		return errors.New("unsafe control socket")
	}
	return nil
}

func verifyControlEndpoint(path string) error {
	if err := validateUnixControlPath(path); err != nil {
		return err
	}
	var dirSt, sockSt unix.Stat_t
	if err := unix.Lstat(filepath.Dir(path), &dirSt); err != nil {
		return errors.New("cannot inspect control directory")
	}
	if err := unix.Lstat(path, &sockSt); err != nil {
		return errors.New("cannot inspect control socket")
	}
	return verifyControlEndpointStat(dirSt, sockSt, uint32(os.Getuid()))
}

func dialControl(ctx context.Context, path string) (net.Conn, error) {
	if err := verifyControlEndpoint(path); err != nil {
		return nil, err
	}
	conn, err := dialLocal(ctx, path)
	if err != nil {
		return nil, err
	}
	if err := verifyPeerUID(conn); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func listenControl(path string) (net.Listener, error) {
	if err := privateDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err == nil {
		if st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Uid != uint32(os.Getuid()) {
			return nil, errors.New("unsafe existing control socket")
		}
		conn, err := net.DialTimeout("unix", path, time.Second)
		if err == nil {
			conn.Close()
			return nil, errors.New("control socket already in use")
		}
		if err := os.Remove(path); err != nil {
			return nil, errors.New("cannot replace stale control socket")
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return nil, errors.New("cannot inspect control socket")
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, errors.New("cannot open control socket")
	}
	if err := os.Chmod(path, 0600); err != nil {
		listener.Close()
		return nil, errors.New("cannot secure control socket")
	}
	return listener, nil
}
