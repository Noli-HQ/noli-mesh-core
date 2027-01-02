//go:build unix

package desktop

import (
	"errors"
	"net"
	"path/filepath"
	"syscall"
)

// maxUnixSocketPath derives the platform's exact maximum filesystem path length
// for AF_UNIX sockets (sun_path capacity minus the terminating NUL):
// 103 bytes on macOS (104-byte sun_path), 107 bytes on Linux (108-byte sun_path).
func maxUnixSocketPath() int {
	return len(syscall.RawSockaddrUnix{}.Path) - 1
}

func validateEndpointPath(path string) error {
	if err := validateUnixControlPath(path); err != nil {
		return err
	}
	if len(path) > maxUnixSocketPath() {
		return errors.New("Unix socket path exceeds platform SUN_LEN limit")
	}
	return nil
}

func canonicalEndpointKey(path string) string {
	cleaned := filepath.Clean(path)
	dir := filepath.Dir(cleaned)
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		return filepath.Join(resolved, filepath.Base(cleaned))
	}
	return cleaned
}

func verifyAcceptedPeer(conn net.Conn) error {
	return verifyPeerUID(conn)
}
