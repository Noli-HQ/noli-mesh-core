//go:build windows

package desktop

import (
	"net"
	"path/filepath"
	"strings"
)

func validateEndpointPath(path string) error {
	return validateWindowsControlPath(path)
}

func canonicalEndpointKey(path string) string {
	return strings.ToLower(filepath.Clean(path))
}

func verifyAcceptedPeer(_ net.Conn) error {
	// Windows named pipes are created with an owner-only protected DACL
	// (O:<user>D:P(A;;GA;;;<user>)) and reject remote clients at kernel open.
	return nil
}
