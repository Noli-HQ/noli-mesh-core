package desktop

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

// Windows endpoint names, shared with Noli (noli-platform's ipc module) and
// OMP's bridge extension. Every endpoint is named by the socket path the Unix
// build uses. On Windows a listener claims that path the way a Unix socket file
// does: it creates a private file there (refused if one exists) holding a fresh
// random key of 32 lowercase hex digits, and listens on
// \\.\pipe\noli-<hex>-<key>, where <hex> is the lowercase hex SHA-256 of the
// path's UTF-8 bytes exactly as given. Clients read the key from the file, which
// only the user can read, so other accounts can neither predict nor squat the
// name. The derivation is pure so its vectors are checked on every platform.

const pipeKeyLength = 32

func pipeName(endpoint, key string) string {
	digest := sha256.Sum256([]byte(endpoint))
	return `\\.\pipe\noli-` + hex.EncodeToString(digest[:]) + "-" + key
}

func isPipeKey(key string) bool {
	if len(key) != pipeKeyLength {
		return false
	}
	for i := range len(key) {
		if !('0' <= key[i] && key[i] <= '9' || 'a' <= key[i] && key[i] <= 'f') {
			return false
		}
	}
	return true
}

func isWinSep(c byte) bool { return c == '\\' || c == '/' }

// validateWindowsControlPath requires an absolute drive-letter local path
// without UNC/device prefixes (\\, //, \/, /\) or parent traversal segments,
// while keeping the exact unmodified path bytes for pipeName hashing.
func validateWindowsControlPath(path string) error {
	if len(path) < 3 {
		return errors.New("control path must be an absolute local path")
	}
	if isWinSep(path[0]) && isWinSep(path[1]) {
		return errors.New("control path must be a local path")
	}
	drive := path[0]
	if !('A' <= drive && drive <= 'Z' || 'a' <= drive && drive <= 'z') || path[1] != ':' || !isWinSep(path[2]) {
		return errors.New("control path must be an absolute local path")
	}
	if isWinSep(path[len(path)-1]) {
		return errors.New("control path must name a file")
	}
	for _, seg := range strings.FieldsFunc(path[3:], func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return errors.New("control path must not contain parent traversal")
		}
	}
	return nil
}
