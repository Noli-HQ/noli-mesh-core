//go:build unix

package desktop

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

func shortUnixTempDir(t *testing.T) string {
	t.Helper()
	// Short path under /tmp avoids macOS/Linux sun_path length limits.
	dir, err := os.MkdirTemp("/tmp", "noli-u-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func TestUnixControlEndpointSecurityVerification(t *testing.T) {
	base := shortUnixTempDir(t)
	privDir := filepath.Join(base, "run")
	sockPath := filepath.Join(privDir, "control.sock")

	ln, err := listenControl(sockPath)
	if err != nil {
		t.Fatalf("listenControl: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	// Positive control: valid 0700 dir + 0600 socket owned by current UID passes
	// both Lstat verification and post-connect SO_PEERCRED/LOCAL_PEERCRED check.
	conn, err := dialControl(context.Background(), sockPath)
	if err != nil {
		t.Fatalf("dialControl valid endpoint failed: %v", err)
	}
	conn.Close()

	// Reject relative path, parent traversal, trailing slash.
	for _, bad := range []string{
		"",
		"relative/control.sock",
		privDir + "/../run/control.sock",
		privDir + "/",
	} {
		if err := verifyControlEndpoint(bad); err == nil {
			t.Fatalf("accepted invalid path %q", bad)
		}
	}

	// Reject symlink socket.
	symSock := filepath.Join(privDir, "sym.sock")
	if err := os.Symlink(sockPath, symSock); err != nil {
		t.Fatal(err)
	}
	if err := verifyControlEndpoint(symSock); err == nil {
		t.Fatal("accepted symlink control socket")
	}

	// Reject symlink parent directory.
	symDir := filepath.Join(base, "symdir")
	if err := os.Symlink(privDir, symDir); err != nil {
		t.Fatal(err)
	}
	if err := verifyControlEndpoint(filepath.Join(symDir, "control.sock")); err == nil {
		t.Fatal("accepted control socket under symlink directory")
	}

	// Reject regular file instead of socket.
	regFile := filepath.Join(privDir, "regular")
	if err := os.WriteFile(regFile, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyControlEndpoint(regFile); err == nil {
		t.Fatal("accepted regular file as control socket")
	}

	// Reject group/world-accessible socket (0660, 0644).
	if err := os.Chmod(sockPath, 0644); err != nil {
		t.Fatal(err)
	}
	if err := verifyControlEndpoint(sockPath); err == nil {
		t.Fatal("accepted mode-0644 control socket")
	}
	_ = os.Chmod(sockPath, 0600)

	// Reject non-0700 parent directory (0750, 0755).
	for _, mode := range []os.FileMode{0750, 0755} {
		if err := os.Chmod(privDir, mode); err != nil {
			t.Fatal(err)
		}
		if err := verifyControlEndpoint(sockPath); err == nil {
			t.Fatalf("accepted mode-%04o parent directory", mode)
		}
	}
	_ = os.Chmod(privDir, 0700)

	// Verify wrong-owner checks on both parent dir and socket via stat helper.
	uid := uint32(os.Getuid())
	goodDir := unix.Stat_t{Mode: unix.S_IFDIR | 0700, Uid: uid}
	goodSock := unix.Stat_t{Mode: unix.S_IFSOCK | 0600, Uid: uid}
	if err := verifyControlEndpointStat(goodDir, goodSock, uid); err != nil {
		t.Fatalf("positive stat check failed: %v", err)
	}
	badDirOwner := goodDir
	badDirOwner.Uid = uid + 1
	if err := verifyControlEndpointStat(badDirOwner, goodSock, uid); err == nil {
		t.Fatal("accepted parent directory owned by another UID")
	}
	badSockOwner := goodSock
	badSockOwner.Uid = uid + 1
	if err := verifyControlEndpointStat(goodDir, badSockOwner, uid); err == nil {
		t.Fatal("accepted control socket owned by another UID")
	}

	// Verify peer UID check fails on non-Unix conn and mismatched peer UID on Linux/Darwin.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		if err := verifyPeerUID(c1); err == nil {
			t.Fatal("verifyPeerUID accepted non-Unix connection")
		}
		if err := checkPeerUID(uid, uid); err != nil {
			t.Fatalf("checkPeerUID matching UID failed: %v", err)
		}
		if err := checkPeerUID(uid+1, uid); err == nil {
			t.Fatal("checkPeerUID accepted mismatched peer UID")
		}
	}
}
