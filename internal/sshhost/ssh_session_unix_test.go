//go:build unix

package sshhost

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func startTestSSHServer(t *testing.T) (*Host, string, context.CancelFunc) {
	t.Helper()
	if privilegedProcess() {
		t.Skip("ServeSSH refuses privileged processes")
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	host := New()
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			release, ok := host.ReserveSSH()
			if !ok {
				conn.Close()
				continue
			}
			go func() {
				defer release()
				host.ServeSSH(ctx, conn, key)
			}()
		}
	}()
	t.Cleanup(func() {
		cancel()
		ln.Close()
	})
	return host, ln.Addr().String(), cancel
}

func dialTestSSHClient(t *testing.T, addr string) *ssh.Client {
	t.Helper()
	client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            "noli",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh.Dial: %v", err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

func TestUnixExecAndPTYCoalescedFinalFlushBeforeExitStatus(t *testing.T) {
	_, addr, _ := startTestSSHServer(t)
	client := dialTestSSHClient(t, addr)

	// 1. Non-PTY exec: rapid burst on both stdout and stderr must flush completely
	// BEFORE exit-status / EOF (run multiple iterations to catch timer races).
	for iter := range 5 {
		sess, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		sess.Stdout = &stdout
		sess.Stderr = &stderr
		cmd := fmt.Sprintf(`i=0; while [ $i -lt 50 ]; do printf "out-%d-%%03d\n" $i; printf "err-%d-%%03d\n" $i >&2; i=$((i+1)); done; printf "FINAL-OUT-%d"; printf "FINAL-ERR-%d" >&2`, iter, iter, iter, iter)
		if err := sess.Run(cmd); err != nil {
			sess.Close()
			t.Fatalf("iter %d exec failed: %v", iter, err)
		}
		sess.Close()
		if !strings.HasSuffix(stdout.String(), fmt.Sprintf("FINAL-OUT-%d", iter)) {
			t.Fatalf("iter %d missing trailing stdout before exit-status: got tail %q", iter, stdout.String()[max(0, stdout.Len()-40):])
		}
		if !strings.HasSuffix(stderr.String(), fmt.Sprintf("FINAL-ERR-%d", iter)) {
			t.Fatalf("iter %d missing trailing stderr before exit-status: got tail %q", iter, stderr.String()[max(0, stderr.Len()-40):])
		}
	}

	// 2. Interactive PTY exec: trailing output before EIO/exit must never be dropped.
	for iter := range 3 {
		sess, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		if err := sess.RequestPty("xterm-256color", 24, 80, ssh.TerminalModes{}); err != nil {
			sess.Close()
			t.Fatalf("RequestPty: %v", err)
		}
		out, err := sess.CombinedOutput(fmt.Sprintf(`i=0; while [ $i -lt 40 ]; do printf "pty-%d-%%03d\n" $i; i=$((i+1)); done; printf "PTY-TRAILER-%d"`, iter, iter))
		sess.Close()
		if err != nil {
			t.Fatalf("iter %d PTY exec failed: %v", iter, err)
		}
		if !strings.Contains(string(out), fmt.Sprintf("PTY-TRAILER-%d", iter)) {
			t.Fatalf("iter %d missing PTY trailing bytes: got %q", iter, string(out))
		}
	}
}

// startExhaustedWindowExec writes > 3 MiB (> 2 MiB default SSH channel window) and
// observes the per-chunk progress marker stop advancing, establishing that the
// remote writer is genuinely blocked on SSH channel window backpressure.
func startExhaustedWindowExec(t *testing.T, ch ssh.Channel) {
	t.Helper()
	progressFile := filepath.Join(t.TempDir(), "chunks")
	// Write 64 KiB chunks while logging a byte per chunk. Once > 2 MiB is emitted
	// without the client reading, the SSH channel window fills and dd/stdout blocks.
	cmd := fmt.Sprintf(
		`i=0; while [ $i -lt 96 ]; do dd if=/dev/zero bs=65536 count=1 2>/dev/null; printf . >> %q; i=$((i+1)); done`,
		progressFile,
	)
	ok, err := ch.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{Command: cmd}))
	if err != nil || !ok {
		t.Fatalf("exec request: ok=%v err=%v", ok, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	lastSize := int64(-1)
	stalledSince := time.Time{}
	for time.Now().Before(deadline) {
		info, err := os.Stat(progressFile)
		if err == nil && info.Size() >= 32 { // >= 2 MiB emitted (fills 2 MiB SSH window)
			if info.Size() == lastSize {
				if time.Since(stalledSince) >= 50*time.Millisecond {
					return
				}
			} else {
				lastSize = info.Size()
				stalledSince = time.Now()
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("did not establish SSH channel window backpressure (chunks written=%d)", lastSize)
}

func TestExhaustedWindowShutdownCancellationBoundary(t *testing.T) {
	if privilegedProcess() {
		t.Skip("ServeSSH refuses privileged processes")
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Case 1: Compliant peer saturates channel window, then closes channel
	// (sending SSH_MSG_CHANNEL_CLOSE which closes remoteWin cleanly).
	t.Run("compliant_peer_channel_close", func(t *testing.T) {
		host, addr, cancel := startTestSSHServer(t)
		client := dialTestSSHClient(t, addr)

		ch, reqCh, err := client.OpenChannel("session", nil)
		if err != nil {
			t.Fatal(err)
		}
		go ssh.DiscardRequests(reqCh)
		startExhaustedWindowExec(t, ch)

		// Closing the channel sends SSH_MSG_CHANNEL_CLOSE, which unblocks remoteWin.
		ch.Close()
		deadline := time.Now().Add(5 * time.Second)
		for host.ActiveChannels() != 0 && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if got := host.ActiveChannels(); got != 0 {
			t.Fatalf("ActiveChannels = %d after compliant channel close, want 0", got)
		}
		cancel()
	})

	// Case 2: Unresponsive peer stops draining channel window and never closes the channel.
	// Transport shutdown (cancelling parent ctx -> conn.Close -> mux.dropAll -> remoteWin.close)
	// unblocks the blocked writer and drains all channels cleanly.
	t.Run("unresponsive_peer_transport_cancel", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		ctx, cancel := context.WithCancel(context.Background())
		host := New()
		served := make(chan struct{})
		go func() {
			defer close(served)
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			host.ServeSSH(ctx, conn, key)
		}()

		client := dialTestSSHClient(t, ln.Addr().String())
		ch, reqCh, err := client.OpenChannel("session", nil)
		if err != nil {
			t.Fatal(err)
		}
		go ssh.DiscardRequests(reqCh)
		startExhaustedWindowExec(t, ch)

		// Cancel parent context without closing the client channel first.
		cancel()
		select {
		case <-served:
		case <-time.After(5 * time.Second):
			t.Fatal("ServeSSH did not exit after parent context cancellation with exhausted window")
		}
		if got := host.ActiveChannels(); got != 0 {
			t.Fatalf("ActiveChannels = %d after transport cancel, want 0", got)
		}
	})
}

func TestOpenSSHSFTPAndSCPInteropWithLimits(t *testing.T) {
	sftpBin, err := exec.LookPath("sftp")
	if err != nil {
		t.Skip("OpenSSH sftp binary not installed; skipping OpenSSH interop test")
	}
	scpBin, err := exec.LookPath("scp")
	if err != nil {
		t.Skip("OpenSSH scp binary not installed; skipping OpenSSH interop test")
	}

	homeDir := t.TempDir()
	workDir := t.TempDir()
	t.Setenv("HOME", homeDir)

	_, addr, _ := startTestSSHServer(t)
	hostAddr, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}

	// Build a 1.5 MiB deterministic payload (> 5 x 255 KiB SFTP packets).
	payload := make([]byte, 1536*1024+37)
	for i := range payload {
		payload[i] = byte((i*131 + i/257) & 0xff)
	}
	srcFile := filepath.Join(workDir, "upload.bin")
	if err := os.WriteFile(srcFile, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	dstDownload := filepath.Join(workDir, "download_sftp.bin")
	batchFile := filepath.Join(workDir, "sftp.batch")
	batchScript := fmt.Sprintf("put %q remote_sftp.bin\nget remote_sftp.bin %q\n", srcFile, dstDownload)
	if err := os.WriteFile(batchFile, []byte(batchScript), 0o600); err != nil {
		t.Fatal(err)
	}

	// Isolate OpenSSH clients from both developer ~/.ssh/config and /etc/ssh/ssh_config.
	commonOpts := []string{
		"-F", "/dev/null",
		"-P", port,
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "BatchMode=yes",
		"-o", "IdentitiesOnly=yes",
		"-o", "PreferredAuthentications=none",
	}

	// 1. Real OpenSSH `sftp -vvv` verifying limits@openssh.com negotiation and transfer integrity.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	sftpArgs := append([]string{"-vvv"}, commonOpts...)
	sftpArgs = append(sftpArgs, "-b", batchFile, "noli@"+hostAddr)
	sftpCmd := exec.CommandContext(ctx, sftpBin, sftpArgs...)
	out, err := sftpCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("OpenSSH sftp failed: %v\noutput:\n%s", err, string(out))
	}
	outputStr := string(out)
	if !strings.Contains(outputStr, "limits@openssh.com") {
		t.Fatalf("expected OpenSSH sftp -vvv output to negotiate limits@openssh.com, got:\n%s", outputStr)
	}
	if !strings.Contains(outputStr, "261120") {
		t.Fatalf("expected OpenSSH sftp -vvv output to observe 261120 read/write limits, got:\n%s", outputStr)
	}
	uploaded, err := os.ReadFile(filepath.Join(homeDir, "remote_sftp.bin"))
	if err != nil || !bytes.Equal(uploaded, payload) {
		t.Fatalf("sftp uploaded file mismatch: len=%d err=%v", len(uploaded), err)
	}
	downloaded, err := os.ReadFile(dstDownload)
	if err != nil || !bytes.Equal(downloaded, payload) {
		t.Fatalf("sftp downloaded file mismatch: len=%d err=%v", len(downloaded), err)
	}

	// 2. Real OpenSSH `scp -s` (SFTP mode, supported on OpenSSH >= 8.8) upload + download.
	scpUpArgs := append([]string{"-s"}, commonOpts...)
	scpUpArgs = append(scpUpArgs, srcFile, "noli@"+hostAddr+":remote_scp.bin")
	scpCmdUp := exec.CommandContext(ctx, scpBin, scpUpArgs...)
	if out, err := scpCmdUp.CombinedOutput(); err != nil {
		t.Fatalf("OpenSSH scp upload failed: %v\n%s", err, string(out))
	}
	scpDownload := filepath.Join(workDir, "download_scp.bin")
	scpDownArgs := append([]string{"-s"}, commonOpts...)
	scpDownArgs = append(scpDownArgs, "noli@"+hostAddr+":remote_scp.bin", scpDownload)
	scpCmdDown := exec.CommandContext(ctx, scpBin, scpDownArgs...)
	if out, err := scpCmdDown.CombinedOutput(); err != nil {
		t.Fatalf("OpenSSH scp download failed: %v\n%s", err, string(out))
	}
	gotSCP, err := os.ReadFile(scpDownload)
	if err != nil || !bytes.Equal(gotSCP, payload) {
		t.Fatalf("scp round-trip mismatch: len=%d err=%v", len(gotSCP), err)
	}
}
