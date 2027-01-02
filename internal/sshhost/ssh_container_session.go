package sshhost

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

var containerAllowedSignals = map[string]struct{}{
	"ABRT": {}, "ALRM": {}, "FPE": {}, "HUP": {}, "ILL": {}, "INT": {},
	"KILL": {}, "PIPE": {}, "QUIT": {}, "SEGV": {}, "TERM": {}, "USR1": {}, "USR2": {},
}

func containerSignalAllowed(name string) bool {
	_, ok := containerAllowedSignals[name]
	return ok
}

func formatContainerEnv(env map[string]string) []string {
	if len(env) == 0 {
		return nil
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+env[k])
	}
	return out
}

type containerExecBridge struct {
	ctx       context.Context
	conn      net.Conn
	writeSem  chan struct{}
	done      chan containerExecResult
	stdinDone chan struct{}
	stop      sync.Once
	stopCtx   func() bool
}

type containerExecResult struct {
	exitCode uint32
	hasExit  bool
	err      error
}

// containerControlWriteTimeout bounds resize/signal control frames on the SSH
// request loop (overridable in tests for deterministic sub-second checks).
var containerControlWriteTimeout = 2 * time.Second

func (b *containerExecBridge) writeFrame(kind byte, payload []byte, bounded bool) error {
	if bounded {
		timer := time.NewTimer(containerControlWriteTimeout)
		select {
		case b.writeSem <- struct{}{}:
			timer.Stop()
		case <-b.ctx.Done():
			timer.Stop()
			return b.ctx.Err()
		case <-timer.C:
			return errors.New("broker control write timed out")
		}
	} else {
		select {
		case b.writeSem <- struct{}{}:
		case <-b.ctx.Done():
			return b.ctx.Err()
		}
	}
	defer func() { <-b.writeSem }()
	if bounded {
		_ = b.conn.SetWriteDeadline(time.Now().Add(containerControlWriteTimeout))
		err := WriteContainerFrame(b.conn, kind, payload)
		_ = b.conn.SetWriteDeadline(time.Time{})
		if err != nil {
			// A timed-out or failed write may leave a partial frame on the stream;
			// terminate the bridge immediately so framing cannot desynchronize.
			b.closeConn()
		}
		return err
	}
	return WriteContainerFrame(b.conn, kind, payload)
}

func (b *containerExecBridge) resize(cols, rows uint16) error {
	payload := EncodeContainerResizePayload(cols, rows)
	return b.writeFrame(ContainerFrameResize, payload[:], true)
}

func (b *containerExecBridge) signal(name string) error {
	if !containerSignalAllowed(name) {
		return errors.ErrUnsupported
	}
	return b.writeFrame(ContainerFrameSignal, []byte(name), true)
}

// closeConn closes the broker connection once and is safe to invoke from
// context.AfterFunc concurrently with startContainerExecBridge initialization.
func (b *containerExecBridge) closeConn() {
	b.stop.Do(func() {
		_ = b.conn.Close()
	})
}

// close must be called only by the session owner after startContainerExecBridge returns.
func (b *containerExecBridge) close() {
	if b.stopCtx != nil {
		b.stopCtx()
	}
	b.closeConn()
}

func startContainerExecBridge(ctx context.Context, channel ssh.Channel, brokerConn net.Conn) *containerExecBridge {
	bridge := &containerExecBridge{
		ctx:       ctx,
		conn:      brokerConn,
		writeSem:  make(chan struct{}, 1),
		done:      make(chan containerExecResult, 1),
		stdinDone: make(chan struct{}),
	}
	// Independent revocation/cancellation watcher: closeConn never reads
	// bridge.stopCtx, so even an already-cancelled ctx executes race-free.
	bridge.stopCtx = context.AfterFunc(ctx, bridge.closeConn)

	// Channel stdin -> broker Frame 1 (stdin) + Frame 6 (EOF).
	go func() {
		defer close(bridge.stdinDone)
		buf := make([]byte, ContainerMaxForwardPayload)
		defer clear(buf)
		for {
			n, err := channel.Read(buf)
			if n > 0 {
				if werr := bridge.writeFrame(ContainerFrameStdin, buf[:n], false); werr != nil {
					return
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					// Stdin EOF stays unbounded like stdin data so slow consumers
					// under backpressure are never aborted prematurely; revocation
					// and session close still interrupt via closeConn().
					_ = bridge.writeFrame(ContainerFrameEOF, nil, false)
				}
				return
			}
		}
	}()

	// Broker frames -> SSH channel stdout/stderr/EOF/exit-status.
	go func() {
		defer bridge.closeConn()
		var hdr [5]byte
		buf := make([]byte, sshChannelDataChunkSize)
		defer clear(buf)

		var result containerExecResult
		stdoutW := chunkedWriter{w: channel, maxChunk: sshChannelDataChunkSize}
		stderrW := chunkedWriter{w: channel.Stderr(), maxChunk: sshChannelExtendedDataChunkSize}

		copyBounded := func(dst io.Writer, length uint32) error {
			rem := int64(length)
			for rem > 0 {
				chunk := min(int(rem), len(buf))
				if _, err := io.ReadFull(brokerConn, buf[:chunk]); err != nil {
					return err
				}
				if _, err := dst.Write(buf[:chunk]); err != nil {
					return err
				}
				rem -= int64(chunk)
			}
			return nil
		}

		for {
			if _, err := io.ReadFull(brokerConn, hdr[:]); err != nil {
				if !errors.Is(err, io.EOF) && !result.hasExit {
					result.err = err
				}
				bridge.done <- result
				return
			}
			kind := hdr[0]
			length := binary.BigEndian.Uint32(hdr[1:5])
			if length > ContainerMaxExecFrameBytes {
				result.err = errors.New("oversized broker execution frame")
				bridge.done <- result
				return
			}
			switch kind {
			case ContainerFrameStdout:
				if err := copyBounded(stdoutW, length); err != nil {
					result.err = err
					bridge.done <- result
					return
				}
			case ContainerFrameStderr:
				if err := copyBounded(stderrW, length); err != nil {
					result.err = err
					bridge.done <- result
					return
				}
			case ContainerFrameExit:
				if length != 4 {
					result.err = errors.New("invalid broker exit frame")
					bridge.done <- result
					return
				}
				var codeBuf [4]byte
				if _, err := io.ReadFull(brokerConn, codeBuf[:]); err != nil {
					result.err = err
					bridge.done <- result
					return
				}
				result.exitCode = binary.BigEndian.Uint32(codeBuf[:])
				result.hasExit = true
				bridge.done <- result
				return
			case ContainerFrameEOF:
				if length != 0 {
					result.err = errors.New("invalid broker EOF frame")
					bridge.done <- result
					return
				}
				_ = channel.CloseWrite()
			default:
				result.err = errors.New("unexpected broker execution frame")
				bridge.done <- result
				return
			}
		}
	}()

	return bridge
}

func serveContainerSSHSession(ctx context.Context, incoming ssh.NewChannel, broker ContainerBroker, threadID string, generation int64) {
	if len(incoming.ExtraData()) != 0 {
		_ = incoming.Reject(ssh.Prohibited, "invalid session")
		return
	}
	channel, requests, err := incoming.Accept()
	if err != nil {
		return
	}
	defer channel.Close()

	timer := time.NewTimer(sshSetupTimeout)
	defer timer.Stop()

	type ptyState struct {
		term string
		cols uint16
		rows uint16
	}
	var terminal *ptyState
	env := map[string]string{}
	var proc *containerExecBridge
	var done <-chan containerExecResult

	defer func() {
		_ = channel.Close()
		if proc != nil {
			proc.close()
			if done != nil {
				<-done
			}
			<-proc.stdinDone
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			return
		case res := <-done:
			finished := proc
			proc = nil
			done = nil
			// Unexpected broker EOF before Frame 5 exit MUST report failure (never exit 0).
			status := uint32(255)
			if res.hasExit {
				status = res.exitCode
			}
			_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
			_ = channel.CloseWrite()
			_ = channel.Close()
			if finished != nil {
				finished.close()
				<-finished.stdinDone
			}
			return
		case req, open := <-requests:
			if !open {
				return
			}
			accepted := false
			replied := false
			started := done != nil
			switch req.Type {
			case "env":
				var value struct{ Name, Value string }
				if !started && ssh.Unmarshal(req.Payload, &value) == nil && sshEnvironmentAllowed(value.Name, value.Value) {
					env[value.Name] = value.Value
					accepted = true
				}
			case "pty-req":
				var value sshPTYRequest
				if !started && terminal == nil && ssh.Unmarshal(req.Payload, &value) == nil && sshEnvironmentAllowed("TERM", value.Term) {
					if _, modeErr := sshTerminalModes(value.Modes); modeErr == nil {
						cols, rows := ClampContainerPTYSize(value.Columns, value.Rows)
						terminal = &ptyState{term: value.Term, cols: cols, rows: rows}
						env["TERM"] = value.Term
						accepted = true
					}
				}
			case "window-change":
				var value sshWindow
				if terminal != nil && ssh.Unmarshal(req.Payload, &value) == nil {
					cols, rows := ClampContainerPTYSize(value.Columns, value.Rows)
					terminal.cols, terminal.rows = cols, rows
					accepted = proc == nil || proc.resize(cols, rows) == nil
				}
			case "shell", "exec":
				var value struct{ Command string }
				valid := req.Type == "shell" && len(req.Payload) == 0
				if req.Type == "exec" {
					valid = ssh.Unmarshal(req.Payload, &value) == nil &&
						len(value.Command) <= 1<<20 &&
						!strings.ContainsRune(value.Command, 0) &&
						utf8.ValidString(value.Command)
				}
				if !started && valid {
					execReq := ContainerExecRequest{
						ThreadID:   threadID,
						Generation: generation,
						Shell:      req.Type == "shell",
						Command:    value.Command,
						Env:        formatContainerEnv(env),
					}
					if terminal != nil {
						execReq.TTY = true
						execReq.Cols = terminal.cols
						execReq.Rows = terminal.rows
					}
					openCtx, cancel := context.WithTimeout(ctx, ContainerExecOpenTimeout)
					brokerConn, openErr := broker.OpenExec(openCtx, execReq)
					cancel()
					if openErr == nil {
						// Reply SSH_MSG_CHANNEL_SUCCESS BEFORE pumping broker stdout/EOF.
						if req.WantReply {
							_ = req.Reply(true, nil)
						}
						replied = true
						proc = startContainerExecBridge(ctx, channel, brokerConn)
						done = proc.done
						timer.Stop()
						accepted = true
					}
				}
			case "subsystem":
				var value struct{ Name string }
				if !started && terminal == nil && ssh.Unmarshal(req.Payload, &value) == nil && value.Name == "sftp" {
					openCtx, cancel := context.WithTimeout(ctx, ContainerExecOpenTimeout)
					brokerConn, openErr := broker.OpenSFTP(openCtx, threadID, generation)
					cancel()
					if openErr == nil {
						if req.WantReply {
							_ = req.Reply(true, nil)
						}
						replied = true
						proc = startContainerExecBridge(ctx, channel, brokerConn)
						done = proc.done
						timer.Stop()
						accepted = true
					}
				}
			case "signal":
				var value struct{ Signal string }
				if proc != nil && ssh.Unmarshal(req.Payload, &value) == nil {
					accepted = proc.signal(value.Signal) == nil
				}
			}
			if req.WantReply && !replied {
				_ = req.Reply(accepted, nil)
			}
		}
	}
}
