package sshhost

import (
	"context"
	"crypto"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	// Binary execution and framed dial_local record kinds shared with container-broker.
	ContainerFrameStdin  byte = 1
	ContainerFrameData   byte = 1
	ContainerFrameStdout byte = 2
	ContainerFrameStderr byte = 3
	ContainerFrameSignal byte = 4
	ContainerFrameExit   byte = 5
	ContainerFrameEOF    byte = 6
	ContainerFrameResize byte = 7

	// Broker M2 PTY dimension bounds (clamped on pty-req and window-change).
	ContainerPTYMinCols = 1
	ContainerPTYMaxCols = 1000
	ContainerPTYMinRows = 1
	ContainerPTYMaxRows = 500

	ContainerMaxForwardPayload = 32 << 10 // 32768 bytes
	ContainerMaxExecFrameBytes = 8 << 20  // matches containerbridge.MaxExecFrameBytes

	// Matches timeout ladder: 4s bridge < 6s broker < 7s target Mesh broker dial.
	ContainerForwardDialTimeout = 7 * time.Second
	ContainerExecOpenTimeout    = 7 * time.Second
)

// ContainerExecRequest describes a restricted broker exec_stdio request.
// Interactive PTY sessions set TTY=true with clamped Cols/Rows (no pty_stdio op).
// Execution UID/GID and working directory are owned exclusively by the broker.
type ContainerExecRequest struct {
	ThreadID   string
	Generation int64
	Shell      bool
	Command    string
	Env        []string
	TTY        bool
	Cols       uint16
	Rows       uint16
}

// ContainerBroker supplies restricted container-scoped operations for
// host-terminated container SSH. Implementations never expose host execution,
// host SFTP, host loopback dialing, or Docker APIs.
type ContainerBroker interface {
	OpenExec(ctx context.Context, req ContainerExecRequest) (net.Conn, error)
	OpenSFTP(ctx context.Context, threadID string, generation int64) (net.Conn, error)
	DialLocal(ctx context.Context, threadID string, generation int64, targetPort uint16) (net.Conn, error)
}

// IsReservedContainerPort reports ports forbidden on restricted C2C and editor
// dynamic container-loopback forwarding.
func IsReservedContainerPort(port uint16) bool {
	switch port {
	case 0, 4096, 18080, 18081, 18082:
		return true
	default:
		return false
	}
}

// ClampContainerPTYSize clamps SSH PTY dimensions to Broker M2 bounds
// (cols in [1, 1000], rows in [1, 500]).
func ClampContainerPTYSize(cols, rows uint32) (uint16, uint16) {
	if cols < ContainerPTYMinCols {
		cols = ContainerPTYMinCols
	} else if cols > ContainerPTYMaxCols {
		cols = ContainerPTYMaxCols
	}
	if rows < ContainerPTYMinRows {
		rows = ContainerPTYMinRows
	} else if rows > ContainerPTYMaxRows {
		rows = ContainerPTYMaxRows
	}
	return uint16(cols), uint16(rows)
}

// EncodeContainerResizePayload encodes Frame 7 PTY resize payload as exactly
// 4 bytes: uint16 BE cols || uint16 BE rows.
func EncodeContainerResizePayload(cols, rows uint16) [4]byte {
	var payload [4]byte
	binary.BigEndian.PutUint16(payload[0:2], cols)
	binary.BigEndian.PutUint16(payload[2:4], rows)
	return payload
}

// WriteContainerFrame writes one binary framed record (kind:u8 | len:u32be | payload).
func WriteContainerFrame(w io.Writer, kind byte, payload []byte) error {
	if len(payload) > ContainerMaxExecFrameBytes {
		return errors.New("container frame too large")
	}
	var hdr [5]byte
	hdr[0] = kind
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)))
	if _, err := writeAll(w, hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := writeAll(w, payload); err != nil {
			return err
		}
	}
	return nil
}

// ServeContainerSSH serves host-terminated SSH backed exclusively by broker for
// the immutable (threadID, generation) container target. Native host shells,
// host SFTP, host loopback dials, and Unix socket forwarding are unreachable.
func (h *Host) ServeContainerSSH(parent context.Context, conn net.Conn, key crypto.PrivateKey, broker ContainerBroker, threadID string, generation int64) {
	if broker == nil || threadID == "" || generation < 0 {
		_ = conn.Close()
		return
	}
	h.serveSSHWithBackend(parent, conn, key, &containerBackend{
		broker:     broker,
		threadID:   threadID,
		generation: generation,
	})
}

type containerBackend struct {
	broker     ContainerBroker
	threadID   string
	generation int64
}

func (b *containerBackend) AllowsChannel(kind string) bool {
	// Strictly allow container sessions and container-loopback direct-tcpip only.
	// Reject direct-streamlocal@openssh.com, agent/X11/reverse forwarding, and unknown channels.
	return kind == "session" || kind == "direct-tcpip"
}

func (b *containerBackend) ServeChannel(ctx context.Context, channel ssh.NewChannel) {
	switch channel.ChannelType() {
	case "session":
		serveContainerSSHSession(ctx, channel, b.broker, b.threadID, b.generation)
	case "direct-tcpip":
		serveContainerSSHForward(ctx, channel, b.broker, b.threadID, b.generation)
	default:
		_ = channel.Reject(ssh.UnknownChannelType, "unsupported SSH channel")
	}
}
