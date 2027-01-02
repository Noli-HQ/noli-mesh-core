package desktop

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Noli-HQ/noli-mesh-core/mesh"
)

const sshStdioHandshakeTimeout = 15 * time.Second

// singleStringFlag rejects duplicate assignments (including mixed --flag=x and
// --flag x) and empty values.
type singleStringFlag struct {
	set   bool
	value string
}

func (f *singleStringFlag) String() string { return f.value }

func (f *singleStringFlag) Set(v string) error {
	if f.set {
		return errors.New("duplicate flag")
	}
	if v == "" {
		return errors.New("empty flag value")
	}
	f.set = true
	f.value = v
	return nil
}

func runSSHStdio(args []string, stdin io.Reader, stdout io.Writer) error {
	flags := flag.NewFlagSet("ssh-stdio", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var control singleStringFlag
	var container singleStringFlag
	flags.Var(&control, "control", "private control endpoint path")
	flags.Var(&container, "container", "24-hex container target slug")
	if flags.Parse(args) != nil || flags.NArg() != 1 || !control.set {
		return errors.New("usage: noli-mesh ssh-stdio --control SOCKET [--container SLUG] INSTANCE_ID")
	}
	instanceID := flags.Arg(0)
	if !isCanonicalInstanceID(instanceID) {
		return errors.New("invalid ssh-stdio instance id")
	}
	if container.set && !mesh.IsValidContainerThreadSlug(container.value) {
		return errors.New("invalid ssh-stdio container slug")
	}
	if err := secureProcess(); err != nil {
		return err
	}
	sigCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	if container.set {
		return runSSHContainerStdioContext(sigCtx, control.value, instanceID, container.value, stdin, stdout)
	}
	return runSSHStdioContext(sigCtx, control.value, instanceID, stdin, stdout)
}

func runSSHContainerStdioContext(ctx context.Context, controlPath, instanceID, targetSlug string, stdin io.Reader, stdout io.Writer) error {
	dialCtx, cancel := context.WithTimeout(ctx, sshStdioHandshakeTimeout)
	conn, err := dialControl(dialCtx, controlPath)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	stream, err := handshakeSSHContainerStdio(ctx, conn, instanceID, targetSlug)
	if err != nil {
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	return bridgeStdio(ctx, stdin, stdout, stream)
}

func handshakeSSHContainerStdio(ctx context.Context, conn net.Conn, instanceID, targetSlug string) (net.Conn, error) {
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()

	_ = conn.SetDeadline(time.Now().Add(sshStdioHandshakeTimeout))
	reqBytes, err := json.Marshal(struct {
		Op         string `json:"op"`
		InstanceID string `json:"instance_id"`
		Payload    struct {
			TargetSlug string `json:"target_slug"`
		} `json:"payload"`
	}{
		Op:         "ssh_container_dial",
		InstanceID: instanceID,
		Payload: struct {
			TargetSlug string `json:"target_slug"`
		}{TargetSlug: targetSlug},
	})
	if err != nil {
		return nil, errors.New("cannot encode ssh_container_dial request")
	}
	reqBytes = append(reqBytes, '\n')
	if _, err := conn.Write(reqBytes); err != nil {
		return nil, errors.New("cannot send ssh_container_dial request")
	}
	reader := bufio.NewReaderSize(conn, 4096)
	line, err := readLine(reader, maxControlLine)
	if err != nil {
		return nil, errors.New("invalid ssh_container_dial reply")
	}
	var reply struct {
		OK    bool                 `json:"ok"`
		Value *sshContainerDialAck `json:"value"`
		Error string               `json:"error"`
	}
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&reply) != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("invalid ssh_container_dial reply")
	}
	if !reply.OK {
		if reply.Error != "" {
			return nil, errors.New(reply.Error)
		}
		return nil, errors.New("container SSH tunnel refused")
	}
	if reply.Value == nil ||
		reply.Value.ContainerSSHAPI != mesh.ContainerSSHAPI ||
		reply.Value.InstanceID != instanceID ||
		reply.Value.TargetSlug != targetSlug {
		return nil, errors.New("container SSH binding mismatch")
	}
	if !stopClose() {
		_ = conn.Close()
		return nil, ctx.Err()
	}
	_ = conn.SetDeadline(time.Time{})
	return unwrapBufferedConn(conn, reader), nil
}

func runSSHStdioContext(ctx context.Context, controlPath, instanceID string, stdin io.Reader, stdout io.Writer) error {
	dialCtx, cancel := context.WithTimeout(ctx, sshStdioHandshakeTimeout)
	conn, err := dialControl(dialCtx, controlPath)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	stream, err := handshakeSSHStdio(ctx, conn, instanceID)
	if err != nil {
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	return bridgeStdio(ctx, stdin, stdout, stream)
}

func handshakeSSHStdio(ctx context.Context, conn net.Conn, instanceID string) (net.Conn, error) {
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()

	_ = conn.SetDeadline(time.Now().Add(sshStdioHandshakeTimeout))
	reqBytes, err := json.Marshal(struct {
		Op         string `json:"op"`
		InstanceID string `json:"instance_id"`
	}{Op: "ssh_dial", InstanceID: instanceID})
	if err != nil {
		return nil, errors.New("cannot encode ssh_dial request")
	}
	reqBytes = append(reqBytes, '\n')
	if _, err := conn.Write(reqBytes); err != nil {
		return nil, errors.New("cannot send ssh_dial request")
	}
	reader := bufio.NewReaderSize(conn, 4096)
	line, err := readLine(reader, maxControlLine)
	if err != nil {
		return nil, errors.New("invalid ssh_dial reply")
	}
	var reply struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	decoder := json.NewDecoder(bytes.NewReader(line))
	if decoder.Decode(&reply) != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("invalid ssh_dial reply")
	}
	if !reply.OK {
		if reply.Error != "" {
			return nil, errors.New(reply.Error)
		}
		return nil, errors.New("SSH tunnel refused")
	}
	if !stopClose() {
		_ = conn.Close()
		return nil, ctx.Err()
	}
	_ = conn.SetDeadline(time.Time{})
	return unwrapBufferedConn(conn, reader), nil
}

// closeWrite half-closes conn's write side if the underlying transport supports
// CloseWrite. It returns true whenever CloseWrite is implemented (even if
// CloseWrite returns ENOTCONN on macOS after the peer already closed with
// unread bytes buffered, or net.ErrClosed if the reader already closed the
// socket), so callers do not fall back to Close() and destroy unread receive
// buffers.
func closeWrite(conn net.Conn) bool {
	if pc, ok := conn.(*prefixConn); ok {
		conn = pc.Conn
	}
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return true
	}
	return false
}

func bridgeStdio(ctx context.Context, stdin io.Reader, stdout io.Writer, stream net.Conn) error {
	if ctx.Err() != nil {
		_ = stream.Close()
		return nil
	}
	var localClosed atomic.Bool
	var remoteClosed atomic.Bool
	stdinErr := make(chan error, 1)
	go func() {
		bufp := bridgeBufPool.Get().(*[]byte)
		buf := *bufp
		defer func() {
			clear(buf)
			bridgeBufPool.Put(bufp)
		}()
		var inErr, outErr error
		for {
			n, rerr := stdin.Read(buf)
			if n > 0 {
				if _, werr := stream.Write(buf[:n]); werr != nil {
					outErr = werr
					break
				}
			}
			if rerr != nil {
				if !errors.Is(rerr, io.EOF) {
					inErr = rerr
				}
				break
			}
		}
		if inErr != nil {
			if !remoteClosed.Load() && !localClosed.Load() {
				// Record the stdin read error and mark localClosed before closing
				// stream so the reader ignores self-induced net.ErrClosed and the
				// caller receives the original stdin failure.
				stdinErr <- inErr
				localClosed.Store(true)
				_ = stream.Close()
			}
			return
		}
		if outErr != nil {
			// Stream write error (for example EPIPE during clean remote exit):
			// half-close when supported so unread remote output can still drain
			// to EOF; on non-half-close streams close without localClosed so the
			// transport failure is not masked.
			if !closeWrite(stream) {
				_ = stream.Close()
			}
			return
		}
		if !closeWrite(stream) {
			localClosed.Store(true)
			_ = stream.Close()
		}
	}()

	readDone := make(chan error, 1)
	go func() {
		bufp := bridgeBufPool.Get().(*[]byte)
		buf := *bufp
		defer func() {
			clear(buf)
			bridgeBufPool.Put(bufp)
		}()
		flusher, _ := stdout.(interface{ Flush() error })
		var readErr, writeErr error
		var wasLocalClosed bool
		for {
			n, rerr := stream.Read(buf)
			if rerr != nil && !errors.Is(rerr, io.EOF) {
				// Sample immediately after stream.Read (before stdout.Write/Flush
				// can block and before stream.Close()); we cannot match only
				// net.ErrClosed because Windows go-winio returns a distinct
				// winio.ErrFileClosed on local pipe closure.
				wasLocalClosed = localClosed.Load()
			}
			if n > 0 {
				if _, werr := stdout.Write(buf[:n]); werr != nil {
					writeErr = werr
					break
				}
				if flusher != nil {
					if ferr := flusher.Flush(); ferr != nil {
						writeErr = ferr
						break
					}
				}
			}
			if rerr != nil {
				if !errors.Is(rerr, io.EOF) {
					readErr = rerr
				}
				break
			}
		}
		if readErr == nil && writeErr == nil {
			remoteClosed.Store(true)
		}
		_ = stream.Close()
		if writeErr != nil {
			readDone <- writeErr
			return
		}
		if readErr != nil && !wasLocalClosed {
			readDone <- readErr
			return
		}
		readDone <- nil
	}()

	select {
	case err := <-readDone:
		if err != nil {
			return err
		}
		select {
		case serr := <-stdinErr:
			return serr
		default:
			return nil
		}
	case <-ctx.Done():
		localClosed.Store(true)
		_ = stream.Close()
		return nil
	}
}
