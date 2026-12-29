package sshhost

import (
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// copyForwardOutbound copies forwarded bytes into an SSH channel in
// sshChannelDataChunkSize (32,720 B) chunks. Wrapping src in struct{ io.Reader }
// hides *net.TCPConn's io.WriterTo so io.CopyBuffer uses our 32,720 B buffer
// instead of genericWriteTo's 32,768 B buffer (which would emit 48 B runts).
func copyForwardOutbound(dst io.Writer, src io.Reader) (int64, error) {
	return io.CopyBuffer(
		chunkedWriter{w: dst, maxChunk: sshChannelDataChunkSize},
		struct{ io.Reader }{src},
		make([]byte, sshChannelDataChunkSize),
	)
}

func serveSSHForward(ctx context.Context, incoming ssh.NewChannel) {
	var network, address string
	switch incoming.ChannelType() {
	case "direct-tcpip":
		var request struct {
			Host       string
			Port       uint32
			Origin     string
			OriginPort uint32
		}
		if ssh.Unmarshal(incoming.ExtraData(), &request) != nil || request.Port == 0 || request.Port > 65535 {
			incoming.Reject(ssh.Prohibited, "invalid forwarding destination")
			return
		}
		host := request.Host
		if strings.EqualFold(host, "localhost") {
			host = "127.0.0.1"
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			incoming.Reject(ssh.Prohibited, "only loopback forwarding is permitted")
			return
		}
		network, address = "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(int(request.Port)))
	case "direct-streamlocal@openssh.com":
		var request struct {
			Path, Reserved string
			ReservedPort   uint32
		}
		if ssh.Unmarshal(incoming.ExtraData(), &request) != nil || request.Reserved != "" || request.ReservedPort != 0 {
			incoming.Reject(ssh.Prohibited, "private user-owned Unix socket required")
			return
		}
		socket, err := resolveSSHSocket(request.Path)
		if err != nil {
			incoming.Reject(ssh.Prohibited, "private user-owned Unix socket required")
			return
		}
		address = socket
		network = "unix"
	default:
		incoming.Reject(ssh.UnknownChannelType, "unsupported forwarding")
		return
	}
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(dialCtx, network, address)
	if err != nil {
		incoming.Reject(ssh.ConnectionFailed, "forward destination unavailable")
		return
	}
	defer conn.Close()
	channel, requests, err := incoming.Accept()
	if err != nil {
		return
	}
	defer channel.Close()
	go func() {
		for request := range requests {
			if request.WantReply {
				request.Reply(false, nil)
			}
		}
		conn.Close()
	}()
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
			channel.Close()
		case <-finished:
		}
	}()
	copied := make(chan struct{}, 1)
	go func() {
		copyForwardOutbound(channel, conn)
		channel.CloseWrite()
		copied <- struct{}{}
	}()
	_, err = io.Copy(conn, channel)
	if err != nil {
		conn.Close()
	} else if half, ok := conn.(interface{ CloseWrite() error }); ok {
		half.CloseWrite()
	}
	// A complete channel close must interrupt a target which never writes.
	// Its request stream closes for channel CLOSE, but not for stdin EOF.
	select {
	case <-copied:
	case <-ctx.Done():
		conn.Close()
		<-copied
	}
}
