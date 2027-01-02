package sshhost

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"sync"

	"golang.org/x/crypto/ssh"
)

func isAllowedContainerForwardHost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func serveContainerSSHForward(ctx context.Context, incoming ssh.NewChannel, broker ContainerBroker, threadID string, generation int64) {
	if incoming.ChannelType() != "direct-tcpip" {
		_ = incoming.Reject(ssh.UnknownChannelType, "unsupported forwarding")
		return
	}
	var req struct {
		Host       string
		Port       uint32
		Origin     string
		OriginPort uint32
	}
	if ssh.Unmarshal(incoming.ExtraData(), &req) != nil || req.Port == 0 || req.Port > 65535 {
		_ = incoming.Reject(ssh.Prohibited, "invalid forwarding destination")
		return
	}
	if !isAllowedContainerForwardHost(req.Host) {
		_ = incoming.Reject(ssh.Prohibited, "only container loopback forwarding is permitted")
		return
	}
	port := uint16(req.Port)
	if IsReservedContainerPort(port) {
		_ = incoming.Reject(ssh.Prohibited, "forwarding to reserved container port is forbidden")
		return
	}

	// Wait for restricted broker dial_local success BEFORE accepting the SSH channel.
	dialCtx, cancel := context.WithTimeout(ctx, ContainerForwardDialTimeout)
	brokerConn, err := broker.DialLocal(dialCtx, threadID, generation, port)
	cancel()
	if err != nil {
		_ = incoming.Reject(ssh.ConnectionFailed, "forward destination unavailable")
		return
	}
	defer brokerConn.Close()

	channel, requests, err := incoming.Accept()
	if err != nil {
		return
	}
	defer channel.Close()

	go func() {
		for r := range requests {
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
		}
		_ = brokerConn.Close()
	}()

	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-ctx.Done():
			_ = brokerConn.Close()
			_ = channel.Close()
		case <-finished:
		}
	}()

	// Bidirectional framed Data(1)/EOF(6) relay between SSH channel and restricted broker.
	var (
		eofMu     sync.Mutex
		clientEOF bool
		brokerEOF bool
		aborted   bool
		closeOnce sync.Once
	)
	abort := func() {
		eofMu.Lock()
		aborted = true
		eofMu.Unlock()
		closeOnce.Do(func() {
			_ = brokerConn.Close()
			_ = channel.Close()
		})
	}

	fromBrokerDone := make(chan struct{})
	go func() {
		defer close(fromBrokerDone)
		var hdr [5]byte
		buf := make([]byte, ContainerMaxForwardPayload)
		defer clear(buf)
		outW := chunkedWriter{w: channel, maxChunk: sshChannelDataChunkSize}
		sawEOF := false
		for {
			if _, err := io.ReadFull(brokerConn, hdr[:]); err != nil {
				eofMu.Lock()
				clean := sawEOF && (clientEOF || errors.Is(err, io.EOF)) && !aborted
				eofMu.Unlock()
				if clean {
					return
				}
				abort()
				return
			}
			kind := hdr[0]
			length := binary.BigEndian.Uint32(hdr[1:5])
			switch kind {
			case ContainerFrameData:
				if sawEOF || length == 0 || length > ContainerMaxForwardPayload {
					abort()
					return
				}
				if _, err := io.ReadFull(brokerConn, buf[:length]); err != nil {
					abort()
					return
				}
				if _, err := outW.Write(buf[:length]); err != nil {
					abort()
					return
				}
			case ContainerFrameEOF:
				if sawEOF || length != 0 {
					abort()
					return
				}
				sawEOF = true
				_ = channel.CloseWrite()
				eofMu.Lock()
				brokerEOF = true
				both := clientEOF && brokerEOF
				eofMu.Unlock()
				if both {
					return
				}
			default:
				abort()
				return
			}
		}
	}()

	// SSH channel -> broker framed Data(1)/EOF(6).
	buf := make([]byte, ContainerMaxForwardPayload)
	defer clear(buf)
	for {
		n, err := channel.Read(buf)
		if n > 0 {
			if werr := WriteContainerFrame(brokerConn, ContainerFrameData, buf[:n]); werr != nil {
				abort()
				break
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if werr := WriteContainerFrame(brokerConn, ContainerFrameEOF, nil); werr != nil {
					abort()
				} else {
					eofMu.Lock()
					clientEOF = true
					both := clientEOF && brokerEOF
					eofMu.Unlock()
					if both {
						_ = brokerConn.Close()
					}
				}
			} else {
				abort()
			}
			break
		}
	}

	select {
	case <-fromBrokerDone:
	case <-ctx.Done():
		abort()
		<-fromBrokerDone
	}
}
