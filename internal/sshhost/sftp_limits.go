package sshhost

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"sync"
)

const (
	// sftpMaxMsgLength matches github.com/pkg/sftp's receive limit (packet.go).
	sftpMaxMsgLength = 256 * 1024

	// sftpMaxTxPacket is the largest DATA payload pkg/sftp may emit without
	// exceeding 256 KiB total packet length (9 B DATA header + 261,120 B = 261,129 B).
	// Never set to 256 * 1024: pkg/sftp rejects packets > 256 KiB with errLongPacket.
	sftpMaxTxPacket = 255 * 1024

	sftpReadBufferSize = 64 * 1024

	sshFxpVersion       = 2
	sshFxpExtended      = 200
	sshFxpExtendedReply = 201

	// OpenSSH SFTP PROTOCOL §4.8: limits@openssh.com extension advertisement and query.
	sftpLimitsExtName       = "limits@openssh.com"
	sftpLimitsExtVersion    = "1"
	sftpLimitsRequestMinLen = 1 + 4 + 4 + len(sftpLimitsExtName) // type(1)+reqID(4)+extLen(4)+extName(18) = 27
	sftpLimitsReplyBodyLen  = 1 + 4 + 8*4                        // type(1)+reqID(4)+4*uint64(32) = 37
	sftpLimitsReplyWireLen  = 4 + sftpLimitsReplyBodyLen         // 41

	maxPendingLimitsReplies = 64
)

var errTooManyPendingLimitsReplies = errors.New("too many pending SFTP limits replies")

// sftpLimitsShim wraps an ssh.Channel directly underneath pkg/sftp (and beneath
// sftpDrivePaths on Windows) to advertise and answer OpenSSH's limits@openssh.com
// extension (PROTOCOL §4.8) without forking github.com/pkg/sftp.
//
// It also buffers inbound reads (64 KiB) and frames outbound writes so that:
//   - pkg/sftp's split header+payload Write calls coalesce within the same SFTP
//     packet (with zero timers),
//   - every outbound SSH channel write is capped at sshChannelDataChunkSize (32,720 B),
//   - limits@openssh.com replies are injected only at complete SFTP packet boundaries.
//
// Lock ordering: pkg/sftp acquires sftp.conn.Mutex -> shim.writeMu -> channel.Write;
// inbound limits replies acquire shim.writeMu -> channel.Write; Close calls
// dst.Close without acquiring shim.writeMu, avoiding any lock-order cycle.
// Cancellation boundary: channel.Close sends SSH_MSG_CHANNEL_CLOSE without closing
// x/crypto/ssh's remoteWin; an unresponsive peer holding an exhausted window is
// unblocked by SSH transport shutdown (context cancellation closing net.Conn).
type sftpLimitsShim struct {
	dst io.ReadWriteCloser

	// Inbound state (owned exclusively by the single Read goroutine).
	br            *bufio.Reader
	probe         [4 + sftpLimitsRequestMinLen]byte // 31 bytes
	inReady       []byte
	inBody        uint64
	inPassthrough bool
	inErr         error

	// Outbound state (guarded by writeMu).
	writeMu        sync.Mutex
	writeErr       error
	versionPending bool
	verBuf         []byte
	outHdr         [4]byte
	outHdrLen      int
	outRemaining   uint64
	outBuf         []byte
	pendingReplies [][sftpLimitsReplyWireLen]byte
}

func newSFTPLimitsShim(stream io.ReadWriteCloser) *sftpLimitsShim {
	return &sftpLimitsShim{
		dst:            stream,
		br:             bufio.NewReaderSize(stream, sftpReadBufferSize),
		versionPending: true,
		outBuf:         make([]byte, 0, sshChannelDataChunkSize),
	}
}

func normalizeReadFullErr(err error) error {
	if err == io.ErrUnexpectedEOF {
		return io.EOF
	}
	return err
}

func (s *sftpLimitsShim) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if len(s.inReady) > 0 {
			n := copy(p, s.inReady)
			s.inReady = s.inReady[n:]
			return n, nil
		}
		if s.inErr != nil {
			return 0, s.inErr
		}
		if s.inPassthrough {
			n, err := s.br.Read(p)
			if err != nil {
				s.inErr = err
			}
			return n, err
		}
		if s.inBody > 0 {
			if uint64(len(p)) > s.inBody {
				p = p[:s.inBody]
			}
			n, err := s.br.Read(p)
			s.inBody -= uint64(n)
			if err != nil {
				s.inErr = err
			}
			return n, err
		}
		if err := s.nextInbound(); err != nil {
			return 0, err
		}
	}
}

func (s *sftpLimitsShim) nextInbound() error {
	for {
		n, err := io.ReadFull(s.br, s.probe[:4])
		if err != nil {
			if n > 0 {
				s.inReady = s.probe[:n]
				s.inErr = normalizeReadFullErr(err)
				return nil
			}
			s.inErr = err
			return err
		}
		length := binary.BigEndian.Uint32(s.probe[:4])
		if length == 0 || length > sftpMaxMsgLength {
			// Match pkg/sftp.recvPacket receive bounds with zero allocation and
			// switch immediately to raw passthrough so downstream layers never
			// block waiting for a 5th byte or interpret trailing bytes as frames.
			s.inReady = s.probe[:4]
			s.inPassthrough = true
			s.inBody = 0
			return nil
		}
		b, err := s.br.ReadByte()
		if err != nil {
			s.inReady = s.probe[:4]
			s.inErr = err
			return nil
		}
		s.probe[4] = b
		if b != sshFxpExtended || length < uint32(sftpLimitsRequestMinLen) {
			s.inReady = s.probe[:5]
			s.inBody = uint64(length - 1)
			return nil
		}
		n, err = io.ReadFull(s.br, s.probe[5:])
		if err != nil {
			s.inReady = s.probe[:5+n]
			s.inErr = normalizeReadFullErr(err)
			return nil
		}
		if binary.BigEndian.Uint32(s.probe[9:13]) != uint32(len(sftpLimitsExtName)) ||
			string(s.probe[13:31]) != sftpLimitsExtName {
			s.inReady = s.probe[:]
			s.inBody = uint64(length - uint32(sftpLimitsRequestMinLen))
			return nil
		}
		if extra := int(length - uint32(sftpLimitsRequestMinLen)); extra > 0 {
			if _, err := s.br.Discard(extra); err != nil {
				if err == io.EOF {
					err = io.ErrUnexpectedEOF
				}
				s.inErr = err
				return err
			}
		}
		reqID := binary.BigEndian.Uint32(s.probe[5:9])
		if err := s.sendLimitsReply(reqID); err != nil {
			s.inErr = err
			return err
		}
	}
}

func (s *sftpLimitsShim) sendLimitsReply(reqID uint32) error {
	var reply [sftpLimitsReplyWireLen]byte
	binary.BigEndian.PutUint32(reply[0:4], sftpLimitsReplyBodyLen)
	reply[4] = sshFxpExtendedReply
	binary.BigEndian.PutUint32(reply[5:9], reqID)
	binary.BigEndian.PutUint64(reply[9:17], sftpMaxMsgLength) // max-packet-length = 262144
	binary.BigEndian.PutUint64(reply[17:25], sftpMaxTxPacket) // max-read-length   = 261120
	binary.BigEndian.PutUint64(reply[25:33], sftpMaxTxPacket) // max-write-length  = 261120
	binary.BigEndian.PutUint64(reply[33:41], 0)               // max-open-handles  = 0

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.writeErr != nil {
		return s.writeErr
	}
	if !s.versionPending && s.outHdrLen == 0 && s.outRemaining == 0 && len(s.outBuf) == 0 && len(s.pendingReplies) == 0 {
		if _, err := writeAll(s.dst, reply[:]); err != nil {
			return s.failWriteLocked(err)
		}
		return nil
	}
	if len(s.pendingReplies) >= maxPendingLimitsReplies {
		return s.failWriteLocked(errTooManyPendingLimitsReplies)
	}
	s.pendingReplies = append(s.pendingReplies, reply)
	return nil
}

func (s *sftpLimitsShim) failWriteLocked(err error) error {
	if s.writeErr == nil {
		s.writeErr = err
	}
	s.versionPending = false
	s.verBuf = nil
	s.outHdrLen = 0
	s.outRemaining = 0
	s.outBuf = s.outBuf[:0]
	s.pendingReplies = nil
	return s.writeErr
}

// Write frames outbound SFTP packets under writeMu, rewriting the initial
// SSH_FXP_VERSION packet to advertise limits@openssh.com=1, capping every
// underlying channel write at sshChannelDataChunkSize, and injecting deferred
// limits@openssh.com replies only at complete SFTP packet boundaries.
//
// On error, the returned byte count reflects input bytes consumed before the
// failure (always in [0, len(p)]) and writeErr becomes sticky so subsequent
// writes cannot desynchronize outbound framing.
func (s *sftpLimitsShim) Write(p []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.writeErr != nil {
		return 0, s.writeErr
	}
	if len(p) == 0 {
		return 0, nil
	}

	origLen := len(p)
	if s.versionPending {
		rem, err := s.writeVersionLocked(p)
		if err != nil {
			return origLen - len(rem), err
		}
		p = rem
	}
	if len(p) > 0 {
		rem, err := s.writeStandardLocked(p)
		if err != nil {
			return origLen - len(rem), err
		}
	}
	return origLen, nil
}

func (s *sftpLimitsShim) writeVersionLocked(p []byte) ([]byte, error) {
	// Stage A: collect the 4-byte length prefix.
	if len(s.verBuf) < 4 {
		take := min(len(p), 4-len(s.verBuf))
		s.verBuf = append(s.verBuf, p[:take]...)
		p = p[take:]
		if len(s.verBuf) < 4 {
			return p, nil
		}
		if binary.BigEndian.Uint32(s.verBuf[:4]) == 0 {
			hdr := s.verBuf[:4]
			s.versionPending = false
			s.verBuf = nil
			if _, err := writeAll(s.dst, hdr); err != nil {
				return p, s.failWriteLocked(err)
			}
			if err := s.flushPendingRepliesLocked(); err != nil {
				return p, err
			}
			return p, nil
		}
	}

	// Stage B: collect the exact 5th byte (packet type) before buffering any body.
	if len(s.verBuf) == 4 {
		if len(p) == 0 {
			return p, nil
		}
		s.verBuf = append(s.verBuf, p[0])
		p = p[1:]

		length := binary.BigEndian.Uint32(s.verBuf[:4])
		if s.verBuf[4] != sshFxpVersion || length < 5 || length > sftpMaxMsgLength {
			prefix := s.verBuf
			s.versionPending = false
			s.verBuf = nil
			if _, err := s.writeStandardLocked(prefix); err != nil {
				return p, err
			}
			return p, nil
		}
	}

	// Stage C: collect remaining SSH_FXP_VERSION bytes incrementally up to 4+length.
	length := binary.BigEndian.Uint32(s.verBuf[:4])
	total := 4 + int(length)
	if len(s.verBuf) < total && len(p) > 0 {
		take := min(len(p), total-len(s.verBuf))
		s.verBuf = append(s.verBuf, p[:take]...)
		p = p[take:]
	}
	if len(s.verBuf) < total {
		return p, nil
	}

	frame := s.verBuf
	s.versionPending = false
	s.verBuf = nil
	frame = appendLimitsExtension(frame)
	if _, err := writeChunked(s.dst, frame, sshChannelDataChunkSize); err != nil {
		return p, s.failWriteLocked(err)
	}
	if err := s.flushPendingRepliesLocked(); err != nil {
		return p, err
	}
	return p, nil
}

func appendLimitsExtension(frame []byte) []byte {
	// frame layout: uint32(length) + byte(2) + uint32(version) + (string, string) extension pairs.
	if len(frame) < 9 {
		return frame
	}
	payloadLen := uint64(len(frame) - 4)
	ext := frame[9:]
	for len(ext) > 0 {
		if len(ext) < 4 {
			return frame
		}
		nameLen := uint64(binary.BigEndian.Uint32(ext[:4]))
		ext = ext[4:]
		if nameLen > uint64(len(ext)) {
			return frame
		}
		name := ext[:nameLen]
		ext = ext[nameLen:]

		if len(ext) < 4 {
			return frame
		}
		valLen := uint64(binary.BigEndian.Uint32(ext[:4]))
		ext = ext[4:]
		if valLen > uint64(len(ext)) {
			return frame
		}
		ext = ext[valLen:]

		if string(name) == sftpLimitsExtName {
			return frame
		}
	}
	added := uint64(4 + len(sftpLimitsExtName) + 4 + len(sftpLimitsExtVersion))
	if payloadLen+added > sftpMaxMsgLength {
		return frame
	}
	frame = binary.BigEndian.AppendUint32(frame, uint32(len(sftpLimitsExtName)))
	frame = append(frame, sftpLimitsExtName...)
	frame = binary.BigEndian.AppendUint32(frame, uint32(len(sftpLimitsExtVersion)))
	frame = append(frame, sftpLimitsExtVersion...)
	binary.BigEndian.PutUint32(frame[:4], uint32(len(frame)-4))
	return frame
}

func (s *sftpLimitsShim) writeStandardLocked(p []byte) ([]byte, error) {
	for len(p) > 0 {
		if s.outRemaining == 0 {
			take := min(len(p), 4-s.outHdrLen)
			copy(s.outHdr[s.outHdrLen:], p[:take])
			s.outHdrLen += take
			p = p[take:]
			if s.outHdrLen < 4 {
				return p, nil
			}
			s.outHdrLen = 0
			length := binary.BigEndian.Uint32(s.outHdr[:])
			if length == 0 {
				if _, err := writeAll(s.dst, s.outHdr[:]); err != nil {
					return p, s.failWriteLocked(err)
				}
				if err := s.flushPendingRepliesLocked(); err != nil {
					return p, err
				}
				continue
			}
			s.outRemaining = uint64(length)
			s.outBuf = append(s.outBuf, s.outHdr[:]...)
			continue
		}

		take := int(min(uint64(len(p)), s.outRemaining))
		chunk := p[:take]
		p = p[take:]
		s.outRemaining -= uint64(take)
		packetDone := s.outRemaining == 0

		if err := s.appendAndFlushOutboundLocked(chunk, packetDone); err != nil {
			return p, err
		}
		if packetDone {
			if err := s.flushPendingRepliesLocked(); err != nil {
				return p, err
			}
		}
	}
	return p, nil
}

func (s *sftpLimitsShim) appendAndFlushOutboundLocked(data []byte, packetDone bool) error {
	for len(data) > 0 {
		if len(s.outBuf) == 0 {
			if len(data) >= sshChannelDataChunkSize {
				if _, err := writeAll(s.dst, data[:sshChannelDataChunkSize]); err != nil {
					return s.failWriteLocked(err)
				}
				data = data[sshChannelDataChunkSize:]
				continue
			}
			if packetDone {
				if _, err := writeAll(s.dst, data); err != nil {
					return s.failWriteLocked(err)
				}
				return nil
			}
		}
		space := sshChannelDataChunkSize - len(s.outBuf)
		n := min(len(data), space)
		s.outBuf = append(s.outBuf, data[:n]...)
		data = data[n:]
		if len(s.outBuf) == sshChannelDataChunkSize {
			if _, err := writeAll(s.dst, s.outBuf); err != nil {
				return s.failWriteLocked(err)
			}
			s.outBuf = s.outBuf[:0]
		}
	}
	if packetDone && len(s.outBuf) > 0 {
		if _, err := writeAll(s.dst, s.outBuf); err != nil {
			return s.failWriteLocked(err)
		}
		s.outBuf = s.outBuf[:0]
	}
	return nil
}

func (s *sftpLimitsShim) flushPendingRepliesLocked() error {
	if len(s.pendingReplies) == 0 {
		return nil
	}
	if len(s.pendingReplies) == 1 {
		reply := s.pendingReplies[0]
		s.pendingReplies = s.pendingReplies[:0]
		if _, err := writeAll(s.dst, reply[:]); err != nil {
			return s.failWriteLocked(err)
		}
		return nil
	}
	// At most maxPendingLimitsReplies (64) * 41 B = 2,624 B <= sshChannelDataChunkSize.
	var batch [maxPendingLimitsReplies * sftpLimitsReplyWireLen]byte
	off := 0
	for _, reply := range s.pendingReplies {
		off += copy(batch[off:], reply[:])
	}
	s.pendingReplies = s.pendingReplies[:0]
	if _, err := writeAll(s.dst, batch[:off]); err != nil {
		return s.failWriteLocked(err)
	}
	return nil
}

func (s *sftpLimitsShim) Close() error {
	return s.dst.Close()
}
