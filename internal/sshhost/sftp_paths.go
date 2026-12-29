package sshhost

import (
	"encoding/binary"
	"io"
)

const (
	// Longer than any path request a real client sends; pkg/sftp's own limit is 256 KiB.
	maxSFTPPathPacket = 256 << 10

	// Inline buffer size for path-bearing SFTP packets. Covers typical path
	// requests with 0 heap allocations; larger packets fall back to heap slices.
	sftpPathInlineBufSize = 4096
)

// sftpDrivePaths lets an SFTP client name a file on Windows as people write it,
// C:/Users/me or C:\Users\me, and not only as /C:/Users/me: `scp file pc:C:/tmp/`
// sends the former. pkg/sftp reads a path without a leading slash as relative to
// the home folder, so this puts the slash in front of a drive's path before the
// server sees the request. Everything else passes through untouched.
type sftpDrivePaths struct {
	io.ReadWriteCloser
	// ready is what the server reads next; body is how much of the current packet
	// then comes straight from the client.
	ready       []byte
	body        uint32
	passthrough bool
	inErr       error
	header      [5]byte
	scratch     [sftpPathInlineBufSize]byte
	out         [sftpPathInlineBufSize + 5 + 2]byte // 5 B header + body + up to 2 added '/' bytes
}

func newSFTPDrivePaths(stream io.ReadWriteCloser) *sftpDrivePaths {
	return &sftpDrivePaths{ReadWriteCloser: stream}
}

func (s *sftpDrivePaths) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if len(s.ready) > 0 {
			n := copy(p, s.ready)
			s.ready = s.ready[n:]
			return n, nil
		}
		if s.inErr != nil {
			return 0, s.inErr
		}
		if s.passthrough {
			n, err := s.ReadWriteCloser.Read(p)
			if err != nil {
				s.inErr = err
			}
			return n, err
		}
		if s.body > 0 {
			if uint64(len(p)) > uint64(s.body) {
				p = p[:s.body]
			}
			n, err := s.ReadWriteCloser.Read(p)
			s.body -= uint32(n)
			if err != nil {
				s.inErr = err
			}
			return n, err
		}
		if err := s.next(); err != nil {
			return 0, err
		}
	}
}

// next reads a packet's 4-byte length prefix first (preserving pkg/sftp
// receive-bound parity without blocking for a 5th byte on length == 0 or
// > 256 KiB), then reads the type byte and rewrites drive paths when needed.
func (s *sftpDrivePaths) next() error {
	n, err := io.ReadFull(s.ReadWriteCloser, s.header[:4])
	if err != nil {
		if n > 0 {
			s.ready = s.header[:n]
			s.inErr = normalizeReadFullErr(err)
			return nil
		}
		s.inErr = err
		return err
	}
	length := binary.BigEndian.Uint32(s.header[:4])
	if length == 0 || length > maxSFTPPathPacket {
		// Malformed or oversized length: pass the 4-byte prefix and all subsequent
		// bytes straight through so pkg/sftp rejects immediately without waiting for byte 5.
		s.ready = s.header[:4]
		s.passthrough = true
		s.body = 0
		return nil
	}
	if _, err := io.ReadFull(s.ReadWriteCloser, s.header[4:5]); err != nil {
		s.ready = s.header[:4]
		s.inErr = normalizeReadFullErr(err)
		return nil
	}
	paths := sftpPathCount(s.header[4])
	if paths == 0 {
		s.ready, s.body = s.header[:5], length-1
		return nil
	}
	bodyLen := int(length - 1)
	var packet, dst []byte
	if bodyLen <= len(s.scratch) {
		packet = s.scratch[:bodyLen]
		dst = s.out[:5]
	} else {
		packet = make([]byte, bodyLen)
		dst = make([]byte, 5, 5+bodyLen+paths)
	}
	if bodyLen > 0 {
		if _, err := io.ReadFull(s.ReadWriteCloser, packet); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			s.inErr = err
			return err
		}
	}
	dst = appendWithDriveSlashes(dst, s.header[4], packet, paths)
	binary.BigEndian.PutUint32(dst[:4], uint32(len(dst)-4))
	dst[4] = s.header[4]
	s.ready = dst
	return nil
}

const sftpExtended = 200

// sftpPathCount is how many paths follow the request ID of a packet of this type
// (draft-ietf-secsh-filexfer-02); for an extended request, at most.
func sftpPathCount(kind byte) int {
	switch kind {
	case 3, 7, 9, 11, 13, 14, 15, 16, 17, 19: // open, lstat, setstat, opendir, remove, mkdir, rmdir, realpath, stat, readlink
		return 1
	case 18, 20, sftpExtended: // rename, symlink
		return 2
	default:
		return 0
	}
}

func appendWithDriveSlashes(result []byte, kind byte, packet []byte, paths int) []byte {
	if len(packet) < 4 {
		return append(result, packet...)
	}
	result = append(result, packet[:4]...)
	packet = packet[4:]
	if kind == sftpExtended {
		name, rest, ok := nextSFTPBytes(packet)
		if !ok {
			return append(result, packet...)
		}
		packet = rest
		result = appendSFTPBytes(result, name, false)
		switch string(name) {
		case "posix-rename@openssh.com", "hardlink@openssh.com":
		case "statvfs@openssh.com":
			paths = 1
		default:
			return append(result, packet...)
		}
	}
	for range paths {
		path, rest, ok := nextSFTPBytes(packet)
		if !ok {
			break
		}
		packet = rest
		result = appendSFTPBytes(result, path, isDrivePath(path))
	}
	return append(result, packet...)
}

func nextSFTPBytes(packet []byte) (value, rest []byte, ok bool) {
	if len(packet) < 4 {
		return nil, packet, false
	}
	length := binary.BigEndian.Uint32(packet)
	if uint64(length) > uint64(len(packet)-4) {
		return nil, packet, false
	}
	return packet[4 : 4+length], packet[4+length:], true
}

func appendSFTPBytes(dst, value []byte, prefixSlash bool) []byte {
	length := uint32(len(value))
	if prefixSlash {
		length++
	}
	dst = binary.BigEndian.AppendUint32(dst, length)
	if prefixSlash {
		dst = append(dst, '/')
	}
	return append(dst, value...)
}

// isDrivePath: "C:", "C:/x" or "C:\x". "C:x" is relative to a drive's own
// current folder, which a session doesn't have.
func isDrivePath(path []byte) bool {
	if len(path) < 2 || path[1] != ':' {
		return false
	}
	letter := path[0] | 0x20
	return letter >= 'a' && letter <= 'z' && (len(path) == 2 || path[2] == '/' || path[2] == '\\')
}
