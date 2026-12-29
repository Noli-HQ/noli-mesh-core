package sshhost

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/pkg/sftp"
)

type readOnlyStream struct{ io.Reader }

func (readOnlyStream) Write(p []byte) (int, error) { return len(p), nil }
func (readOnlyStream) Close() error                { return nil }

func sftpPacket(kind byte, parts ...any) []byte {
	body := []byte{kind}
	for _, part := range parts {
		switch part := part.(type) {
		case int:
			body = binary.BigEndian.AppendUint32(body, uint32(part))
		case string:
			body = append(binary.BigEndian.AppendUint32(body, uint32(len(part))), part...)
		case []byte:
			body = append(body, part...)
		}
	}
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
}

func TestSFTPDrivePathsGetTheirSlash(t *testing.T) {
	attributes := []byte{0, 0, 0, 0}
	cases := []struct {
		name      string
		sent, got []byte
	}{
		{"init", sftpPacket(1, 3), sftpPacket(1, 3)},
		{"open", sftpPacket(3, 7, "C:/a b", 1, attributes), sftpPacket(3, 7, "/C:/a b", 1, attributes)},
		{"backslashes", sftpPacket(17, 7, `d:\x\y`), sftpPacket(17, 7, `/d:\x\y`)},
		{"bare drive", sftpPacket(16, 7, "C:"), sftpPacket(16, 7, "/C:")},
		{"already absolute", sftpPacket(16, 7, "/C:/x"), sftpPacket(16, 7, "/C:/x")},
		{"relative", sftpPacket(17, 7, "notes/C:/x"), sftpPacket(17, 7, "notes/C:/x")},
		{"drive-relative", sftpPacket(17, 7, "C:x"), sftpPacket(17, 7, "C:x")},
		{"not a drive", sftpPacket(17, 7, "é:/x"), sftpPacket(17, 7, "é:/x")},
		{"rename", sftpPacket(18, 7, "C:/a", "b"), sftpPacket(18, 7, "/C:/a", "b")},
		{"symlink", sftpPacket(20, 7, "a", "C:/b"), sftpPacket(20, 7, "a", "/C:/b")},
		{"posix rename", sftpPacket(200, 7, "posix-rename@openssh.com", "C:/a", "C:/b"), sftpPacket(200, 7, "posix-rename@openssh.com", "/C:/a", "/C:/b")},
		{"unknown extension", sftpPacket(200, 7, "other@example.com", "C:/a"), sftpPacket(200, 7, "other@example.com", "C:/a")},
		// A handle or data that looks like a path isn't one.
		{"read", sftpPacket(5, 7, "C:/a", 0, 0, 9), sftpPacket(5, 7, "C:/a", 0, 0, 9)},
		{"write", sftpPacket(6, 7, "1", 0, 0, "C:/a"), sftpPacket(6, 7, "1", 0, 0, "C:/a")},
		{"truncated path", sftpPacket(17, 7, []byte{0, 0, 0, 99, 'C', ':'}), sftpPacket(17, 7, []byte{0, 0, 0, 99, 'C', ':'})},
		{"empty body", sftpPacket(17), sftpPacket(17)},
	}
	var sent, want []byte
	for _, c := range cases {
		got, err := io.ReadAll(newSFTPDrivePaths(readOnlyStream{bytes.NewReader(c.sent)}))
		if err != nil || !bytes.Equal(got, c.got) {
			t.Errorf("%s: %x %v, want %x", c.name, got, err, c.got)
		}
		sent, want = append(sent, c.sent...), append(want, c.got...)
	}
	// Packets arrive split and joined in any way.
	got, err := io.ReadAll(newSFTPDrivePaths(readOnlyStream{iotest.OneByteReader(bytes.NewReader(sent))}))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("byte by byte: %v", err)
	}
	for _, malformed := range [][]byte{{0, 0, 0, 0, 17}, {0, 0}, {0xff, 0xff, 0xff, 0xff, 17, 1, 2}, sent[:len(sent)-1]} {
		if _, err := io.ReadAll(newSFTPDrivePaths(readOnlyStream{bytes.NewReader(malformed)})); err != nil && err != io.ErrUnexpectedEOF {
			t.Fatalf("%x: %v", malformed, err)
		}
	}
}

// A real client and server work the same with the rewriting between them.
func TestSFTPDrivePathsCarryRealTransfers(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dir := t.TempDir()
	served := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			served <- err
			return
		}
		defer conn.Close()
		server, err := sftp.NewServer(newSFTPDrivePaths(conn), sftp.WithServerWorkingDirectory(dir))
		if err == nil {
			err = server.Serve()
		}
		served <- err
	}()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client, err := sftp.NewClientPipe(conn, conn)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("C:/looks/like/a/path\n"), 50_000)
	file, err := client.Create("upload")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.ReadFrom(bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(dir, "upload")); err != nil || !bytes.Equal(data, payload) {
		t.Fatalf("upload: %d bytes, %v", len(data), err)
	}
	opened, err := client.Open("upload")
	if err != nil {
		t.Fatal(err)
	}
	if data, err := io.ReadAll(opened); err != nil || !bytes.Equal(data, payload) {
		t.Fatalf("download: %d bytes, %v", len(data), err)
	}
	client.Close()
	if err := <-served; err != nil {
		t.Fatal(err)
	}
}

func referenceWithDriveSlashes(kind byte, packet []byte, paths int) []byte {
	result := make([]byte, 0, len(packet)+paths)
	take := func(n int) bool {
		if len(packet) < n {
			return false
		}
		result, packet = append(result, packet[:n]...), packet[n:]
		return true
	}
	next := func() (string, bool) {
		if len(packet) < 4 {
			return "", false
		}
		length := binary.BigEndian.Uint32(packet)
		if uint64(length) > uint64(len(packet)-4) {
			return "", false
		}
		value := string(packet[4 : 4+length])
		packet = packet[4+length:]
		return value, true
	}
	put := func(value string) {
		result = binary.BigEndian.AppendUint32(result, uint32(len(value)))
		result = append(result, value...)
	}
	if !take(4) {
		return append(result, packet...)
	}
	if kind == sftpExtended {
		name, ok := next()
		if !ok {
			return append(result, packet...)
		}
		put(name)
		switch name {
		case "posix-rename@openssh.com", "hardlink@openssh.com":
		case "statvfs@openssh.com":
			paths = 1
		default:
			return append(result, packet...)
		}
	}
	for range paths {
		path, ok := next()
		if !ok {
			break
		}
		if isDrivePath([]byte(path)) {
			path = "/" + path
		}
		put(path)
	}
	return append(result, packet...)
}

func TestSFTPDrivePathsDifferentialAndBoundaryLengths(t *testing.T) {
	// Test exact inline buffer boundaries: bodyLen = 4095, 4096, 4097 (plus 2-path expansion).
	makeStatWithBodyLen := func(bodyLen int) []byte {
		// body = reqID(4) + pathLen(4) + path(bodyLen-8)
		path := "C:/" + strings.Repeat("a", bodyLen-8-3)
		return sftpPacket(17, 42, path)
	}
	makeRenameWithBodyLen := func(bodyLen int) []byte {
		// body = reqID(4) + len1(4) + p1 + len2(4) + p2
		rem := bodyLen - 12
		half := rem / 2
		p1 := "C:/" + strings.Repeat("x", half-3)
		p2 := `D:\` + strings.Repeat("y", rem-half-3)
		return sftpPacket(18, 99, p1, p2)
	}

	frames := [][]byte{
		makeStatWithBodyLen(4095),
		makeStatWithBodyLen(4096),
		makeStatWithBodyLen(4097),
		makeRenameWithBodyLen(4095),
		makeRenameWithBodyLen(4096),
		makeRenameWithBodyLen(4097),
		sftpPacket(sftpExtended, 7, "statvfs@openssh.com", "C:/vol", "D:/ignored"),
		sftpPacket(sftpExtended, 7, "hardlink@openssh.com", `C:\src`, `E:\dst`),
		sftpPacket(17, 7, []byte{0, 0, 0, 99, 'C', ':'}), // malformed inner path length
		sftpPacket(18, 7, "C:/a", []byte{0, 0}),          // truncated second path length
		sftpPacket(17),                                   // empty body (length == 1)
		// Two-drive-path rename at exact maxSFTPPathPacket (256 KiB): adding two '/' grows
		// rewritten length to 256 KiB + 2 cleanly without panic or truncation.
		makeRenameWithBodyLen(maxSFTPPathPacket - 1),
	}

	for i, frame := range frames {
		length := binary.BigEndian.Uint32(frame[:4])
		kind := frame[4]
		body := frame[5:]
		if int(length-1) != len(body) {
			t.Fatalf("case %d: invalid test frame", i)
		}
		refBody := referenceWithDriveSlashes(kind, body, sftpPathCount(kind))
		want := binary.BigEndian.AppendUint32(nil, uint32(len(refBody)+1))
		want = append(want, kind)
		want = append(want, refBody...)

		got, err := io.ReadAll(newSFTPDrivePaths(readOnlyStream{bytes.NewReader(frame)}))
		if err != nil {
			t.Fatalf("case %d (bodyLen=%d): ReadAll err=%v", i, len(body), err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("case %d (bodyLen=%d): output mismatch (got len %d, want len %d)", i, len(body), len(got), len(want))
		}
	}
}

func TestSFTPDrivePathsReceiveBoundParityAndStickyErrors(t *testing.T) {
	// 1. 4-byte malformed length on an open pipe returns immediately without waiting for byte 5.
	for _, prefix := range [][]byte{{0, 0, 0, 0}, {0xff, 0xff, 0xff, 0xff}} {
		serverEnd, clientEnd := net.Pipe()
		dp := newSFTPDrivePaths(serverEnd)

		go func() {
			_, _ = clientEnd.Write(prefix)
		}()

		buf := make([]byte, 4)
		done := make(chan error, 1)
		go func() {
			_, err := io.ReadFull(dp, buf)
			done <- err
		}()
		select {
		case err := <-done:
			if err != nil || !bytes.Equal(buf, prefix) {
				t.Fatalf("prefix %x: got %x err=%v", prefix, buf, err)
			}
		case <-time.After(time.Second):
			t.Fatalf("sftpDrivePaths blocked waiting for 5th byte on %x", prefix)
		}
		serverEnd.Close()
		clientEnd.Close()
	}

	// 2. Lone 4-byte header followed by EOF delivers the 4 bytes then io.EOF.
	lone := []byte{0, 0, 0, 5}
	dp := newSFTPDrivePaths(readOnlyStream{bytes.NewReader(lone)})
	got, err := io.ReadAll(dp)
	if err != nil || !bytes.Equal(got, lone) {
		t.Fatalf("lone 4-byte header: got %x err=%v, want %x nil", got, err, lone)
	}

	// 3. Truncated body on a path packet maps clean EOF -> io.ErrUnexpectedEOF and stays sticky.
	trunc := []byte{0, 0, 0, 10, 17} // valid header claiming 9 body bytes, followed by immediate EOF
	dpTrunc := newSFTPDrivePaths(readOnlyStream{bytes.NewReader(trunc)})
	if _, err := dpTrunc.Read(make([]byte, 16)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated body first Read: got %v, want %v", err, io.ErrUnexpectedEOF)
	}
	if _, err := dpTrunc.Read(make([]byte, 16)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated body sticky Read: got %v, want %v", err, io.ErrUnexpectedEOF)
	}
}

type repeatingReader struct {
	data []byte
	pos  int
}

func (r *repeatingReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		r.pos = 0
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}

func TestSFTPDrivePathsZeroAllocs(t *testing.T) {
	pkt := sftpPacket(18, 7, `C:\Users\alice\work\file.txt`, `D:/backup/file.txt`)
	wantLen := len(sftpPacket(18, 7, `/C:\Users\alice\work\file.txt`, `/D:/backup/file.txt`))
	src := &repeatingReader{data: pkt}
	dp := newSFTPDrivePaths(readOnlyStream{src})
	buf := make([]byte, wantLen)

	// Warm up once, then verify 0 allocs/op across steady-state packet rewrites.
	if _, err := io.ReadFull(dp, buf); err != nil {
		t.Fatal(err)
	}
	allocs := testing.AllocsPerRun(1000, func() {
		if _, err := io.ReadFull(dp, buf); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("sftpDrivePaths allocated %.2f allocs/op, want 0", allocs)
	}
}

func BenchmarkSFTPDrivePaths(b *testing.B) {
	pkt := sftpPacket(18, 7, `C:\Users\alice\work\file.txt`, `D:/backup/file.txt`)
	wantLen := len(sftpPacket(18, 7, `/C:\Users\alice\work\file.txt`, `/D:/backup/file.txt`))
	src := &repeatingReader{data: pkt}
	dp := newSFTPDrivePaths(readOnlyStream{src})
	buf := make([]byte, wantLen)

	b.ReportAllocs()
	b.SetBytes(int64(wantLen))
	b.ResetTimer()
	for range b.N {
		if _, err := io.ReadFull(dp, buf); err != nil {
			b.Fatal(err)
		}
	}
}
