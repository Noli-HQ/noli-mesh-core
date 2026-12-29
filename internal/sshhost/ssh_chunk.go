package sshhost

import "io"

const (
	// SSH_MSG_CHANNEL_DATA carries a 9-byte payload header (type + peer ID + data len).
	// When the peer's channel max packet is at least 32,720 B, SSH packet framing
	// (4 B length + 1 B padlen + 6 B padding + 16 B AEAD tag for AES-GCM and
	// ChaCha20-Poly1305) turns 32,720 B into a 32,756 B wire packet (<= 2 * 16,384 B
	// TLS 1.3 records), eliminating tiny trailing records.
	sshChannelDataChunkSize = 32720

	// SSH_MSG_CHANNEL_EXTENDED_DATA adds a 4-byte data_type_code (13-byte header),
	// so 32,716 B yields the same 32,756 B wire packet (<= 2 * 16,384 B).
	sshChannelExtendedDataChunkSize = 32716
)

func writeAll(w io.Writer, p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n, err := w.Write(p)
	if err != nil {
		return n, err
	}
	if n != len(p) {
		return n, io.ErrShortWrite
	}
	return n, nil
}

func writeChunked(w io.Writer, p []byte, maxChunk int) (int, error) {
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxChunk {
			chunk = chunk[:maxChunk]
		}
		n, err := writeAll(w, chunk)
		total += n
		if err != nil {
			return total, err
		}
		p = p[len(chunk):]
	}
	return total, nil
}

// chunkedWriter caps each underlying Write call at maxChunk bytes.
// It intentionally implements only io.Writer (not io.ReaderFrom).
type chunkedWriter struct {
	w        io.Writer
	maxChunk int
}

func (c chunkedWriter) Write(p []byte) (int, error) {
	return writeChunked(c.w, p, c.maxChunk)
}
