package desktop

import (
	"bufio"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

const bridgeBufferSize = 128 << 10

var bridgeBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, bridgeBufferSize)
		return &buf
	},
}

type prefixConn struct {
	net.Conn
	drained atomic.Bool
	mu      sync.Mutex
	prefix  []byte
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if !c.drained.Load() {
		c.mu.Lock()
		if len(c.prefix) > 0 {
			n := copy(p, c.prefix)
			clear(c.prefix[:n])
			c.prefix = c.prefix[n:]
			if len(c.prefix) == 0 {
				c.prefix = nil
				c.drained.Store(true)
			}
			c.mu.Unlock()
			return n, nil
		}
		c.drained.Store(true)
		c.mu.Unlock()
	}
	return c.Conn.Read(p)
}

func unwrapBufferedConn(conn net.Conn, reader *bufio.Reader) net.Conn {
	if reader == nil || reader.Buffered() == 0 {
		return conn
	}
	prefix := make([]byte, reader.Buffered())
	_, _ = io.ReadFull(reader, prefix)
	return &prefixConn{Conn: conn, prefix: prefix}
}

func isCanonicalInstanceID(id string) bool {
	if len(id) != 64 {
		return false
	}
	for i := range len(id) {
		c := id[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}

func readLine(reader *bufio.Reader, limit int) ([]byte, error) {
	return readLineInto(reader, nil, limit)
}

func readLineInto(reader *bufio.Reader, dst []byte, limit int) ([]byte, error) {
	result := dst[:0]
	for {
		part, err := reader.ReadSlice('\n')
		if len(result)+len(part) > limit {
			clear(result)
			return nil, errors.New("message too large")
		}
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			clear(result)
			return nil, errors.New("incomplete message")
		}
		need := len(result) + len(part)
		if cap(result) < need {
			newCap := cap(result) * 2
			if err == nil {
				newCap = need
			} else if newCap < need {
				newCap = need
			}
			if newCap > limit {
				newCap = limit
			}
			grown := make([]byte, len(result), newCap)
			copy(grown, result)
			clear(result)
			result = grown
		}
		result = append(result, part...)
		if err == nil {
			return result, nil
		}
	}
}

type onlyReader struct{ io.Reader }
type onlyWriter struct{ io.Writer }

func copyPooled(dst io.Writer, src io.Reader) (int64, error) {
	bufp := bridgeBufPool.Get().(*[]byte)
	buf := *bufp
	defer func() {
		clear(buf)
		bridgeBufPool.Put(bufp)
	}()
	return io.CopyBuffer(onlyWriter{dst}, onlyReader{src}, buf)
}

func bridge(left net.Conn, right net.Conn) {
	done := make(chan struct{}, 1)
	go func() { copyPooled(left, right); left.Close(); right.Close(); done <- struct{}{} }()
	copyPooled(right, left)
	left.Close()
	right.Close()
	<-done
}
