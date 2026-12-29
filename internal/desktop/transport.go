package desktop

import (
	"bufio"
	"errors"
	"io"
	"net"
)

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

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

func bridge(left net.Conn, right net.Conn) {
	done := make(chan struct{}, 1)
	go func() { io.Copy(left, right); left.Close(); right.Close(); done <- struct{}{} }()
	io.Copy(right, left)
	left.Close()
	right.Close()
	<-done
}
