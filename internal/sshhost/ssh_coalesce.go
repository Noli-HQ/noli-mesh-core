package sshhost

import (
	"io"
	"sync"
	"time"
)

const ptyCoalesceWindow = 2 * time.Millisecond

// streamCoalescer batches rapid bursts of terminal or exec output up to maxChunk
// bytes or a short idle window while flushing immediately on the first write
// after an idle period (0 ms interactive echo delay).
//
// Callers MUST call Close before signaling stream completion (e.g. output.Done)
// so any active timer goroutine is joined and buffered bytes are flushed before
// SSH exit-status / EOF is sent.
//
// Cancellation boundary: if dst.Write (ssh.Channel.Write) blocks inside
// x/crypto/ssh's remoteWin.reserve, channel.Close sends SSH_MSG_CHANNEL_CLOSE
// (unblocking a compliant peer that replies with SSH_MSG_CHANNEL_CLOSE), whereas
// an unresponsive peer holding an exhausted window is unblocked by SSH transport
// shutdown (context cancellation closing the underlying net.Conn).
type streamCoalescer struct {
	dst      io.Writer
	maxChunk int
	window   time.Duration
	now      func() time.Time

	mu        sync.Mutex
	buf       []byte
	lastFlush time.Time
	err       error
	closed    bool
	timer     *time.Timer
	timerGen  uint64
	timerWG   sync.WaitGroup
}

func newStreamCoalescer(dst io.Writer, maxChunk int) *streamCoalescer {
	return newStreamCoalescerWithConfig(dst, maxChunk, ptyCoalesceWindow, time.Now)
}

func newStreamCoalescerWithConfig(dst io.Writer, maxChunk int, window time.Duration, now func() time.Time) *streamCoalescer {
	return &streamCoalescer{
		dst:      dst,
		maxChunk: maxChunk,
		window:   window,
		now:      now,
		buf:      make([]byte, 0, maxChunk),
	}
}

func (c *streamCoalescer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.err != nil {
		return 0, c.err
	}
	if c.closed {
		return 0, io.ErrClosedPipe
	}
	if len(p) == 0 {
		return 0, nil
	}

	// Idle fast path: flush immediately with 0 ms timer wait so interactive
	// single-keystroke echo is never delayed.
	if len(c.buf) == 0 && (c.lastFlush.IsZero() || c.now().Sub(c.lastFlush) >= c.window) {
		n, err := writeChunked(c.dst, p, c.maxChunk)
		if err != nil {
			c.err = err
			return n, err
		}
		c.lastFlush = c.now()
		return len(p), nil
	}

	accepted := 0
	for len(p) > 0 {
		if len(c.buf) == 0 && len(p) >= c.maxChunk {
			c.stopTimerLocked()
			n, err := writeAll(c.dst, p[:c.maxChunk])
			if err != nil {
				c.err = err
				return accepted + n, err
			}
			c.lastFlush = c.now()
			p = p[c.maxChunk:]
			accepted += c.maxChunk
			continue
		}
		n := min(len(p), c.maxChunk-len(c.buf))
		c.buf = append(c.buf, p[:n]...)
		p = p[n:]
		accepted += n
		if len(c.buf) == c.maxChunk {
			c.stopTimerLocked()
			if err := c.flushLocked(); err != nil {
				return accepted, err
			}
		}
	}

	if len(c.buf) > 0 && c.timer == nil {
		c.timerGen++
		gen := c.timerGen
		c.timerWG.Add(1)
		c.timer = time.AfterFunc(c.window, func() { c.onTimer(gen) })
	}
	return accepted, nil
}

func (c *streamCoalescer) onTimer(gen uint64) {
	defer c.timerWG.Done()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.timerGen != gen {
		return
	}
	c.timer = nil
	_ = c.flushLocked()
}

func (c *streamCoalescer) stopTimerLocked() {
	c.timerGen++
	if c.timer == nil {
		return
	}
	if c.timer.Stop() {
		c.timerWG.Done()
	}
	c.timer = nil
}

func (c *streamCoalescer) flushLocked() error {
	if c.err != nil {
		c.buf = c.buf[:0]
		return c.err
	}
	if len(c.buf) == 0 {
		return nil
	}
	_, err := writeAll(c.dst, c.buf)
	c.buf = c.buf[:0]
	if err != nil {
		c.err = err
		return err
	}
	c.lastFlush = c.now()
	return nil
}

// Close stops and joins any pending timer goroutine, then synchronously flushes
// any buffered output. It is idempotent and safe to call multiple times.
func (c *streamCoalescer) Close() error {
	c.mu.Lock()
	c.closed = true
	c.stopTimerLocked()
	c.mu.Unlock()

	c.timerWG.Wait()

	c.mu.Lock()
	err := c.flushLocked()
	c.mu.Unlock()
	return err
}

func copyCoalesced(dst io.Writer, src io.Reader, maxChunk int) error {
	c := newStreamCoalescer(dst, maxChunk)
	buf := make([]byte, maxChunk)
	for {
		n, readErr := src.Read(buf)
		if n > 0 {
			if _, writeErr := c.Write(buf[:n]); writeErr != nil {
				_ = c.Close()
				return writeErr
			}
		}
		if readErr != nil {
			closeErr := c.Close()
			if closeErr != nil {
				return closeErr
			}
			if readErr == io.EOF {
				return nil
			}
			return readErr
		}
	}
}
