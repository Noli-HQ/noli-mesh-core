package mesh

import (
	"bytes"
	"context"
	"encoding/json"
	"sync"
	"time"
)

// stateMutex is Node.mu. Every status-visible field is written under it, so
// waking status waiters on each loud Unlock observes every change without a
// notification call at each mutation site. Pure reads and internal bookkeeping
// release with unlockQuiet. The wake channel exists only while someone waits.
type stateMutex struct {
	sync.Mutex
	wake chan struct{}
}

func (m *stateMutex) notifyLocked() {
	if m.wake != nil {
		close(m.wake)
		m.wake = nil
	}
}

func (m *stateMutex) Unlock() {
	m.notifyLocked()
	m.Mutex.Unlock()
}

// changedLocked returns a channel closed by the next notification (Unlock or
// notifyLocked). The caller then releases with unlockQuiet so that its own
// unlock does not wake it.
func (m *stateMutex) changedLocked() <-chan struct{} {
	if m.wake == nil {
		m.wake = make(chan struct{})
	}
	return m.wake
}

func (m *stateMutex) unlockQuiet() { m.Mutex.Unlock() }

// nextPairDeadlineLocked is the next moment a pairing changes on its own
// (expires, or leaves the list), or zero when none can.
func (h *Node) nextPairDeadlineLocked() time.Time {
	var next int64
	for _, p := range h.pairs {
		at := p.view.ExpiresMS + int64(pairLifetime/time.Millisecond)
		if p.view.State == "pending" || p.view.State == "approved" {
			at = p.view.ExpiresMS
		}
		if next == 0 || at < next {
			next = at
		}
	}
	if next == 0 {
		return time.Time{}
	}
	return time.UnixMilli(next)
}

func (h *Node) waitStatus(ctx context.Context, after uint64) (Status, uint64, error) {
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		h.mu.Lock()
		if h.closed {
			h.mu.unlockQuiet()
			return Status{}, 0, ErrClosed
		}
		s, expired := h.statusLocked()
		key, err := json.Marshal(s)
		if err != nil {
			if expired {
				h.mu.Unlock()
			} else {
				h.mu.unlockQuiet()
			}
			return Status{}, 0, err
		}
		bumped := !bytes.Equal(key, h.eventKey)
		if bumped {
			h.eventSeq++
			h.eventKey = key
		}
		if seq := h.eventSeq; seq != after {
			// Only wake other waiters when this call advanced the snapshot or
			// expired a pairing; returning an already-numbered snapshot for a
			// stale sequence must not wake parked waiters.
			if bumped || expired {
				h.mu.Unlock()
			} else {
				h.mu.unlockQuiet()
			}
			return s, seq, nil
		}
		if bumped || expired {
			h.mu.notifyLocked()
		}
		deadline := h.nextPairDeadlineLocked()
		changed := h.mu.changedLocked()
		h.mu.unlockQuiet()
		var expiry <-chan time.Time
		if !deadline.IsZero() {
			if timer == nil {
				timer = time.NewTimer(time.Until(deadline))
			} else {
				timer.Reset(time.Until(deadline))
			}
			expiry = timer.C
		}
		select {
		case <-changed:
		case <-expiry:
		case <-ctx.Done():
			return Status{}, 0, ctx.Err()
		}
	}
}
