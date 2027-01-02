package mesh

import (
	"context"
	"runtime/debug"
	"sync"
)

// lifecycleLock serializes Enable, Disconnect, Logout, Close, Suspend, Resume,
// SetControlServer, TailscaleSignOut, and LAN config updates. Unlike sync.Mutex,
// acquisition can honour a deadline: Suspend runs on the OS's background
// allowance and must return when it expires.
type lifecycleLock struct {
	once sync.Once
	ch   chan struct{}
}

func (l *lifecycleLock) init() { l.once.Do(func() { l.ch = make(chan struct{}, 1) }) }

func (l *lifecycleLock) Lock() {
	l.init()
	l.ch <- struct{}{}
}

func (l *lifecycleLock) lockContext(ctx context.Context) error {
	l.init()
	select {
	case l.ch <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *lifecycleLock) Unlock() { <-l.ch }

// testHookAfterSettle runs, in tests only, right after settle, to force a
// retained sign-in to complete before the caller's transition.
var testHookAfterSettle func()

func (h *Node) settle() {
	h.mu.Lock()
	h.suspended = false
	stopping := h.stopping
	h.stopping = nil
	h.mu.unlockQuiet()
	if stopping != nil {
		<-stopping
	}
	if testHookAfterSettle != nil {
		testHookAfterSettle()
	}
}

// stopSuspendedLocked takes r out of service and stops it in the background,
// after any stop already in progress. Callers hold mu; the returned channel
// closes once every pending stop has finished.
func (h *Node) stopSuspendedLocked(r *networkRun) chan struct{} {
	h.run = nil
	if h.disk.TailscaleEnabled || h.tsState != "disabled" {
		h.tsState = "suspended"
	}
	h.tsAuthURL, h.tsLastError = nil, nil
	if h.disk.LAN.Enabled || h.lanState != "disabled" {
		h.lanState = "suspended"
	}
	h.lanLastError, h.lanPort = nil, 0
	h.lanCurrentNetworks = nil
	h.lastError = nil
	r.closeAllMux(true)
	h.closeConnectionsLocked()
	previous := h.stopping
	done := make(chan struct{})
	h.stopping = done
	reclaim := h.onSuspendReclaim
	if reclaim == nil {
		reclaim = debug.FreeOSMemory
	}
	go h.finishSuspendedStop(r, previous, done, reclaim)
	return done
}

func (h *Node) stopSuspendedRun(r *networkRun, previous, done chan struct{}) {
	defer close(done)
	if previous != nil {
		<-previous
	}
	h.stopRun(r)
}

func (h *Node) finishSuspendedStop(r *networkRun, previous, done chan struct{}, reclaim func()) {
	h.stopSuspendedRun(r, previous, done)
	r = nil
	previous = nil
	reclaim()
}

// keepWhileSuspended reports whether a suspended node keeps tsSlot alive in state.
func keepWhileSuspended(state string) bool {
	return state == "needs_login" || state == statePolicyRequiresLogs
}

// onUpdateWhileSuspendedLocked runs for every Tailscale backend update of the
// current run while the app is suspended. Callers hold mu.
func (h *Node) onUpdateWhileSuspendedLocked(r *networkRun, state string) bool {
	if !h.suspended || h.run != r || keepWhileSuspended(state) {
		return false
	}
	h.stopSuspendedLocked(r)
	return true
}

func (h *Node) suspend(ctx context.Context) error {
	if err := h.lifecycle.lockContext(ctx); err != nil {
		return ErrSuspendIncomplete
	}
	defer h.lifecycle.Unlock()
	h.mu.Lock()
	if h.closed {
		h.mu.unlockQuiet()
		return ErrClosed
	}
	h.suspended = true
	r := h.run
	var done chan struct{}
	var lanToStop *lanSlot
	changed := false
	if r != nil {
		if h.tsNeedsLoginLocked() || h.tsPolicyRefusedLocked() {
			// Keep tsSlot running for browser sign-in / terminal log-policy refusal,
			// but ALWAYS stop lanSlot immediately so no LAN sockets/mDNS survive in background.
			if r.lan != nil {
				lanToStop = r.lan
				r.lan = nil
				h.lanState = "suspended"
				h.lanPort = 0
				h.lanCurrentNetworks = nil
				h.closeConnectionsByTransportLocked(TransportLAN, 0)
				r.closeMuxByTransport(TransportLAN, false)
				changed = true
			}
			done = h.stopping
		} else {
			done = h.stopSuspendedLocked(r)
			changed = true
		}
	} else {
		done = h.stopping
	}
	if changed {
		h.mu.Unlock()
	} else {
		h.mu.unlockQuiet()
	}
	if lanToStop != nil {
		h.stopLANSlot(r, lanToStop)
	}
	if done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ErrSuspendIncomplete
	}
}

func (h *Node) resume() error {
	if h.localOnly {
		var td containerTeardown
		h.mu.Lock()
		if !h.closed {
			td = h.revalidateContainerLeasesLocked()
		}
		h.mu.unlockQuiet()
		td.execute()
		return ErrLocalOnly
	}
	h.lifecycle.Lock()
	defer h.lifecycle.Unlock()
	h.settle()
	var containerTD containerTeardown
	defer func() { containerTD.execute() }()
	h.mu.Lock()
	if h.closed {
		h.mu.unlockQuiet()
		return ErrClosed
	}
	containerTD = h.revalidateContainerLeasesLocked()
	h.suspended = false
	r := h.run
	if !h.disk.Enabled || h.disk.ResetPending || (!h.disk.LAN.Enabled && !h.disk.TailscaleEnabled && (r == nil || r.ts == nil)) {
		changed := false
		if h.tsState == "suspended" {
			h.tsState = "disabled"
			changed = true
		}
		if h.lanState == "suspended" {
			h.lanState = "disabled"
			changed = true
		}
		if !h.disk.LAN.Enabled && !h.disk.TailscaleEnabled && h.disk.Enabled {
			h.disk.Enabled = false
			_ = h.store.save(h.disk)
			changed = true
		}
		if changed {
			h.mu.Unlock()
		} else {
			h.mu.unlockQuiet()
		}
		return nil
	}
	wantLAN := h.disk.LAN.Enabled
	wantTS := h.disk.TailscaleEnabled
	if wantTS {
		if err := networkReady(); err != nil {
			h.mu.unlockQuiet()
			return err
		}
	}
	if r != nil && (r.ts != nil || r.lan != nil) {
		needTS := wantTS && r.ts == nil
		needLAN := wantLAN && r.lan == nil
		var tsBackend networkBackend
		if r.ts != nil {
			// tsSlot was retained (e.g. needs_login) or never suspended: invalidate
			// Android dedup state and kick tsnet.
			r.networkEpoch++
			r.notifiedGen = 0
			tsBackend = r.ts.backend
		}
		h.mu.unlockQuiet()
		if needTS {
			if err := h.finishPendingTailscaleReset(); err != nil {
				return err
			}
		}
		if needLAN {
			h.startLANSlot(r)
		}
		if needTS {
			h.startTailscaleSlot(r, h.newBackend(), false, nil)
		} else if tsBackend != nil {
			return tsBackend.networkChanged()
		}
		return nil
	}
	h.mu.unlockQuiet()

	if wantTS {
		if err := h.finishPendingTailscaleReset(); err != nil {
			return err
		}
	}
	run := h.ensureRun()
	if wantLAN {
		h.startLANSlot(run)
	}
	if wantTS {
		h.startTailscaleSlot(run, h.newBackend(), false, nil)
	}
	return nil
}
