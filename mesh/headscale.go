package mesh

import (
	"context"
	"errors"
	"time"
)

// setControlServer switches the coordination server URL ("" for official
// Tailscale or a validated https:// Headscale origin) via a crash-safe
// TailscaleResetPending transaction. Noli's Ed25519 identity, pairings, trusted
// LAN networks, and live LAN sessions remain completely untouched.
func (h *Node) setControlServer(rawURL string) error {
	if h.localOnly {
		return ErrLocalOnly
	}
	nextURL, err := normalizeControlURL(rawURL)
	if err != nil {
		return err
	}
	h.lifecycle.Lock()
	defer h.lifecycle.Unlock()
	h.settle()

	h.mu.Lock()
	if h.closed {
		h.mu.unlockQuiet()
		return ErrClosed
	}
	if h.disk.ResetPending {
		h.mu.unlockQuiet()
		return errors.New("local Tailscale reset is incomplete; retry Log out and reset first")
	}
	if h.disk.ControlURL == nextURL && !h.disk.TailscaleResetPending {
		h.mu.unlockQuiet()
		return nil
	}

	oldControlURL := h.disk.ControlURL
	oldResetPending := h.disk.TailscaleResetPending
	oldOutgoing := make(map[string]outgoingGrant, len(h.disk.Outgoing))
	for id, g := range h.disk.Outgoing {
		oldOutgoing[id] = g
	}
	oldPeers := clonePeersMap(h.disk.Peers)

	// Stage the control server switch atomically before wiping tailscale/.
	// Clear PeerID on EVERY Outgoing and Peers entry because Headscale assigns
	// small integer node IDs that can collide across control servers.
	h.disk.ControlURL = nextURL
	h.disk.TailscaleResetPending = true
	for id, g := range h.disk.Outgoing {
		g.PeerID = ""
		h.disk.Outgoing[id] = g
	}
	for id, p := range h.disk.Peers {
		p.PeerID = ""
		h.disk.Peers[id] = p
	}
	saveErr := h.store.save(h.disk)
	if saveErr != nil && !stateSaveCommitted(saveErr) {
		h.disk.ControlURL = oldControlURL
		h.disk.TailscaleResetPending = oldResetPending
		h.disk.Outgoing = oldOutgoing
		h.disk.Peers = oldPeers
		h.mu.unlockQuiet()
		return saveErr
	}

	// Quiesce Tailscale ONLY; leave live LAN listeners and sessions untouched.
	h.friendsEnabled = false
	if h.friends.State != "" {
		nextFriends := "off"
		if nextURL != "" {
			nextFriends = "unsupported"
		}
		h.resetFriendsLocked(nextFriends)
	}
	r := h.run
	var oldTS *tsSlot
	if r != nil {
		r.resetTailscaleDiscoveryStateLocked()
		if r.ts != nil {
			oldTS = r.ts
			r.ts = nil
			h.replacing = true
			h.closeConnectionsByTransportLocked(TransportTailscale, 0)
			r.closeMuxByTransport(TransportTailscale, false)
		}
	}
	h.udpPort = 0
	h.tsAuthURL = nil
	h.tsLastError = nil
	h.discoveryWarning = nil
	h.nonCGNATWarning = nil
	wantRestart := h.disk.Enabled && h.disk.TailscaleEnabled && !h.suspended
	if wantRestart {
		h.tsState = "starting"
	} else {
		h.tsState = "disabled"
	}
	if saveErr != nil {
		msg := saveErr.Error()
		h.lastError = &msg
	}
	h.rebuildPeersLocked()
	h.mu.Unlock()

	if oldTS != nil {
		oldTS.cancel()
		<-oldTS.started
		if oldTS.backend != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = oldTS.backend.logout(ctx)
			cancel()
		}
		h.stopTailscaleSlot(r, oldTS)
	}

	if clearErr := h.store.clearTailscale(); clearErr != nil {
		h.mu.Lock()
		h.replacing = false
		msg := clearErr.Error()
		h.tsState = "error"
		h.tsLastError = &msg
		h.mu.Unlock()
		return errors.Join(saveErr, clearErr)
	}

	h.mu.Lock()
	h.disk.TailscaleResetPending = false
	finalSaveErr := h.store.save(h.disk)
	if finalSaveErr != nil && !stateSaveCommitted(finalSaveErr) {
		h.disk.TailscaleResetPending = true
		h.replacing = false
		msg := finalSaveErr.Error()
		h.tsState = "error"
		h.tsLastError = &msg
		h.mu.Unlock()
		return errors.Join(saveErr, finalSaveErr)
	}
	if finalSaveErr != nil {
		msg := finalSaveErr.Error()
		h.lastError = &msg
	}
	shouldStart := !h.closed && wantRestart && h.disk.Enabled && h.disk.TailscaleEnabled && !h.suspended
	if !shouldStart {
		h.replacing = false
	}
	h.mu.Unlock()

	if shouldStart {
		r = h.ensureRun()
		h.startTailscaleSlot(r, h.newBackend(), false, nil)
	}
	return errors.Join(saveErr, finalSaveErr)
}

// tailscaleSignOut signs out of Tailscale/Headscale and wipes only the embedded
// tailscale/ state directory while preserving Noli's Ed25519 identity, pairings,
// ControlURL, trusted LAN networks, and live LAN sessions.
func (h *Node) tailscaleSignOut() error {
	if h.localOnly {
		return ErrLocalOnly
	}
	h.lifecycle.Lock()
	defer h.lifecycle.Unlock()
	h.settle()

	h.mu.Lock()
	if h.closed {
		h.mu.unlockQuiet()
		return ErrClosed
	}
	if h.disk.ResetPending {
		h.mu.unlockQuiet()
		return errors.New("local Tailscale reset is incomplete; retry Log out and reset first")
	}

	oldEnabled := h.disk.Enabled
	oldTSEnabled := h.disk.TailscaleEnabled
	oldResetPending := h.disk.TailscaleResetPending
	oldOutgoing := make(map[string]outgoingGrant, len(h.disk.Outgoing))
	for id, g := range h.disk.Outgoing {
		oldOutgoing[id] = g
	}
	oldPeers := clonePeersMap(h.disk.Peers)

	h.disk.TailscaleEnabled = false
	h.disk.TailscaleResetPending = true
	if !h.disk.LAN.Enabled {
		h.disk.Enabled = false
	}
	for id, g := range h.disk.Outgoing {
		g.PeerID = ""
		h.disk.Outgoing[id] = g
	}
	for id, p := range h.disk.Peers {
		p.PeerID = ""
		h.disk.Peers[id] = p
	}
	saveErr := h.store.save(h.disk)
	if saveErr != nil && !stateSaveCommitted(saveErr) {
		h.disk.Enabled = oldEnabled
		h.disk.TailscaleEnabled = oldTSEnabled
		h.disk.TailscaleResetPending = oldResetPending
		h.disk.Outgoing = oldOutgoing
		h.disk.Peers = oldPeers
		h.mu.unlockQuiet()
		return saveErr
	}

	h.friendsEnabled = false
	if h.friends.State != "" {
		nextFriends := "off"
		if h.disk.ControlURL != "" {
			nextFriends = "unsupported"
		}
		h.resetFriendsLocked(nextFriends)
	}
	r := h.run
	var oldTS *tsSlot
	var stopWholeRun *networkRun
	if r != nil {
		r.resetTailscaleDiscoveryStateLocked()
		if r.ts != nil {
			oldTS = r.ts
			r.ts = nil
			h.closeConnectionsByTransportLocked(TransportTailscale, 0)
			r.closeMuxByTransport(TransportTailscale, false)
		}
		if !h.disk.Enabled && r.lan == nil {
			stopWholeRun = r
			h.run = nil
			h.suspended = false
		}
	}
	h.udpPort = 0
	h.tsState = "disabled"
	h.tsAuthURL = nil
	h.tsLastError = nil
	h.discoveryWarning = nil
	h.nonCGNATWarning = nil
	if saveErr != nil {
		msg := saveErr.Error()
		h.lastError = &msg
	}
	h.rebuildPeersLocked()
	h.mu.Unlock()

	if oldTS != nil {
		oldTS.cancel()
		<-oldTS.started
		if oldTS.backend != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = oldTS.backend.logout(ctx)
			cancel()
		}
		h.stopTailscaleSlot(r, oldTS)
	}
	if stopWholeRun != nil {
		h.stopRun(stopWholeRun)
	}

	if clearErr := h.store.clearTailscale(); clearErr != nil {
		h.mu.Lock()
		msg := clearErr.Error()
		h.tsState = "error"
		h.tsLastError = &msg
		h.mu.Unlock()
		return errors.Join(saveErr, clearErr)
	}

	h.mu.Lock()
	h.disk.TailscaleResetPending = false
	finalSaveErr := h.store.save(h.disk)
	if finalSaveErr != nil && !stateSaveCommitted(finalSaveErr) {
		h.disk.TailscaleResetPending = true
		msg := finalSaveErr.Error()
		h.tsState = "error"
		h.tsLastError = &msg
		h.mu.Unlock()
		return errors.Join(saveErr, finalSaveErr)
	}
	if finalSaveErr != nil {
		msg := finalSaveErr.Error()
		h.lastError = &msg
	}
	h.mu.Unlock()
	return errors.Join(saveErr, finalSaveErr)
}

func (h *Node) enableWithAuthKey(authKey string) error {
	return h.enableInternal(false, authKey)
}
