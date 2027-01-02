// Package mesh owns Noli identity, directional trust, pairing and authenticated
// streams. Host execution and local IPC are supplied by desktop adapters.
package mesh

import (
	"context"
	"crypto"
	"errors"
	"net"
	"time"
)

// Host supplies desktop capabilities after the core has authenticated and
// registered the connection. Revoke, reset and shutdown close these connections.
// A nil Host exposes neither RPC ingress nor SSH execution.
type Host interface {
	DialIngress(context.Context) (net.Conn, error)
	// ReserveSSH bounds concurrent handshakes before CONNECT is acknowledged.
	ReserveSSH() (release func(), ok bool)
	ServeSSH(context.Context, net.Conn, crypto.PrivateKey)
}

// ContextHost is optional and never exposes ordinary RPC ingress. Platforms
// without a scoped endpoint do not implement it; Host remains unchanged.
type ContextHost interface {
	DialContextIngress(context.Context) (net.Conn, error)
}

// Stable error identities for adapters that map failures to codes. Messages are
// static application text; callers may show them but must not parse them.
var (
	ErrOffline          = errors.New("Tailscale is offline; connect and retry")
	ErrNotPaired        = errors.New("outgoing paired server required")
	ErrStateInUse       = errors.New("mesh state already in use")
	ErrClosed           = errors.New("mesh helper is closing")
	ErrControllerOnly   = errors.New("not available on a controller-only node")
	ErrPeerNotFound     = errors.New("discover an online Noli peer first")
	ErrPairingLimit     = errors.New("too many pairing requests; wait for expiry")
	ErrServerNotReady   = errors.New("paired server is not reachable yet")
	ErrPairingNotActive = errors.New("pairing request is not active")
	// ErrInvalidRole: approval and SetRole need a controller role from the
	// closed set RoleControl, RoleControlFleetSync, RoleControlNoSSH.
	ErrInvalidRole = errors.New("controller role must be control, control_fleet_sync or control_no_ssh")
	// ErrSuspendIncomplete: the embedded node did not stop within Suspend's
	// deadline. It keeps stopping; the next Resume, Enable, Logout or Close
	// waits for it.
	ErrSuspendIncomplete = errors.New("embedded Tailscale is still stopping")
	// ErrSSHUnsupported: the paired server's helper has no SSH execution and
	// answers 501 to SSH routes, as Windows helpers before 0.2.1 do.
	ErrSSHUnsupported = errors.New("the paired server's operating system does not support SSH")
	// ErrSSHNotGranted: the paired server holds a grant for this controller
	// whose role excludes SSH (RoleControlNoSSH) and answers SSH routes 409.
	// The grant still allows RPC, so pairing again with the same role is not
	// the remedy; only the server's owner can grant another role.
	ErrSSHNotGranted = errors.New("the paired server does not allow SSH for this device")
	// ErrDenied: the paired server answered the tunnel request but refused
	// this controller (HTTP 403): it holds no grant for this key, because it
	// revoked it or never approved it. Retrying cannot succeed; only pairing
	// again can. A server that is offline, stopping or unreachable is never
	// reported this way.
	ErrDenied = errors.New("the paired server refused this device; pair with it again")
	// ErrLocalOnly: the helper was started with --local-only (managed policy
	// forbids remote Mesh networking). Only local identity and local container
	// operations are permitted.
	ErrLocalOnly = errors.New("remote mesh networking is disabled in local-only mode")
)

// IsStorageError reports whether err is a failure to persist mesh state.
func IsStorageError(err error) bool {
	var saveErr *stateSaveError
	return errors.As(err, &saveErr)
}

// Open opens a full node: it listens for authenticated peers, accepts incoming
// comparison pairing and, through host, serves RPC/SSH ingress.
func Open(dir, name string, host Host, options ...Option) (*Node, error) {
	return openNode(dir, name, host, false, options)
}

// OpenController opens a controller-only node. It never listens on the mesh
// port, so it accepts no pairing, discovery, RPC, context or SSH connections; it
// runs no unsolicited background discovery; it refuses approval, revocation,
// context reads and SSH. It can discover on request (probing online and known
// peers first within an 8 s foreground budget, followed by a bounded background
// check for offline-flagged peers that updates WaitStatus), pair outward with
// explicit approval on the server and confirmation here, and dial
// already-paired servers. State that holds incoming controller grants is
// refused.
func OpenController(dir, name string, options ...Option) (*Node, error) {
	return openNode(dir, name, nil, true, options)
}

func (h *Node) Status() Status                { return h.status() }
func (h *Node) Enable(interactive bool) error { return h.enable(interactive) }
func (h *Node) Disconnect() error             { return h.disconnect() }
func (h *Node) Logout() error                 { return h.logout() }

// SetControlServer switches the coordination server URL ("" for official
// Tailscale or a validated https:// Headscale origin) via a crash-safe
// TailscaleResetPending transaction while preserving identity, pairings, and
// active LAN sessions.
func (h *Node) SetControlServer(rawURL string) error { return h.setControlServer(rawURL) }

// TailscaleSignOut signs out of Tailscale/Headscale and wipes only the embedded
// tailscale/ state directory while preserving identity, pairings, ControlURL,
// trusted LAN networks, and live LAN sessions.
func (h *Node) TailscaleSignOut() error { return h.tailscaleSignOut() }

// EnableWithAuthKey enrolls the embedded Tailscale/Headscale backend using a
// one-shot pre-auth key (never persisted or logged) without disturbing LAN.
func (h *Node) EnableWithAuthKey(authKey string) error { return h.enableWithAuthKey(authKey) }

// SetLANEnabled enables or disables local LAN-direct transport independently of
// Tailscale/Headscale.
func (h *Node) SetLANEnabled(enabled bool) error { return h.setLANEnabled(enabled) }

// TrustLANNetwork explicitly trusts a currently detected physical LAN network
// fingerprint (rejecting Windows Public profiles).
func (h *Node) TrustLANNetwork(fingerprintID, label string) error {
	return h.trustLANNetwork(fingerprintID, label)
}

// ForgetLANNetwork removes a trusted LAN network and fails closed if active.
func (h *Node) ForgetLANNetwork(fingerprintID string) error {
	return h.forgetLANNetwork(fingerprintID)
}

// OpenPairingWindow opens an AirDrop-style timed LAN pairing window (default
// 5 min, max 15 min) bound to the current LAN generation and returns its Unix
// millisecond expiry timestamp.
func (h *Node) OpenPairingWindow(duration time.Duration) (int64, error) {
	return h.openPairingWindow(duration)
}

// ClosePairingWindow immediately closes any active LAN pairing window.
func (h *Node) ClosePairingWindow() error { return h.closePairingWindow() }

// SetLANPeers ingests an SSRF-validated full replacement snapshot of locally
// discovered mDNS services from mobile native browsers (iOS NWBrowser /
// Android NsdManager). Only already-paired servers become auto-dialable.
func (h *Node) SetLANPeers(rawJSON []byte) error { return h.setLANPeers(rawJSON) }

// DiscoverLAN performs explicit user-triggered LAN discovery against p=1
// pairing-open candidates and verifies each candidate's SPKI fingerprint.
func (h *Node) DiscoverLAN() error { return h.discoverLAN() }

// AcknowledgeStateReset clears Status.StateReset once the user has seen it.
func (h *Node) AcknowledgeStateReset() error { return h.acknowledgeStateReset() }

// Discover probes tailnet peers on demand, bounded by an 8 s foreground
// deadline (covering admission and network probing). Paired servers and
// currently known peers are probed first; offline-flagged peers that were not
// probed in the foreground are checked by a bounded asynchronous fallback
// (up to 32 concurrent probes, 60 s wave limit) that updates Status and wakes
// WaitStatus.
func (h *Node) Discover() error {
	if h.localOnly {
		return ErrLocalOnly
	}
	r, err := h.currentRun()
	if err != nil {
		return err
	}
	return h.discover(r)
}
func (h *Node) StartPair(peerID string) (Pairing, error) {
	if h.localOnly {
		return Pairing{}, ErrLocalOnly
	}
	return h.startPair(peerID)
}

// DecidePair confirms ("confirm") or cancels ("reject") an active request.
// Approval goes through ApprovePair, which records the host's role.
func (h *Node) DecidePair(requestID, decision string) error {
	if h.localOnly {
		return ErrLocalOnly
	}
	if decision == "approve" {
		return ErrInvalidRole
	}
	return h.decidePair(requestID, decision, "")
}

// ApprovePair approves a pending incoming request with the host's chosen role
// (RoleControl, RoleControlFleetSync or RoleControlNoSSH). Confirmation by the
// controller then stores the grant with this request's ID and role, replacing
// any older grant for the same controller without inheriting its role.
func (h *Node) ApprovePair(requestID, role string) error {
	if h.localOnly {
		return ErrLocalOnly
	}
	return h.decidePair(requestID, "approve", role)
}

// SetRole changes an existing incoming grant's role (RoleControl,
// RoleControlFleetSync or RoleControlNoSSH) without pairing again. The
// controller's live connections close, so the new role applies at once.
func (h *Node) SetRole(id, role string) error            { return h.setRole(id, role) }
func (h *Node) Revoke(id string) error                   { return h.revoke(id) }
func (h *Node) Forget(id string) error                   { return h.forget(id) }
func (h *Node) Dial(instanceID string) (net.Conn, error) {
	if h.localOnly {
		return nil, ErrLocalOnly
	}
	return h.dialTunnel(instanceID)
}

// DialBulk opens a paired RPC tunnel on an isolated HTTP/1.1 connection off the
// persistent control mux lane, for large or long-lived transfers that must not
// share a TCP connection with interactive RPCs.
func (h *Node) DialBulk(instanceID string) (net.Conn, error) {
	if h.localOnly {
		return nil, ErrLocalOnly
	}
	return h.dialTunnelHTTP(instanceID, "/v1/rpc", false)
}

// DialForwarded is Dial for a tunnel the caller bridges to something other
// than itself, such as a loopback port any local program can open. The server
// learns it in the ingress preface (`"forwarded": true`), so it can refuse to
// grant anything on this device's identity alone over that tunnel. Forwarded
// streams always use an isolated HTTP/1.1 connection off the control mux lane.
func (h *Node) DialForwarded(instanceID string) (net.Conn, error) {
	if h.localOnly {
		return nil, ErrLocalOnly
	}
	return h.dialTunnelHTTP(instanceID, "/v1/rpc", true)
}

// WaitServer returns nil once the paired server's tailnet node is in this
// node's network map and reported online by control. A node reports "online"
// as soon as it reaches control, which can precede the peer's arrival after a
// cold start. It is a readiness signal, not a reachability proof: Dial still
// performs the pinned handshake. Closing the node while waiting returns
// ErrClosed.
func (h *Node) WaitServer(ctx context.Context, instanceID string) error {
	if h.localOnly {
		return ErrLocalOnly
	}
	return h.waitServer(ctx, instanceID)
}
func (h *Node) Close() { h.close() }

// SetNetwork reports the device network from the platform's connectivity
// callbacks and, while the node runs, makes its network monitor re-read it
// now (rebinding when the default path changed). Call it before the first
// Enable on Android (otherwise ErrNetworkUnknown) and on every change. On
// Android, duplicate reports identical to the currently published report already
// notified to the active run are suppressed without re-publishing or kicking
// the network monitor; iOS and desktop never deduplicate. The report is
// process-wide. Invalid reports return ErrInvalidNetwork and change nothing.
func (h *Node) SetNetwork(n Network) error { return h.setNetwork(n) }

// Suspend is for an app moving to the background. It closes every stream and
// pending pairing and stops the embedded node within ctx (otherwise
// ErrSuspendIncomplete; stopping continues). The saved "enabled" choice, the
// identity, the enrolment and pairings are kept; status becomes "suspended".
// A node waiting for browser sign-in (needs_login) is left running instead:
// its pending registration key exists only in memory, and stopping would void
// a sign-in completed while the app is away. The OS may freeze it; Resume
// reconciles. A policy_requires_logs run is also kept: it is terminal and a
// new run would only repeat it. A kept sign-in that completes while still
// suspended is stopped with its enrolment saved; Resume brings it online.
// The deadline also bounds waiting for another lifecycle call or for an
// earlier Suspend's unfinished stop. Suspend never keeps sockets alive in the
// background.
func (h *Node) Suspend(ctx context.Context) error { return h.suspend(ctx) }

// Resume is for an app returning to the foreground: an enabled node that
// Suspend stopped starts again from the same state without interactive
// sign-in, re-reads its IPN state, and carries over no prior mux sessions, so
// the first new control session and every isolated stream re-verify the
// server's pinned key. A node left running is asked to re-read the network.
func (h *Node) Resume() error { return h.resume() }

// WaitStatus returns the status once it differs from snapshot number after
// (0 returns the current one at once), with its number. Snapshots coalesce:
// a slow caller gets the newest status, not every intermediate one. While
// nothing changes it holds no timer; only a pending pairing's expiry is
// self-timed. It returns ctx's error on cancellation and ErrClosed on Close.
func (h *Node) WaitStatus(ctx context.Context, after uint64) (Status, uint64, error) {
	return h.waitStatus(ctx, after)
}
