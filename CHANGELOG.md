# Changelog

## Unreleased

- **Noli Containers M4 — C2C multiplexing, host-terminated container SSH, and Desktop IPC 10:**
  - **Connection-bound container discovery:** Independently advertises `Noli-C2C: 1` and `Noli-Container-SSH: 1` headers on ordinary `GET /v1/discovery` (preserving discovery JSON unchanged) with strict bounded persistent HTTP/1.1 parsing before upgrading over the same pinned mutual-TLS 1.3 connection.
  - **Desktop-only container registry & single-owner policy session (`container_policy`):** Enforces renewable leases up to a hard 24h ceiling (rejecting over-limit requests without clamping), sleep-safe wall-clock expiry timers armed in `<= 60s` slices only while live access exists (zero timers at rest), separate terminal retirement vs non-terminal fencing, coalesced ordered `grant_state` (`attached` / `detached` / `retired`) events on editor `0 <-> 1` transport edges and Mesh-initiated retirements, reserved-port rejection (`4096`, `18080`, `18081`, `18082`), and centralized lifecycle/pairing-generation teardown.
  - **Grant-scoped C2C transport (`CONNECT /v1/container-c2c` + `noli-c2c/1`):** Reuses `muxSession` unchanged with nonblocking delayed-ACK stream admission, framed `Data(1)` / `EOF(6)` half-close propagation (no 5-minute cutoff on open streams; bounded half-close timeout only), per-peer stream cap `64` (per-grant `32`, global `128`), and strict C2C-scoped error isolation from pairing `ErrDenied`.
  - **Host-terminated container SSH (`CONNECT /v1/ssh-container`, `ssh_container_dial`, `ssh-stdio --container <24-hex-slug>`):** Supports local (works offline and under `--local-only`) and remote container editing via shared `sshhost` handshake with an isolated container backend (`exec_stdio` with unified `tty: true` + 4-byte `uint16 BE` Frame 7 resize clamped to `[1,1000] x [1,500]`, broker-owned `sftp_stdio`, and dynamic container-loopback `direct-tcpip` over framed `dial_local`), local `ssh_info`, and strict single-assignment `--container` validation.
  - **Local-only mode (`serve --local-only`) & endpoint hardening:** Enforces `localOnly` directly inside `mesh.Node` (failing closed on remote/control RPCs while allowing `--ingress` to be omitted), validates cross-endpoint collisions and platform `SUN_LEN` bounds, and keeps all container code behind `!ios && !android` with mobile stubs verified by `bindings/c/deps_test.go`.
  - **Contracts and compatibility:** `desktop_ipc` advances to `10` with full IPC 9 backward compatibility; `mesh_wire: 1`, `state: 3`, and `mobile_c_abi: 3` are unchanged.

## 0.2.6

- **Healthy peers stay reachable after a cut-off discovery pass:** A probe's connection carries the pass's own deadline and can time out just before the context's timer fires, so a peer that was only cut off was recorded as one that did not answer and, after its retry, was left alone for five minutes. Full, targeted and offline-fallback passes now judge their end by the deadline as well as the context.
- **Home:** Built and released from [Noli-HQ/noli-mesh-core](https://github.com/Noli-HQ/noli-mesh-core) under AGPL-3.0-only.
- **Contracts and compatibility:** Unchanged from `0.2.5` (`desktop_ipc: 9`, `mesh_wire: 1`, `state: 3`, `mobile_c_abi: 3`). `go.mod` and `go.sum` are unchanged.

## 0.2.5

- **Canonical `InstanceID` identity & state schema v2 (`state: 3`):** Decouples peer identity (`InstanceID = SHA-256(SPKI)`) from transport-specific addresses (`PeerID` / Tailscale vs LAN `ip:port`), persists `diskState.Version: 2` with fail-closed downgrade detection, preserves `TailscaleEnabled` on v1→v2 migration for enrolled-but-disconnected nodes, replaces `Node.state` with independent `tsSlot` and `lanSlot` lifecycles, and tracks grant rotations via `grantGen` + SPKI validation.
- **Tandem automatic LAN-direct + Tailscale fallback:** Adds zero-Tailscale LAN-only onboarding and dual-transport routing using Noli's exact pinned Ed25519 mTLS 1.3 + `noli-mux/1` + built-in SSH/SFTP protocol:
  - **Zero-permission per-interface LAN trust:** Fingerprints physical gateways via Linux netlink (`/proc` fallback), macOS `libSystem` `sysctl(3)` via cgo, and Windows `iphlpapi.dll` + `ole32.dll` NLM COM (with Windows `Public` profile overriding remembered trust) plus a desktop network-change monitor that works without `tsnet`.
  - **Privacy-preserving mDNS discovery:** Advertises rotating daily 64-bit `HMAC-SHA256` tags over `_noli-mesh._tcp.local.` (native `<dns_sd.h>` Bonjour on macOS with `EINTR` retry, bounded resolves, and 30 s refresh; interface-isolated pure-Go RFC 6762/6763 on Linux with mandatory `IP_PKTINFO` + `IP_MULTICAST_ALL=0` and Windows `localIP:5353` binding), with TTL=0 goodbye handling, 90 s peer expiry, and AirDrop-style timed pairing windows (`OpenPairingWindow` / `ClosePairingWindow`).
  - **LAN security hardening & Happy-Eyeballs dialing:** Enforces pre-TLS subnet filtering, per-IP handshake rate limiting, 64/8 pre-auth connection caps held until paired SPKI promotion (`Connection: close` on refusals), and a default-deny pre-dispatch 7-route LAN allowlist. `dialCandidateRoutes` runs LAN-first Happy-Eyeballs dialing (200 ms Tailscale race, pre-Flight-3 `instanceID` pinning, `lanNegCache`, and PIN-based Tailscale fallback for LAN-paired or re-enrolled peers in both `Dial` and `WaitServer`).
- **Self-hosted Headscale coordination server support:** Replaces the hardcoded Tailscale control URL with explicit persisted `ControlURL` validation (`SetControlServer`, crash-safe `TailscaleResetPending` switch/sign-out via `TailscaleSignOut`, one-shot `EnableWithAuthKey` pre-auth keys), run-bound `safeAuthURLForControl` origin validation, non-CGNAT `100.64.0.0/10` IPv4 prefix warning, and a clean `friends.state = "unsupported"` guard when Tailscale Funnel is unavailable on Headscale (leaving private `/v1/share` relay active for external Friends entrances).
- **Desktop IPC 9 & Mobile C ABI 3:** Adds `tailscale` and `lan` status sub-objects, `peers[].transports`, Headscale control/sign-out/auth-key ops, LAN enable/trust/forget/pairing-window/discover ops, and mobile SSRF-validated `SetLANPeers` (`noli_mesh_set_control_server`, `noli_mesh_tailscale_sign_out`, `noli_mesh_enable_with_auth_key`, `noli_mesh_set_lan_enabled`, `noli_mesh_set_lan_peers`, `noli_mesh_discover_lan`).
- **Contracts and compatibility:** Release contracts advance to `desktop_ipc: 9`, `mesh_wire: 1`, `state: 3`, and `mobile_c_abi: 3` (with CI/release mobile consumer workflows updated to pin ABI 3). `go.mod` and `go.sum` are unchanged.

## 0.2.4

- **Non-stalling forced TLS teardown (`forceCloseConn`):** Forced teardown and cancellation paths that close tracked `*tls.Conn` connections under `Node.mu` (`closeConnectionsLocked`, `expireLocked`, `Revoke`, `SetRole`, `Forget`, re-pair evictions, pairing/share/SSH/context/probe teardown, and `bridge()`) now peel `*prefixConn` wrappers, clear buffered prefixes, and close the underlying `NetConn()` directly so a stalled TCP send buffer or `handleKeyUpdate` `c.out` lock contention cannot stall shutdown for 5 s per connection (or indefinitely).
- **Friends TLS graceful close and handler lifecycle:** Public Funnel responses in `acceptFriends` now use a separate bounded `bridgeFriends` / `closeTLSGracefully` (`500 ms` timeout) path so normal and early ingress responses (including close-delimited HTTP/1.1 bodies, half-closed clients with `CloseWrite()`, and Linux `AF_UNIX` early-rejection `ECONNRESET` after response bytes) send TLS `close_notify` cleanly while falling back to forced transport closure on timeout, cancellation, or `c.out` contention. `acceptFriends` now cancels and joins per-connection handler goroutines on exit.
- **`ssh-stdio` half-close and stdin error propagation:** `bridgeStdio` now separates `stdin.Read` failures from `stream.Write` failures so real stdin errors are returned instead of being masked by `net.ErrClosed` or remote EOF, while `EPIPE` on clean remote exit preserves unread trailing stdout on half-closeable streams (including macOS `shutdown(SHUT_WR)` `ENOTCONN` handling and Windows `go-winio` `ErrFileClosed` compatibility).
- **Discovery durability retry:** Targeted discovery merges and drops now retry `saveIfChanged` whenever prior state durability is uncertain (`!hasDurableDigest`), even if the peer map is unchanged, restoring directory-sync durability after post-rename sync errors.
- **Direct disco readiness and shutdown verification (#2, #3):** Replaces unbounded 2-minute `PingDisco` calls with a two-phase readiness + bounded per-ping helper (`awaitDirectDisco`, with endpoint/netmap/control/netcheck diagnostics) fixing #3, enables unchunked full-duplex 8.8 MB `TestVPNTunnelLargeTransfer` across generic Unix CI with completion-time direct-path enforcement, and adds watchdog-isolated `Node` lifecycle and raw-backend active-load shutdown regressions (#2).
- **Contracts and compatibility:** Unchanged from `0.2.3` (`desktop_ipc: 8`, `mesh_wire: 1`, `state: 2`, `mobile_c_abi: 2`).

## 0.2.3

- **Persistent control mux and context compression:** Unforwarded RPC dials (`Node.Dial`, desktop IPC `dial` with default `"control"` lane, mobile `noli_mesh_dial`) now negotiate a persistent flow-controlled TLS 1.3 ALPN mux (`noli-mux/1`) per peer, eliminating per-RPC TLS handshakes and keeping interactive traffic isolated from bulk/forwarded HTTP/1.1 tunnels (`Node.DialBulk` / `"lane": "bulk"` and `Node.DialForwarded` / `forwarded: true`). Peers running older releases fall back to HTTP/1.1 `CONNECT /v1/rpc` on the same TLS handshake. Single-trust `/v1/context` responses now use zero-map canonical JSON decoding and optional bounded `gzip` compression (`>= 256 B`, 128 KiB decompressed bound).
- **Event-driven discovery and instant `WaitServer` wakeups:** Replaces the 30 s periodic discovery ticker and full-status polling with Tailscale's `WatchIPNBus` delta stream, a slim in-memory peer index, targeted probes on tailnet peer changes, a 15-minute safety sweep, and a bounded asynchronous fallback for stale-offline peers (zero periodic probes or state fsyncs while idle). `WaitServer` wakes immediately on peer-online events.
- **Desktop IPC advances from 6 to 8 (backward-compatible with IPC 6 callers):**
  - IPC 7 adds helper-owned loopback port forwarding (`forward_open`, `forward_close`, `forward_list`, using `DialForwarded`) and the `noli-mesh ssh-stdio` subcommand for direct SSH stdio proxying.
  - IPC 8 adds opt-in persistent NDJSON status streaming (`status_stream`, emitting an initial snapshot plus sequence-numbered incremental deltas or resync snapshots) and `dial`'s optional `"lane": "control" | "bulk"` hint.
- **SSH, PTY, and SFTP throughput:** Coalesces high-rate PTY and exec bursts (0 ms idle fast path, 2 ms / chunk-capped batching), aligns SSH and TCP forwarding chunks to 32 KiB frames with rotation-safe `ssh.Signer` caching, and adds a `limits@openssh.com` SFTP shim raising max packet size to 255 KiB (`261,120` B) with zero-allocation Windows drive path translation.
- **Tailscale `v1.106.8`, Friends gateway MTU fix, binary slimming, and macOS 13 floor:** Upgrades `tailscale.com` to `v1.106.8` and Go to `1.27.4`, moves the minimum `darwin-amd64` macOS version from 12.0 to 13.0 (matching `darwin-arm64`), persists the embedded UDP port hint across restarts and mobile suspend/resume, compiles out unused Tailscale subsystems (`ts_omit_logtail` and slim build tags) to shrink binaries and remove logtail files/FDs/uploads, and raises `TS_DEBUG_MTU` from 1200 to 1280 only on active desktop Friends gateways so Tailscale Funnel IPv6 connects while excluding IPv6-only Funnel relays from peer IPv4 warnings.
- **Mobile `fdbridge`, lifecycle, memory, and runtime efficiency:** Replaces the per-stream hangup goroutine in `internal/fdbridge` with a shared refcounted `kqueue` (Darwin) / `epoll` `EPOLLRDHUP` (Linux/Android) watcher and pooled `4 KiB -> 32 KiB` growing buffers; eliminates spurious `WaitStatus` wakeups (`unlockQuiet()`) and unchanged `state.json` rewrites; reclaims heap memory with `debug.FreeOSMemory()` after `Suspend`; deduplicates identical Android `SetNetwork` reports; unwraps buffered `CONNECT` pipes, coalesces small HTTP/1.1 requests, pools 128 KiB bridge buffers, and single-parses peer TLS certificates; and defaults `GOGC=50` on desktop and mobile plus lower-only desktop `GOMAXPROCS` caps (`linux=4`, `darwin=3`, explicit `GOGC`/`GOMAXPROCS` environment overrides always respected).
- **Contracts and compatibility:** Release contracts are `desktop_ipc: 8`, `mesh_wire: 1`, `state: 2`, and `mobile_c_abi: 2`. `0.2.3` remains peer-to-peer compatible with `0.2.x` nodes in both directions. Minimum macOS for `darwin-amd64` is now `13.0`.

## 0.2.2

- Desktop hosts can share a thread with a friend through Tailscale Funnel. The host must turn sharing on after each helper start. The helper remembers the public name and sends incoming requests only to the separate Friends endpoint.
- A gateway can reach a thread on another machine in the same tailnet through a private share stream. The source receives the gateway's Mesh identity and decides which thread it can serve. A share grants no ordinary Mesh session.
- Changing a controller to chat-only retires its previous grant generation. Restoring full control leaves grants tied to the old generation inactive.
- Desktop IPC advances from 4 to 6. This includes the public listener controls from IPC 5 and the private share capability and dial from IPC 6. The Mesh wire contract stays at 1, state at 2 and the mobile C ABI at 2.

## 0.2.1

- Adds the `windows-arm64` desktop helper, for Windows on ARM.
- A Windows helper now serves SSH: terminals (through ConPTY), commands, SFTP and loopback TCP forwarding, under the same grants and roles as on Unix. It uses the helper's built-in server; Windows' OpenSSH Server isn't needed. The README lists what differs from Unix.
  - Windows 10 before 1809 and Server 2016 have no ConPTY: they refuse terminals and run commands.
  - A paired machine still running 0.2.0 on Windows keeps answering `501`, which controllers report as `ErrSSHUnsupported`.
- Contracts are unchanged from 0.2.0, and so is SSH on macOS and Linux.

## 0.2.0

The first release since 0.1.0, with the same code as 0.2.0-rc.10. The release candidates below describe each change in full.

- Desktop IPC: `status_wait` returns as soon as the status changes. `set_role` changes an incoming grant's role without pairing again. `dial` takes `forwarded: true` for a tunnel the controller bridges to something other than itself.
- Controller role `control_no_ssh` ("chat only"). SSH routes answer such a grant `409 Conflict`, and controllers report `ErrSSHNotGranted`.
- The RPC ingress preface carries the grant's `role` and `generation`, and `"forwarded": true` on a forwarded tunnel. With them, a host can:
  - bound each live connection by its current role;
  - bind the credentials it issues to the grant;
  - refuse to grant anything on the controller's identity alone over a forwarded tunnel.
- Changing a role or pairing again closes the controller's live connections, as revoking does.
- Mobile C ABI `noli_mesh_dial_forwarded` is the forwarded dial for a stream the app bridges to something other than itself. `noli_mesh_dial` is only for the requests the app makes and reads itself.
- Discovery:
  - It runs as soon as a run comes online, and probes paired servers first. Paired servers no longer show offline for about 30 s after each start.
  - A discover on a run that isn't online yet returns `ErrOffline` (`NOLI_MESH_E_STATE` on mobile) instead of probing.
  - `status.peers` lists only peers that are available or paired.
- The release workflow can run its Apple Silicon jobs on a self-hosted runner (`APPLE_SILICON_RUNNER`).
- Release contracts are `desktop_ipc: 4`, `state: 2` and `mobile_c_abi: 2`. `mesh_wire` stays 1. Compatibility with older versions:
  - Mesh Core 0.1.0 refuses state that holds a `control_no_ssh` grant.
  - An older helper refuses `status_wait`, `set_role` and `forwarded`.
  - A 0.1.0 host ignores the forwarded mark without saying so, because `mesh_wire` stays 1. A host's application sees `"forwarded": true` only when both machines run 0.2.0.
  - A host built against mobile ABI 1 refuses this library.
  - Noli 0.1.x refuses the ingress preface this release writes.

## 0.2.0-rc.10

- Mobile C ABI `noli_mesh_dial_forwarded` is `noli_mesh_dial` for a stream the app bridges to something other than itself, such as a loopback port any app on the phone can open: the same arguments, errors, 10 s bound and descriptor, over Go `Node.DialForwarded`. The phone's CONNECT carries `Noli-Forwarded: 1`, so a server running 0.2.0-rc.8 or later puts `"forwarded": true` in its ingress preface and its application can refuse to grant anything on the phone's identity alone over that stream. An unforwarded dial carries the phone's identity: use it only for the requests the app makes and reads itself (for Noli, the session, update and descriptor exchange).
- Release contract `mobile_c_abi: 2`, and `noli_mesh_abi_version()` returns 2. A host built against ABI 1 refuses this library, as the header requires. `desktop_ipc` stays 4 and `mesh_wire` stays 1: the mark reaches a server's application only when that server runs 0.2.0-rc.8 or later.
- CI no longer runs the composed Rust RPC smoke: Noli 0.2 replaced the Rust server it built, and Noli 0.1.x refuses the ingress preface Mesh Core writes since 0.2.0-rc.2. No check against a real Noli host runs here.

## 0.2.0-rc.9

- The release workflow can run its Apple Silicon jobs (verify, build, smoke) on a self-hosted runner: set the `APPLE_SILICON_RUNNER` repository variable to a JSON `runs-on` such as `["self-hosted","macOS","ARM64","noli-release"]`. Unset, they run on hosted `macos-15` as before. Pull requests never use it.
- 0.2.0-rc.8 was tagged but never published (no hosted `macos-15` runner picked up its jobs); this release carries its changes, listed below.
- Contracts are unchanged from 0.2.0-rc.8.

## 0.2.0-rc.8

- Desktop IPC `dial` takes an optional `forwarded: true` (Go `Node.DialForwarded`) for a tunnel the controller bridges to something other than itself, such as a loopback port any local program can open. The controller sends `Noli-Forwarded: 1` on that tunnel's CONNECT; the host's ingress preface then carries `"forwarded": true` (the key is omitted otherwise), and the dial reply echoes `{"forwarded": …}` so a caller can refuse a helper that ignored the request. A host can refuse to grant anything on the controller's identity alone over such a tunnel. `forwarded` is refused on any other op; SSH dials are never marked.
- Release contract `desktop_ipc: 4`. `mesh_wire` stays 1: an older helper ignores the header, so the mark reaches a host only when both machines run 0.2.0-rc.8 or later. An older helper refuses a `forwarded` field as an invalid request.
- 0.2.0-rc.7 was tagged but never published (its macOS build never got a runner); this release carries its changes, listed below.

## 0.2.0-rc.7

- The RPC ingress preface also carries the grant's `generation` beside its `role`. It is the persisted generation `status` reports: it survives a helper restart and changes only when the controller pairs again. A host can bind credentials it issues over the ingress to that generation and refuse them once the grant is replaced. Hosts that ignore unknown preface fields are unaffected.
- Pairing a controller that already holds a grant on this host closes that controller's live connections, as revoke and `set_role` do. A connection registered under the old grant carried the old generation's preface, and used to stay open after the re-pair.
- Contracts are unchanged from 0.2.0-rc.2.

## 0.2.0-rc.6

- A run that comes online just as a discovery pass begins no longer gets a second full pass straight after it: the pass already covered it, so only the follow-ups for missing paired servers run. Found by the late-network-map test on the macOS release runner.
- 0.2.0-rc.4 and 0.2.0-rc.5 were tagged but never published; this release carries their changes, listed below.
- Contracts are unchanged from 0.2.0-rc.2.

## 0.2.0-rc.5

- A discovery pass no longer lists a paired server offline when a probe found it online after the pass read the network map. A pass that started just before the server joined the network map, and was held open by slow probes while a follow-up probe reached the server, used to mark it offline again at its end until the next pass.
- Contracts are unchanged from 0.2.0-rc.2.

## 0.2.0-rc.4

- Discovery runs when a run comes online instead of only on its 30 s interval. The first pass used to run as soon as the node listened, while it was still starting and had no network map, so it found nobody, and every paired server, loaded as offline, stayed listed offline for about 30 s after each start. A run that is not online no longer probes at all (`ErrOffline`).
- Every pass probes paired servers before strangers (only controller-only nodes did), and lists each paired server that answers as online at once, waking status waiters, instead of after the slowest probe of the pass. The pass still saves everything when it ends.
- After a run comes online, while a server this node controls is still not listed online, follow-ups 1, 2, 4 and 8 s apart probe only those servers (no strangers), because a node reports online once it reaches control, which can precede a server's arrival in the network map. They stop once every such server is listed online, and do not follow the periodic passes.
- Contracts are unchanged from 0.2.0-rc.2.

## 0.2.0-rc.3

- `status.peers` is a live list: a peer that was never paired leaves it once it is gone from the tailnet, offline there, or probed without answering, instead of staying forever as offline. Peers paired in either direction, and peers with a pairing in `status.pairings`, stay listed as offline. A peer a pass did not finish probing keeps its previous entry for one pass at most. State saved by an older core sheds its remembered strangers when opened. Stale entries no longer fill the 1024-peer bound and hide newly discovered peers.
- Contracts are unchanged from 0.2.0-rc.2.

## 0.2.0-rc.2

- Desktop IPC `set_role` (`controller_id`, `role`) changes an existing incoming grant's role without pairing again. The grant keeps its request ID and generation, the new role is saved, and the controller's live connections (tunnels and SSH sessions) close so it applies at once. Setting the current role changes nothing. `role` is required and must be from the closed set; only the host holding the grant can change it. `Node.SetRole` is the Go API.
- The RPC ingress preface also carries the grant's `role`, read under the same lock as `set_role`, so the host can bound each live connection by its current role. Hosts that ignore unknown preface fields are unaffected.
- Release contract `desktop_ipc: 3`. An older helper refuses `set_role` as an invalid request.

## 0.2.0-rc.1

Prerelease for the Noli T3 port's Mesh milestone (M2).

- Desktop IPC `status_wait` (`after_seq`, `timeout_ms` capped at 25000 ms) returns `{seq, status}` as soon as the status changes, with `status: null` on timeout. Built on `Node.WaitStatus`; waits use their own pool of 8 permits, release the request permit, and are cancelled when the client closes. `after_seq` and `timeout_ms` are refused on other ops.
- Controller role `control_no_ssh` ("chat only"). SSH routes answer such a grant `409 Conflict`, never 403; controllers report the new `ErrSSHNotGranted` from `DialSSH`, `SSHInfo`, `ssh_dial` and `ssh_info`. `control` and `control_fleet_sync` are unchanged.
- Release contracts `desktop_ipc: 2` and `state: 2`; `mesh_wire` and `mobile_c_abi` stay 1. The state document stays `version: 1`, and 0.1.0 refuses state holding a `control_no_ssh` grant as unreadable.

## 0.1.0

Initial public release of Noli Mesh Core on GitHub.

- Shared authenticated identity, directional pairing with host-selected roles, revocation, protected mobile state and userspace Tailscale networking.
- Desktop helpers for macOS arm64/amd64, Linux amd64/arm64 and Windows amd64, with private IPC and Unix SSH execution.
- Mobile C ABI 1 with protected state, lifecycle/network hooks, status streams, terminal server-denial reporting and goroutine diagnostics; unsigned iOS XCFramework and Android 16 KiB-aligned AAR packages.
- Desktop IPC, mesh wire, state and release manifest schema 1. Development-state migration paths are removed.
- GitHub Actions verification and complete GitHub Releases with source/contract manifests, SHA-256 integrity records, SPDX SBOMs and dependency notices.
