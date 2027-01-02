package mesh

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
)

const (
	maxWireLine           = 4096
	maxPooledMeshLine     = 64 << 10
	maxMeshResponseHeader = 8192
	bridgeBufferSize      = 128 << 10
)

type bufPool struct {
	p atomic.Pointer[sync.Pool]
}

func newBufPool(newFn func() any) *bufPool {
	bp := new(bufPool)
	bp.p.Store(&sync.Pool{New: newFn})
	return bp
}

func (b *bufPool) Get() any  { return b.p.Load().Get() }
func (b *bufPool) Put(x any) { b.p.Load().Put(x) }

var (
	meshLinePool = newBufPool(func() any {
		buf := make([]byte, 0, maxWireLine)
		return &buf
	})
	meshRequestPool = newBufPool(func() any {
		buf := make([]byte, 0, maxWireLine)
		return &buf
	})
	bridgeBufPool = newBufPool(func() any {
		buf := make([]byte, bridgeBufferSize)
		return &buf
	})
)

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

func (c *prefixConn) clearPrefix() {
	c.mu.Lock()
	clear(c.prefix)
	c.prefix = nil
	c.drained.Store(true)
	c.mu.Unlock()
}

func (c *prefixConn) Close() error {
	c.clearPrefix()
	return forceCloseConn(c.Conn)
}

// rawUnderlyingConn peels any *prefixConn wrappers and, if the wrapped
// connection is a *tls.Conn with a non-nil underlying transport, returns that
// NetConn. Callers use it when teardown must not block on (*tls.Conn).Close()'s
// synchronous close_notify write. It leaves buffered prefix slices untouched
// (allocMuxSession calls it while the connection is live) and intentionally
// does not unwrap *tunnelConn.
func rawUnderlyingConn(c net.Conn) net.Conn {
	for {
		pc, ok := c.(*prefixConn)
		if !ok || pc == nil || pc.Conn == nil {
			break
		}
		c = pc.Conn
	}
	if tc, ok := c.(*tls.Conn); ok {
		if tc == nil {
			return nil
		}
		if raw := tc.NetConn(); raw != nil {
			return raw
		}
	}
	return c
}

// forceCloseConn tears down c without blocking on (*tls.Conn).Close()'s
// synchronous close_notify alert write.
//
// In Go 1.27 (crypto/tls/conn.go:1470-1483), when no Write is actively in
// flight and the TCP send buffer is full, (*tls.Conn).Close() sets a 5 s write
// deadline and blocks trying to send alertCloseNotify before closing the
// underlying transport. Under handleKeyUpdate (crypto/tls/conn.go:1344-1353),
// c.out is locked without incrementing activeCall or setting a write deadline,
// so closeNotify can wait indefinitely on c.out.Lock() before the 5 s deadline
// is even applied. Forced teardown paths that close tracked connections
// serially while holding Node.mu (and Node.lifecycle) — closeConnectionsLocked,
// expireLocked, revoke, setRole, forget, and re-pair evictions — would
// otherwise stall for up to 5 s per connection (or indefinitely on key update).
//
// Any *prefixConn wrappers are cleared and peeled before unwrapping *tls.Conn
// via NetConn(). *tunnelConn intentionally falls through to
// (*tunnelConn).Close() instead of being unwrapped here, so bridge(tunnel, ...)
// still untracks c.raw from Node.connections and Node.outbound after closing
// the underlying transport (maps closed under Node.mu never store *tunnelConn).
func forceCloseConn(c net.Conn) error {
	for {
		if c == nil {
			return nil
		}
		pc, ok := c.(*prefixConn)
		if !ok {
			break
		}
		if pc == nil {
			return nil
		}
		pc.clearPrefix()
		c = pc.Conn
	}
	raw := rawUnderlyingConn(c)
	if raw == nil {
		return nil
	}
	return raw.Close()
}

// closeTLSGracefully attempts a bounded graceful TLS shutdown (sending
// alertCloseNotify before closing the underlying transport) for external TLS
// clients such as Friends Funnel callers completing a normal response.
//
// If ctx is already canceled, or if (*tls.Conn).Close() does not finish within
// timeout (for example under TCP send-buffer backpressure or internal c.out
// mutex contention during handleKeyUpdate), it closes the underlying NetConn
// directly so teardown and caller-limit release stay bounded without leaking
// the helper goroutine.
func closeTLSGracefully(ctx context.Context, c *tls.Conn, timeout time.Duration) error {
	if c == nil {
		return nil
	}
	if ctx != nil && ctx.Err() != nil {
		return forceCloseConn(c)
	}
	raw := c.NetConn()
	if raw == nil {
		return c.Close()
	}
	if timeout <= 0 {
		return raw.Close()
	}
	done := make(chan error, 1)
	go func() {
		done <- c.Close()
	}()
	var ctxDone <-chan struct{}
	if ctx != nil {
		ctxDone = ctx.Done()
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-ctxDone:
		_ = raw.Close()
		return <-done
	case <-timer.C:
		_ = raw.Close()
		return <-done
	}
}

func unwrapBufferedConn(conn net.Conn, reader *bufio.Reader) net.Conn {
	if reader == nil || reader.Buffered() == 0 {
		return conn
	}
	prefix := make([]byte, reader.Buffered())
	_, _ = io.ReadFull(reader, prefix)
	return &prefixConn{Conn: conn, prefix: prefix}
}

func cleanName(value string) string {
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, value)
	runes := []rune(strings.TrimSpace(value))
	if len(runes) > 80 {
		runes = runes[:80]
	}
	if len(runes) == 0 {
		return "Noli"
	}
	return string(runes)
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
func readJSON(reader *bufio.Reader, value any) error {
	bufp := meshLinePool.Get().(*[]byte)
	line, err := readLineInto(reader, *bufp, maxWireLine)
	if err != nil {
		*bufp = (*bufp)[:0]
		meshLinePool.Put(bufp)
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	decodeErr := decoder.Decode(value)
	var eofErr error
	if decodeErr == nil {
		eofErr = decoder.Decode(new(any))
	}
	clear(line)
	if cap(line) <= maxPooledMeshLine {
		*bufp = line[:0]
		meshLinePool.Put(bufp)
	}
	if decodeErr != nil || eofErr != io.EOF {
		return errors.New("invalid mesh message")
	}
	return nil
}
func writeJSON(writer io.Writer, value any) error { return json.NewEncoder(writer).Encode(value) }

func (h *Node) track(r *networkRun, conn net.Conn) error {
	info := extractConnTransport(conn)
	if info.transport == TransportUnknown {
		info.transport = TransportTailscale
	}
	return h.trackTransport(r, conn, info.transport, info.gen)
}

func (h *Node) trackTransport(r *networkRun, conn net.Conn, transport TransportKind, gen uint64) error {
	h.mu.Lock()
	defer h.mu.unlockQuiet()
	if !h.transportOnlineLocked(r, transport, gen) {
		_ = forceCloseConn(conn)
		if transport == TransportLAN {
			return errors.New("LAN mesh transport is offline")
		}
		return errors.New("Tailscale is offline")
	}
	h.connections[conn] = connMeta{transport: transport, gen: gen}
	return nil
}

func (h *Node) untrack(conn net.Conn) { h.mu.Lock(); delete(h.connections, conn); h.mu.unlockQuiet() }

func (h *Node) dialPeer(ctx context.Context, r *networkRun, peerID string, pin []byte) (*tls.Conn, error) {
	h.mu.Lock()
	backend := r.tsBackendLocked()
	online := h.tsOnlineLocked(r, 0)
	h.mu.unlockQuiet()
	if !online || backend == nil {
		return nil, ErrOffline
	}
	peer, found, err := lookupBackendPeer(ctx, backend, peerID)
	if err != nil {
		return nil, errors.New("Tailscale peer list unavailable")
	}
	if !found {
		return nil, errors.New("paired Tailscale node is unavailable")
	}
	return h.dialAddresses(ctx, r, peer.Addresses, pin)
}

func (h *Node) dialAddresses(ctx context.Context, r *networkRun, addresses []string, pin []byte) (*tls.Conn, error) {
	if len(addresses) == 0 {
		return nil, errors.New("this tailnet disables IPv4; Noli Mesh needs it, so enable Tailscale IPv4 addresses in the tailnet policy")
	}
	if r == nil {
		return nil, ErrOffline
	}
	h.mu.Lock()
	ts := r.ts
	if !h.tsOnlineLocked(r, 0) {
		ts = nil
	}
	h.mu.unlockQuiet()
	return h.dialAddressesWithTS(ctx, r, ts, addresses, pin)
}

func (h *Node) dialAddressesWithTS(ctx context.Context, r *networkRun, ts *tsSlot, addresses []string, pin []byte) (*tls.Conn, error) {
	if len(addresses) == 0 {
		return nil, errors.New("this tailnet disables IPv4; Noli Mesh needs it, so enable Tailscale IPv4 addresses in the tailnet policy")
	}
	if ts == nil || ts.backend == nil {
		return nil, ErrOffline
	}
	for _, address := range addresses {
		raw, err := ts.backend.dial(ctx, address)
		if err != nil {
			continue
		}
		conn := tls.Client(raw, r.clientTLS(pin))
		if err := h.trackTransport(r, conn, TransportTailscale, ts.gen); err != nil {
			return nil, err
		}
		if err := conn.HandshakeContext(ctx); err != nil {
			_ = forceCloseConn(conn)
			h.untrack(conn)
			continue
		}
		if deadline, ok := ctx.Deadline(); ok {
			conn.SetDeadline(deadline)
		}
		return conn, nil
	}
	return nil, errors.New("Noli peer unavailable or application key changed")
}

func request(conn net.Conn, method, path string, body []byte) (*http.Response, net.Conn, error) {
	return requestWith(conn, method, path, body, "")
}

// requestWith sends extra, a block of complete "Name: value\r\n" header lines.
// For CONNECT requests it returns the unwrapped post-header stream (either raw
// conn directly or a prefixConn holding any piggybacked bytes). For non-CONNECT
// requests callers read from response.Body and the returned net.Conn is nil.
func requestWith(conn net.Conn, method, path string, body []byte, extra string) (*http.Response, net.Conn, error) {
	need := len(method) + 1 + len(path) + len(" HTTP/1.1\r\nHost: noli.mesh\r\nContent-Length: ") + 20 + len("\r\n") + len(extra) + len("Connection: close\r\n\r\n") + len(body)
	var (
		reqBufP *[]byte
		reqBuf  []byte
	)
	if need <= maxPooledMeshLine {
		reqBufP = meshRequestPool.Get().(*[]byte)
		reqBuf = (*reqBufP)[:0]
		if cap(reqBuf) < need {
			reqBuf = make([]byte, 0, need)
		}
	} else {
		reqBuf = make([]byte, 0, need)
	}
	reqBuf = append(reqBuf, method...)
	reqBuf = append(reqBuf, ' ')
	reqBuf = append(reqBuf, path...)
	reqBuf = append(reqBuf, " HTTP/1.1\r\nHost: noli.mesh\r\nContent-Length: "...)
	reqBuf = strconv.AppendInt(reqBuf, int64(len(body)), 10)
	reqBuf = append(reqBuf, "\r\n"...)
	reqBuf = append(reqBuf, extra...)
	reqBuf = append(reqBuf, "Connection: close\r\n\r\n"...)
	reqBuf = append(reqBuf, body...)
	_, writeErr := conn.Write(reqBuf)
	clear(reqBuf)
	if reqBufP != nil && cap(reqBuf) <= maxPooledMeshLine {
		*reqBufP = reqBuf[:0]
		meshRequestPool.Put(reqBufP)
	}
	if writeErr != nil {
		return nil, nil, writeErr
	}
	// Bound the response header independently without consuming tunnel bytes.
	reader := bufio.NewReaderSize(conn, 4096)
	bufp := meshLinePool.Get().(*[]byte)
	scratch := (*bufp)[:0]
	defer func() {
		clear(scratch)
		if cap(scratch) <= maxPooledMeshLine {
			*bufp = scratch[:0]
			meshLinePool.Put(bufp)
		}
	}()
	headerBuf := make([]byte, 0, maxMeshResponseHeader)
	defer func() { clear(headerBuf) }()
	for len(headerBuf) < maxMeshResponseHeader {
		line, err := readLineInto(reader, scratch, maxMeshResponseHeader-len(headerBuf))
		if err != nil {
			return nil, nil, errors.New("invalid mesh response")
		}
		if len(line) < 2 || line[len(line)-2] != '\r' {
			clear(line)
			scratch = line[:0]
			return nil, nil, errors.New("invalid mesh response")
		}
		headerBuf = append(headerBuf, line...)
		last := len(line) == 2
		clear(line)
		scratch = line[:0]
		if last {
			tail := unwrapBufferedConn(conn, reader)
			hr := bytes.NewReader(headerBuf)
			if method == "CONNECT" {
				hdrReader := bufio.NewReader(hr)
				response, err := http.ReadResponse(hdrReader, &http.Request{Method: method})
				if err != nil || hr.Len() != 0 || hdrReader.Buffered() != 0 {
					return nil, nil, errors.New("invalid mesh response")
				}
				return response, tail, nil
			}
			stream := bufio.NewReader(io.MultiReader(hr, tail))
			response, err := http.ReadResponse(stream, &http.Request{Method: method})
			if err != nil || hr.Len() != 0 {
				return nil, nil, errors.New("invalid mesh response")
			}
			return response, nil, nil
		}
	}
	return nil, nil, errors.New("mesh response header too large")
}

type discoveryInfo struct {
	Version    int    `json:"version"`
	InstanceID string `json:"instance_id"`
	Name       string `json:"name"`
}

func (h *Node) pairedSPKILocked(spki []byte) bool {
	id := fingerprint(spki)
	if g, ok := h.disk.Incoming[id]; ok && bytes.Equal(g.SPKI, spki) {
		return true
	}
	if g, ok := h.disk.Outgoing[id]; ok && bytes.Equal(g.SPKI, spki) {
		return true
	}
	return false
}

func (h *Node) lanPairingWindowOpenLocked(r *networkRun, lanGen uint64) bool {
	if !h.lanOnlineLocked(r, lanGen) {
		return false
	}
	if h.lanPairingWinUntil.IsZero() || !time.Now().Before(h.lanPairingWinUntil) {
		return false
	}
	return lanGen == 0 || h.lanPairingWinGen == lanGen
}

func (h *Node) serveMesh(r *networkRun, w http.ResponseWriter, req *http.Request) {
	if req.TLS == nil || len(req.TLS.PeerCertificates) != 1 || req.TLS.PeerCertificates[0] == nil {
		http.Error(w, "application TLS required", http.StatusForbidden)
		return
	}
	info := transportFromRequest(req)
	if info.transport == TransportUnknown {
		w.Header().Set("Connection", "close")
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	spki := req.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo
	h.mu.Lock()
	online := h.transportOnlineLocked(r, info.transport, info.gen)
	paired := false
	windowOpen := false
	if info.transport == TransportLAN {
		paired = h.pairedSPKILocked(spki)
		windowOpen = h.lanPairingWindowOpenLocked(r, info.gen)
	}
	h.mu.unlockQuiet()
	if !online {
		w.Header().Set("Connection", "close")
		http.Error(w, "offline", http.StatusServiceUnavailable)
		return
	}
	// Pre-dispatch default-deny LAN route allowlist (all 7 routes).
	if info.transport == TransportLAN {
		if info.ifaceSubnet.IsValid() && !remoteAddrInSubnet(req.RemoteAddr, info.ifaceSubnet) {
			w.Header().Set("Connection", "close")
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if req.URL.Path == "/v1/share" {
			w.Header().Set("Connection", "close")
			http.Error(w, "share requires Tailscale", http.StatusForbidden)
			return
		}
		if paired {
			// Release the 64/8 unauthenticated pre-auth slot once the peer's SPKI
			// is confirmed paired; unpaired hosts retain their slot until close.
			if info.promote != nil {
				info.promote()
			}
		} else {
			allowedUnpaired := windowOpen && ((req.Method == "GET" && req.URL.Path == "/v1/discovery") || (req.Method == "POST" && req.URL.Path == "/v1/pair"))
			if !allowedUnpaired {
				w.Header().Set("Connection", "close")
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		}
	}
	switch {
	case req.Method == "GET" && req.URL.Path == "/v1/discovery":
		w.Header().Set("Content-Type", "application/json")
		// Suppress Noli-Share on LAN discovery (/v1/share is Tailscale-only).
		if info.transport == TransportTailscale {
			if _, ok := h.host.(ShareHost); ok && !h.controller {
				w.Header().Set("Noli-Share", "1")
			}
		}
		h.setContainerDiscoveryHeaders(r, info, spki, w)
		body, _ := json.Marshal(discoveryInfo{1, r.id, h.name})
		body = append(body, '\n')
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
	case req.Method == "CONNECT" && req.URL.Path == "/v1/share":
		h.acceptShare(r, w, req)
	case req.Method == "POST" && req.URL.Path == "/v1/pair":
		h.acceptPair(r, w, req)
	case req.Method == "POST" && req.URL.Path == "/v1/context":
		h.acceptContext(r, w, req)
	case req.Method == "CONNECT" && req.URL.Path == "/v1/rpc":
		h.acceptTunnel(r, w, req)
	case req.Method == "CONNECT" && req.URL.Path == "/v1/ssh":
		h.acceptSSH(r, w, req)
	case req.Method == "GET" && req.URL.Path == "/v1/ssh-info":
		h.acceptSSHInfo(r, w, req)
	case req.Method == "CONNECT" && req.URL.Path == "/v1/container-c2c":
		h.acceptContainerC2C(r, w, req)
	case req.Method == "CONNECT" && req.URL.Path == "/v1/ssh-container":
		h.acceptContainerSSH(r, w, req)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

type peerEvKind uint8

const (
	peerEvChanged peerEvKind = 1
	peerEvRemoved peerEvKind = 2
)

type negCacheEntry struct {
	until     time.Time
	addresses []string
}

type targetRetryEntry struct {
	attempt int
	nextAt  time.Time
}

type manualDiscoveryFlight struct {
	done chan struct{}
	err  error
}

type discoveryMode uint8

const (
	passManual discoveryMode = iota
	passOnlineStartup
	passReconnectReconcile
	passSafetySweep
)

const (
	defaultDiscoveryDeadline       = 8 * time.Second
	manualJoinGrace                = 2 * time.Second
	defaultDiscoverySweep          = 15 * time.Minute
	defaultNegCacheTTL             = 5 * time.Minute
	defaultOfflineBackoff          = 10 * time.Minute
	defaultOfflineFallbackDeadline = 60 * time.Second
	defaultProbeTimeout            = 2 * time.Second
	defaultLoopRetryMin            = time.Second
	defaultLoopRetryMax            = 30 * time.Second
	defaultPairedRecoveryMin       = 30 * time.Second
	defaultPairedRecoveryMax       = 5 * time.Minute
	discoveryLockContentionRetry   = 25 * time.Millisecond

	maxForegroundPeers            = 512
	maxOfflineFallbackConcurrency = 32
	maxOfflineFallbackPeers       = 512
	maxPendingBgTargets           = 512
	maxOverflowSweepWaves         = 16
	maxMailboxPendingEntries      = 512
	maxContinuationEntries        = 4096
	maxNegCacheEntries            = 2048
	maxOfflineBackoffEntries      = 2048
	maxStaleReachableEntries      = 1024
	maxPeerSeqEntries             = 4096
	maxPeerRemovedEntries         = 4096
	maxTargetRetryEntries         = 256
	maxUndispatchedGrace          = 2
)

var (
	// discoveryFollowUps space the passes after a run comes online while a paired
	// server is still not listed online: a node reports online once it reaches
	// control, which can precede a server's arrival in the network map.
	discoveryFollowUps       = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}
	defaultTargetRetryDelays = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}
	errPassPreempted         = errors.New("discovery pass preempted by manual refresh")
)

func formatDiscoveryIPv4Warning(withoutIPv4 int) *string {
	if withoutIPv4 == 0 {
		return nil
	}
	message := fmt.Sprintf("%d tailnet devices have no IPv4 address; Noli Mesh needs Tailscale IPv4 enabled", withoutIPv4)
	return &message
}

func (h *Node) getDiscoverySweep() time.Duration {
	if h.discoverySweep > 0 {
		return h.discoverySweep
	}
	return defaultDiscoverySweep
}

func (h *Node) getNegCacheTTL() time.Duration {
	if h.discoveryNegTTL > 0 {
		return h.discoveryNegTTL
	}
	return defaultNegCacheTTL
}

func (h *Node) getOfflineBackoff() time.Duration {
	if h.discoveryOfflineBackoff > 0 {
		return h.discoveryOfflineBackoff
	}
	return defaultOfflineBackoff
}

func (h *Node) getOfflineFallbackDeadline() time.Duration {
	if h.discoveryFallbackBudget > 0 {
		return h.discoveryFallbackBudget
	}
	return defaultOfflineFallbackDeadline
}

func (h *Node) getProbeTimeout() time.Duration {
	if h.discoveryProbeTimeout > 0 {
		return h.discoveryProbeTimeout
	}
	return defaultProbeTimeout
}

func (h *Node) getRetryDelays() []time.Duration {
	if h.discoveryRetryDelays != nil {
		return h.discoveryRetryDelays
	}
	return defaultTargetRetryDelays
}

func (h *Node) getLoopRetryBounds() (time.Duration, time.Duration) {
	lo, hi := h.discoveryLoopRetryMin, h.discoveryLoopRetryMax
	if lo <= 0 {
		lo = defaultLoopRetryMin
	}
	if hi <= 0 {
		hi = defaultLoopRetryMax
	}
	if hi < lo {
		hi = lo
	}
	return lo, hi
}

func (h *Node) getPairedRecoveryBounds() (time.Duration, time.Duration) {
	lo, hi := h.discoveryPairedMin, h.discoveryPairedMax
	if lo <= 0 {
		lo = defaultPairedRecoveryMin
	}
	if hi <= 0 {
		hi = defaultPairedRecoveryMax
	}
	if hi < lo {
		hi = lo
	}
	return lo, hi
}

func (r *networkRun) nextProbeSeq() uint64 {
	return r.probeSeq.Add(1)
}

func (r *networkRun) wakePeerEvents() {
	if r != nil && r.peerEvWake != nil {
		select {
		case r.peerEvWake <- struct{}{}:
		default:
		}
	}
}

func (r *networkRun) enqueuePeerEvents(reconcile bool, changed, removed []string) {
	r.peerEvMu.Lock()
	if reconcile {
		r.peerEvReconcile = true
		clear(r.peerEvPending)
		r.continuationQueue = nil
		clear(r.continuationSet)
	} else if !r.peerEvReconcile {
		if r.peerEvPending == nil {
			r.peerEvPending = make(map[string]peerEvKind, len(changed)+len(removed))
		}
		for _, id := range changed {
			r.peerEvPending[id] = peerEvChanged
		}
		for _, id := range removed {
			r.peerEvPending[id] = peerEvRemoved
		}
		if len(r.peerEvPending) > maxMailboxPendingEntries {
			r.peerEvReconcile = true
			clear(r.peerEvPending)
			r.continuationQueue = nil
			clear(r.continuationSet)
		}
	}
	r.peerEvMu.Unlock()
	r.wakePeerEvents()
}

// restorePeerEventsQuiet restores drained work without signalling peerEvWake.
// Used by discoveryLoop when arming an explicit backoff timer or waiting for
// r.online, so the loop does not immediately wake itself in a spin.
func (r *networkRun) restorePeerEventsQuiet(reconcile bool, pending map[string]peerEvKind) {
	r.peerEvMu.Lock()
	if reconcile {
		r.peerEvReconcile = true
	}
	if len(pending) > 0 {
		if r.peerEvPending == nil {
			r.peerEvPending = make(map[string]peerEvKind, len(pending))
		}
		for id, kind := range pending {
			if _, newer := r.peerEvPending[id]; !newer {
				r.peerEvPending[id] = kind
			}
		}
		if len(r.peerEvPending) > maxMailboxPendingEntries {
			r.peerEvReconcile = true
			clear(r.peerEvPending)
			r.continuationQueue = nil
			clear(r.continuationSet)
		}
	}
	r.peerEvMu.Unlock()
}

// restorePeerEvents restores drained work after a failed manual pass or
// preempted pass without overwriting newer events, and wakes discoveryLoop.
func (r *networkRun) restorePeerEvents(reconcile bool, pending map[string]peerEvKind) {
	r.restorePeerEventsQuiet(reconcile, pending)
	r.wakePeerEvents()
}

func (r *networkRun) drainPeerEvents() (bool, map[string]peerEvKind) {
	r.peerEvMu.Lock()
	defer r.peerEvMu.Unlock()
	reconcile := r.peerEvReconcile
	r.peerEvReconcile = false
	var pending map[string]peerEvKind
	if len(r.peerEvPending) > 0 {
		pending = r.peerEvPending
		r.peerEvPending = nil
	}
	return reconcile, pending
}

func (r *networkRun) hasPendingPeerEvents() bool {
	r.peerEvMu.Lock()
	defer r.peerEvMu.Unlock()
	return r.peerEvReconcile || len(r.peerEvPending) > 0
}

// appendContinuation adds cap- or deadline-truncated online peer IDs to the
// dedicated FIFO continuation backlog without ever promoting peerEvReconcile.
// If maxContinuationEntries is reached, it returns the first dropped peer ID
// so full passes can rotate their Tier-2 cursor and avoid starving tail peers.
// skipped is true when a pending reconcile caused the append to be skipped.
func (r *networkRun) appendContinuation(ids []string, wake bool) (string, bool) {
	if len(ids) == 0 {
		return "", false
	}
	r.peerEvMu.Lock()
	added := 0
	firstDropped := ""
	skipped := r.peerEvReconcile
	if !skipped {
		if r.continuationSet == nil {
			r.continuationSet = make(map[string]struct{}, min(len(ids), maxContinuationEntries))
		}
		for _, id := range ids {
			if _, exists := r.continuationSet[id]; exists {
				continue
			}
			if len(r.continuationQueue) >= maxContinuationEntries {
				firstDropped = id
				break
			}
			r.continuationSet[id] = struct{}{}
			r.continuationQueue = append(r.continuationQueue, id)
			added++
		}
	}
	r.peerEvMu.Unlock()
	if wake && added > 0 {
		r.wakePeerEvents()
	}
	return firstDropped, skipped
}

// prependContinuation restores an interrupted continuation batch to the front
// of the FIFO queue after preemption or pass failure, never touching reconcile.
func (r *networkRun) prependContinuation(ids []string) {
	if len(ids) == 0 {
		return
	}
	r.peerEvMu.Lock()
	if !r.peerEvReconcile {
		if r.continuationSet == nil {
			r.continuationSet = make(map[string]struct{}, min(len(ids), maxContinuationEntries))
		}
		prefix := make([]string, 0, len(ids))
		for _, id := range ids {
			if _, exists := r.continuationSet[id]; exists {
				continue
			}
			prefix = append(prefix, id)
		}
		if len(prefix) > 0 {
			combined := make([]string, 0, min(len(prefix)+len(r.continuationQueue), maxContinuationEntries))
			for _, id := range prefix {
				if len(combined) >= maxContinuationEntries {
					break
				}
				r.continuationSet[id] = struct{}{}
				combined = append(combined, id)
			}
			for _, id := range r.continuationQueue {
				if len(combined) >= maxContinuationEntries {
					delete(r.continuationSet, id)
					continue
				}
				combined = append(combined, id)
			}
			r.continuationQueue = combined
		}
	}
	r.peerEvMu.Unlock()
}

func (r *networkRun) drainContinuationBatch(limit int) (map[string]peerEvKind, []string) {
	r.peerEvMu.Lock()
	defer r.peerEvMu.Unlock()
	if len(r.continuationQueue) == 0 || limit <= 0 {
		return nil, nil
	}
	n := min(len(r.continuationQueue), limit)
	slice := make([]string, n)
	copy(slice, r.continuationQueue[:n])
	batch := make(map[string]peerEvKind, n)
	for _, id := range slice {
		delete(r.continuationSet, id)
		batch[id] = peerEvChanged
	}
	remaining := len(r.continuationQueue) - n
	if remaining == 0 {
		r.continuationQueue = nil
	} else {
		copy(r.continuationQueue, r.continuationQueue[n:])
		clear(r.continuationQueue[remaining:])
		r.continuationQueue = r.continuationQueue[:remaining]
	}
	return batch, slice
}

func (r *networkRun) hasContinuation() bool {
	r.peerEvMu.Lock()
	defer r.peerEvMu.Unlock()
	return len(r.continuationQueue) > 0
}

func (r *networkRun) broadcastPassDone() {
	r.passMu.Lock()
	if r.passDone != nil {
		close(r.passDone)
		r.passDone = nil
	}
	r.passMu.Unlock()
}

func (r *networkRun) passDoneChan() <-chan struct{} {
	r.passMu.Lock()
	if r.passDone == nil {
		r.passDone = make(chan struct{})
	}
	ch := r.passDone
	r.passMu.Unlock()
	return ch
}

// Sequence, tombstone, and discovery cache helpers (all require Node.mu held).

func (r *networkRun) isValidAgainstRemovalLocked(id string, snapSeq uint64) bool {
	if snapSeq < r.tombstoneFloor {
		return false
	}
	if remSeq, ok := r.peerRemovedSeq[id]; ok && snapSeq < remSeq {
		return false
	}
	return true
}

func (r *networkRun) effectivePeerSeqLocked(id string) uint64 {
	if seq, ok := r.peerSeq[id]; ok {
		return seq
	}
	return r.seqEvictionFloor
}

func (r *networkRun) recordRemovalSeqLocked(id string, seq uint64) {
	if r.peerRemovedSeq == nil {
		r.peerRemovedSeq = make(map[string]uint64)
	}
	if cur, ok := r.peerRemovedSeq[id]; ok {
		if seq > cur {
			r.peerRemovedSeq[id] = seq
		}
		return
	}
	for len(r.peerRemovedSeq) >= maxPeerRemovedEntries {
		var victimID string
		var minSeq uint64
		first := true
		for k, v := range r.peerRemovedSeq {
			if first || v < minSeq {
				first, victimID, minSeq = false, k, v
			}
		}
		if first {
			break
		}
		delete(r.peerRemovedSeq, victimID)
		if minSeq > r.tombstoneFloor {
			r.tombstoneFloor = minSeq
		}
	}
	r.peerRemovedSeq[id] = seq
}

// recordChangedSeqLocked records the sequence of a peer-change event so an
// older in-flight probe whose snapshot predated the event cannot restore an
// invalidated negCache entry after handlePeerChange cleared it.
func (r *networkRun) recordChangedSeqLocked(id string, seq uint64) {
	if r.peerChangedSeq == nil {
		r.peerChangedSeq = make(map[string]uint64)
	}
	if cur, ok := r.peerChangedSeq[id]; ok {
		if seq > cur {
			r.peerChangedSeq[id] = seq
		}
		return
	}
	for len(r.peerChangedSeq) >= maxPeerRemovedEntries {
		var victimID string
		var minSeq uint64
		first := true
		for k, v := range r.peerChangedSeq {
			if first || v < minSeq {
				first, victimID, minSeq = false, k, v
			}
		}
		if first {
			break
		}
		delete(r.peerChangedSeq, victimID)
		if minSeq > r.changedSeqFloor {
			r.changedSeqFloor = minSeq
		}
	}
	r.peerChangedSeq[id] = seq
}

// canWriteNegCacheLocked reports whether a failure from snapSeq is still
// eligible to populate negCache (no newer peer-change event has invalidated it).
func (r *networkRun) canWriteNegCacheLocked(id string, snapSeq uint64) bool {
	if snapSeq <= r.changedSeqFloor {
		return false
	}
	if chgSeq, ok := r.peerChangedSeq[id]; ok && snapSeq <= chgSeq {
		return false
	}
	return true
}

func (r *networkRun) commitPeerSeqLocked(id string, seq uint64, present map[string]bool, diskPeers map[string]Peer) {
	if r.peerSeq == nil {
		r.peerSeq = make(map[string]uint64)
	}
	if cur, ok := r.peerSeq[id]; ok {
		if seq > cur {
			r.peerSeq[id] = seq
		}
		return
	}
	for len(r.peerSeq) >= maxPeerSeqEntries {
		// Tier 1: evict lowest-seq entry absent from both tailnet and diskPeers.
		// Tier 2 (if >4096 peers present): evict lowest-seq entry not in diskPeers.
		// Advance seqEvictionFloor on BOTH tiers so older in-flight probes cannot
		// bypass the evicted sequence.
		var victimID string
		var minSeq uint64
		found := false
		for k, v := range r.peerSeq {
			if _, listed := diskPeers[k]; listed {
				continue
			}
			if present != nil && present[k] {
				continue
			}
			if !found || v < minSeq {
				found, victimID, minSeq = true, k, v
			}
		}
		if !found {
			for k, v := range r.peerSeq {
				if _, listed := diskPeers[k]; listed {
					continue
				}
				if !found || v < minSeq {
					found, victimID, minSeq = true, k, v
				}
			}
		}
		if !found {
			break
		}
		delete(r.peerSeq, victimID)
		if minSeq > r.seqEvictionFloor {
			r.seqEvictionFloor = minSeq
		}
	}
	r.peerSeq[id] = seq
}

func (r *networkRun) setStaleReachableLocked(id string) {
	if r.staleReachable == nil {
		r.staleReachable = make(map[string]struct{})
	}
	if _, exists := r.staleReachable[id]; exists || len(r.staleReachable) < maxStaleReachableEntries {
		r.staleReachable[id] = struct{}{}
	}
}

func (r *networkRun) setNegCacheLocked(id string, addresses []string, until time.Time, now time.Time) {
	if r.negCache == nil {
		r.negCache = make(map[string]negCacheEntry)
	}
	if _, exists := r.negCache[id]; !exists && len(r.negCache) >= maxNegCacheEntries {
		for k, v := range r.negCache {
			if !now.Before(v.until) {
				delete(r.negCache, k)
			}
		}
		if len(r.negCache) >= maxNegCacheEntries {
			var victim string
			var oldest time.Time
			first := true
			for k, v := range r.negCache {
				if first || v.until.Before(oldest) {
					first, victim, oldest = false, k, v.until
				}
			}
			if !first {
				delete(r.negCache, victim)
			}
		}
	}
	r.negCache[id] = negCacheEntry{until: until, addresses: slices.Clone(addresses)}
}

func (r *networkRun) setOfflineBackoffLocked(id string, until time.Time, now time.Time) {
	if r.offlineBackoff == nil {
		r.offlineBackoff = make(map[string]time.Time)
	}
	if _, exists := r.offlineBackoff[id]; !exists && len(r.offlineBackoff) >= maxOfflineBackoffEntries {
		for k, v := range r.offlineBackoff {
			if !now.Before(v) {
				delete(r.offlineBackoff, k)
			}
		}
		if len(r.offlineBackoff) >= maxOfflineBackoffEntries {
			var victim string
			var oldest time.Time
			first := true
			for k, v := range r.offlineBackoff {
				if first || v.Before(oldest) {
					first, victim, oldest = false, k, v
				}
			}
			if !first {
				delete(r.offlineBackoff, victim)
			}
		}
	}
	r.offlineBackoff[id] = until
}

func (r *networkRun) hasMoreTargetRetriesLocked(id string, delays []time.Duration) bool {
	if len(delays) == 0 {
		return false
	}
	entry, exists := r.targetRetries[id]
	if !exists {
		return true
	}
	return entry.attempt < len(delays)
}

func (r *networkRun) scheduleTargetRetryLocked(id string, delays []time.Duration, now time.Time) bool {
	if len(delays) == 0 {
		return false
	}
	if r.targetRetries == nil {
		r.targetRetries = make(map[string]targetRetryEntry)
	}
	entry, exists := r.targetRetries[id]
	if !exists {
		if len(r.targetRetries) >= maxTargetRetryEntries {
			return false
		}
		r.targetRetries[id] = targetRetryEntry{attempt: 1, nextAt: now.Add(delays[0])}
		return true
	}
	if entry.attempt >= len(delays) {
		delete(r.targetRetries, id)
		return false
	}
	r.targetRetries[id] = targetRetryEntry{attempt: entry.attempt + 1, nextAt: now.Add(delays[entry.attempt])}
	return true
}

func (h *Node) nextTargetRetryAt(r *networkRun) (time.Time, bool) {
	h.mu.Lock()
	defer h.mu.unlockQuiet()
	if !h.tsOnlineLocked(r, 0) || len(r.targetRetries) == 0 {
		return time.Time{}, false
	}
	var earliest time.Time
	first := true
	for _, entry := range r.targetRetries {
		if first || entry.nextAt.Before(earliest) {
			first, earliest = false, entry.nextAt
		}
	}
	return earliest, !first
}

func (h *Node) takeDueTargetRetries(r *networkRun, now time.Time) (map[string]peerEvKind, time.Time) {
	h.mu.Lock()
	defer h.mu.unlockQuiet()
	if !h.tsOnlineLocked(r, 0) || len(r.targetRetries) == 0 {
		return nil, time.Time{}
	}
	sentinel := now.Add(time.Hour)
	var due map[string]peerEvKind
	for id, entry := range r.targetRetries {
		if !now.Before(entry.nextAt) {
			if due == nil {
				due = make(map[string]peerEvKind)
			}
			due[id] = peerEvChanged
			// Push nextAt forward to a known sentinel until this pass finishes;
			// discoveryLoop reconciles every remaining sentinel so nothing is
			// ever stranded for an hour.
			entry.nextAt = sentinel
			r.targetRetries[id] = entry
		}
	}
	return due, sentinel
}

func (h *Node) restoreTargetRetriesDue(r *networkRun, ids map[string]peerEvKind, sentinel, at time.Time) {
	if len(ids) == 0 {
		return
	}
	h.mu.Lock()
	if h.run == r {
		for id := range ids {
			if entry, ok := r.targetRetries[id]; ok && entry.nextAt.Equal(sentinel) {
				entry.nextAt = at
				r.targetRetries[id] = entry
			}
		}
	}
	h.mu.unlockQuiet()
}

func (h *Node) reconcileDueTargetRetries(r *networkRun, due, unfinished map[string]peerEvKind, sentinel, retryAt time.Time) {
	if len(due) == 0 {
		return
	}
	h.mu.Lock()
	if h.run == r {
		for id := range due {
			entry, ok := r.targetRetries[id]
			if !ok || !entry.nextAt.Equal(sentinel) {
				continue
			}
			if _, stillUnfinished := unfinished[id]; stillUnfinished {
				entry.nextAt = retryAt
				r.targetRetries[id] = entry
			} else {
				delete(r.targetRetries, id)
			}
		}
	}
	h.mu.unlockQuiet()
}

func (h *Node) isSnapValidForPeer(r *networkRun, id string, snapSeq uint64) bool {
	h.mu.Lock()
	defer h.mu.unlockQuiet()
	if !h.tsOnlineLocked(r, 0) {
		return false
	}
	return r.isValidAgainstRemovalLocked(id, snapSeq)
}

func (h *Node) handlePeerChange(r *networkRun, ev peerChangeEvent) {
	h.mu.Lock()
	if h.run != r {
		h.mu.unlockQuiet()
		return
	}
	// 1. WaitServer remote peer-arrival wakeups (keyed by InstanceID).
	if ev.reconcile {
		for id, ch := range r.peerWaiters {
			close(ch)
			delete(r.peerWaiters, id)
		}
	}
	for _, peerID := range ev.cameOnline {
		h.notifyPeerWaiterByPeerIDLocked(r, peerID)
	}
	// 2. Immediate removal invalidation & peer-change negative-cache invalidation.
	if len(ev.changed) > 0 {
		changeSeq := r.nextProbeSeq()
		for _, id := range ev.changed {
			delete(r.negCache, id)
			r.recordChangedSeqLocked(id, changeSeq)
		}
	}
	if len(ev.removed) > 0 {
		removeSeq := r.nextProbeSeq()
		for _, id := range ev.removed {
			r.recordRemovalSeqLocked(id, removeSeq)
			delete(r.targetRetries, id)
			delete(r.negCache, id)
		}
	}
	// 3. Controller-only guard.
	if h.controller {
		if ev.warningOnly && h.discoveryWarning != nil {
			if peeker, ok := r.tsBackendLocked().(peerPeeker); ok {
				if withoutIPv4, seeded := peeker.countWithoutIPv4(); seeded {
					oldWarning := h.discoveryWarning
					h.discoveryWarning = formatDiscoveryIPv4Warning(withoutIPv4)
					if !sameOptString(oldWarning, h.discoveryWarning) {
						h.mu.Unlock()
						return
					}
				}
			}
		}
		h.mu.unlockQuiet()
		return
	}
	h.mu.unlockQuiet()

	// 4. Enqueue discovery work into ordered coalescing mailbox for discoveryLoop.
	if ev.reconcile || len(ev.changed) > 0 || len(ev.removed) > 0 {
		r.enqueuePeerEvents(ev.reconcile, ev.changed, ev.removed)
	}
}

func stopTimer(t **time.Timer) {
	if *t != nil {
		if !(*t).Stop() {
			select {
			case <-(*t).C:
			default:
			}
		}
	}
}

func resetTimer(t **time.Timer, d time.Duration) <-chan time.Time {
	if d < 0 {
		d = 0
	}
	if *t == nil {
		*t = time.NewTimer(d)
	} else {
		stopTimer(t)
		(*t).Reset(d)
	}
	return (*t).C
}

func (h *Node) discoveryLoop(r *networkRun, ts *tsSlot) {
	defer ts.wg.Done()
	sweep := time.NewTicker(h.getDiscoverySweep())
	defer sweep.Stop()

	loopRetryMin, loopRetryMax := h.getLoopRetryBounds()
	pairedMin, pairedMax := h.getPairedRecoveryBounds()
	loopRetryBackoff := loopRetryMin
	pairedRecBackoff := pairedMin

	// No follow-ups until the run comes online, and none after they exhaust.
	next := len(discoveryFollowUps)
	needStartup := false
	needSweep := false
	dueFollowUp := false
	duePairedRec := false
	dueTargetRetries := false

	var (
		followUpTimer       *time.Timer
		followUpC           <-chan time.Time
		pairedRecTimer      *time.Timer
		pairedRecC          <-chan time.Time
		retryTimer          *time.Timer
		retryC              <-chan time.Time
		loopRetryTimer      *time.Timer
		loopRetryC          <-chan time.Time
		continuationTimer   *time.Timer
		continuationC       <-chan time.Time
		followUpStep        = -1
		pairedRecArmed      bool
		lockContended       bool
		errRetryPending     bool
		continuationWaiting bool
	)
	defer func() {
		stopTimer(&followUpTimer)
		stopTimer(&pairedRecTimer)
		stopTimer(&retryTimer)
		stopTimer(&loopRetryTimer)
		stopTimer(&continuationTimer)
	}()

	// Initial startup check matches existing behavior when backend started
	// already online before discoveryLoop launched.
	needStartup = true

	for {
		if ts.ctx.Err() != nil || r.ctx.Err() != nil {
			return
		}
		// Drain online signal so a run coming online before a pass is covered.
		select {
		case <-r.online:
			next = 0
			followUpStep = -1
			stopTimer(&followUpTimer)
			followUpC = nil
			pairedRecArmed = false
			pairedRecBackoff = pairedMin
			stopTimer(&pairedRecTimer)
			pairedRecC = nil
			needStartup = true
		default:
		}

		// Check online state and whether any pass flagged restartFollowUps.
		h.mu.Lock()
		isOnline := h.tsOnlineLocked(r, ts.gen)
		if isOnline && r.restartFollowUps {
			r.restartFollowUps = false
			next = 0
			followUpStep = -1
			stopTimer(&followUpTimer)
			followUpC = nil
			pairedRecArmed = false
			pairedRecBackoff = pairedMin
			stopTimer(&pairedRecTimer)
			pairedRecC = nil
		}
		h.mu.unlockQuiet()

		if !isOnline {
			// Wait cleanly for the slot to come online without draining or
			// spinning on pre-online peer notifications.
			select {
			case <-ts.ctx.Done():
				return
			case <-r.ctx.Done():
				return
			case <-r.online:
				next = 0
				followUpStep = -1
				stopTimer(&followUpTimer)
				followUpC = nil
				pairedRecArmed = false
				pairedRecBackoff = pairedMin
				stopTimer(&pairedRecTimer)
				pairedRecC = nil
				needStartup = true
			}
			continue
		}

		lockContended = false
		errRetryPending = false

		wantContinuation := !continuationWaiting && r.hasContinuation()
		wantFullOrEvents := needStartup || needSweep || r.hasPendingPeerEvents() || wantContinuation
		if wantFullOrEvents {
			autoCtx, autoCancel, preempted, acquired := h.tryStartAutoPass(r, ts)
			if !acquired {
				lockContended = true
			} else {
				reconcile, drainedPending := r.drainPeerEvents()
				var (
					err                  error
					unfinishedTargets    map[string]peerEvKind
					unfinishedFullOnline []string
					contBatchSlice       []string
					isFull               bool
					isContinuation       bool
					ran                  bool
					mode                 discoveryMode
				)
				switch {
				case needStartup:
					needStartup = false
					isFull, ran, mode = true, true, passOnlineStartup
				case needSweep:
					needSweep = false
					isFull, ran, mode = true, true, passSafetySweep
				case reconcile:
					isFull, ran, mode = true, true, passReconnectReconcile
				case len(drainedPending) > 0:
					ran = true
					unfinishedTargets, err = h.discoverTargetsLocked(autoCtx, r, drainedPending, preempted)
				default:
					var contBatch map[string]peerEvKind
					contBatch, contBatchSlice = r.drainContinuationBatch(maxForegroundPeers)
					if len(contBatch) > 0 {
						ran = true
						isContinuation = true
						unfinishedTargets, err = h.discoverTargetsLocked(autoCtx, r, contBatch, preempted)
					}
				}
				if isFull {
					var drainedChanged []string
					for id, kind := range drainedPending {
						if kind == peerEvChanged {
							drainedChanged = append(drainedChanged, id)
						}
					}
					unfinishedFullOnline, err = h.discoverPassLocked(autoCtx, r, mode, h.passDeadlineLocked(), reconcile, drainedChanged, preempted)
				}
				wasPreempted := preempted.Load()
				if wasPreempted {
					// Restore all drained work BEFORE releasing h.discovery so
					// the waiting manual caller (and discoveryLoop if manual
					// times out) observes it immediately. Yield via lockContended
					// so discoveryLoop does not spin against manualWaiting.
					if isFull {
						r.restorePeerEventsQuiet(true, drainedPending)
					} else if isContinuation {
						r.prependContinuation(contBatchSlice)
					} else if len(drainedPending) > 0 {
						r.restorePeerEventsQuiet(false, drainedPending)
					}
					lockContended = true
				} else if ran {
					if err != nil {
						if errors.Is(err, ErrOffline) {
							// Run is not online yet; wait for r.online without error backoff.
							if isContinuation {
								r.prependContinuation(contBatchSlice)
							} else if reconcile || len(drainedPending) > 0 {
								r.restorePeerEventsQuiet(reconcile, drainedPending)
							}
						} else if ts.ctx.Err() == nil && r.ctx.Err() == nil {
							if isFull {
								r.restorePeerEventsQuiet(true, drainedPending)
							} else if isContinuation {
								r.prependContinuation(contBatchSlice)
							} else {
								r.restorePeerEventsQuiet(false, drainedPending)
							}
							errRetryPending = true
						}
					} else {
						loopRetryBackoff = loopRetryMin
						if isFull {
							if len(unfinishedFullOnline) > 0 {
								if firstDropped, skipped := r.appendContinuation(unfinishedFullOnline, false); !skipped {
									r.fullTier2Cursor = firstDropped
								}
								continuationWaiting = true
							} else {
								r.fullTier2Cursor = ""
							}
							select {
							case <-r.online:
								next = 0
								followUpStep = -1
								stopTimer(&followUpTimer)
								followUpC = nil
							default:
							}
						} else {
							if len(unfinishedTargets) > 0 {
								// Keep removals in peerEvPending; route unfinished online/changed
								// targets to the FIFO continuation backlog so >512 batches NEVER
								// overflow peerEvPending into a looping peerEvReconcile!
								var remOnly map[string]peerEvKind
								var changedCont []string
								for id, kind := range unfinishedTargets {
									if kind == peerEvRemoved {
										if remOnly == nil {
											remOnly = make(map[string]peerEvKind)
										}
										remOnly[id] = peerEvRemoved
									} else {
										changedCont = append(changedCont, id)
									}
								}
								if len(remOnly) > 0 {
									r.restorePeerEventsQuiet(false, remOnly)
									errRetryPending = true
								}
								if len(changedCont) > 0 {
									sort.Strings(changedCont)
									if firstDropped, _ := r.appendContinuation(changedCont, false); firstDropped != "" {
										r.fullTier2Cursor = firstDropped
									}
									continuationWaiting = true
								}
							}
							if isContinuation && r.hasContinuation() {
								continuationWaiting = true
							}
						}
					}
				}
				h.finishAutoPass(r, autoCancel)
			}
		} else if dueFollowUp {
			dueFollowUp = false
			h.probeMissingPairedWithTS(r, ts)
		} else if duePairedRec {
			duePairedRec = false
			h.probeMissingPairedWithTS(r, ts)
		} else if dueTargetRetries {
			dueTargetRetries = false
			due, sentinel := h.takeDueTargetRetries(r, time.Now())
			if len(due) > 0 {
				autoCtx, autoCancel, preempted, acquired := h.tryStartAutoPass(r, ts)
				if !acquired {
					h.restoreTargetRetriesDue(r, due, sentinel, time.Now().Add(discoveryLockContentionRetry))
					lockContended = true
				} else {
					unfinished, err := h.discoverTargetsLocked(autoCtx, r, due, preempted)
					wasPreempted := preempted.Load()
					if wasPreempted {
						h.restoreTargetRetriesDue(r, due, sentinel, time.Now().Add(discoveryLockContentionRetry))
						lockContended = true
					} else if err != nil && !errors.Is(err, ErrOffline) && ts.ctx.Err() == nil && r.ctx.Err() == nil {
						h.restoreTargetRetriesDue(r, due, sentinel, time.Now().Add(loopRetryBackoff))
						errRetryPending = true
					} else if err != nil {
						h.restoreTargetRetriesDue(r, due, sentinel, time.Now())
					} else {
						h.reconcileDueTargetRetries(r, due, unfinished, sentinel, time.Now().Add(loopRetryBackoff))
						if len(unfinished) > 0 {
							errRetryPending = true
						} else {
							loopRetryBackoff = loopRetryMin
						}
					}
					h.finishAutoPass(r, autoCancel)
				}
			}
		}

		// If no backoff/contention is active and more immediate work is already
		// queued (e.g. a due follow-up or events that arrived mid-pass), loop
		// immediately rather than waiting in select.
		if !lockContended && !errRetryPending && (needStartup || needSweep || dueFollowUp || duePairedRec || dueTargetRetries || r.hasPendingPeerEvents() || (!continuationWaiting && r.hasContinuation())) {
			continue
		}

		// Re-evaluate reusable timers before blocking in select.
		if next < len(discoveryFollowUps) && h.pairedServerMissing(r) {
			if followUpStep != next {
				followUpStep = next
				followUpC = resetTimer(&followUpTimer, discoveryFollowUps[next])
			}
		} else {
			if next < len(discoveryFollowUps) {
				next = len(discoveryFollowUps)
			}
			followUpStep = -1
			stopTimer(&followUpTimer)
			followUpC = nil
		}

		if next >= len(discoveryFollowUps) && h.hasControlOnlineMissingPaired(r) {
			if !pairedRecArmed {
				pairedRecArmed = true
				pairedRecC = resetTimer(&pairedRecTimer, pairedRecBackoff)
			}
		} else {
			pairedRecArmed = false
			pairedRecBackoff = pairedMin
			stopTimer(&pairedRecTimer)
			pairedRecC = nil
		}

		// Disable retryC and continuationC while lock contention or error backoff
		// governs admission, so neither can bypass loopRetryC and spin.
		if lockContended || errRetryPending {
			stopTimer(&retryTimer)
			retryC = nil
			stopTimer(&continuationTimer)
			continuationC = nil
			continuationWaiting = false
		} else {
			if earliest, ok := h.nextTargetRetryAt(r); ok {
				retryC = resetTimer(&retryTimer, time.Until(earliest))
			} else {
				stopTimer(&retryTimer)
				retryC = nil
			}
			if continuationWaiting && r.hasContinuation() {
				if continuationC == nil {
					continuationC = resetTimer(&continuationTimer, loopRetryMin)
				}
			} else {
				continuationWaiting = false
				stopTimer(&continuationTimer)
				continuationC = nil
			}
		}

		var wakeC <-chan struct{}
		if lockContended {
			loopRetryC = resetTimer(&loopRetryTimer, discoveryLockContentionRetry)
		} else if errRetryPending {
			loopRetryC = resetTimer(&loopRetryTimer, loopRetryBackoff)
			loopRetryBackoff = min(loopRetryBackoff*2, loopRetryMax)
		} else {
			stopTimer(&loopRetryTimer)
			loopRetryC = nil
			wakeC = r.peerEvWake
		}

		select {
		case <-ts.ctx.Done():
			return
		case <-r.ctx.Done():
			return
		case <-sweep.C:
			needSweep = true
			continuationWaiting = false
		case <-r.online:
			next = 0
			followUpStep = -1
			stopTimer(&followUpTimer)
			followUpC = nil
			pairedRecArmed = false
			pairedRecBackoff = pairedMin
			stopTimer(&pairedRecTimer)
			pairedRecC = nil
			continuationWaiting = false
			needStartup = true
		case <-wakeC:
		case <-continuationC:
			continuationC = nil
			continuationWaiting = false
		case <-followUpC:
			followUpC = nil
			followUpStep = -1
			next++
			dueFollowUp = true
		case <-pairedRecC:
			pairedRecC = nil
			pairedRecArmed = false
			pairedRecBackoff = min(pairedRecBackoff*2, pairedMax)
			duePairedRec = true
		case <-retryC:
			retryC = nil
			dueTargetRetries = true
		case <-loopRetryC:
			loopRetryC = nil
		}
	}
}

func (h *Node) tryStartAutoPass(r *networkRun, ts *tsSlot) (context.Context, context.CancelFunc, *atomic.Bool, bool) {
	r.autoPassAttempts.Add(1)
	r.passMu.Lock()
	if r.manualWaiting > 0 {
		r.passMu.Unlock()
		return nil, nil, nil, false
	}
	r.passMu.Unlock()

	if !h.discovery.TryLock() {
		return nil, nil, nil, false
	}

	r.passMu.Lock()
	if r.manualWaiting > 0 {
		r.passMu.Unlock()
		h.discovery.Unlock()
		r.broadcastPassDone()
		return nil, nil, nil, false
	}
	parentCtx := r.ctx
	if ts != nil && ts.ctx != nil {
		parentCtx = ts.ctx
	}
	autoCtx, autoCancel := context.WithCancel(parentCtx)
	preempted := &atomic.Bool{}
	r.autoPassCancel = autoCancel
	r.autoPreempted = preempted
	r.passMu.Unlock()
	return autoCtx, autoCancel, preempted, true
}

func (h *Node) finishAutoPass(r *networkRun, autoCancel context.CancelFunc) {
	r.passMu.Lock()
	r.autoPassCancel = nil
	r.autoPreempted = nil
	r.passMu.Unlock()
	autoCancel()
	h.discovery.Unlock()
	r.broadcastPassDone()
}

// pairedServerMissing reports whether a server this node controls is not
// listed online on Tailscale.
func (h *Node) pairedServerMissing(r *networkRun) bool {
	h.mu.Lock()
	defer h.mu.unlockQuiet()
	if !h.tsOnlineLocked(r, 0) {
		return false
	}
	for _, grant := range h.disk.Outgoing {
		if grant.PeerID == "" {
			continue
		}
		if peer, ok := r.tsPeers[grant.PeerID]; !ok || !peer.Online {
			return true
		}
	}
	return false
}

// hasControlOnlineMissingPaired reports (with zero RPCs) whether any outgoing
// paired server is reported Online by Tailscale control yet is not listed
// online in r.tsPeers.
func (h *Node) hasControlOnlineMissingPaired(r *networkRun) bool {
	h.mu.Lock()
	defer h.mu.unlockQuiet()
	if !h.tsOnlineLocked(r, 0) {
		return false
	}
	peeker, hasPeeker := r.tsBackendLocked().(peerPeeker)
	for _, grant := range h.disk.Outgoing {
		if grant.PeerID == "" {
			continue
		}
		if peer, ok := r.tsPeers[grant.PeerID]; ok && peer.Online {
			continue
		}
		if hasPeeker {
			if present, online, seeded := peeker.peekPeer(grant.PeerID); seeded {
				if present && online {
					return true
				}
				continue
			}
		}
		if r.controlOnlinePaired[grant.PeerID] {
			return true
		}
	}
	return false
}

func (h *Node) passDeadlineLocked() time.Duration {
	if h.discoveryDeadline != 0 {
		return h.discoveryDeadline
	}
	return defaultDiscoveryDeadline
}

// discover runs an explicit manual discovery pass, bounded by the documented
// 8 s admission + network budget. Overlapping manual callers share the active
// manual pass; an in-flight automatic pass is preempted promptly.
func (h *Node) discover(r *networkRun) error {
	return h.discoverWithAdmission(r, defaultDiscoveryDeadline)
}

func (h *Node) discoverWithAdmission(r *networkRun, admissionLimit time.Duration) error {
	entryStart := time.Now()

	r.passMu.Lock()
	if flight := r.manualActive; flight != nil {
		onJoin := r.onManualJoin
		r.passMu.Unlock()
		if onJoin != nil {
			onJoin()
		}
		wait := time.Until(entryStart.Add(admissionLimit + manualJoinGrace))
		if wait < 0 {
			wait = 0
		}
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-flight.done:
			return flight.err
		case <-r.ctx.Done():
			return ErrOffline
		case <-timer.C:
			return errors.New("discovery timed out")
		}
	}
	flight := &manualDiscoveryFlight{done: make(chan struct{})}
	r.manualActive = flight
	r.manualWaiting++
	if r.autoPassCancel != nil {
		if r.autoPreempted != nil {
			r.autoPreempted.Store(true)
		}
		r.autoPassCancel()
	}
	r.passMu.Unlock()

	var (
		retErr   error
		haveLock bool
		decrWait = true
	)
	defer func() {
		if haveLock {
			h.discovery.Unlock()
		}
		r.passMu.Lock()
		if decrWait {
			r.manualWaiting--
		}
		if r.manualActive == flight {
			r.manualActive = nil
		}
		if r.passDone != nil {
			close(r.passDone)
			r.passDone = nil
		}
		r.passMu.Unlock()
		flight.err = retErr
		close(flight.done)
	}()

	waitDeadline := entryStart.Add(admissionLimit)
	waitTimer := time.NewTimer(time.Until(waitDeadline))
	defer waitTimer.Stop()
	var pollTimer *time.Timer
	defer stopTimer(&pollTimer)

	for {
		passDone := r.passDoneChan()
		if h.discovery.TryLock() {
			haveLock = true
			r.passMu.Lock()
			r.manualWaiting--
			decrWait = false
			r.passMu.Unlock()
			break
		}
		if r.ctx.Err() != nil {
			retErr = ErrOffline
			return retErr
		}
		if !time.Now().Before(waitDeadline) {
			retErr = errors.New("discovery timed out")
			return retErr
		}
		pollC := resetTimer(&pollTimer, 5*time.Millisecond)
		select {
		case <-passDone:
		case <-pollC:
		case <-r.ctx.Done():
			retErr = ErrOffline
			return retErr
		case <-waitTimer.C:
			retErr = errors.New("discovery timed out")
			return retErr
		}
	}

	limit := h.passDeadlineLocked()
	budget := time.Until(entryStart.Add(limit))
	if budget <= 0 {
		retErr = errors.New("discovery timed out")
		return retErr
	}

	var (
		reconcileWasPending bool
		drainedPending      map[string]peerEvKind
		hadDrainedWork      bool
		drainedChanged      []string
	)
	if !h.controller {
		reconcileWasPending, drainedPending = r.drainPeerEvents()
		hadDrainedWork = reconcileWasPending || len(drainedPending) > 0
		for id, kind := range drainedPending {
			if kind == peerEvChanged {
				drainedChanged = append(drainedChanged, id)
			}
		}
	}

	var unfinishedOnline []string
	unfinishedOnline, retErr = h.discoverPassLocked(r.ctx, r, passManual, budget, reconcileWasPending, drainedChanged, nil)
	if retErr != nil && !stateSaveCommitted(retErr) && !errors.Is(retErr, ErrOffline) && !h.controller && hadDrainedWork && r.ctx.Err() == nil {
		// Preserve absorbed mailbox work (including removal-only entries and
		// preempted startup/reconcile state) so discoveryLoop recovers automatically.
		r.restorePeerEvents(true, drainedPending)
	} else if (retErr == nil || stateSaveCommitted(retErr)) && !h.controller && r.ctx.Err() == nil {
		// Requeue cap- or deadline-truncated online unlisted peers into the FIFO
		// continuation backlog without promoting peerEvReconcile or failing Discover(),
		// advancing fullTier2Cursor if the backlog cap is reached.
		if len(unfinishedOnline) > 0 {
			if firstDropped, skipped := r.appendContinuation(unfinishedOnline, true); !skipped {
				r.fullTier2Cursor = firstDropped
			}
		} else {
			r.fullTier2Cursor = ""
		}
	}
	return retErr
}

// discoverLocked runs one manual discovery pass. Callers hold discovery.
func (h *Node) discoverLocked(r *networkRun) error {
	_, err := h.discoverPassLocked(r.ctx, r, passManual, h.passDeadlineLocked(), false, nil, nil)
	return err
}

type sequencedResult struct {
	found         discoveredPeer
	seq           uint64
	tailnetOnline bool
}

type sequencedFailure struct {
	id            string
	seq           uint64
	tailnetOnline bool
	addresses     []string
}

func (h *Node) discoverPassLocked(parentCtx context.Context, r *networkRun, mode discoveryMode, budget time.Duration, absorbReconcile bool, drainedChanged []string, preempted *atomic.Bool) ([]string, error) {
	// A run that is not online yet on Tailscale has no network map and cannot dial.
	h.mu.Lock()
	online := h.tsOnlineLocked(r, 0)
	backend := r.tsBackendLocked()
	var tsGen uint64
	if r.ts != nil {
		tsGen = r.ts.gen
	}
	h.mu.unlockQuiet()
	if !online || backend == nil {
		return nil, ErrOffline
	}
	if budget <= 0 {
		return nil, errors.New("discovery timed out")
	}
	ctx, cancel := context.WithTimeout(parentCtx, budget)
	defer cancel()

	snapSeq := r.nextProbeSeq()
	peers, err := backend.peers(ctx)
	if preempted != nil && preempted.Load() {
		return nil, errPassPreempted
	}
	if err != nil {
		return nil, errors.New("cannot refresh Tailscale peers")
	}

	type oldPeerFlags struct {
		online     bool
		remembered bool
	}
	h.mu.Lock()
	if h.run != r {
		h.mu.unlockQuiet()
		return nil, errors.New("Tailscale disconnected")
	}
	if !h.tsOnlineLocked(r, 0) {
		h.mu.unlockQuiet()
		return nil, ErrOffline
	}
	pins := make(map[string][]byte, len(h.disk.Outgoing))
	for _, grant := range h.disk.Outgoing {
		if grant.PeerID != "" {
			pins[grant.PeerID] = grant.SPKI
		}
	}
	oldFlags := make(map[string]oldPeerFlags, len(r.tsPeers))
	for id, p := range r.tsPeers {
		oldFlags[id] = oldPeerFlags{
			online:     p.Online,
			remembered: h.remembersPeerLocked(p),
		}
	}
	staleSnap := make(map[string]bool, len(r.staleReachable))
	for id := range r.staleReachable {
		staleSnap[id] = true
	}
	var negSnap map[string]negCacheEntry
	if len(r.negCache) > 0 {
		negSnap = make(map[string]negCacheEntry, len(r.negCache))
		for id, entry := range r.negCache {
			negSnap[id] = entry
		}
	}
	var activeRetries []string
	if !h.controller && len(r.targetRetries) > 0 {
		activeRetries = make([]string, 0, len(r.targetRetries))
		for id := range r.targetRetries {
			activeRetries = append(activeRetries, id)
		}
	}
	h.mu.unlockQuiet()

	now := time.Now()
	withoutIPv4 := 0
	presentInTailnet := make(map[string]bool, len(peers))
	listed := make(map[string]bool, len(peers))
	fgEligible := make(map[string]bool, len(peers))
	peerMeta := make(map[string]networkPeer, len(peers))
	fgPeers := make([]networkPeer, 0, len(peers))
	var offlinePeersAll []networkPeer

	drainedChangedSet := make(map[string]bool, len(drainedChanged))
	for _, id := range drainedChanged {
		drainedChangedSet[id] = true
	}
	arrivalEligible := make(map[string]bool, len(drainedChanged)+len(activeRetries))
	if !h.controller {
		for _, id := range drainedChanged {
			arrivalEligible[id] = true
		}
		// Preserve active arrival retries across manual Discover() so a failed
		// manual probe never cancels remaining retries or writes negCache early.
		for _, id := range activeRetries {
			arrivalEligible[id] = true
		}
	}
	firstSeenEligible := !h.controller && (mode == passOnlineStartup || mode == passReconnectReconcile || absorbReconcile)

	negHitByID := make(map[string]bool)
	for _, peer := range peers {
		presentInTailnet[peer.ID] = true
		peerMeta[peer.ID] = peer
		if len(peer.Addresses) == 0 {
			if !peer.funnelRelay && !peer.nonCGNATIPv4 {
				withoutIPv4++
			}
			continue
		}
		if peer.funnelRelay {
			continue
		}
		if peer.Online {
			listed[peer.ID] = true
			fgEligible[peer.ID] = true
			oldF := oldFlags[peer.ID]
			negHit := false
			if negSnap != nil && !drainedChangedSet[peer.ID] && pins[peer.ID] == nil && !oldF.online && !oldF.remembered {
				if entry, ok := negSnap[peer.ID]; ok && now.Before(entry.until) && slices.Equal(entry.addresses, peer.Addresses) {
					negHit = true
					negHitByID[peer.ID] = true
				}
			}
			if firstSeenEligible && !oldF.online && !negHit {
				arrivalEligible[peer.ID] = true
			}
			if mode == passManual || !negHit {
				fgPeers = append(fgPeers, peer)
			}
		} else {
			offlinePeersAll = append(offlinePeersAll, peer)
			if staleSnap[peer.ID] || oldFlags[peer.ID].online {
				fgEligible[peer.ID] = true
				fgPeers = append(fgPeers, peer)
			}
		}
	}

	// Priority order before the 512 cap:
	//   0: paired servers (by PeerID)
	//   1: currently listed Online: true or staleReachable (by PeerID)
	//   2: all other foreground-eligible peers, rotated from r.fullTier2Cursor
	//      when a prior pass overflowed maxContinuationEntries so tail peers
	//      beyond 512+4096 can never starve.
	fgTier := func(id string) int {
		if pins[id] != nil {
			return 0
		}
		if oldFlags[id].online || staleSnap[id] {
			return 1
		}
		return 2
	}
	tier2Start := r.fullTier2Cursor
	sort.Slice(fgPeers, func(i, j int) bool {
		ti, tj := fgTier(fgPeers[i].ID), fgTier(fgPeers[j].ID)
		if ti != tj {
			return ti < tj
		}
		if ti == 2 && tier2Start != "" {
			ai := fgPeers[i].ID >= tier2Start
			aj := fgPeers[j].ID >= tier2Start
			if ai != aj {
				return ai
			}
		}
		return fgPeers[i].ID < fgPeers[j].ID
	})
	var cappedOnline []string
	if len(fgPeers) > maxForegroundPeers {
		if !h.controller {
			for _, peer := range fgPeers[maxForegroundPeers:] {
				if peer.Online && !oldFlags[peer.ID].online && (mode == passManual || !negHitByID[peer.ID]) {
					cappedOnline = append(cappedOnline, peer.ID)
				}
			}
		}
		fgPeers = fgPeers[:maxForegroundPeers]
	}

	type fgJob struct {
		idx  int
		peer networkPeer
	}
	attempted := make([]atomic.Bool, len(fgPeers))
	results := make(chan sequencedResult, len(fgPeers))
	failed := make(chan sequencedFailure, len(fgPeers))
	jobs := make(chan fgJob)
	var workers sync.WaitGroup
	for range 16 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for job := range jobs {
				if ctx.Err() != nil {
					continue
				}
				if !h.isSnapValidForPeer(r, job.peer.ID, snapSeq) {
					continue
				}
				attempted[job.idx].Store(true)
				seq := r.nextProbeSeq()
				found, answered := h.probe(ctx, r, job.peer, pins[job.peer.ID])
				if answered {
					if pins[job.peer.ID] != nil {
						h.listPairedOnline(r, found, snapSeq, seq)
					}
					results <- sequencedResult{found: found, seq: seq, tailnetOnline: job.peer.Online}
				} else if !passOver(ctx) {
					failed <- sequencedFailure{id: job.peer.ID, seq: seq, tailnetOnline: job.peer.Online, addresses: job.peer.Addresses}
				}
			}
		}()
	}
feed:
	for i, peer := range fgPeers {
		select {
		case jobs <- fgJob{idx: i, peer: peer}:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	workers.Wait()
	close(results)
	close(failed)

	if preempted != nil && preempted.Load() {
		return nil, errPassPreempted
	}

	attemptedByID := make(map[string]bool, len(fgPeers))
	for i, peer := range fgPeers {
		if attempted[i].Load() {
			attemptedByID[peer.ID] = true
		}
	}
	var resList []sequencedResult
	answeredByID := make(map[string]bool, len(results))
	for res := range results {
		resList = append(resList, res)
		answeredByID[res.found.PeerID] = true
	}
	var failList []sequencedFailure
	inFailedByID := make(map[string]bool, len(failed))
	for f := range failed {
		failList = append(failList, f)
		inFailedByID[f.id] = true
	}

	h.mu.Lock()
	if h.run != r {
		h.mu.unlockQuiet()
		return nil, errors.New("Tailscale disconnected")
	}
	// A run that left online or replaced its tsSlot during the pass must not
	// commit stale answers from the previous slot.
	if !h.tsOnlineLocked(r, tsGen) {
		h.mu.unlockQuiet()
		return nil, ErrOffline
	}

	oldTSPeers := r.tsPeers
	oldDiskPeers := clonePeersMap(h.disk.Peers)
	oldOutgoing := maps.Clone(h.disk.Outgoing)
	oldWarning := h.discoveryWarning
	oldLastError := h.lastError
	newWarning := formatDiscoveryIPv4Warning(withoutIPv4)
	commitNow := time.Now()
	retryDelays := h.getRetryDelays()
	negTTL := h.getNegCacheTTL()
	offlineBackoff := h.getOfflineBackoff()

	// Stage ALL metadata deltas strictly in local structures until after
	// oldPeers reconciliation and saveIfChanged succeeds/commits.
	stagedSeq := make(map[string]uint64)
	stagedStaleAdd := make(map[string]struct{})
	stagedStaleDel := make(map[string]struct{})
	stagedNegAdd := make(map[string]negCacheEntry)
	stagedNegDel := make(map[string]struct{})
	stagedBackoffAdd := make(map[string]time.Time)
	stagedBackoffDel := make(map[string]struct{})
	stagedShareSet := make(map[string]string)
	stagedShareDel := make(map[string]struct{})
	stagedRetryAction := make(map[string]bool) // true = schedule, false = cancel
	stagedNegFallback := make(map[string]negCacheEntry)
	missed := make(map[string]bool)

	// 1. Validate clean failures against removal & pre-pass sequence.
	for _, f := range failList {
		if !r.isValidAgainstRemovalLocked(f.id, snapSeq) || r.effectivePeerSeqLocked(f.id) >= f.seq {
			continue
		}
		missed[f.id] = true
		stagedSeq[f.id] = f.seq
		stagedStaleDel[f.id] = struct{}{}
		if !f.tailnetOnline {
			stagedBackoffAdd[f.id] = commitNow.Add(offlineBackoff)
			stagedRetryAction[f.id] = false
		} else {
			if !h.controller && mode == passManual {
				if _, exists := r.targetRetries[f.id]; exists {
					// Preserve any already-scheduled arrival retry (including the final
					// pending attempt where attempt == len(retryDelays)) without burning
					// its budget or writing negCache prematurely.
					continue
				}
			}
			if !h.controller && arrivalEligible[f.id] && r.hasMoreTargetRetriesLocked(f.id, retryDelays) {
				stagedRetryAction[f.id] = true
				if pins[f.id] == nil && r.canWriteNegCacheLocked(f.id, snapSeq) {
					stagedNegFallback[f.id] = negCacheEntry{until: commitNow.Add(negTTL), addresses: slices.Clone(f.addresses)}
				}
			} else {
				stagedRetryAction[f.id] = false
				if pins[f.id] == nil && r.canWriteNegCacheLocked(f.id, snapSeq) {
					stagedNegAdd[f.id] = negCacheEntry{until: commitNow.Add(negTTL), addresses: slices.Clone(f.addresses)}
				}
			}
		}
	}

	// 2. Foreground deadline eviction of !peer.Online peers that were actually
	// dispatched and neither answered nor failed cleanly.
	for id := range attemptedByID {
		if answeredByID[id] || inFailedByID[id] {
			continue
		}
		if peerMeta[id].Online {
			continue
		}
		if !r.isValidAgainstRemovalLocked(id, snapSeq) || r.effectivePeerSeqLocked(id) >= snapSeq {
			continue
		}
		missed[id] = true
		stagedSeq[id] = snapSeq
		stagedStaleDel[id] = struct{}{}
		stagedBackoffAdd[id] = commitNow.Add(offlineBackoff)
	}

	// 3. Reconcile oldTSPeers reading ONLY pre-pass raw r.peerSeq.
	peeker, hasPeeker := r.tsBackendLocked().(peerPeeker)
	newPeers := make(map[string]Peer, len(oldTSPeers)+len(resList))
	carried := make(map[string]bool)
	nextUndispatched := make(map[string]int)
	for id, peer := range oldTSPeers {
		remSeq, removed := r.peerRemovedSeq[id]
		preSeq, hasPreSeq := r.peerSeq[id]
		peerAbsent := false
		if hasPeeker {
			if present, _, seeded := peeker.peekPeer(id); seeded && !present {
				peerAbsent = true
			}
		}

		// Branch 1: newer probe started during or after this pass updated id.
		if !peerAbsent && hasPreSeq && preSeq >= snapSeq && !missed[id] && (!removed || preSeq > remSeq) {
			newPeers[id] = peer
			continue
		}

		// Branch 2: bounded undispatched grace and one-pass deadline carry-over.
		valid := !peerAbsent && !missed[id] && r.isValidAgainstRemovalLocked(id, snapSeq) && (!removed || preSeq > remSeq)
		if valid && !attemptedByID[id] && fgEligible[id] && presentInTailnet[id] {
			if h.undispatched[id] < maxUndispatchedGrace {
				newPeers[id] = peer
				nextUndispatched[id] = h.undispatched[id] + 1
				if h.carried[id] {
					carried[id] = true
				}
				continue
			}
		} else if valid && attemptedByID[id] && listed[id] && !h.carried[id] {
			newPeers[id] = peer
			carried[id] = true
			continue
		}

		if h.remembersPeerLocked(peer) {
			peer.Online = false
			newPeers[id] = peer
		}
	}

	// 4. Merge validated foreground successes.
	for _, res := range resList {
		id := res.found.PeerID
		if !r.isValidAgainstRemovalLocked(id, snapSeq) {
			continue
		}
		if hasPeeker {
			if present, _, seeded := peeker.peekPeer(id); seeded && !present {
				continue
			}
		}
		if r.effectivePeerSeqLocked(id) > res.seq {
			continue
		}
		stagedSeq[id] = res.seq
		delete(carried, id)
		delete(nextUndispatched, id)
		stagedNegDel[id] = struct{}{}
		stagedBackoffDel[id] = struct{}{}
		stagedRetryAction[id] = false
		if !res.tailnetOnline {
			stagedStaleAdd[id] = struct{}{}
			delete(stagedStaleDel, id)
		} else {
			stagedStaleDel[id] = struct{}{}
			delete(stagedStaleAdd, id)
		}
		if _, known := newPeers[id]; known || len(newPeers) < 1024 {
			newPeers[id] = res.found.Peer
			// If this server was paired earlier over LAN (PeerID == "") or re-enrolled
			// with a new Tailscale node ID and matches its pinned SPKI, update PeerID
			// silently WITHOUT bumping grantGen or closing live LAN sessions.
			h.learnTailscalePeerIDLocked(r, res.found)
			// Prune any stale r.tsPeers entry for the same InstanceID under an old PeerID.
			for oldID, oldPeer := range newPeers {
				if oldID != id && oldPeer.InstanceID == res.found.InstanceID {
					delete(newPeers, oldID)
				}
			}
			if res.found.shareAPI {
				stagedShareSet[id] = res.found.InstanceID
				delete(stagedShareDel, id)
			} else {
				stagedShareDel[id] = struct{}{}
				delete(stagedShareSet, id)
			}
		}
	}

	// 5. Project into canonical InstanceID-keyed h.disk.Peers and persist via saveIfChanged.
	r.tsPeers = newPeers
	h.rebuildPeersLocked()
	_, err = h.store.saveIfChanged(h.disk)
	if err != nil && !stateSaveCommitted(err) {
		r.tsPeers = oldTSPeers
		h.disk.Peers = oldDiskPeers
		h.disk.Outgoing = oldOutgoing
		h.discoveryWarning = newWarning
		message := err.Error()
		h.lastError = &message
		h.mu.Unlock()
		return nil, err
	}

	// 6. Commit staged metadata (err == nil || stateSaveCommitted(err)).
	h.discoveryWarning = newWarning
	if err != nil {
		message := err.Error()
		h.lastError = &message
	}
	h.carried = carried
	h.undispatched = nextUndispatched

	for id, seq := range stagedSeq {
		r.commitPeerSeqLocked(id, seq, presentInTailnet, r.tsPeers)
	}
	for id := range stagedStaleDel {
		delete(r.staleReachable, id)
	}
	for id := range stagedStaleAdd {
		r.setStaleReachableLocked(id)
	}
	for id := range r.staleReachable {
		if !presentInTailnet[id] && r.peerSeq[id] < snapSeq {
			delete(r.staleReachable, id)
		}
	}
	for id := range stagedNegDel {
		delete(r.negCache, id)
	}
	for id, entry := range stagedNegAdd {
		r.setNegCacheLocked(id, entry.addresses, entry.until, commitNow)
	}
	for id, entry := range r.negCache {
		if !commitNow.Before(entry.until) || (!presentInTailnet[id] && r.peerSeq[id] < snapSeq) {
			delete(r.negCache, id)
		}
	}
	for id := range stagedBackoffDel {
		delete(r.offlineBackoff, id)
	}
	for id, until := range stagedBackoffAdd {
		r.setOfflineBackoffLocked(id, until, commitNow)
	}
	for id, until := range r.offlineBackoff {
		if !commitNow.Before(until) || (!presentInTailnet[id] && r.peerSeq[id] < snapSeq) {
			delete(r.offlineBackoff, id)
		}
	}
	for id := range stagedShareDel {
		delete(r.sharePeers, id)
	}
	for id, inst := range stagedShareSet {
		if r.sharePeers == nil {
			r.sharePeers = make(map[string]string)
		}
		r.sharePeers[id] = inst
	}
	for id, instance := range r.sharePeers {
		if p := r.tsPeers[id]; !p.Online || p.InstanceID != instance {
			delete(r.sharePeers, id)
		}
	}

	needLoopWake := false
	for id, schedule := range stagedRetryAction {
		if schedule {
			if r.scheduleTargetRetryLocked(id, retryDelays, commitNow) {
				needLoopWake = true
			} else if fb, ok := stagedNegFallback[id]; ok {
				// When the 256-entry arrival retry table is full, fall back to
				// negCache for unpaired peers so they are not re-probed uncached.
				r.setNegCacheLocked(id, fb.addresses, fb.until, commitNow)
			}
		} else {
			delete(r.targetRetries, id)
		}
	}
	for id := range r.targetRetries {
		if !listed[id] && r.peerSeq[id] < snapSeq {
			delete(r.targetRetries, id)
		}
	}

	// Track control-online missing paired servers for paired-recovery timer and
	// restart short follow-ups if any control-online paired server newly went offline.
	if r.controlOnlinePaired == nil && len(h.disk.Outgoing) > 0 {
		r.controlOnlinePaired = make(map[string]bool, len(h.disk.Outgoing))
	}
	clear(r.controlOnlinePaired)
	for _, grant := range h.disk.Outgoing {
		id := grant.PeerID
		if id == "" {
			continue
		}
		if listed[id] {
			if p, ok := r.tsPeers[id]; !ok || !p.Online {
				r.controlOnlinePaired[id] = true
				if oldP, hadOld := oldTSPeers[id]; hadOld && oldP.Online {
					r.restartFollowUps = true
					needLoopWake = true
				}
			}
		}
	}

	// Collect online unlisted peers that had no definitive outcome (truncated past
	// the 512 cap or cut off by the foreground deadline) in deterministic order so
	// non-controllers drain them via the FIFO continuation backlog without
	// overflowing peerEvPending into peerEvReconcile.
	var unfinishedOnline []string
	if !h.controller {
		unfinishedSeen := make(map[string]struct{})
		recordUnfinishedOnline := func(id string) {
			if _, dup := unfinishedSeen[id]; dup {
				return
			}
			if !r.isValidAgainstRemovalLocked(id, snapSeq) {
				return
			}
			if hasPeeker {
				if present, _, seeded := peeker.peekPeer(id); seeded && !present {
					return
				}
			}
			unfinishedSeen[id] = struct{}{}
			unfinishedOnline = append(unfinishedOnline, id)
		}
		for _, peer := range fgPeers {
			if peer.Online && !oldFlags[peer.ID].online && (mode == passManual || !negHitByID[peer.ID]) && !answeredByID[peer.ID] && !inFailedByID[peer.ID] {
				recordUnfinishedOnline(peer.ID)
			}
		}
		for _, id := range cappedOnline {
			recordUnfinishedOnline(id)
		}
	}

	statusChanged := !samePeersMap(oldDiskPeers, h.disk.Peers) ||
		!sameOptString(oldWarning, h.discoveryWarning) ||
		!sameOptString(oldLastError, h.lastError)
	if statusChanged {
		h.mu.Unlock()
	} else {
		h.mu.unlockQuiet()
	}
	if len(unfinishedOnline) > 0 {
		for i := len(fgPeers) - 1; i >= 0; i-- {
			if attempted[i].Load() && fgPeers[i].Online {
				r.targetCursor = fgPeers[i].ID
				break
			}
		}
	}
	if needLoopWake && !h.controller {
		r.wakePeerEvents()
	}

	// 7. Launch/queue coordinated bounded background fallback for !peer.Online
	// peers that were not attempted in foreground (explicitly carrying any
	// undispatched staleReachable IDs in deterministic paired-first order so
	// the wave does not skip them).
	hasUnattemptedOffline := false
	var unattemptedStale []string
	for _, peer := range offlinePeersAll {
		if !attemptedByID[peer.ID] {
			hasUnattemptedOffline = true
			if staleSnap[peer.ID] {
				unattemptedStale = append(unattemptedStale, peer.ID)
			}
		}
	}
	if len(unattemptedStale) > 1 {
		sort.Slice(unattemptedStale, func(i, j int) bool {
			pi, pj := pins[unattemptedStale[i]] != nil, pins[unattemptedStale[j]] != nil
			if pi != pj {
				return pi
			}
			return unattemptedStale[i] < unattemptedStale[j]
		})
	}
	if hasUnattemptedOffline {
		h.startOfflineFallback(r, true, mode == passManual, unattemptedStale)
	}
	return unfinishedOnline, err
}

// discoverTargetsLocked handles targeted partial updates from WatchIPNBus
// PeersChanged/PeersRemoved events or arrival retries without aging out or
// dropping unrelated peers in h.disk.Peers. Returns any cap- or deadline-
// truncated target IDs that did not reach a definitive outcome. Callers hold discovery.
func (h *Node) discoverTargetsLocked(parentCtx context.Context, r *networkRun, pending map[string]peerEvKind, preempted *atomic.Bool) (map[string]peerEvKind, error) {
	h.mu.Lock()
	online := h.tsOnlineLocked(r, 0)
	backend := r.tsBackendLocked()
	var tsGen uint64
	if r.ts != nil {
		tsGen = r.ts.gen
	}
	h.mu.unlockQuiet()
	if !online || backend == nil {
		return nil, ErrOffline
	}
	ctx, cancel := context.WithTimeout(parentCtx, h.passDeadlineLocked())
	defer cancel()

	snapSeq := r.nextProbeSeq()
	peers, err := backend.peers(ctx)
	if preempted != nil && preempted.Load() {
		return nil, errPassPreempted
	}
	if err != nil {
		return nil, errors.New("cannot refresh Tailscale peers")
	}

	byID := make(map[string]networkPeer, len(peers))
	withoutIPv4 := 0
	for _, peer := range peers {
		byID[peer.ID] = peer
		if len(peer.Addresses) == 0 && !peer.funnelRelay && !peer.nonCGNATIPv4 {
			withoutIPv4++
		}
	}

	h.mu.Lock()
	if h.run != r {
		h.mu.unlockQuiet()
		return nil, errors.New("Tailscale disconnected")
	}
	if !h.tsOnlineLocked(r, tsGen) {
		h.mu.unlockQuiet()
		return nil, ErrOffline
	}
	pins := make(map[string][]byte, len(h.disk.Outgoing))
	for _, grant := range h.disk.Outgoing {
		if grant.PeerID != "" {
			pins[grant.PeerID] = grant.SPKI
		}
	}
	staleSnap := make(map[string]bool, len(r.staleReachable))
	for id := range r.staleReachable {
		staleSnap[id] = true
	}
	listedOnlineSnap := make(map[string]bool, len(r.tsPeers))
	for id, p := range r.tsPeers {
		if p.Online {
			listedOnlineSnap[id] = true
		}
	}
	backoffSnap := make(map[string]time.Time, len(r.offlineBackoff))
	for id, until := range r.offlineBackoff {
		backoffSnap[id] = until
	}
	h.mu.unlockQuiet()

	if preempted != nil && preempted.Load() {
		return nil, errPassPreempted
	}

	now := time.Now()
	var (
		toDrop         []string
		fgTargets      []networkPeer
		offlineTarget  []string
		cancelRetryIDs []string
	)
	for id := range pending {
		peer, present := byID[id]
		if !present {
			toDrop = append(toDrop, id)
			continue
		}
		if len(peer.Addresses) == 0 || peer.funnelRelay {
			// Immediately drop/offline any changed peer that lost IPv4 or became a Funnel relay.
			toDrop = append(toDrop, id)
			continue
		}
		if !peer.Online {
			// Cancel any online arrival retry entry immediately when a peer flips !Online.
			cancelRetryIDs = append(cancelRetryIDs, id)
		}
		if peer.Online || staleSnap[id] {
			fgTargets = append(fgTargets, peer)
		} else {
			// Route !peer.Online peer through coordinated fallback unless
			// blocked by active offlineBackoff (for non-online peers).
			if until, blocked := backoffSnap[id]; blocked && now.Before(until) && !listedOnlineSnap[id] {
				continue
			}
			offlineTarget = append(offlineTarget, id)
		}
	}

	if len(cancelRetryIDs) > 0 {
		h.mu.Lock()
		if h.tsOnlineLocked(r, 0) {
			for _, id := range cancelRetryIDs {
				delete(r.targetRetries, id)
			}
		}
		h.mu.unlockQuiet()
	}

	// Apply removals, undialable drops, and warning refresh atomically (never dropping unrelated peers).
	// Cache invalidation is committed inside applyTargetDropsAndWarning / applyTargetedProbeResult
	// only after saveIfChanged succeeds or commits, preserving durability rollback.
	if err := h.applyTargetDropsAndWarning(r, toDrop, withoutIPv4, snapSeq, byID); err != nil {
		return nil, err
	}

	// Route !peer.Online targets through the single coordinated fallback runner,
	// sorting paired and listed-online peers first so >512 overflow drops non-priority peers first.
	if len(offlineTarget) > 0 {
		sort.Slice(offlineTarget, func(i, j int) bool {
			ti, tj := 2, 2
			if pins[offlineTarget[i]] != nil {
				ti = 0
			} else if listedOnlineSnap[offlineTarget[i]] {
				ti = 1
			}
			if pins[offlineTarget[j]] != nil {
				tj = 0
			} else if listedOnlineSnap[offlineTarget[j]] {
				tj = 1
			}
			if ti != tj {
				return ti < tj
			}
			return offlineTarget[i] < offlineTarget[j]
		})
		overflow := h.startOfflineFallback(r, false, false, offlineTarget)
		if len(overflow) > 0 {
			if err := h.applyTargetDropsAndWarning(r, overflow, withoutIPv4, snapSeq, byID); err != nil {
				return nil, err
			}
		}
	}

	if len(fgTargets) == 0 {
		return nil, nil
	}

	// Priority tiers (paired -> listed/stale -> regular), with cursor rotation
	// within each tier so hanging prefixes >64 never starve later reachable targets.
	var tier0, tier1, tier2 []networkPeer
	for _, peer := range fgTargets {
		if pins[peer.ID] != nil {
			tier0 = append(tier0, peer)
		} else if listedOnlineSnap[peer.ID] || staleSnap[peer.ID] {
			tier1 = append(tier1, peer)
		} else {
			tier2 = append(tier2, peer)
		}
	}
	rotateTier := func(list []networkPeer) []networkPeer {
		sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
		if r.targetCursor != "" && len(list) > 1 {
			startIdx := sort.Search(len(list), func(i int) bool { return list[i].ID > r.targetCursor })
			if startIdx > 0 && startIdx < len(list) {
				rotated := make([]networkPeer, 0, len(list))
				rotated = append(rotated, list[startIdx:]...)
				rotated = append(rotated, list[:startIdx]...)
				return rotated
			}
		}
		return list
	}
	fgTargets = fgTargets[:0]
	fgTargets = append(fgTargets, rotateTier(tier0)...)
	fgTargets = append(fgTargets, rotateTier(tier1)...)
	fgTargets = append(fgTargets, rotateTier(tier2)...)

	var unfinished map[string]peerEvKind
	recordUnfinished := func(id string) {
		if unfinished == nil {
			unfinished = make(map[string]peerEvKind)
		}
		if kind, ok := pending[id]; ok {
			unfinished[id] = kind
		} else {
			unfinished[id] = peerEvChanged
		}
	}
	if len(fgTargets) > maxForegroundPeers {
		for _, peer := range fgTargets[maxForegroundPeers:] {
			recordUnfinished(peer.ID)
		}
		fgTargets = fgTargets[:maxForegroundPeers]
	}

	attempted := make([]atomic.Bool, len(fgTargets))
	finished := make([]atomic.Bool, len(fgTargets))

	var wg sync.WaitGroup
	jobs := make(chan int)
	var firstSaveErr error
	var errMu sync.Mutex
	recordErr := func(e error) {
		if e == nil {
			return
		}
		errMu.Lock()
		if firstSaveErr == nil {
			firstSaveErr = e
		}
		errMu.Unlock()
	}

	workerCount := min(len(fgTargets), 16)
	for range workerCount {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if ctx.Err() != nil {
					continue
				}
				peer := fgTargets[idx]
				if !h.isSnapValidForPeer(r, peer.ID, snapSeq) {
					finished[idx].Store(true)
					continue
				}
				attempted[idx].Store(true)
				seq := r.nextProbeSeq()
				found, answered := h.probe(ctx, r, peer, pins[peer.ID])
				if preempted != nil && preempted.Load() {
					continue
				}
				if answered {
					saveErr := h.applyTargetedProbeResult(r, peer.ID, peer.Online, peer.Addresses, found, true, snapSeq, seq, pins[peer.ID] != nil, true)
					recordErr(saveErr)
					if saveErr == nil || stateSaveCommitted(saveErr) {
						finished[idx].Store(true)
					}
				} else if !passOver(ctx) {
					saveErr := h.applyTargetedProbeResult(r, peer.ID, peer.Online, peer.Addresses, discoveredPeer{}, false, snapSeq, seq, pins[peer.ID] != nil, true)
					recordErr(saveErr)
					if saveErr == nil || stateSaveCommitted(saveErr) {
						finished[idx].Store(true)
					}
				}
			}
		}()
	}
feed:
	for idx := range fgTargets {
		select {
		case jobs <- idx:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()

	if preempted != nil && preempted.Load() {
		return nil, errPassPreempted
	}
	for idx := len(fgTargets) - 1; idx >= 0; idx-- {
		if attempted[idx].Load() {
			r.targetCursor = fgTargets[idx].ID
			break
		}
	}
	for idx, peer := range fgTargets {
		if !finished[idx].Load() {
			recordUnfinished(peer.ID)
		}
	}
	return unfinished, firstSaveErr
}

func (h *Node) applyTargetDropsAndWarning(r *networkRun, dropIDs []string, withoutIPv4 int, snapSeq uint64, byID map[string]networkPeer) error {
	h.mu.Lock()
	if h.run != r {
		h.mu.unlockQuiet()
		return errors.New("Tailscale disconnected")
	}
	if !h.tsOnlineLocked(r, 0) {
		h.mu.unlockQuiet()
		return ErrOffline
	}
	oldTSPeers := r.tsPeers
	oldDiskPeers := clonePeersMap(h.disk.Peers)
	oldWarning := h.discoveryWarning
	oldLastError := h.lastError
	newWarning := formatDiscoveryIPv4Warning(withoutIPv4)

	var validDrops []string
	diskChanged := false
	var newPeers map[string]Peer
	for _, id := range dropIDs {
		if r.effectivePeerSeqLocked(id) >= snapSeq {
			continue
		}
		validDrops = append(validDrops, id)
		if existing, ok := oldTSPeers[id]; ok {
			if h.remembersPeerLocked(existing) {
				if existing.Online {
					if newPeers == nil {
						newPeers = clonePeersMap(oldTSPeers)
					}
					existing.Online = false
					existing.Transports = nil
					newPeers[id] = existing
					diskChanged = true
				}
			} else {
				if newPeers == nil {
					newPeers = clonePeersMap(oldTSPeers)
				}
				delete(newPeers, id)
				diskChanged = true
			}
		}
	}

	var err error
	if diskChanged || (h.store != nil && !h.store.hasDurableDigest) {
		if diskChanged {
			r.tsPeers = newPeers
			h.rebuildPeersLocked()
		}
		_, err = h.store.saveIfChanged(h.disk)
		if err != nil && !stateSaveCommitted(err) {
			if diskChanged {
				r.tsPeers = oldTSPeers
				h.disk.Peers = oldDiskPeers
			}
			h.discoveryWarning = newWarning
			message := err.Error()
			h.lastError = &message
			h.mu.Unlock()
			return err
		}
	}

	h.discoveryWarning = newWarning
	if err != nil {
		message := err.Error()
		h.lastError = &message
	}
	for _, id := range validDrops {
		r.commitPeerSeqLocked(id, snapSeq, nil, r.tsPeers)
		delete(r.staleReachable, id)
		delete(r.negCache, id)
		delete(r.offlineBackoff, id)
		delete(r.sharePeers, id)
		delete(r.targetRetries, id)
		if _, present := byID[id]; !present {
			delete(r.controlOnlinePaired, id)
		}
	}
	statusChanged := !samePeersMap(oldDiskPeers, h.disk.Peers) || !sameOptString(oldWarning, h.discoveryWarning) || !sameOptString(oldLastError, h.lastError)
	if statusChanged {
		h.mu.Unlock()
	} else {
		h.mu.unlockQuiet()
	}
	return err
}

func (h *Node) applyTargetedProbeResult(r *networkRun, peerID string, tailnetOnline bool, addresses []string, found discoveredPeer, answered bool, snapSeq, seq uint64, isPaired, allowArrivalRetry bool) error {
	h.mu.Lock()
	if h.run != r {
		h.mu.unlockQuiet()
		return errors.New("Tailscale disconnected")
	}
	if !h.tsOnlineLocked(r, 0) {
		h.mu.unlockQuiet()
		return ErrOffline
	}
	if !r.isValidAgainstRemovalLocked(peerID, snapSeq) || r.effectivePeerSeqLocked(peerID) >= seq {
		h.mu.unlockQuiet()
		return nil
	}
	if answered {
		if peeker, ok := r.tsBackendLocked().(peerPeeker); ok {
			if present, _, seeded := peeker.peekPeer(peerID); seeded && !present {
				h.mu.unlockQuiet()
				return nil
			}
		}
	}

	oldTSPeers := clonePeersMap(r.tsPeers)
	oldPeer, hadOld := r.tsPeers[peerID]
	oldDiskPeers := clonePeersMap(h.disk.Peers)
	oldOutgoing := maps.Clone(h.disk.Outgoing)
	oldLastError := h.lastError
	now := time.Now()
	retryDelays := h.getRetryDelays()

	diskChanged := false
	var prospective Peer
	deleteEntry := false
	if answered {
		if hadOld || len(r.tsPeers) < 1024 {
			prospective = found.Peer
			if !hadOld || !samePeer(oldPeer, prospective) {
				diskChanged = true
			}
		}
	} else if hadOld && oldPeer.Online {
		if h.remembersPeerLocked(oldPeer) {
			prospective = oldPeer
			prospective.Online = false
			prospective.Transports = nil
			diskChanged = true
		} else {
			deleteEntry = true
			diskChanged = true
		}
	}

	learnedPeerID := false
	if answered {
		learnedPeerID = h.learnTailscalePeerIDLocked(r, found)
		if learnedPeerID {
			diskChanged = true
		}
	}

	var err error
	if diskChanged || (h.store != nil && !h.store.hasDurableDigest) {
		if diskChanged {
			if r.tsPeers == nil {
				r.tsPeers = make(map[string]Peer)
			}
			if deleteEntry {
				delete(r.tsPeers, peerID)
			} else if answered || hadOld {
				r.tsPeers[peerID] = prospective
			}
			h.rebuildPeersLocked()
		}
		_, err = h.store.saveIfChanged(h.disk)
		if err != nil && !stateSaveCommitted(err) {
			if diskChanged {
				r.tsPeers = oldTSPeers
				h.disk.Peers = oldDiskPeers
				h.disk.Outgoing = oldOutgoing
			}
			message := err.Error()
			h.lastError = &message
			h.mu.Unlock()
			return err
		}
	}

	if err != nil {
		message := err.Error()
		h.lastError = &message
	}

	r.commitPeerSeqLocked(peerID, seq, nil, r.tsPeers)
	needLoopWake := false

	if answered {
		delete(r.negCache, peerID)
		delete(r.offlineBackoff, peerID)
		delete(r.targetRetries, peerID)
		delete(r.controlOnlinePaired, peerID)
		if !tailnetOnline {
			r.setStaleReachableLocked(peerID)
		} else {
			delete(r.staleReachable, peerID)
		}
		if cur, ok := r.tsPeers[peerID]; ok && cur.Online && cur.InstanceID == found.InstanceID {
			r.recordShareLocked(found)
		}
		if learnedPeerID {
			h.notifyPeerWaiterLocked(r, found.InstanceID)
		}
	} else {
		// Immediate departure eviction from staleReachable.
		delete(r.staleReachable, peerID)
		delete(r.sharePeers, peerID)
		if !tailnetOnline {
			r.setOfflineBackoffLocked(peerID, now.Add(h.getOfflineBackoff()), now)
			delete(r.negCache, peerID)
			delete(r.targetRetries, peerID)
			delete(r.controlOnlinePaired, peerID)
		} else {
			delete(r.offlineBackoff, peerID)
			if isPaired {
				if r.controlOnlinePaired == nil {
					r.controlOnlinePaired = make(map[string]bool)
				}
				r.controlOnlinePaired[peerID] = true
				if hadOld && oldPeer.Online {
					r.restartFollowUps = true
					needLoopWake = true
				}
			}
			if !h.controller && allowArrivalRetry && r.hasMoreTargetRetriesLocked(peerID, retryDelays) {
				if r.scheduleTargetRetryLocked(peerID, retryDelays, now) {
					delete(r.negCache, peerID)
					needLoopWake = true
				} else if !isPaired && r.canWriteNegCacheLocked(peerID, snapSeq) {
					r.setNegCacheLocked(peerID, addresses, now.Add(h.getNegCacheTTL()), now)
				}
			} else {
				delete(r.targetRetries, peerID)
				if !isPaired && r.canWriteNegCacheLocked(peerID, snapSeq) {
					r.setNegCacheLocked(peerID, addresses, now.Add(h.getNegCacheTTL()), now)
				} else {
					delete(r.negCache, peerID)
				}
			}
		}
	}

	statusChanged := diskChanged || !sameOptString(oldLastError, h.lastError)
	if statusChanged {
		h.mu.Unlock()
	} else {
		h.mu.unlockQuiet()
	}
	if needLoopWake && !h.controller {
		r.wakePeerEvents()
	}
	return err
}

// Coordinated bounded background fallback for !peer.Online peers (<= 32 concurrent probes globally per run).

func (r *networkRun) stopBgFallback() {
	r.bgMu.Lock()
	r.bgStopped = true
	cancel := r.bgActiveCancel
	r.bgMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// startOfflineFallback submits work to the single per-run bounded background
// fallback coordinator. Returns any overflowing non-priority target IDs when
// bgPendingTargets is at capacity.
func (h *Node) startOfflineFallback(r *networkRun, full, manual bool, targets []string) []string {
	var overflow []string
	r.bgMu.Lock()
	if r.bgStopped || r.ctx.Err() != nil {
		r.bgMu.Unlock()
		return nil
	}
	if full {
		r.bgPendingFull = true
		if manual {
			r.bgPendingManual = true
			r.bgManualWake = true
			r.bgManualSeq = r.nextProbeSeq()
		}
	}
	if len(targets) > 0 {
		if r.bgPendingTargets == nil {
			r.bgPendingTargets = make(map[string]struct{}, len(targets))
		}
		for _, id := range targets {
			if _, exists := r.bgPendingTargets[id]; exists {
				continue
			}
			if _, exists := r.bgRetryTargets[id]; exists {
				continue
			}
			if len(r.bgPendingTargets) >= maxPendingBgTargets {
				overflow = append(overflow, id)
				if full {
					// Ensure undispatched staleReachable peers from foreground
					// are still probed on the full wave even if bgPendingTargets
					// is already full.
					r.bgProbeStaleOnFull = true
				}
				continue
			}
			r.bgPendingTargets[id] = struct{}{}
		}
	}
	if r.bgRunning {
		if manual && r.bgActiveCancel != nil {
			r.bgActiveCancel()
		}
		r.bgMu.Unlock()
		return overflow
	}
	if !r.bgPendingFull && len(r.bgPendingTargets) == 0 && len(r.bgRetryTargets) == 0 {
		r.bgMu.Unlock()
		return overflow
	}
	r.bgRunning = true
	r.bgWg.Add(1)
	r.bgMu.Unlock()
	go h.runOfflineFallbackLoop(r)
	return overflow
}

func takeSortedRotatedSet(src map[string]struct{}, limit int, cursor string) ([]string, string) {
	if len(src) == 0 || limit <= 0 {
		return nil, cursor
	}
	keys := make([]string, 0, len(src))
	for id := range src {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	if cursor != "" && len(keys) > 1 {
		startIdx := sort.Search(len(keys), func(i int) bool { return keys[i] > cursor })
		if startIdx > 0 && startIdx < len(keys) {
			rotated := make([]string, 0, len(keys))
			rotated = append(rotated, keys[startIdx:]...)
			rotated = append(rotated, keys[:startIdx]...)
			keys = rotated
		}
	}
	n := min(len(keys), limit)
	taken := keys[:n]
	for _, id := range taken {
		delete(src, id)
	}
	return taken, taken[n-1]
}

// takeBgWaveTargetsLocked fairly selects up to limit explicit targets from
// r.bgRetryTargets and r.bgPendingTargets so neither saturated fresh arrivals
// nor sustained retries can starve or drop the other. Caller holds r.bgMu.
func (r *networkRun) takeBgWaveTargetsLocked(limit int) map[string]struct{} {
	if (len(r.bgRetryTargets) == 0 && len(r.bgPendingTargets) == 0) || limit <= 0 {
		return nil
	}
	retryQuota := min(len(r.bgRetryTargets), limit/2)
	freshQuota := min(len(r.bgPendingTargets), limit-retryQuota)
	if rem := limit - retryQuota - freshQuota; rem > 0 {
		extraRetry := min(len(r.bgRetryTargets)-retryQuota, rem)
		retryQuota += extraRetry
		rem -= extraRetry
		if rem > 0 {
			extraFresh := min(len(r.bgPendingTargets)-freshQuota, rem)
			freshQuota += extraFresh
		}
	}
	out := make(map[string]struct{}, retryQuota+freshQuota)
	if retryQuota > 0 {
		var taken []string
		taken, r.bgRetryCursor = takeSortedRotatedSet(r.bgRetryTargets, retryQuota, r.bgRetryCursor)
		for _, id := range taken {
			out[id] = struct{}{}
		}
	}
	if len(r.bgRetryTargets) == 0 {
		r.bgRetryCursor = ""
	}
	if freshQuota > 0 {
		var taken []string
		taken, r.bgPendingCursor = takeSortedRotatedSet(r.bgPendingTargets, freshQuota, r.bgPendingCursor)
		for _, id := range taken {
			out[id] = struct{}{}
		}
	}
	if len(r.bgPendingTargets) == 0 {
		r.bgPendingCursor = ""
	}
	return out
}

func (h *Node) runOfflineFallbackLoop(r *networkRun) {
	defer r.bgWg.Done()
	retryMin, retryMax := h.getLoopRetryBounds()
	retryBackoff := retryMin
	for {
		r.bgMu.Lock()
		if r.bgStopped || r.ctx.Err() != nil || (!r.bgPendingFull && len(r.bgPendingTargets) == 0 && len(r.bgRetryTargets) == 0) {
			r.bgRunning = false
			r.bgActiveCancel = nil
			r.bgMu.Unlock()
			return
		}
		r.bgManualWake = false
		targets := r.takeBgWaveTargetsLocked(maxOfflineFallbackPeers)
		var full, manual, probeStale, overflowSweep bool
		var manualSeq uint64
		var overflowWaves int
		if len(targets) < maxOfflineFallbackPeers {
			full = r.bgPendingFull
			manual = r.bgPendingManual
			manualSeq = r.bgManualSeq
			probeStale = r.bgProbeStaleOnFull
			overflowSweep = r.bgOverflowSweep
			overflowWaves = r.bgOverflowWavesLeft
			r.bgPendingFull = false
			r.bgPendingManual = false
			r.bgManualSeq = 0
			r.bgProbeStaleOnFull = false
			r.bgOverflowSweep = false
			r.bgOverflowWavesLeft = 0
		}

		waveCtx, waveCancel := context.WithTimeout(r.ctx, h.getOfflineFallbackDeadline())
		r.bgActiveCancel = waveCancel
		cursor := r.bgCursor
		r.bgMu.Unlock()

		nextCursor, saveRetryIDs, overflowTargets, retryFull, remainingEligible := h.runOfflineFallbackWave(waveCtx, r, full, manual, manualSeq, probeStale, targets, cursor)

		waveCancel()
		var (
			sleepFor    time.Duration
			sleepCtx    context.Context
			sleepCancel context.CancelFunc
		)
		r.bgMu.Lock()
		r.bgActiveCancel = nil
		if nextCursor != "" {
			r.bgCursor = nextCursor
		}
		if !r.bgStopped && r.ctx.Err() == nil && !h.controller {
			enqueueRetryTargets := func(ids []string) {
				if len(ids) == 0 {
					return
				}
				if r.bgRetryTargets == nil {
					r.bgRetryTargets = make(map[string]struct{}, min(len(ids), maxPendingBgTargets))
				}
				for _, id := range ids {
					if _, exists := r.bgRetryTargets[id]; exists {
						delete(r.bgPendingTargets, id)
						continue
					}
					if len(r.bgRetryTargets) < maxPendingBgTargets {
						delete(r.bgPendingTargets, id)
						r.bgRetryTargets[id] = struct{}{}
						continue
					}
					// If retry lane is also saturated, spill into bgPendingTargets if space
					// exists; if both lanes are full, trigger a full rotating overflow sweep
					// covering staleReachable peers too so displaced retries beyond the
					// 512-peer wave cap are still scanned across bounded waves.
					if r.bgPendingTargets == nil {
						r.bgPendingTargets = make(map[string]struct{}, maxPendingBgTargets)
					}
					if _, exists := r.bgPendingTargets[id]; exists {
						continue
					}
					if len(r.bgPendingTargets) < maxPendingBgTargets {
						r.bgPendingTargets[id] = struct{}{}
					} else {
						r.bgPendingFull = true
						r.bgProbeStaleOnFull = true
						r.bgOverflowSweep = true
					}
				}
			}
			enqueueRetryTargets(saveRetryIDs)
			enqueueRetryTargets(overflowTargets)
			if retryFull {
				r.bgPendingFull = true
				if manual {
					r.bgPendingManual = true
					if manualSeq > r.bgManualSeq {
						r.bgManualSeq = manualSeq
					}
				}
				if probeStale {
					r.bgProbeStaleOnFull = true
				}
				if overflowSweep {
					r.bgOverflowSweep = true
				}
				if overflowWaves > r.bgOverflowWavesLeft {
					r.bgOverflowWavesLeft = overflowWaves
				}
			} else if (overflowSweep || overflowWaves > 0) && remainingEligible > 0 {
				var nextWaves int
				if overflowSweep {
					nextWaves = maxOverflowSweepWaves
				} else if overflowWaves > 1 {
					nextWaves = overflowWaves - 1
				}
				if nextWaves > r.bgOverflowWavesLeft {
					r.bgOverflowWavesLeft = nextWaves
				}
				if r.bgOverflowWavesLeft > 0 {
					r.bgPendingFull = true
					r.bgProbeStaleOnFull = true
					if manual {
						r.bgPendingManual = true
						if manualSeq > r.bgManualSeq {
							r.bgManualSeq = manualSeq
						}
					}
				}
			}
			if !r.bgManualWake && (len(saveRetryIDs) > 0 || retryFull) {
				sleepFor = retryBackoff
				retryBackoff = min(retryBackoff*2, retryMax)
			} else if !r.bgManualWake {
				retryBackoff = retryMin
				if len(overflowTargets) > 0 && !r.bgPendingFull {
					sleepFor = retryMin
				}
			}
			if sleepFor > 0 {
				sleepCtx, sleepCancel = context.WithCancel(r.ctx)
				r.bgActiveCancel = sleepCancel
			}
		} else {
			retryBackoff = retryMin
		}
		r.bgMu.Unlock()

		if sleepCancel != nil {
			timer := time.NewTimer(sleepFor)
			select {
			case <-timer.C:
			case <-sleepCtx.Done():
				timer.Stop()
			}
			sleepCancel()
			r.bgMu.Lock()
			r.bgActiveCancel = nil
			r.bgMu.Unlock()
		}
	}
}

func (h *Node) runOfflineFallbackWave(waveCtx context.Context, r *networkRun, full, manual bool, manualSeq uint64, probeStale bool, targets map[string]struct{}, cursor string) (string, []string, []string, bool, int) {
	allTargets := func() []string {
		if len(targets) == 0 {
			return nil
		}
		out := make([]string, 0, len(targets))
		for id := range targets {
			out = append(out, id)
		}
		sort.Strings(out)
		return out
	}

	h.mu.Lock()
	online := h.tsOnlineLocked(r, 0)
	backend := r.tsBackendLocked()
	h.mu.unlockQuiet()
	if !online || backend == nil {
		return cursor, nil, nil, false, 0
	}
	if waveCtx.Err() != nil {
		return cursor, nil, allTargets(), full, 0
	}

	snapSeq := r.nextProbeSeq()
	peers, err := backend.peers(waveCtx)
	if err != nil {
		if waveCtx.Err() != nil {
			return cursor, nil, allTargets(), full, 0
		}
		if !errors.Is(err, ErrOffline) {
			return cursor, allTargets(), nil, full, 0
		}
		return cursor, nil, nil, false, 0
	}
	if waveCtx.Err() != nil {
		return cursor, nil, allTargets(), full, 0
	}

	h.mu.Lock()
	if !h.tsOnlineLocked(r, 0) {
		h.mu.unlockQuiet()
		return cursor, nil, nil, false, 0
	}
	pins := make(map[string][]byte, len(h.disk.Outgoing))
	for _, grant := range h.disk.Outgoing {
		if grant.PeerID != "" {
			pins[grant.PeerID] = grant.SPKI
		}
	}
	listedOnline := make(map[string]bool, len(r.tsPeers))
	for id, p := range r.tsPeers {
		if p.Online {
			listedOnline[id] = true
		}
	}
	staleSnap := make(map[string]bool, len(r.staleReachable))
	for id := range r.staleReachable {
		staleSnap[id] = true
	}
	backoffSnap := make(map[string]time.Time, len(r.offlineBackoff))
	for id, until := range r.offlineBackoff {
		backoffSnap[id] = until
	}
	var peerSeqSnap map[string]uint64
	if manual && manualSeq > 0 {
		peerSeqSnap = make(map[string]uint64, len(r.peerSeq))
		for id, seq := range r.peerSeq {
			peerSeqSnap[id] = seq
		}
	}
	h.mu.unlockQuiet()

	now := time.Now()
	var priorityPeers []networkPeer
	var regularPeers []networkPeer
	for _, peer := range peers {
		if peer.Online || peer.funnelRelay || len(peer.Addresses) == 0 {
			continue
		}
		_, targeted := targets[peer.ID]
		if !full && !targeted {
			continue
		}
		// Foreground handles already-known staleReachable peers unless explicitly
		// targeted (or probeStale is set due to target-queue overflow on a full wave).
		if full && staleSnap[peer.ID] && !targeted && !probeStale {
			continue
		}
		// Manual waves bypass pre-existing offlineBackoff, while still skipping
		// peers that were already probed and backed off after this manual refresh
		// started (e.g. during a preceding saturated targeted wave).
		bypassBackoff := manual && (manualSeq == 0 || peerSeqSnap[peer.ID] <= manualSeq)
		if !bypassBackoff && !listedOnline[peer.ID] && !targeted {
			if until, blocked := backoffSnap[peer.ID]; blocked && now.Before(until) {
				continue
			}
		}
		if pins[peer.ID] != nil || listedOnline[peer.ID] || targeted {
			priorityPeers = append(priorityPeers, peer)
		} else {
			regularPeers = append(regularPeers, peer)
		}
	}

	sort.Slice(priorityPeers, func(i, j int) bool {
		pi, pj := pins[priorityPeers[i].ID] != nil, pins[priorityPeers[j].ID] != nil
		if pi != pj {
			return pi
		}
		return priorityPeers[i].ID < priorityPeers[j].ID
	})
	sort.Slice(regularPeers, func(i, j int) bool { return regularPeers[i].ID < regularPeers[j].ID })

	// Round-robin fairness beyond the 512-peer cap for non-priority sleeping peers.
	if cursor != "" && len(regularPeers) > 1 {
		startIdx := sort.Search(len(regularPeers), func(i int) bool { return regularPeers[i].ID > cursor })
		if startIdx > 0 && startIdx < len(regularPeers) {
			rotated := make([]networkPeer, 0, len(regularPeers))
			rotated = append(rotated, regularPeers[startIdx:]...)
			rotated = append(rotated, regularPeers[:startIdx]...)
			regularPeers = rotated
		}
	}

	priorityCount := min(len(priorityPeers), maxOfflineFallbackPeers)
	var overflowTargets []string
	if len(priorityPeers) > priorityCount {
		for _, peer := range priorityPeers[priorityCount:] {
			if _, targeted := targets[peer.ID]; targeted {
				overflowTargets = append(overflowTargets, peer.ID)
			}
		}
	}
	candidates := make([]networkPeer, 0, min(len(priorityPeers)+len(regularPeers), maxOfflineFallbackPeers))
	candidates = append(candidates, priorityPeers[:priorityCount]...)
	regularTaken := 0
	if len(candidates) < maxOfflineFallbackPeers {
		regularTaken = min(len(regularPeers), maxOfflineFallbackPeers-len(candidates))
		candidates = append(candidates, regularPeers[:regularTaken]...)
	}
	remainingEligible := (len(priorityPeers) - priorityCount) + (len(regularPeers) - regularTaken)

	if len(candidates) == 0 {
		return cursor, nil, overflowTargets, false, remainingEligible
	}

	completed := make([]atomic.Bool, len(candidates))
	var retryMu sync.Mutex
	var saveRetryIDs []string
	saveRetrySeen := make(map[string]struct{})

	workerCount := min(len(candidates), maxOfflineFallbackConcurrency)
	jobs := make(chan int)
	var workers sync.WaitGroup
	for range workerCount {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for idx := range jobs {
				if waveCtx.Err() != nil {
					continue
				}
				peer := candidates[idx]
				if !h.isSnapValidForPeer(r, peer.ID, snapSeq) {
					completed[idx].Store(true)
					continue
				}
				seq := r.nextProbeSeq()
				found, answered := h.probe(waveCtx, r, peer, pins[peer.ID])
				var saveErr error
				if answered {
					saveErr = h.applyTargetedProbeResult(r, peer.ID, false, peer.Addresses, found, true, snapSeq, seq, pins[peer.ID] != nil, false)
				} else if !passOver(waveCtx) {
					// Per-probe 2 s timeout/refusal while the wave itself was NOT cancelled/preempted.
					saveErr = h.applyTargetedProbeResult(r, peer.ID, false, peer.Addresses, discoveredPeer{}, false, snapSeq, seq, pins[peer.ID] != nil, false)
				} else {
					continue
				}
				if saveErr != nil && !errors.Is(saveErr, ErrOffline) && !stateSaveCommitted(saveErr) && r.ctx.Err() == nil {
					// Collect pre-rename persistence failures for bounded exponential
					// backoff inside runOfflineFallbackLoop (bypassing offlineBackoff
					// on retry and never spinning discoveryLoop). Checking r.ctx.Err()
					// instead of waveCtx.Err() ensures a save failure racing wave
					// expiration is still retained rather than marked completed.
					retryMu.Lock()
					if _, dup := saveRetrySeen[peer.ID]; !dup {
						saveRetrySeen[peer.ID] = struct{}{}
						saveRetryIDs = append(saveRetryIDs, peer.ID)
					}
					retryMu.Unlock()
					continue
				}
				completed[idx].Store(true)
			}
		}()
	}
	nextCursor := cursor
feed:
	for idx, peer := range candidates {
		select {
		case jobs <- idx:
			if idx >= priorityCount {
				nextCursor = peer.ID
			}
		case <-waveCtx.Done():
			break feed
		}
	}
	close(jobs)
	workers.Wait()

	for idx, peer := range candidates {
		if completed[idx].Load() {
			continue
		}
		if _, targeted := targets[peer.ID]; targeted {
			if _, isSaveRetry := saveRetrySeen[peer.ID]; !isSaveRetry {
				overflowTargets = append(overflowTargets, peer.ID)
			}
		} else {
			remainingEligible++
		}
	}
	return nextCursor, saveRetryIDs, overflowTargets, false, remainingEligible
}

type discoveredPeer struct {
	Peer
	spki     []byte
	shareAPI bool
}

// learnTailscalePeerIDLocked updates grant.PeerID for a paired server whenever
// Tailscale discovery verifies its exact pinned SPKI (both initial LAN-only ->
// Tailscale learning when PeerID == "" and re-enrollment after TailscaleSignOut
// / SetControlServer when the peer obtains a new Tailscale node ID). Never bumps
// grantGen or closes live LAN sessions, and prunes any stale r.tsPeers entry
// for the old PeerID so rebuildPeersLocked never sees duplicate entries.
func (h *Node) learnTailscalePeerIDLocked(r *networkRun, found discoveredPeer) bool {
	if found.PeerID == "" || found.InstanceID == "" || len(found.spki) == 0 {
		return false
	}
	grant, ok := h.disk.Outgoing[found.InstanceID]
	if !ok || grant.PeerID == found.PeerID || !bytes.Equal(grant.SPKI, found.spki) {
		return false
	}
	oldPeerID := grant.PeerID
	grant.PeerID = found.PeerID
	h.disk.Outgoing[found.InstanceID] = grant
	if r != nil && oldPeerID != "" {
		delete(r.tsPeers, oldPeerID)
		delete(r.sharePeers, oldPeerID)
	}
	return true
}

func (r *networkRun) recordShareLocked(peer discoveredPeer) {
	if !peer.shareAPI {
		delete(r.sharePeers, peer.PeerID)
		return
	}
	if r.sharePeers == nil {
		r.sharePeers = make(map[string]string)
	}
	r.sharePeers[peer.PeerID] = peer.InstanceID
}

// passOver reports whether a pass has ended. A connection carries the pass's own
// deadline and can time out just before the context's timer fires, so Err alone
// would record a peer that was cut off as one that did not answer.
func passOver(ctx context.Context) bool {
	if ctx.Err() != nil {
		return true
	}
	deadline, ok := ctx.Deadline()
	return ok && !time.Now().Before(deadline)
}

// probe asks one peer, within 2 s, whether it is a Noli application and which.
func (h *Node) probe(ctx context.Context, r *networkRun, peer networkPeer, pin []byte) (discoveredPeer, bool) {
	h.mu.Lock()
	ts := r.ts
	if !h.tsOnlineLocked(r, 0) {
		ts = nil
	}
	h.mu.unlockQuiet()
	return h.probeWithTS(ctx, r, ts, peer, pin)
}

func (h *Node) probeWithTS(ctx context.Context, r *networkRun, ts *tsSlot, peer networkPeer, pin []byte) (discoveredPeer, bool) {
	probeCtx, stop := context.WithTimeout(ctx, h.getProbeTimeout())
	defer stop()
	conn, err := h.dialAddressesWithTS(probeCtx, r, ts, peer.Addresses, pin)
	if err != nil {
		return discoveredPeer{}, false
	}
	stopClose := context.AfterFunc(probeCtx, func() { _ = forceCloseConn(conn) })
	defer func() {
		stopClose()
		_ = forceCloseConn(conn)
		h.untrack(conn)
	}()
	if deadline, ok := probeCtx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	// Discovery is not trust: the returned identity must nevertheless match
	// this TLS session, and saved peers are never silently repinned.
	response, _, err := request(conn, "GET", "/v1/discovery", nil)
	var info discoveryInfo
	peerSPKI := conn.ConnectionState().PeerCertificates[0].RawSubjectPublicKeyInfo
	if err == nil && response.StatusCode == 200 && readJSON(bufio.NewReader(io.LimitReader(response.Body, maxWireLine+1)), &info) == nil && info.Version == 1 && info.InstanceID == fingerprint(peerSPKI) && info.InstanceID != r.id {
		return discoveredPeer{
			Peer:     Peer{PeerID: peer.ID, InstanceID: info.InstanceID, Name: cleanName(info.Name), Online: true},
			spki:     bytes.Clone(peerSPKI),
			shareAPI: response.Header.Get("Noli-Share") == "1",
		}, true
	}
	return discoveredPeer{}, false
}

func (h *Node) probeMissingPaired(r *networkRun) {
	h.mu.Lock()
	ts := r.ts
	h.mu.unlockQuiet()
	h.probeMissingPairedWithTS(r, ts)
}

func (h *Node) probeMissingPairedWithTS(r *networkRun, ts *tsSlot) {
	h.mu.Lock()
	online := ts != nil && h.tsOnlineLocked(r, ts.gen)
	var backend networkBackend
	if online {
		backend = ts.backend
	}
	missing := make(map[string][]byte)
	staleSnap := make(map[string]bool, len(r.staleReachable))
	backoffSnap := make(map[string]time.Time, len(r.offlineBackoff))
	for _, grant := range h.disk.Outgoing {
		if grant.PeerID == "" {
			continue
		}
		if peer, ok := r.tsPeers[grant.PeerID]; !ok || !peer.Online {
			missing[grant.PeerID] = grant.SPKI
		}
	}
	for id := range r.staleReachable {
		staleSnap[id] = true
	}
	for id, until := range r.offlineBackoff {
		backoffSnap[id] = until
	}
	h.mu.unlockQuiet()
	if !online || backend == nil || len(missing) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ts.ctx, defaultDiscoveryDeadline)
	defer cancel()
	snapSeq := r.nextProbeSeq()
	peers, err := backend.peers(ctx)
	if err != nil {
		return
	}
	now := time.Now()
	var probes sync.WaitGroup
	slots := make(chan struct{}, 16)
	var offlineMissing []string
	for _, peer := range peers {
		pin := missing[peer.ID]
		if pin == nil || peer.funnelRelay || len(peer.Addresses) == 0 {
			continue
		}
		if !peer.Online && !staleSnap[peer.ID] {
			if until, blocked := backoffSnap[peer.ID]; blocked && now.Before(until) {
				continue
			}
			offlineMissing = append(offlineMissing, peer.ID)
			continue
		}
		slots <- struct{}{}
		p := peer
		probes.Go(func() {
			defer func() { <-slots }()
			if !h.isSnapValidForPeer(r, p.ID, snapSeq) {
				return
			}
			seq := r.nextProbeSeq()
			if found, answered := h.probe(ctx, r, p, pin); answered {
				h.listPairedOnline(r, found, snapSeq, seq)
			}
		})
	}
	probes.Wait()
	if len(offlineMissing) > 0 {
		h.startOfflineFallback(r, false, false, offlineMissing)
	}
}

func (h *Node) listPairedOnline(r *networkRun, found discoveredPeer, snapSeq, seq uint64) {
	h.mu.Lock()
	if !h.tsOnlineLocked(r, 0) {
		h.mu.unlockQuiet()
		return
	}
	if !r.isValidAgainstRemovalLocked(found.PeerID, snapSeq) || r.effectivePeerSeqLocked(found.PeerID) >= seq {
		h.mu.unlockQuiet()
		return
	}
	if peeker, ok := r.tsBackendLocked().(peerPeeker); ok {
		if present, _, seeded := peeker.peekPeer(found.PeerID); seeded && !present {
			h.mu.unlockQuiet()
			return
		}
	}
	r.commitPeerSeqLocked(found.PeerID, seq, nil, r.tsPeers)
	r.recordShareLocked(found)
	delete(r.controlOnlinePaired, found.PeerID)
	delete(r.targetRetries, found.PeerID)
	peer := found.Peer
	if known, ok := r.tsPeers[peer.PeerID]; ok && samePeer(known, peer) {
		h.mu.unlockQuiet()
		return
	}
	if r.tsPeers == nil {
		r.tsPeers = map[string]Peer{}
	}
	r.tsPeers[peer.PeerID] = peer
	h.learnTailscalePeerIDLocked(r, found)
	h.rebuildPeersLocked()
	h.mu.Unlock()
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
	go func() {
		copyPooled(left, right)
		_ = forceCloseConn(left)
		_ = forceCloseConn(right)
		done <- struct{}{}
	}()
	copyPooled(right, left)
	_ = forceCloseConn(left)
	_ = forceCloseConn(right)
	<-done
}
