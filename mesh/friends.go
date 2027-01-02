//go:build !ios && !android && !ts_omit_serve && !ts_omit_acme

package mesh

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/time/rate"
	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/tsnet"
)

const friendsSupported = true

// FriendsHost must never dial the authenticated Mesh ingress for public traffic.
type FriendsHost interface {
	DialFriendsIngress(context.Context) (net.Conn, error)
}

type FriendsStatus struct {
	State       string `json:"state"`
	PublicName  string `json:"public_name,omitempty"`
	Address     string `json:"address,omitempty"`
	ApprovalURL string `json:"approval_url,omitempty"`
	Check       string `json:"check,omitempty"`
}

var publicLabel = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

func validPublicName(name string) bool { return publicLabel.MatchString(name) }

func (ts *tsSlot) wakeFriends() {
	if ts != nil && ts.friendsChanged != nil {
		select {
		case ts.friendsChanged <- struct{}{}:
		default:
		}
	}
}

func (h *Node) resetFriendsLocked(state string) {
	if h.friendsCancel != nil {
		h.friendsCancel()
		h.friendsCancel = nil
	}
	h.friendsRevision++
	h.friends = FriendsStatus{State: state, PublicName: h.friends.PublicName}
	if h.run != nil && h.run.ts != nil {
		h.run.ts.wakeFriends()
	}
}

// SetFriends persists only the name. The host must opt in again after each
// process start, once its policy and dedicated listener are ready.
func (h *Node) SetFriends(on bool, name *string) error {
	if h.localOnly {
		return ErrLocalOnly
	}
	h.lifecycle.Lock()
	defer h.lifecycle.Unlock()
	if on && (name == nil || !validPublicName(*name)) || !on && name != nil && *name != "" {
		return errors.New("invalid public name")
	}
	h.mu.Lock()
	if on && h.stopping != nil {
		// Wait once for an overrun Suspend stop on this node to release its
		// tsnet server slot before checking process-wide MTU conflicts. A
		// retained sign-in completing concurrently while suspended can still
		// queue another stop, which yields a retryable conflict error.
		stopping := h.stopping
		h.mu.unlockQuiet()
		<-stopping
		h.mu.Lock()
	}
	if h.closed || h.friends.State == "" {
		h.mu.unlockQuiet()
		return errors.New("friends unavailable")
	}
	// Guard Headscale / non-Tailscale BEFORE reserveTunnelMTU(1280) so there is
	// zero MTU bump, zero restart, and zero reconciliation loop.
	if h.disk.ControlURL != "" || (!h.disk.TailscaleEnabled && h.disk.LAN.Enabled) {
		if !on {
			h.friendsEnabled = false
			if h.friends.State != "unsupported" {
				h.resetFriendsLocked("unsupported")
				h.mu.Unlock()
			} else {
				h.mu.unlockQuiet()
			}
			return nil
		}
		h.friendsEnabled = false
		if h.friends.State != "unsupported" {
			h.resetFriendsLocked("unsupported")
			h.mu.Unlock()
		} else {
			h.mu.unlockQuiet()
		}
		return nil
	}
	if !on && h.friends.State == "unsupported" {
		h.friendsEnabled = false
		h.resetFriendsLocked("off")
		h.mu.Unlock()
		return nil
	}
	rename := name != nil && *name != h.friends.PublicName
	desiredMTU := desiredTunnelMTU(on)
	var res *tsnetMTUReservation
	if on {
		var err error
		res, err = reserveTunnelMTU(h.run, desiredMTU)
		if err != nil {
			h.mu.unlockQuiet()
			return err
		}
		defer func() { res.release() }()
	}
	if !on {
		// The old name can be retried. Never keep a public listener alive for a disk write.
		h.friendsEnabled = false
		state := "off"
		if h.run != nil && h.run.ts != nil && h.run.ts.friendsDone != nil {
			select {
			case <-h.run.ts.friendsDone:
				state = "unavailable"
			default:
				state = "stopping"
			}
		}
		h.resetFriendsLocked(state)
		h.mu.Unlock()
	} else {
		h.mu.unlockQuiet()
	}
	if !on && !rename {
		return nil
	}
	if rename {
		if err := writePrivateFile(h.store.dir, "public-name", []byte(*name), h.store.sync); err != nil {
			return errors.New("cannot store public name")
		}
	}
	h.mu.Lock()
	if rename {
		h.friends.PublicName = *name
	}
	if on {
		h.friendsEnabled = true
		state := "needs_login"
		if h.tsOnlineLocked(h.run, 0) {
			state = "starting"
		}
		h.resetFriendsLocked(state)
	}
	r := h.run
	var oldTS *tsSlot
	// Restart ONLY tsSlot (never replacing the whole meshRun or dropping live LAN
	// sessions!) when renaming the node or changing the Tailscale gateway MTU.
	restart := on && r != nil && r.ts != nil && (rename || r.ts.mtu != desiredMTU)
	if restart {
		if h.disk.TailscaleResetPending {
			h.mu.unlockQuiet()
			return errors.New("Tailscale reset is incomplete")
		}
		oldTS = r.ts
		r.ts = nil
		h.replacing = true
		h.tsState = "starting"
		h.closeConnectionsByTransportLocked(TransportTailscale, 0)
		r.closeMuxByTransport(TransportTailscale, false)
	}
	if rename || on || restart {
		h.mu.Unlock()
	} else {
		h.mu.unlockQuiet()
	}
	if restart {
		h.stopTailscaleSlot(r, oldTS)
		backend := h.newBackend()
		transfer := res
		res = nil
		h.startTailscaleSlot(r, backend, false, transfer)
	}
	return nil
}

// One owner of the serve configuration per tsSlot. A quick off/on cannot let
// an old listener's cleanup remove a new listener.
func (h *Node) watchFriends(r *networkRun, ts *tsSlot, b *tailscaleBackend) {
	defer func() {
		h.mu.Lock()
		changed := false
		if h.run == r && r.ts == ts && h.friends.State == "stopping" {
			h.friends.State = "unavailable"
			changed = true
		}
		close(ts.friendsDone)
		if changed {
			h.mu.Unlock()
		} else {
			h.mu.unlockQuiet()
		}
	}()
	select {
	case <-ts.ctx.Done():
		return
	case <-ts.started:
	}
	client, err := b.localClient()
	if err != nil {
		return
	}
	var stop context.CancelFunc
	var done chan struct{}
	var cleaned bool
	closeListener := func() {
		if stop != nil {
			stop()
			<-done
			stop = nil
			// Closing tsnet's listener only removes grants that it added itself.
			cleaned = false
		}
	}
	defer closeListener()
	var lastRevision uint64
	var lastHost string
	for {
		select {
		case <-ts.ctx.Done():
			return
		case <-ts.friendsChanged:
		}
		h.mu.Lock()
		enabled, online, revision := h.friendsEnabled, h.tsOnlineLocked(r, ts.gen), h.friendsRevision
		stopping := h.friends.State == "stopping"
		starting := h.tsState == "starting" || h.run != r || r.ts != ts
		h.mu.unlockQuiet()
		host := ""
		if online && enabled {
			st, err := client.StatusWithoutPeers(ts.ctx)
			if err == nil && st.Self != nil && ipn.CheckFunnelAccess(443, st.Self) == nil && len(st.CertDomains) > 0 {
				host = strings.TrimSuffix(st.CertDomains[0], ".")
			}
			if stop != nil && revision == lastRevision && host == lastHost {
				continue
			}
		}
		closeListener()
		if !online {
			cleaned = false
			if !stopping || starting {
				continue
			}
		}
		if !cleaned || stopping {
			cleaned = clearFunnel(ts.ctx, client) == nil
			h.mu.Lock()
			changed := false
			if h.run == r && r.ts == ts && revision == h.friendsRevision {
				if !cleaned && h.friends.State != "unavailable" {
					h.friends.State = "unavailable"
					changed = true
				} else if cleaned && !enabled && h.friends.State != "off" {
					h.friends.State = "off"
					changed = true
				}
			}
			if changed {
				h.mu.Unlock()
			} else {
				h.mu.unlockQuiet()
			}
		}
		if !online {
			// Recheck the saved configuration after reconnecting.
			cleaned = false
			continue
		}
		if !cleaned || !enabled {
			continue
		}
		lastHost, lastRevision = host, revision
		ctx, cancel := context.WithCancel(ts.ctx)
		h.mu.Lock()
		if h.run != r || r.ts != ts || h.friendsRevision != revision || !h.friendsEnabled || !h.tsOnlineLocked(r, ts.gen) {
			h.mu.unlockQuiet()
			cancel()
			continue
		}
		h.friendsCancel = cancel
		h.mu.unlockQuiet()
		stop = cancel
		done = make(chan struct{})
		publish := func(s FriendsStatus) {
			h.mu.Lock()
			changed := false
			if h.run == r && r.ts == ts && ctx.Err() == nil && h.friendsRevision == revision {
				s.PublicName = h.friends.PublicName
				if h.friends != s {
					h.friends = s
					changed = true
				}
			}
			if changed {
				h.mu.Unlock()
			} else {
				h.mu.unlockQuiet()
			}
		}
		go func() {
			defer close(done)
			if host == "" {
				req, finish := context.WithTimeout(ctx, 20*time.Second)
				defer finish()
				info, err := client.QueryFeature(req, "funnel")
				if err == nil && safeAuthURLForControl(info.URL, ts.controlURL) && strings.HasPrefix(info.URL, "https://login.tailscale.com/") {
					publish(FriendsStatus{State: "needs_approval", ApprovalURL: info.URL})
				} else {
					publish(FriendsStatus{State: "not_allowed"})
				}
				return
			}
			serveFriends(ctx, b, client, h.host.(FriendsHost), host, publish)
		}()
	}
}

func clearFunnel(ctx context.Context, client *local.Client) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	sc, err := client.GetServeConfig(ctx)
	if err != nil || sc == nil || len(sc.AllowFunnel) == 0 {
		return err
	}
	sc.AllowFunnel = nil
	return client.SetServeConfig(ctx, sc)
}

// tsnet 1.106.8 still calls Up(context.Background()) inside ListenFunnel. An
// already-streaming LocalAPI watch can outlive HTTP server shutdown. Bind
// that watch to the current attempt so Off and Mesh shutdown both cancel it.
type funnelTransport struct {
	backend *tailscaleBackend
	base    http.RoundTripper
}

func configureFunnelClient(inMemory *local.Client, b *tailscaleBackend) {
	inMemory.OmitAuth = true
	inMemory.Transport = funnelTransport{b, &http.Transport{DialContext: inMemory.Dial, DisableKeepAlives: true}}
}

func (t funnelTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path == "/localapi/v0/watch-ipn-bus" && req.Context().Done() == nil {
		t.backend.mu.RLock()
		ctx := t.backend.funnelStart
		t.backend.mu.RUnlock()
		if ctx != nil {
			req = req.WithContext(ctx)
		}
	}
	return t.base.RoundTrip(req)
}

func (b *tailscaleBackend) listenFunnel(ctx context.Context, cert tls.Certificate) (net.Listener, error) {
	start, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	b.mu.Lock()
	b.funnelStart = start
	b.mu.Unlock()
	ln, err := b.server.ListenFunnel("tcp", ":443", tsnet.FunnelTLSConfig(&tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}, Certificates: []tls.Certificate{cert}}))
	b.mu.Lock()
	b.funnelStart = nil
	b.mu.Unlock()
	if start.Err() != nil {
		if ln != nil {
			ln.Close()
		}
		return nil, start.Err()
	}
	return ln, err
}

func serveFriends(ctx context.Context, b *tailscaleBackend, client *local.Client, host FriendsHost, address string, publish func(FriendsStatus)) {
	publish(FriendsStatus{State: "starting", Address: address})
	for ctx.Err() == nil {
		req, end := context.WithTimeout(ctx, 3*time.Minute)
		certPEM, keyPEM, err := client.CertPair(req, address)
		end()
		cert, parseErr := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil || parseErr != nil || cert.Leaf == nil || cert.Leaf.VerifyHostname(address) != nil || time.Until(cert.Leaf.NotAfter) < 7*24*time.Hour {
			publish(FriendsStatus{State: "certificate_error", Address: address})
			return
		}
		if ctx.Err() != nil {
			return
		}
		ln, err := b.listenFunnel(ctx, cert)
		if err != nil {
			clearFunnel(ctx, client)
			publish(FriendsStatus{State: "unavailable", Address: address})
			return
		}
		active, stop := context.WithCancel(ctx)
		closed := make(chan struct{})
		context.AfterFunc(active, func() { defer close(closed); ln.Close() })
		renew := time.AfterFunc(max(time.Hour, time.Until(cert.Leaf.NotAfter)-14*24*time.Hour), stop)
		publish(FriendsStatus{State: "on", Address: address, Check: "pending"})
		go checkFriends(active, address, publish)
		acceptFriends(active, ln, host)
		failed := active.Err() == nil
		stop()
		renew.Stop()
		<-closed
		if failed {
			publish(FriendsStatus{State: "unavailable", Address: address})
			return
		}
	}
}

type friendLimits struct {
	mu      sync.Mutex
	total   int
	callers map[netip.Addr]int
	rate    *rate.Limiter
}

func (l *friendLimits) reserve(ip netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !ip.IsValid() || l.total >= 256 || l.callers[ip] >= 48 || !l.rate.Allow() {
		return false
	}
	l.callers[ip]++
	l.total++
	return true
}
func (l *friendLimits) release(ip netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	l.callers[ip]--
	if l.callers[ip] == 0 {
		delete(l.callers, ip)
	}
}

func acceptFriends(ctx context.Context, ln net.Listener, host FriendsHost) {
	connCtx, cancelConns := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() {
		cancelConns()
		wg.Wait()
	}()
	limits := friendLimits{callers: make(map[netip.Addr]int), rate: rate.NewLimiter(20, 20)}
	for connCtx.Err() == nil {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		c, ok := raw.(*tls.Conn)
		if !ok {
			raw.Close()
			continue
		}
		src, _ := netip.ParseAddrPort(c.RemoteAddr().String())
		if f, ok := c.NetConn().(*ipn.FunnelConn); ok {
			src = f.Src
		}
		ip := src.Addr().Unmap()
		if !limits.reserve(ip) {
			c.NetConn().Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer limits.release(ip)
			defer forceCloseConn(c)
			cancel := context.AfterFunc(connCtx, func() { c.NetConn().Close() })
			defer cancel()
			deadline := time.Now().Add(10 * time.Second)
			c.SetDeadline(deadline)
			if c.HandshakeContext(connCtx) != nil {
				return
			}
			dial, finish := context.WithDeadline(connCtx, deadline)
			local, err := host.DialFriendsIngress(dial)
			finish()
			if err != nil {
				return
			}
			defer forceCloseConn(local)
			cancelLocal := context.AfterFunc(connCtx, func() { _ = forceCloseConn(local) })
			defer cancelLocal()
			local.SetWriteDeadline(deadline)
			if writeJSON(local, struct {
				Address string `json:"address"`
			}{ip.String()}) != nil {
				return
			}
			local.SetWriteDeadline(time.Time{})
			c.SetDeadline(time.Time{})
			bridgeFriends(connCtx, c, local, friendsGracefulCloseTimeout)
		}()
	}
}

const friendsGracefulCloseTimeout = 500 * time.Millisecond

func bridgeFriends(ctx context.Context, client *tls.Conn, local net.Conn, gracefulTimeout time.Duration) {
	if ctx != nil {
		stopClose := context.AfterFunc(ctx, func() {
			_ = forceCloseConn(client)
			_ = forceCloseConn(local)
		})
		defer stopClose()
	}
	done := make(chan struct{}, 1)
	_, isUnixIngress := local.(*net.UnixConn)

	go func() {
		bufp := bridgeBufPool.Get().(*[]byte)
		buf := *bufp
		var (
			respBytes      int64
			localReadErr   error
			clientWriteErr error
		)
		for {
			n, rerr := local.Read(buf)
			if n > 0 {
				respBytes += int64(n)
				if _, werr := client.Write(buf[:n]); werr != nil {
					clientWriteErr = werr
					break
				}
			}
			if rerr != nil {
				if !errors.Is(rerr, io.EOF) {
					localReadErr = rerr
				}
				break
			}
		}
		clear(buf)
		bridgeBufPool.Put(bufp)

		graceful := false
		if clientWriteErr == nil && (ctx == nil || ctx.Err() == nil) {
			if localReadErr == nil {
				graceful = true
			} else if isUnixIngress && respBytes > 0 && errors.Is(localReadErr, syscall.ECONNRESET) {
				// On Linux AF_UNIX, SO_LINGER(0) does not exist; unix_release_sock
				// converts close() into ECONNRESET after draining queued response
				// bytes whenever any unread request body remains in ingress's
				// receive queue (for example an early HTTP 400/403/413 rejection,
				// even for small bodies where local.Write already succeeded).
				// Tradeoff: an ingress crash mid-response with unread request bytes
				// on a close-delimited body also delivers close_notify (same as an
				// empty-queue crash delivering io.EOF); Content-Length/chunked
				// framing still detects truncation, and non-Unix resets stay on
				// forceCloseConn.
				graceful = true
			}
		}
		if graceful {
			_ = closeTLSGracefully(ctx, client, gracefulTimeout)
		} else {
			_ = forceCloseConn(client)
		}
		_ = forceCloseConn(local)
		done <- struct{}{}
	}()

	bufp := bridgeBufPool.Get().(*[]byte)
	buf := *bufp
	var readErr, writeErr error
	for {
		n, rerr := client.Read(buf)
		if n > 0 {
			if _, werr := local.Write(buf[:n]); werr != nil {
				writeErr = werr
				break
			}
		}
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) {
				readErr = rerr
			}
			break
		}
	}
	clear(buf)
	bridgeBufPool.Put(bufp)

	switch {
	case writeErr != nil:
		// Ingress closed local early (for example an HTTP 400/403/413 response
		// while the client is still uploading): let the response goroutine
		// finish draining local -> client and run bounded closeTLSGracefully.
	case readErr == nil:
		// Clean client EOF (e.g., TLS CloseWrite() after submitting an HTTP
		// request): propagate half-close to ingress when supported so any
		// pending response can finish and send close_notify cleanly. Only fall
		// back to forceCloseConn when local does not implement CloseWrite()
		// (not when CloseWrite() returns ENOTCONN on macOS after ingress
		// already closed with a buffered response).
		if cw, ok := local.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = forceCloseConn(client)
			_ = forceCloseConn(local)
		}
	default:
		_ = forceCloseConn(client)
		_ = forceCloseConn(local)
	}

	if ctx != nil {
		select {
		case <-done:
		case <-ctx.Done():
			_ = forceCloseConn(client)
			_ = forceCloseConn(local)
			<-done
		}
	} else {
		<-done
	}
}

func checkFriends(ctx context.Context, address string, publish func(FriendsStatus)) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, "1.1.1.1:53")
	}}
	check := "unverified"
	for delay := 5 * time.Second; ctx.Err() == nil; delay = min(delay*2, time.Minute) {
		req, finish := context.WithTimeout(ctx, 10*time.Second)
		ips, _ := resolver.LookupNetIP(req, "ip", address)
		ok := false
		for _, ip := range ips {
			ip = ip.Unmap()
			if !ip.IsGlobalUnicast() || ip.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
				continue
			}
			tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", netip.AddrPortFrom(ip, 443).String())
			}}
			request, err := http.NewRequestWithContext(req, "GET", "https://"+address+"/join", nil)
			if err != nil {
				break
			}
			resp, err := tr.RoundTrip(request)
			if err == nil {
				resp.Body.Close()
				ok = resp.StatusCode == 200 && resp.Header.Get("X-Noli-Friends") == "1"
			}
			if ok {
				break
			}
		}
		finish()
		if ok {
			check = "reachable"
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(delay):
		}
	}
	if !errors.Is(ctx.Err(), context.Canceled) {
		publish(FriendsStatus{State: "on", Address: address, Check: check})
	}
}
