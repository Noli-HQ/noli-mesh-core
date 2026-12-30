package mesh

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultHappyEyeballsHeadStart = 200 * time.Millisecond
	lanNegCacheTTL                = 15 * time.Second
	maxLANParallelCandidates      = 3
	maxLANNegCacheEntries         = 512
)

var (
	errTSPeerListUnavailable = errors.New("Tailscale peer list unavailable")
	errTSNodeUnavailable     = errors.New("paired Tailscale node is unavailable")
	errTSNoIPv4              = errors.New("this tailnet disables IPv4; Noli Mesh needs it, so enable Tailscale IPv4 addresses in the tailnet policy")
)

type dialWinner struct {
	conn      *tls.Conn
	transport TransportKind
	slotGen   uint64
}

func (h *Node) dialLANRaw(ctx context.Context, addr string) (net.Conn, error) {
	h.mu.Lock()
	hook := h.lanDial
	h.mu.unlockQuiet()
	if hook != nil {
		return hook(ctx, addr)
	}
	d := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return d.DialContext(ctx, "tcp4", addr)
}

func (h *Node) recordLANNegCache(r *networkRun, key lanNegKey, now time.Time) {
	h.mu.Lock()
	defer h.mu.unlockQuiet()
	if h.run != r || r.lan == nil || r.lan.gen != key.lanGen {
		return
	}
	if r.lanNegCache == nil {
		r.lanNegCache = make(map[lanNegKey]time.Time)
	}
	if len(r.lanNegCache) >= maxLANNegCacheEntries {
		for k, exp := range r.lanNegCache {
			if now.After(exp) || k.lanGen != key.lanGen {
				delete(r.lanNegCache, k)
			}
		}
		if len(r.lanNegCache) >= maxLANNegCacheEntries {
			clear(r.lanNegCache)
		}
	}
	r.lanNegCache[key] = now.Add(lanNegCacheTTL)
}

func (h *Node) clearLANNegCacheForInstanceLocked(r *networkRun, instanceID string) {
	if r == nil || len(r.lanNegCache) == 0 || instanceID == "" {
		return
	}
	for k := range r.lanNegCache {
		if k.instanceID == instanceID {
			delete(r.lanNegCache, k)
		}
	}
}

// resolveTailscalePeerByPIN finds a server originally paired over LAN (empty
// PeerID) or re-enrolled with a new Tailscale node ID on a node that runs no
// background discoveryLoop, by probing tailnet peers strictly on the captured
// tsSlot (ts.backend, ts.ctx, ts.gen) and committing ONLY if r.ts == ts so a
// control-server switch can never be poisoned by an in-flight resolver.
func (h *Node) resolveTailscalePeerByPIN(ctx context.Context, r *networkRun, ts *tsSlot, instanceID string, pin []byte) string {
	if ts == nil || ts.backend == nil || instanceID == "" || len(pin) == 0 {
		return ""
	}
	probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	if ts.ctx != nil {
		stopTS := context.AfterFunc(ts.ctx, cancel)
		defer stopTS()
	}
	peers, err := ts.backend.peers(probeCtx)
	if err != nil || len(peers) == 0 {
		return ""
	}
	// Prioritize online peers before offline-flagged peers so unresponsive
	// offline hosts cannot consume the bounded WaitServer probe budget.
	ordered := make([]networkPeer, 0, len(peers))
	for _, peer := range peers {
		if len(peer.Addresses) == 0 || peer.funnelRelay {
			continue
		}
		if peer.Online {
			ordered = append(ordered, peer)
		}
	}
	for _, peer := range peers {
		if len(peer.Addresses) == 0 || peer.funnelRelay {
			continue
		}
		if !peer.Online {
			ordered = append(ordered, peer)
		}
	}
	var (
		foundMu sync.Mutex
		found   discoveredPeer
		matched bool
		wg      sync.WaitGroup
		sem     = make(chan struct{}, 8)
	)
	for _, peer := range ordered {
		p := peer
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-probeCtx.Done():
				return
			}
			dp, ok := h.probeWithTS(probeCtx, r, ts, p, pin)
			if !ok || dp.InstanceID != instanceID {
				return
			}
			foundMu.Lock()
			if !matched {
				matched = true
				found = dp
				cancel()
			}
			foundMu.Unlock()
		}()
	}
	wg.Wait()
	if !matched {
		return ""
	}
	h.mu.Lock()
	if h.run == r && r.ts == ts && h.tsOnlineLocked(r, ts.gen) {
		if h.learnTailscalePeerIDLocked(r, found) {
			if r.tsPeers == nil {
				r.tsPeers = make(map[string]Peer)
			}
			r.tsPeers[found.PeerID] = found.Peer
			h.rebuildPeersLocked()
			_, _ = h.store.saveIfChanged(h.disk)
			h.mu.Unlock()
			return found.PeerID
		}
		h.mu.unlockQuiet()
		return found.PeerID
	}
	h.mu.unlockQuiet()
	return ""
}

// dialCandidateRoutes performs operation-aware LAN-first Happy-Eyeballs dialing
// through full pinned TLS 1.3 handshake completion:
//   - Launches up to 3 live LAN mDNS candidates at t=0.
//   - Cancels the 200 ms head-start timer immediately on fast-fail of all LAN
//     candidates, or races Tailscale in parallel at t=200 ms.
//   - Enforces pinned SPKI or instanceID fingerprint inside TLS 1.3
//     VerifyConnection (pre-Flight-3) so wrong responders never receive our
//     client cert or hijack the race from Tailscale fallback.
//   - Synchronizes winner claim and cancellation under winMu so no TLS
//     connection can ever leak on parent cancellation.
//   - Scopes LAN and Tailscale legs to their respective slot contexts so
//     tearing down one transport cancels only its own dial leg.
func (h *Node) dialCandidateRoutes(
	ctx context.Context,
	r *networkRun,
	instanceID string,
	peerID string,
	pin []byte,
	isMux bool,
) (*tls.Conn, TransportKind, uint64, error) {
	now := time.Now()
	var (
		lanAddrs   []string
		lanGen     uint64
		lanCtx     context.Context
		ifaceIndex int
		tsSlotRef  *tsSlot
		headStart  = defaultHappyEyeballsHeadStart
	)

	h.mu.Lock()
	if h.run != r || !h.disk.Enabled {
		h.mu.unlockQuiet()
		return nil, TransportTailscale, 0, ErrOffline
	}
	if h.happyEyeballsHeadStart > 0 {
		headStart = h.happyEyeballsHeadStart
	}
	if peerID == "" && instanceID != "" {
		if g, ok := h.disk.Outgoing[instanceID]; ok && g.PeerID != "" {
			peerID = g.PeerID
		} else if p, ok := h.disk.Peers[instanceID]; ok && p.PeerID != "" {
			peerID = p.PeerID
		}
	}
	tsAvail := h.tsOnlineLocked(r, 0) && r.ts != nil && r.ts.backend != nil
	if tsAvail && (peerID != "" || (instanceID != "" && len(pin) > 0)) {
		tsSlotRef = r.ts
	}
	if h.lanOnlineLocked(r, 0) && r.lan != nil && instanceID != "" {
		if lp, ok := r.lanPeers[instanceID]; ok && lp.lanGen == r.lan.gen && len(lp.addrs) > 0 {
			lanGen = r.lan.gen
			lanCtx = r.lan.ctx
			ifaceIndex = lp.ifaceIndex
			for _, addr := range lp.addrs {
				if len(lanAddrs) >= maxLANParallelCandidates {
					break
				}
				// Only suppress a LAN address via lanNegCache when Tailscale
				// fallback is actually available; LAN-only peers must remain
				// immediately retryable after transient restarts/refusals.
				if tsSlotRef != nil {
					key := lanNegKey{lanGen: lanGen, ifaceIndex: ifaceIndex, instanceID: instanceID, addr: addr}
					if exp, neg := r.lanNegCache[key]; neg {
						if now.Before(exp) {
							continue
						}
						delete(r.lanNegCache, key)
					}
				}
				lanAddrs = append(lanAddrs, addr)
			}
		}
	}
	claimHook := h.onDialClaimWinner
	h.mu.unlockQuiet()

	hasLAN := len(lanAddrs) > 0
	hasTS := tsSlotRef != nil
	if !hasLAN && !hasTS {
		h.mu.Lock()
		anyOnline := h.anyOnlineLocked(r)
		h.mu.unlockQuiet()
		if !anyOnline {
			return nil, TransportTailscale, 0, ErrOffline
		}
		return nil, TransportTailscale, 0, errors.New("Noli peer unavailable or application key changed")
	}

	tlsConfigFor := func() *tls.Config {
		var cfg *tls.Config
		if isMux {
			cfg = r.clientMuxTLS(pin)
		} else {
			cfg = r.clientTLS(pin)
		}
		// Pre-Flight-3 identity pinning when pin is empty (e.g., ContextRequest
		// or StartPair for an unpaired/known-InstanceID peer): reject a mismatched
		// responder BEFORE sending our client Ed25519 certificate or claiming
		// victory in Happy-Eyeballs.
		if len(pin) == 0 && instanceID != "" {
			cloned := cfg.Clone()
			baseVerify := cloned.VerifyConnection
			expectedID := instanceID
			cloned.VerifyConnection = func(cs tls.ConnectionState) error {
				if baseVerify != nil {
					if err := baseVerify(cs); err != nil {
						return err
					}
				}
				if len(cs.PeerCertificates) != 1 || cs.PeerCertificates[0] == nil {
					return errSPKIMismatch
				}
				if fingerprint(cs.PeerCertificates[0].RawSubjectPublicKeyInfo) != expectedID {
					return errSPKIMismatch
				}
				return nil
			}
			return cloned
		}
		return cfg
	}

	raceCtx, raceCancel := context.WithCancel(ctx)
	var (
		winMu         sync.Mutex
		won           bool
		callerAborted bool
		winner        dialWinner
		winCh         = make(chan dialWinner, 1)
		tsStarted     atomic.Bool
		lanDone       = make(chan struct{})
		tsDone        = make(chan struct{})
		lastErrMu     sync.Mutex
		lanSPKIErr    error
		tsErr         error
	)

	claimWinner := func(conn *tls.Conn, transport TransportKind, slotGen uint64) bool {
		if claimHook != nil {
			claimHook()
		}
		winMu.Lock()
		if won || callerAborted || ctx.Err() != nil {
			winMu.Unlock()
			_ = forceCloseConn(conn)
			return false
		}
		if err := h.trackTransport(r, conn, transport, slotGen); err != nil {
			winMu.Unlock()
			_ = forceCloseConn(conn)
			return false
		}
		won = true
		winner = dialWinner{conn: conn, transport: transport, slotGen: slotGen}
		winCh <- winner
		winMu.Unlock()
		raceCancel()
		return true
	}

	dialAndHandshake := func(slotCtx context.Context, rawDial func(context.Context) (net.Conn, error), transport TransportKind, slotGen uint64) error {
		legCtx, legCancel := context.WithCancel(raceCtx)
		defer legCancel()
		var stopSlot func() bool
		if slotCtx != nil {
			stopSlot = context.AfterFunc(slotCtx, legCancel)
			defer stopSlot()
		}
		raw, err := rawDial(legCtx)
		if err != nil {
			return err
		}
		stopWatch := context.AfterFunc(legCtx, func() {
			_ = forceCloseConn(raw)
		})
		conn := tls.Client(raw, tlsConfigFor())
		if err := conn.HandshakeContext(legCtx); err != nil {
			stopWatch()
			_ = forceCloseConn(conn)
			return err
		}
		// Decouple winner lifetime from legCtx/raceCtx BEFORE claiming victory.
		if !stopWatch() {
			_ = forceCloseConn(conn)
			if err := legCtx.Err(); err != nil {
				return err
			}
			return context.Canceled
		}
		if !claimWinner(conn, transport, slotGen) {
			return context.Canceled
		}
		return nil
	}

	startTS := func() {
		if !hasTS || !tsStarted.CompareAndSwap(false, true) {
			return
		}
		go func() {
			defer close(tsDone)
			tsLegCtx, tsLegCancel := context.WithCancel(raceCtx)
			defer tsLegCancel()
			if tsSlotRef.ctx != nil {
				stopTS := context.AfterFunc(tsSlotRef.ctx, tsLegCancel)
				defer stopTS()
			}
			curPeerID := peerID
			if curPeerID == "" && instanceID != "" && len(pin) > 0 {
				curPeerID = h.resolveTailscalePeerByPIN(tsLegCtx, r, tsSlotRef, instanceID, pin)
			}
			if curPeerID == "" {
				lastErrMu.Lock()
				tsErr = errTSNodeUnavailable
				lastErrMu.Unlock()
				return
			}
			peer, found, err := lookupBackendPeer(tsLegCtx, tsSlotRef.backend, curPeerID)
			if err != nil {
				lastErrMu.Lock()
				tsErr = errTSPeerListUnavailable
				lastErrMu.Unlock()
				return
			}
			// If the stored PeerID is stale (e.g. peer re-enrolled after
			// TailscaleSignOut/SetControlServer), recover via pinned SPKI probe.
			if !found && instanceID != "" && len(pin) > 0 {
				if resolved := h.resolveTailscalePeerByPIN(tsLegCtx, r, tsSlotRef, instanceID, pin); resolved != "" && resolved != curPeerID {
					curPeerID = resolved
					peer, found, err = lookupBackendPeer(tsLegCtx, tsSlotRef.backend, curPeerID)
					if err != nil {
						lastErrMu.Lock()
						tsErr = errTSPeerListUnavailable
						lastErrMu.Unlock()
						return
					}
				}
			}
			if !found {
				lastErrMu.Lock()
				tsErr = errTSNodeUnavailable
				lastErrMu.Unlock()
				return
			}
			if len(peer.Addresses) == 0 {
				lastErrMu.Lock()
				tsErr = errTSNoIPv4
				lastErrMu.Unlock()
				return
			}
			for _, addr := range peer.Addresses {
				if tsLegCtx.Err() != nil {
					return
				}
				a := addr
				err := dialAndHandshake(tsSlotRef.ctx, func(c context.Context) (net.Conn, error) {
					return tsSlotRef.backend.dial(c, a)
				}, TransportTailscale, tsSlotRef.gen)
				if err == nil {
					return
				}
				lastErrMu.Lock()
				tsErr = err
				lastErrMu.Unlock()
			}
		}()
	}

	if hasLAN {
		var lanRemaining atomic.Int32
		lanRemaining.Store(int32(len(lanAddrs)))
		for _, addr := range lanAddrs {
			a := addr
			go func() {
				defer func() {
					if lanRemaining.Add(-1) == 0 {
						close(lanDone)
					}
				}()
				err := dialAndHandshake(lanCtx, func(c context.Context) (net.Conn, error) {
					return h.dialLANRaw(c, a)
				}, TransportLAN, lanGen)
				if err != nil && raceCtx.Err() == nil {
					if hasTS {
						key := lanNegKey{lanGen: lanGen, ifaceIndex: ifaceIndex, instanceID: instanceID, addr: a}
						h.recordLANNegCache(r, key, time.Now())
					}
					if errors.Is(err, errSPKIMismatch) {
						h.lanSPKIMismatches.Add(1)
						h.mu.Lock()
						cb := h.onLANSPKIMismatch
						h.mu.unlockQuiet()
						if cb != nil {
							cb(instanceID, a)
						}
						lastErrMu.Lock()
						lanSPKIErr = err
						lastErrMu.Unlock()
					}
				}
			}()
		}
	} else {
		close(lanDone)
	}

	if !hasLAN {
		startTS()
	} else if !hasTS {
		close(tsDone)
	} else {
		// Happy-Eyeballs race: launch Tailscale immediately if all LAN candidates
		// fast-fail, or after headStart (default 200 ms) in parallel.
		go func() {
			timer := time.NewTimer(headStart)
			defer timer.Stop()
			select {
			case <-raceCtx.Done():
				if tsStarted.CompareAndSwap(false, true) {
					close(tsDone)
				}
			case <-lanDone:
				startTS()
			case <-timer.C:
				startTS()
			}
		}()
	}

	bothDone := make(chan struct{})
	go func() {
		<-lanDone
		<-tsDone
		close(bothDone)
	}()

	select {
	case w := <-winCh:
		if deadline, ok := ctx.Deadline(); ok {
			_ = w.conn.SetDeadline(deadline)
		}
		return w.conn, w.transport, w.slotGen, nil
	case <-ctx.Done():
		raceCancel()
		// Synchronize winner ownership under winMu so claimWinner either sees
		// callerAborted and closes its conn, or already sent to winCh and we
		// deterministically close & untrack it here.
		winMu.Lock()
		callerAborted = true
		var leaked *tls.Conn
		if won {
			select {
			case w := <-winCh:
				leaked = w.conn
			default:
			}
		}
		winMu.Unlock()
		if leaked != nil {
			_ = forceCloseConn(leaked)
			h.untrack(leaked)
		}
		return nil, TransportTailscale, 0, ctx.Err()
	case <-bothDone:
		raceCancel()
		winMu.Lock()
		callerAborted = true
		var got dialWinner
		hasWinner := won
		if hasWinner {
			select {
			case got = <-winCh:
			default:
				hasWinner = false
			}
		}
		winMu.Unlock()
		if hasWinner {
			if deadline, ok := ctx.Deadline(); ok {
				_ = got.conn.SetDeadline(deadline)
			}
			return got.conn, got.transport, got.slotGen, nil
		}
		lastErrMu.Lock()
		defer lastErrMu.Unlock()
		if !hasLAN && (errors.Is(tsErr, errTSPeerListUnavailable) || errors.Is(tsErr, errTSNodeUnavailable) || errors.Is(tsErr, errTSNoIPv4)) {
			return nil, TransportTailscale, 0, tsErr
		}
		if lanSPKIErr != nil && !hasTS {
			return nil, TransportLAN, 0, lanSPKIErr
		}
		if errors.Is(tsErr, errSPKIMismatch) {
			return nil, TransportTailscale, 0, tsErr
		}
		return nil, TransportTailscale, 0, errors.New("Noli peer unavailable or application key changed")
	}
}
