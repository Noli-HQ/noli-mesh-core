package mesh

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
)

// TransportKind identifies which transport carried a mesh connection or session.
type TransportKind uint8

const (
	TransportTailscale TransportKind = iota
	TransportLAN
	TransportUnknown
)

func (t TransportKind) String() string {
	switch t {
	case TransportLAN:
		return "lan"
	case TransportTailscale:
		return "tailscale"
	default:
		return "unknown"
	}
}

type connMeta struct {
	transport TransportKind
	gen       uint64
}

type connTransportInfo struct {
	transport   TransportKind
	gen         uint64
	ifaceIndex  int
	ifaceSubnet netip.Prefix
	promote     func()
}

// preTLSTransportConn wraps a raw accepted TCP net.Conn BEFORE tls.NewListener
// so that *tls.Conn remains concrete for Go's net/http TLS detection and
// rawUnderlyingConn while preserving transport provenance, interface subnet,
// and an optional idempotent pre-auth slot release hook.
type preTLSTransportConn struct {
	net.Conn
	info           connTransportInfo
	preAuthOnce    sync.Once
	preAuthRelease func()
}

func (c *preTLSTransportConn) releasePreAuth() {
	if c == nil || c.preAuthRelease == nil {
		return
	}
	c.preAuthOnce.Do(c.preAuthRelease)
}

func (c *preTLSTransportConn) Close() error {
	c.releasePreAuth()
	return c.Conn.Close()
}

type transportListener struct {
	net.Listener
	transport   TransportKind
	gen         uint64
	ifaceIndex  int
	ifaceSubnet netip.Prefix
}

func (l *transportListener) Accept() (net.Conn, error) {
	raw, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &preTLSTransportConn{
		Conn: raw,
		info: connTransportInfo{
			transport:   l.transport,
			gen:         l.gen,
			ifaceIndex:  l.ifaceIndex,
			ifaceSubnet: l.ifaceSubnet,
		},
	}, nil
}

type connTransportCtxKey struct{}

func connContextWithTransport(ctx context.Context, c net.Conn) context.Context {
	return context.WithValue(ctx, connTransportCtxKey{}, extractConnTransport(c))
}

func transportFromRequest(req *http.Request) connTransportInfo {
	if req != nil {
		if info, ok := req.Context().Value(connTransportCtxKey{}).(connTransportInfo); ok {
			return info
		}
	}
	return connTransportInfo{transport: TransportTailscale}
}

func extractConnTransport(c net.Conn) connTransportInfo {
	for c != nil {
		switch v := c.(type) {
		case *preTLSTransportConn:
			return v.info
		case *prefixConn:
			c = v.Conn
		case *tls.Conn:
			c = v.NetConn()
		default:
			return connTransportInfo{transport: TransportUnknown}
		}
	}
	return connTransportInfo{transport: TransportUnknown}
}

func normalizeTransports(transports []string) []string {
	var hasLAN, hasTS bool
	for _, t := range transports {
		switch t {
		case "lan":
			hasLAN = true
		case "tailscale":
			hasTS = true
		}
	}
	if !hasLAN && !hasTS {
		return nil
	}
	out := make([]string, 0, 2)
	if hasLAN {
		out = append(out, "lan")
	}
	if hasTS {
		out = append(out, "tailscale")
	}
	return out
}

func samePeer(a, b Peer) bool {
	return a.PeerID == b.PeerID &&
		a.InstanceID == b.InstanceID &&
		a.Name == b.Name &&
		a.Online == b.Online &&
		a.Paired == b.Paired &&
		slices.Equal(a.Transports, b.Transports)
}

func clonePeer(p Peer) Peer {
	if len(p.Transports) > 0 {
		p.Transports = slices.Clone(p.Transports)
	}
	return p
}

func samePeersMap(a, b map[string]Peer) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok || !samePeer(va, vb) {
			return false
		}
	}
	return true
}

func clonePeersMap(src map[string]Peer) map[string]Peer {
	if src == nil {
		return nil
	}
	out := make(map[string]Peer, len(src))
	for k, v := range src {
		out[k] = clonePeer(v)
	}
	return out
}
