//go:build unix && !ios && !android && !ts_omit_serve && !ts_omit_acme

package mesh

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

// TestDesktopPeerAPIIngressAvailable verifies at runtime (including under
// DESKTOP_TAGS) that the embedded node starts its PeerAPI listener and
// registers the Serve/Funnel /v0/ingress handler. If ts_omit_peerapiserver
// were mistakenly enabled on desktop, PeerAPIURL would stay empty or return
// 501; if ts_omit_serve were enabled, /v0/ingress would return 404.
func TestDesktopPeerAPIIngressAvailable(t *testing.T) {
	control := startTestControl(t)
	a := startPolicyRun(t, privateTemp(t), control.HTTPTestServer.URL)
	b := startPolicyRun(t, privateTemp(t), control.HTTPTestServer.URL)
	a.await("online")
	b.await("online")

	bClient, err := b.backend.localClient()
	if err != nil {
		t.Fatal(err)
	}
	aClient, err := a.backend.localClient()
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Pick the IPv4 PeerAPI URL (gVisor disables inner IPv6 below 1280 MTU)
	// and wait until peers a and b see each other in their netmaps.
	var targetHostPort string
	aKey := a.nodeKey()
	bKey := b.nodeKey()
	for {
		targetHostPort = ""
		st, err := bClient.Status(ctx)
		bSeesA := false
		if err == nil && st.Self != nil {
			_, bSeesA = st.Peer[aKey]
			for _, raw := range st.Self.PeerAPIURL {
				u, parseErr := url.Parse(raw)
				if parseErr != nil {
					continue
				}
				ap, apErr := netip.ParseAddrPort(u.Host)
				if apErr == nil && ap.Addr().Is4() {
					targetHostPort = u.Host
					break
				}
			}
		}
		if targetHostPort != "" && bSeesA {
			if ast, err := aClient.Status(ctx); err == nil {
				if _, ok := ast.Peer[bKey]; ok {
					break
				}
			}
		}
		if ctx.Err() != nil {
			t.Fatalf("timed out waiting for IPv4 PeerAPIURL on b and mutual peer visibility (got %q)", targetHostPort)
		}
		time.Sleep(25 * time.Millisecond)
	}

	conn, err := a.backend.dial(ctx, targetHostPort)
	if err != nil {
		t.Fatalf("dial PeerAPI %s: %v", targetHostPort, err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+targetHostPort+"/v0/ingress", nil)
	if err != nil {
		t.Fatal(err)
	}
	// PeerAPI validateHost requires literal ip:port (or "peer") with no Origin/Referer.
	req.Host = targetHostPort
	if err := req.Write(conn); err != nil {
		t.Fatalf("write PeerAPI /v0/ingress request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatalf("read PeerAPI /v0/ingress response: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	bodyText := strings.TrimSpace(string(body))
	// Both 400 ("Tailscale-Ingress-Src header not set") and 403 ("denied; no
	// ingress cap") are emitted exclusively by handleServeIngress (serve.go:1687).
	// Missing PeerAPIServer fails to publish PeerAPIURL / returns 501; missing
	// Serve returns 404.
	fromIngressHandler := (resp.StatusCode == http.StatusBadRequest && strings.Contains(bodyText, "Tailscale-Ingress-Src header not set")) ||
		(resp.StatusCode == http.StatusForbidden && strings.Contains(bodyText, "denied; no ingress cap"))
	if !fromIngressHandler {
		t.Fatalf("PeerAPI /v0/ingress = %d %q; expected handleServeIngress response (400 Tailscale-Ingress-Src or 403 denied; no ingress cap)",
			resp.StatusCode, bodyText)
	}
}
