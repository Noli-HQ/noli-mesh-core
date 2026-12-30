//go:build !ios && !android && !ts_omit_serve && !ts_omit_acme

package mesh

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/time/rate"
	"tailscale.com/client/local"
	"tailscale.com/ipn"
)

type watchRequest func(*http.Request) (*http.Response, error)

func (f watchRequest) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFunnelStartupWatchStopsWithSharing(t *testing.T) {
	start, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := &tailscaleBackend{funnelStart: start}
	called := false
	client := &local.Client{OmitAuth: true, Transport: funnelTransport{b, watchRequest(func(r *http.Request) (*http.Response, error) {
		called = true
		cancel()
		if r.Context().Err() != context.Canceled {
			t.Fatal("the pinned LocalAPI watch is still using a background context")
		}
		return nil, r.Context().Err()
	})}}
	if _, err := client.WatchIPNBus(context.Background(), ipn.NotifyInitialState); !called || !errors.Is(err, context.Canceled) {
		t.Fatal("startup did not observe cancellation", err)
	}
}

func TestOffReportsFailedRestartOnFirstRequestAndRetry(t *testing.T) {
	ts := &tsSlot{gen: 1, ctx: context.Background(), started: make(chan struct{}), friendsDone: make(chan struct{})}
	close(ts.started)
	r := &networkRun{ctx: context.Background(), ts: ts}
	h := &Node{run: r, tsState: "error", friends: FriendsStatus{State: "stopping"}}
	h.watchFriends(r, ts, &tailscaleBackend{})
	if h.friends.State != "unavailable" {
		t.Fatal("waiting for cleanup with no local client", h.friends)
	}
	if err := h.SetFriends(false, nil); err != nil || h.friends.State != "unavailable" {
		t.Fatal("retry waited for an exited worker", h.friends, err)
	}
}

func TestFunnelCleanupBoundsAnUnresponsiveLocalClient(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := &local.Client{OmitAuth: true, Transport: watchRequest(func(req *http.Request) (*http.Response, error) {
			<-req.Context().Done()
			return nil, req.Context().Err()
		})}
		start := time.Now()
		if err := clearFunnel(context.Background(), client); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != 10*time.Second {
			t.Fatal("cleanup did not respect its deadline", err, time.Since(start))
		}
	})
}

func TestOffWaitsForRestartAndRechecksFunnelAfterReconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		ts := &tsSlot{gen: 1, ctx: ctx, started: make(chan struct{}), friendsChanged: make(chan struct{}, 1), friendsDone: make(chan struct{})}
		close(ts.started)
		r := &networkRun{ctx: ctx, ts: ts}
		h := &Node{run: r, tsState: "online", disk: diskState{Enabled: true}, friends: FriendsStatus{State: "off"}}
		var stale, refuse bool
		checks := 0
		client := &local.Client{OmitAuth: true, Transport: watchRequest(func(req *http.Request) (*http.Response, error) {
			body := "{}"
			if req.Method == "GET" {
				checks++
				if stale {
					body = `{"AllowFunnel":{"demo.example:443":true}}`
				}
			} else if refuse {
				return nil, net.ErrClosed
			} else {
				stale = false
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		go h.watchFriends(r, ts, &tailscaleBackend{client: client})
		ts.wakeFriends()
		synctest.Wait()
		if checks != 1 {
			t.Fatal("startup did not check the saved configuration")
		}
		transition := func(state string) {
			h.mu.Lock()
			h.tsState = state
			h.mu.Unlock()
			ts.wakeFriends()
			synctest.Wait()
		}
		stale = true
		transition("starting")
		for range 2 {
			if err := h.SetFriends(false, nil); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if h.friends.State != "stopping" || checks != 1 {
				t.Fatal("premature confirmation", h.friends)
			}
		}
		refuse = true
		transition("online")
		if h.friends.State != "unavailable" || !stale {
			t.Fatal("lost cleanup failure")
		}
		refuse = false
		if err := h.SetFriends(false, nil); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if h.friends.State != "off" || stale {
			t.Fatal("failed to remove the public grant")
		}
		transition("starting")
		stale = true
		transition("online")
		if stale {
			t.Fatal("reused the previous online check")
		}
		cancel()
		<-ts.friendsDone
	})
}

type funnelWaitBackend struct {
	*testBackend
	stopped chan struct{}
}

func (b *funnelWaitBackend) close() { close(b.stopped) }

func TestMeshShutdownClosesBackendBeforeWaitingForFunnel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := &funnelWaitBackend{stopped: make(chan struct{})}
	ts := &tsSlot{gen: 1, backend: b, ctx: ctx, cancel: cancel, started: make(chan struct{}), done: make(chan struct{}), friendsDone: b.stopped}
	close(ts.started)
	close(ts.done)
	r := &networkRun{ctx: ctx, cancel: cancel, ts: ts}
	h := &Node{}
	h.stopRun(r)
	if ctx.Err() == nil {
		t.Fatal("worker still allowed to publish after shutdown")
	}
}

type friendsHost struct{ testHost }

func (*friendsHost) DialFriendsIngress(context.Context) (net.Conn, error) { return nil, net.ErrClosed }

func TestPublicNameSurvivesRestartWithoutOptingIn(t *testing.T) {
	dir := privateTemp(t)
	open := func(label string) *Node {
		h, err := Open(dir, label, &friendsHost{})
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	h := open("desktop")
	name := "share"
	for _, bad := range []string{"", "-invalid", "name.example", "untrusted/path"} {
		if h.SetFriends(true, &bad) == nil {
			t.Fatal("accepted", bad)
		}
	}
	if err := h.SetFriends(true, &name); err != nil {
		t.Fatal(err)
	}
	h.Close()
	h = open("renamed")
	defer h.Close()
	s := h.Status()
	if s.Name != "renamed" || s.Friends.State != "off" || s.Friends.PublicName != name || h.newBackend().(*tailscaleBackend).server.Hostname != name {
		t.Fatal("lost the public name or enabled without the host")
	}
}

func TestFriendsLimitsReleaseAddresses(t *testing.T) {
	l := friendLimits{callers: make(map[netip.Addr]int), rate: rate.NewLimiter(rate.Inf, 1)}
	first := netip.MustParseAddr("192.0.2.1")
	for i := range 256 {
		ip := first
		if i >= 48 {
			ip = netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})
		}
		if !l.reserve(ip) {
			t.Fatal(i)
		}
		if i == 47 && l.reserve(first) {
			t.Fatal("ignored per-address cap")
		}
	}
	if l.reserve(first.Next()) {
		t.Fatal("ignored overall cap")
	}
	for range 48 {
		l.release(first)
	}
	if _, ok := l.callers[first]; ok || !l.reserve(first.Next()) {
		t.Fatal("permit or address leaked")
	}
}

func TestFriendsOffCancelsEvenWhenClearingTheNameFails(t *testing.T) {
	h, err := Open(privateTemp(t), "desktop", &friendsHost{})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	name := "share"
	if err := h.SetFriends(true, &name); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.mu.Lock()
	h.friendsCancel = cancel
	h.mu.Unlock()
	h.store.syncFile = func(*os.File) error { return errors.New("injected sync failure") }
	empty := ""
	if err := h.SetFriends(false, &empty); err == nil {
		t.Fatal("cleanup failure was lost")
	}
	if ctx.Err() == nil || h.friendsEnabled {
		t.Fatal("listener not cancelled on disk failure")
	}
	h.store.syncFile = nil
	if err := h.SetFriends(false, &empty); err != nil {
		t.Fatal(err)
	}
	if got := h.Status().Friends; got.State != "off" || got.PublicName != "" {
		t.Fatal(got)
	}
}

// friendsLifecycleBackend is a portable (Unix + Windows) mock backend for
// testing SetFriends MTU lifecycle transitions without starting tsnet.
type friendsLifecycleBackend struct {
	initialState string
}

func (b *friendsLifecycleBackend) start(_ context.Context, _ bool, update func(string, string)) error {
	state := b.initialState
	if state == "" {
		state = "online"
	}
	update(state, "")
	return nil
}
func (*friendsLifecycleBackend) listen() (net.Listener, error) {
	return net.Listen("tcp", "127.0.0.1:0")
}
func (*friendsLifecycleBackend) dial(context.Context, string) (net.Conn, error) {
	return nil, net.ErrClosed
}
func (*friendsLifecycleBackend) peers(context.Context) ([]networkPeer, error) { return nil, nil }
func (*friendsLifecycleBackend) sameTailnetPeer(context.Context, string) (networkPeer, bool, error) {
	return networkPeer{}, false, nil
}
func (*friendsLifecycleBackend) peerID(context.Context, string, bool) (string, error) {
	return "", errors.New("unused")
}
func (*friendsLifecycleBackend) logout(context.Context) error { return nil }
func (*friendsLifecycleBackend) networkChanged() error        { return nil }
func (*friendsLifecycleBackend) close()                       {}

func TestSetFriendsMTULifecycle(t *testing.T) {
	if !allowRuntimeTunnelMTUMutation {
		t.Skip("runtime tunnel MTU switching is disabled on mobile")
	}
	setOperatorOverride := func(t *testing.T, set bool, value string) {
		t.Helper()
		tsnetEnvMu.Lock()
		prevSet, prevVal, prevActive := tunnelMTUOperatorSet, tunnelMTUOperatorValue, activeTsnetMTU
		tunnelMTUOperatorSet = set
		tunnelMTUOperatorValue = value
		if set {
			activeTsnetMTU = value
		} else {
			activeTsnetMTU = vpnTunnelSafeMTU
		}
		tsnetEnvMu.Unlock()
		t.Cleanup(func() {
			tsnetEnvMu.Lock()
			tunnelMTUOperatorSet = prevSet
			tunnelMTUOperatorValue = prevVal
			activeTsnetMTU = prevActive
			tsnetEnvMu.Unlock()
		})
	}
	waitState := func(t *testing.T, h *Node, want string) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if h.Status().State == want {
				return
			}
		}
		t.Fatalf("node state = %q, want %q", h.Status().State, want)
	}

	t.Run("restart_on_post_restart_opt_in_and_no_restart_on_off", func(t *testing.T) {
		setOperatorOverride(t, false, "")
		dir := privateTemp(t)
		// Persist a public-name in a prior session and close cleanly.
		first, err := Open(dir, "desktop", &friendsHost{})
		if err != nil {
			t.Fatal(err)
		}
		savedName := "share"
		if err := first.SetFriends(true, &savedName); err != nil {
			first.Close()
			t.Fatal(err)
		}
		first.Close()

		// Reopen: public-name is loaded, but friendsEnabled starts false.
		h, err := Open(dir, "desktop", &friendsHost{})
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		builds := 0
		nextState := "online"
		h.newBackend = func() networkBackend {
			builds++
			return &friendsLifecycleBackend{initialState: nextState}
		}
		if err := h.Enable(false); err != nil {
			t.Fatal(err)
		}
		waitState(t, h, "online")
		h.mu.Lock()
		ts1 := h.run.ts
		mtu1 := ts1.mtu
		h.mu.Unlock()
		if builds != 1 || mtu1 != vpnTunnelSafeMTU {
			t.Fatalf("initial run builds=%d mtu=%q, want 1 and %q", builds, mtu1, vpnTunnelSafeMTU)
		}

		// Opt in with the already-saved name (rename == false): MUST restart tsSlot from 1200 -> 1280.
		if err := h.SetFriends(true, &savedName); err != nil {
			t.Fatal(err)
		}
		waitState(t, h, "online")
		h.mu.Lock()
		ts2 := h.run.ts
		mtu2 := ts2.mtu
		h.mu.Unlock()
		if builds != 2 || ts2 == ts1 || ts1.ctx.Err() == nil || mtu2 != friendsGatewayMTU {
			t.Fatalf("post-restart opt-in did not switch 1200->1280: builds=%d sameTS=%v oldErr=%v mtu=%q", builds, ts2 == ts1, ts1.ctx.Err(), mtu2)
		}

		// Repeated SetFriends(true) at 1280 without rename MUST NOT restart.
		for range 2 {
			if err := h.SetFriends(true, &savedName); err != nil {
				t.Fatal(err)
			}
		}
		h.mu.Lock()
		afterRepeat := h.run.ts
		h.mu.Unlock()
		if builds != 2 || afterRepeat != ts2 {
			t.Fatalf("repeated SetFriends(true) needlessly restarted: builds=%d", builds)
		}

		// SetFriends(false, nil) and clearing the public name MUST NOT restart ts2.
		if err := h.SetFriends(false, nil); err != nil {
			t.Fatal(err)
		}
		empty := ""
		if err := h.SetFriends(false, &empty); err != nil {
			t.Fatal(err)
		}
		h.mu.Lock()
		afterOff := h.run.ts
		mtuAfterOff := afterOff.mtu
		h.mu.Unlock()
		if builds != 2 || afterOff != ts2 || ts2.ctx.Err() != nil || mtuAfterOff != friendsGatewayMTU {
			t.Fatalf("SetFriends(false) interrupted active tsSlot: builds=%d same=%v err=%v mtu=%q", builds, afterOff == ts2, ts2.ctx.Err(), mtuAfterOff)
		}

		// Next natural run start via Disconnect + Enable reverts to 1200.
		if err := h.Disconnect(); err != nil {
			t.Fatal(err)
		}
		if err := h.Enable(false); err != nil {
			t.Fatal(err)
		}
		waitState(t, h, "online")
		h.mu.Lock()
		mtu3 := h.run.ts.mtu
		h.mu.Unlock()
		if builds != 3 || mtu3 != vpnTunnelSafeMTU {
			t.Fatalf("Disconnect+Enable after Friends off did not revert to 1200: builds=%d mtu=%q", builds, mtu3)
		}

		// Opt in again (1280), turn Friends off (no restart), then Suspend + Resume -> reverts to 1200.
		if err := h.SetFriends(true, &savedName); err != nil {
			t.Fatal(err)
		}
		waitState(t, h, "online")
		if err := h.SetFriends(false, nil); err != nil {
			t.Fatal(err)
		}
		if err := h.Suspend(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := h.Resume(); err != nil {
			t.Fatal(err)
		}
		waitState(t, h, "online")
		h.mu.Lock()
		mtuAfterResume := h.run.ts.mtu
		h.mu.Unlock()
		if mtuAfterResume != vpnTunnelSafeMTU {
			t.Fatalf("Suspend+Resume after Friends off did not revert to 1200: mtu=%q", mtuAfterResume)
		}

		// Opt in while in needs_login at 1200 restarts to 1280 even when rename == false.
		nextState = "needs_login"
		if err := h.Disconnect(); err != nil {
			t.Fatal(err)
		}
		if err := h.Enable(false); err != nil {
			t.Fatal(err)
		}
		waitState(t, h, "needs_login")
		h.mu.Lock()
		loginTS := h.run.ts
		loginMTU := loginTS.mtu
		h.mu.Unlock()
		if loginMTU != vpnTunnelSafeMTU {
			t.Fatalf("needs_login run mtu=%q, want %q", loginMTU, vpnTunnelSafeMTU)
		}
		if err := h.SetFriends(true, &savedName); err != nil {
			t.Fatal(err)
		}
		waitState(t, h, "needs_login")
		h.mu.Lock()
		afterLoginOptIn := h.run.ts
		afterLoginMTU := afterLoginOptIn.mtu
		h.mu.Unlock()
		if afterLoginOptIn == loginTS || loginTS.ctx.Err() == nil || afterLoginMTU != friendsGatewayMTU {
			t.Fatalf("SetFriends(true) from needs_login did not restart to 1280: same=%v err=%v mtu=%q", afterLoginOptIn == loginTS, loginTS.ctx.Err(), afterLoginMTU)
		}
	})

	t.Run("off_clears_funnel_without_restarting_1280_run", func(t *testing.T) {
		setOperatorOverride(t, false, "")
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ts := &tsSlot{
				gen:            1,
				mtu:            friendsGatewayMTU,
				ctx:            ctx,
				started:        make(chan struct{}),
				friendsChanged: make(chan struct{}, 1),
				friendsDone:    make(chan struct{}),
			}
			close(ts.started)
			r := &networkRun{
				ctx: ctx,
				ts:  ts,
			}
			h := &Node{
				run:            r,
				tsState:        "online",
				disk:           diskState{Enabled: true},
				friendsEnabled: true,
				friends:        FriendsStatus{State: "on", PublicName: "share"},
			}
			allowFunnel := true
			client := &local.Client{OmitAuth: true, Transport: watchRequest(func(req *http.Request) (*http.Response, error) {
				body := "{}"
				if req.Method == "GET" && allowFunnel {
					body = `{"AllowFunnel":{"share.example.ts.net:443":true}}`
				} else if req.Method == "POST" {
					allowFunnel = false
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			go h.watchFriends(r, ts, &tailscaleBackend{client: client})
			if err := h.SetFriends(false, nil); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if h.run != r || r.ts != ts || ts.ctx.Err() != nil || ts.mtu != friendsGatewayMTU {
				t.Fatalf("SetFriends(false) restarted tsSlot: same=%v err=%v mtu=%q", h.run == r && r.ts == ts, ts.ctx.Err(), ts.mtu)
			}
			if allowFunnel || h.friends.State != "off" {
				t.Fatalf("SetFriends(false) did not finish clearFunnel: allowFunnel=%v state=%q", allowFunnel, h.friends.State)
			}
			cancel()
			<-ts.friendsDone
		})
	})

	for _, override := range []string{"1200", "1400"} {
		t.Run("operator_override_"+override, func(t *testing.T) {
			setOperatorOverride(t, true, override)
			h, err := Open(privateTemp(t), "desktop", &friendsHost{})
			if err != nil {
				t.Fatal(err)
			}
			defer h.Close()
			builds := 0
			h.newBackend = func() networkBackend {
				builds++
				return &friendsLifecycleBackend{initialState: "online"}
			}
			saved := "share"
			if err := h.SetFriends(true, &saved); err != nil {
				t.Fatal(err)
			}
			if err := h.SetFriends(false, nil); err != nil {
				t.Fatal(err)
			}
			if err := h.Enable(false); err != nil {
				t.Fatal(err)
			}
			waitState(t, h, "online")
			h.mu.Lock()
			ts1 := h.run.ts
			mtu1 := ts1.mtu
			h.mu.Unlock()
			if builds != 1 || mtu1 != override {
				t.Fatalf("initial run builds=%d mtu=%q, want 1 and %q", builds, mtu1, override)
			}
			for range 2 {
				if err := h.SetFriends(true, &saved); err != nil {
					t.Fatal(err)
				}
			}
			h.mu.Lock()
			afterRepeat := h.run.ts
			h.mu.Unlock()
			if builds != 1 || afterRepeat != ts1 {
				t.Fatalf("SetFriends(true) restarted under operator override %q: builds=%d", override, builds)
			}
			renamed := "share-renamed"
			if err := h.SetFriends(true, &renamed); err != nil {
				t.Fatal(err)
			}
			waitState(t, h, "online")
			h.mu.Lock()
			ts2 := h.run.ts
			mtu2 := ts2.mtu
			h.mu.Unlock()
			if builds != 2 || ts2 == ts1 || mtu2 != override {
				t.Fatalf("rename under operator override %q failed: builds=%d mtu=%q", override, builds, mtu2)
			}
		})
	}

	tsnetEnvMu.Lock()
	pending := len(pendingTsnetRes)
	tsnetEnvMu.Unlock()
	if pending != 0 {
		t.Fatalf("leaked %d pending MTU reservations", pending)
	}
}

type funcFriendsHost struct {
	testHost
	dial func(context.Context) (net.Conn, error)
}

func (h *funcFriendsHost) DialFriendsIngress(ctx context.Context) (net.Conn, error) {
	return h.dial(ctx)
}

func TestAcceptFriendsGracefulCloseNotifyAndStalledFallback(t *testing.T) {
	cert := testSelfSignedTLSCert(t)

	t.Run("close_delimited_http_response_sends_close_notify", func(t *testing.T) {
		body := bytes.Repeat([]byte("friends-close-delimited-payload\n"), 256)
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		tlsLn := tls.NewListener(rawLn, &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
		})

		ingressErr := make(chan error, 1)
		host := &funcFriendsHost{
			dial: func(context.Context) (net.Conn, error) {
				a, b := net.Pipe()
				go func() {
					defer b.Close()
					br := bufio.NewReader(b)
					line, err := br.ReadBytes('\n')
					if err != nil {
						ingressErr <- err
						return
					}
					var preface struct {
						Address string `json:"address"`
					}
					if err := json.Unmarshal(line, &preface); err != nil {
						ingressErr <- err
						return
					}
					if preface.Address == "" {
						ingressErr <- errors.New("missing friends preface address")
						return
					}
					req, err := http.ReadRequest(br)
					if err != nil {
						ingressErr <- err
						return
					}
					_ = req.Body.Close()
					// Write a close-delimited HTTP/1.1 response (no Content-Length,
					// no Transfer-Encoding) and close the ingress conn.
					resp := append([]byte("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n"), body...)
					_, err = b.Write(resp)
					ingressErr <- err
				}()
				return a, nil
			},
		}

		ctx, cancel := context.WithCancel(context.Background())
		acceptDone := make(chan struct{})
		go func() {
			defer close(acceptDone)
			acceptFriends(ctx, tlsLn, host)
		}()
		t.Cleanup(func() {
			cancel()
			_ = tlsLn.Close()
			select {
			case <-acceptDone:
			case <-time.After(5 * time.Second):
				t.Error("acceptFriends did not exit on cleanup")
			}
		})

		rawCli, err := net.Dial("tcp", rawLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		strictCli := &strictTLSCloseNotifyConn{Conn: rawCli}
		cliTLS := tls.Client(strictCli, &tls.Config{
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true,
		})
		defer cliTLS.Close()
		if err := cliTLS.Handshake(); err != nil {
			t.Fatalf("strict client TLS handshake: %v", err)
		}
		req, err := http.NewRequest(http.MethodGet, "https://friends.invalid/join", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := req.Write(cliTLS); err != nil {
			t.Fatalf("write HTTP request: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(cliTLS), req)
		if err != nil {
			t.Fatalf("http.ReadResponse: %v", err)
		}
		got, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("strict TLS client failed reading close-delimited Friends response: %v", err)
		}
		if !bytes.Equal(got, body) {
			t.Fatalf("Friends response length = %d, want %d", len(got), len(body))
		}
		select {
		case err := <-ingressErr:
			if err != nil {
				t.Fatalf("friends ingress error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for friends ingress completion")
		}
	})

	t.Run("stalled_friends_client_falls_back_within_grace_timeout", func(t *testing.T) {
		cliTLS, _, wrapped := handshakedLoopbackTLS(t, cert)
		wrapped.arm()

		localA, localB := net.Pipe()
		_ = localB.Close()

		start := time.Now()
		bridgeFriends(context.Background(), cliTLS, localA, 50*time.Millisecond)
		elapsed := time.Since(start)
		if elapsed >= 2*time.Second {
			t.Fatalf("bridgeFriends stalled on close_notify: %v", elapsed)
		}
		if !wrapped.closed.Load() {
			t.Fatal("stalled friends TLS transport was not closed")
		}
	})

	t.Run("canceled_context_forces_close_without_close_notify", func(t *testing.T) {
		cliTLS, _, wrapped := handshakedLoopbackTLS(t, cert)
		wrapped.arm()

		localA, localB := net.Pipe()
		_ = localB.Close()

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		start := time.Now()
		bridgeFriends(ctx, cliTLS, localA, time.Second)
		if elapsed := time.Since(start); elapsed >= 2*time.Second {
			t.Fatalf("bridgeFriends with canceled ctx stalled: %v", elapsed)
		}
		if !wrapped.closed.Load() {
			t.Fatal("friends TLS transport was not closed on cancel")
		}
		if got := wrapped.writeCallsAfterArm.Load(); got != 0 {
			t.Fatalf("canceled bridgeFriends attempted %d close_notify writes, want 0", got)
		}
	})

	t.Run("half_closed_strict_client_receives_delayed_close_delimited_response", func(t *testing.T) {
		body := bytes.Repeat([]byte("friends-delayed-halfclose-response\n"), 256)
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		tlsLn := tls.NewListener(rawLn, &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
		})

		// Use a real loopback TCP listener for ingress so local supports
		// CloseWrite(), matching Unix Friends ingress sockets (Windows named
		// pipes do not support CloseWrite).
		ingressLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ingressLn.Close()

		ingressErr := make(chan error, 1)
		go func() {
			b, err := ingressLn.Accept()
			if err != nil {
				ingressErr <- err
				return
			}
			defer b.Close()
			br := bufio.NewReader(b)
			if _, err := br.ReadBytes('\n'); err != nil {
				ingressErr <- err
				return
			}
			req, err := http.ReadRequest(br)
			if err != nil {
				ingressErr <- err
				return
			}
			_ = req.Body.Close()
			// Wait for the client's CloseWrite() EOF to propagate through
			// bridgeFriends and delay before responding.
			if _, err := io.ReadAll(br); err != nil {
				ingressErr <- err
				return
			}
			time.Sleep(50 * time.Millisecond)
			resp := append([]byte("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n"), body...)
			_, err = b.Write(resp)
			ingressErr <- err
		}()

		host := &funcFriendsHost{
			dial: func(ctx context.Context) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", ingressLn.Addr().String())
			},
		}

		ctx, cancel := context.WithCancel(context.Background())
		acceptDone := make(chan struct{})
		go func() {
			defer close(acceptDone)
			acceptFriends(ctx, tlsLn, host)
		}()
		t.Cleanup(func() {
			cancel()
			_ = tlsLn.Close()
			select {
			case <-acceptDone:
			case <-time.After(5 * time.Second):
				t.Error("acceptFriends did not exit on cleanup")
			}
		})

		rawCli, err := net.Dial("tcp", rawLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		strictCli := &strictTLSCloseNotifyConn{Conn: rawCli}
		cliTLS := tls.Client(strictCli, &tls.Config{
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true,
		})
		defer cliTLS.Close()
		if err := cliTLS.Handshake(); err != nil {
			t.Fatalf("strict client TLS handshake: %v", err)
		}
		req, err := http.NewRequest(http.MethodGet, "https://friends.invalid/join", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := req.Write(cliTLS); err != nil {
			t.Fatalf("write HTTP request: %v", err)
		}
		if err := cliTLS.CloseWrite(); err != nil {
			t.Fatalf("cliTLS.CloseWrite: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(cliTLS), req)
		if err != nil {
			t.Fatalf("http.ReadResponse after CloseWrite: %v", err)
		}
		got, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("strict TLS client failed reading delayed half-closed response: %v", err)
		}
		if !bytes.Equal(got, body) {
			t.Fatalf("response length = %d, want %d", len(got), len(body))
		}
		select {
		case err := <-ingressErr:
			if err != nil {
				t.Fatalf("friends ingress error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for friends ingress")
		}
	})

	t.Run("early_ingress_response_during_client_upload_sends_close_notify", func(t *testing.T) {
		body := bytes.Repeat([]byte("payload-too-large-error-body\n"), 256)
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		tlsLn := tls.NewListener(rawLn, &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
		})

		ingressErr := make(chan error, 1)
		host := &funcFriendsHost{
			dial: func(context.Context) (net.Conn, error) {
				a, b := net.Pipe()
				go func() {
					defer b.Close()
					br := bufio.NewReader(b)
					if _, err := br.ReadBytes('\n'); err != nil {
						ingressErr <- err
						return
					}
					// Read only request headers, leaving the large upload body
					// unread so bridgeFriends hits local.Write error on early close.
					for {
						line, err := br.ReadBytes('\n')
						if err != nil {
							ingressErr <- err
							return
						}
						if bytes.Equal(line, []byte("\r\n")) {
							break
						}
					}
					resp := append([]byte("HTTP/1.1 413 Payload Too Large\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n"), body...)
					_, err := b.Write(resp)
					ingressErr <- err
				}()
				return a, nil
			},
		}

		ctx, cancel := context.WithCancel(context.Background())
		acceptDone := make(chan struct{})
		go func() {
			defer close(acceptDone)
			acceptFriends(ctx, tlsLn, host)
		}()
		t.Cleanup(func() {
			cancel()
			_ = tlsLn.Close()
			select {
			case <-acceptDone:
			case <-time.After(5 * time.Second):
				t.Error("acceptFriends did not exit on cleanup")
			}
		})

		rawCli, err := net.Dial("tcp", rawLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		strictCli := &strictTLSCloseNotifyConn{Conn: rawCli}
		cliTLS := tls.Client(strictCli, &tls.Config{
			MinVersion:                  tls.VersionTLS13,
			InsecureSkipVerify:          true,
			DynamicRecordSizingDisabled: true,
		})
		defer cliTLS.Close()
		if err := cliTLS.Handshake(); err != nil {
			t.Fatalf("strict client TLS handshake: %v", err)
		}

		// Write headers + an 8 KiB body in a single TLS record (> 4 KiB
		// bufio.Reader buffer so local.Write blocks on the unbuffered net.Pipe
		// and hits io.ErrClosedPipe on early close, and <= 16 KiB max TLS record
		// so bridgeFriends drains the server's TCP receive buffer in one read
		// and Windows TCP sends a clean FIN rather than RST on socket close).
		upload := append(
			[]byte("POST /upload HTTP/1.1\r\nHost: friends.invalid\r\nContent-Length: 8192\r\nConnection: close\r\n\r\n"),
			bytes.Repeat([]byte("U"), 8192)...,
		)
		if _, err := cliTLS.Write(upload); err != nil {
			t.Fatalf("write upload request: %v", err)
		}

		dummyReq, _ := http.NewRequest(http.MethodPost, "https://friends.invalid/upload", nil)
		resp, err := http.ReadResponse(bufio.NewReader(cliTLS), dummyReq)
		if err != nil {
			t.Fatalf("http.ReadResponse on early 413: %v", err)
		}
		got, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("strict TLS client failed reading early close-delimited 413 response: %v", err)
		}
		if resp.StatusCode != http.StatusRequestEntityTooLarge || !bytes.Equal(got, body) {
			t.Fatalf("status=%d bodyLen=%d, want 413 and %d", resp.StatusCode, len(got), len(body))
		}
		select {
		case err := <-ingressErr:
			if err != nil {
				t.Fatalf("friends ingress error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for friends ingress")
		}
	})

	t.Run("early_ingress_response_over_unix_socket_sends_close_notify", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("AF_UNIX ingress ECONNRESET behavior is Unix-specific")
		}
		sockDir, err := os.MkdirTemp("/tmp", "noli-fr413-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
		sockPath := filepath.Join(sockDir, "f.sock")
		ingressLn, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatal(err)
		}
		defer ingressLn.Close()

		body := bytes.Repeat([]byte("unix-payload-too-large-body\n"), 256)
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		tlsLn := tls.NewListener(rawLn, &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
		})

		ingressErr := make(chan error, 1)
		go func() {
			b, err := ingressLn.Accept()
			if err != nil {
				ingressErr <- err
				return
			}
			defer b.Close()
			br := bufio.NewReader(b)
			if _, err := br.ReadBytes('\n'); err != nil {
				ingressErr <- err
				return
			}
			// Read only request headers, leaving upload bytes unread in the
			// AF_UNIX receive queue so Linux signals ECONNRESET on close.
			for {
				line, err := br.ReadBytes('\n')
				if err != nil {
					ingressErr <- err
					return
				}
				if bytes.Equal(line, []byte("\r\n")) {
					break
				}
			}
			resp := append([]byte("HTTP/1.1 413 Payload Too Large\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n"), body...)
			_, err = b.Write(resp)
			ingressErr <- err
		}()

		host := &funcFriendsHost{
			dial: func(ctx context.Context) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		}

		ctx, cancel := context.WithCancel(context.Background())
		acceptDone := make(chan struct{})
		go func() {
			defer close(acceptDone)
			acceptFriends(ctx, tlsLn, host)
		}()
		t.Cleanup(func() {
			cancel()
			_ = tlsLn.Close()
			select {
			case <-acceptDone:
			case <-time.After(5 * time.Second):
				t.Error("acceptFriends did not exit on cleanup")
			}
		})

		rawCli, err := net.Dial("tcp", rawLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		strictCli := &strictTLSCloseNotifyConn{Conn: rawCli}
		cliTLS := tls.Client(strictCli, &tls.Config{
			MinVersion:                  tls.VersionTLS13,
			InsecureSkipVerify:          true,
			DynamicRecordSizingDisabled: true,
		})
		defer cliTLS.Close()
		if err := cliTLS.Handshake(); err != nil {
			t.Fatalf("strict client TLS handshake: %v", err)
		}

		// Send an 8 KiB unread POST body in a single TLS record (> 4 KiB ingress
		// bufio.Reader buffer, <= 16 KiB TLS max record, and well inside Linux's
		// AF_UNIX socket buffer) so local.Write succeeds in one write and Linux
		// unix_release_sock deterministically delivers ECONNRESET after draining
		// the 413 response.
		upload := append(
			[]byte("POST /upload HTTP/1.1\r\nHost: friends.invalid\r\nContent-Length: 8192\r\nConnection: close\r\n\r\n"),
			bytes.Repeat([]byte("U"), 8192)...,
		)
		if _, err := cliTLS.Write(upload); err != nil {
			t.Fatalf("write small upload request: %v", err)
		}

		dummyReq, _ := http.NewRequest(http.MethodPost, "https://friends.invalid/upload", nil)
		resp, err := http.ReadResponse(bufio.NewReader(cliTLS), dummyReq)
		if err != nil {
			t.Fatalf("http.ReadResponse on unix early 413: %v", err)
		}
		got, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("strict TLS client failed reading unix early close-delimited 413 response: %v", err)
		}
		if resp.StatusCode != http.StatusRequestEntityTooLarge || !bytes.Equal(got, body) {
			t.Fatalf("status=%d bodyLen=%d, want 413 and %d", resp.StatusCode, len(got), len(body))
		}
		select {
		case err := <-ingressErr:
			if err != nil {
				t.Fatalf("friends unix ingress error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for friends unix ingress")
		}
	})

	t.Run("close_write_enotconn_preserves_delayed_friends_response", func(t *testing.T) {
		body := bytes.Repeat([]byte("friends-enotconn-response\n"), 128)
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		tlsLn := tls.NewListener(rawLn, &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
		})

		var cwCalls atomic.Int32
		ingressErr := make(chan error, 1)
		host := &funcFriendsHost{
			dial: func(context.Context) (net.Conn, error) {
				a, b := net.Pipe()
				go func() {
					defer b.Close()
					br := bufio.NewReader(b)
					if _, err := br.ReadBytes('\n'); err != nil {
						ingressErr <- err
						return
					}
					req, err := http.ReadRequest(br)
					if err != nil {
						ingressErr <- err
						return
					}
					_ = req.Body.Close()
					for deadline := time.Now().Add(2 * time.Second); cwCalls.Load() == 0; time.Sleep(2 * time.Millisecond) {
						if time.Now().After(deadline) {
							ingressErr <- errors.New("CloseWrite was not called on client EOF")
							return
						}
					}
					resp := append([]byte("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n"), body...)
					_, err = b.Write(resp)
					ingressErr <- err
				}()
				return &enotconnCloseWriteConn{Conn: a, calls: &cwCalls}, nil
			},
		}

		ctx, cancel := context.WithCancel(context.Background())
		acceptDone := make(chan struct{})
		go func() {
			defer close(acceptDone)
			acceptFriends(ctx, tlsLn, host)
		}()
		t.Cleanup(func() {
			cancel()
			_ = tlsLn.Close()
			select {
			case <-acceptDone:
			case <-time.After(5 * time.Second):
				t.Error("acceptFriends did not exit on cleanup")
			}
		})

		rawCli, err := net.Dial("tcp", rawLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		strictCli := &strictTLSCloseNotifyConn{Conn: rawCli}
		cliTLS := tls.Client(strictCli, &tls.Config{
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true,
		})
		defer cliTLS.Close()
		if err := cliTLS.Handshake(); err != nil {
			t.Fatalf("strict client TLS handshake: %v", err)
		}
		req, err := http.NewRequest(http.MethodGet, "https://friends.invalid/join", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := req.Write(cliTLS); err != nil {
			t.Fatalf("write HTTP request: %v", err)
		}
		if err := cliTLS.CloseWrite(); err != nil {
			t.Fatalf("cliTLS.CloseWrite: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(cliTLS), req)
		if err != nil {
			t.Fatalf("http.ReadResponse after ENOTCONN CloseWrite: %v", err)
		}
		got, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("strict TLS client failed after ENOTCONN CloseWrite: %v", err)
		}
		if !bytes.Equal(got, body) {
			t.Fatalf("response length = %d, want %d", len(got), len(body))
		}
		select {
		case err := <-ingressErr:
			if err != nil {
				t.Fatalf("friends ingress error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for friends ingress")
		}
	})

	t.Run("non_unix_ingress_reset_forces_close_without_close_notify", func(t *testing.T) {
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		tlsLn := tls.NewListener(rawLn, &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
		})

		partialResp := []byte("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\npartial-before-abort")
		host := &funcFriendsHost{
			dial: func(context.Context) (net.Conn, error) {
				a, b := net.Pipe()
				go func() {
					defer b.Close()
					br := bufio.NewReader(b)
					if _, err := br.ReadBytes('\n'); err != nil {
						return
					}
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					_ = req.Body.Close()
					_, _ = b.Write(partialResp)
				}()
				return &resetAfterReadConn{Conn: a, resetErr: syscall.ECONNRESET}, nil
			},
		}

		ctx, cancel := context.WithCancel(context.Background())
		acceptDone := make(chan struct{})
		go func() {
			defer close(acceptDone)
			acceptFriends(ctx, tlsLn, host)
		}()
		t.Cleanup(func() {
			cancel()
			_ = tlsLn.Close()
			select {
			case <-acceptDone:
			case <-time.After(5 * time.Second):
				t.Error("acceptFriends did not exit on cleanup")
			}
		})

		rawCli, err := net.Dial("tcp", rawLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		strictCli := &strictTLSCloseNotifyConn{Conn: rawCli}
		cliTLS := tls.Client(strictCli, &tls.Config{
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true,
		})
		defer cliTLS.Close()
		if err := cliTLS.Handshake(); err != nil {
			t.Fatalf("strict client TLS handshake: %v", err)
		}
		req, err := http.NewRequest(http.MethodGet, "https://friends.invalid/stream", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := req.Write(cliTLS); err != nil {
			t.Fatalf("write HTTP request: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(cliTLS), req)
		if err != nil {
			t.Fatalf("http.ReadResponse: %v", err)
		}
		_, err = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if !errors.Is(err, errUnexpectedTCPFin) {
			t.Fatalf("strict TLS client err = %v, want %v (non-Unix ECONNRESET must not emit close_notify)", err, errUnexpectedTCPFin)
		}
	})
}

type resetAfterReadConn struct {
	net.Conn
	resetErr error
}

func (c *resetAfterReadConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if errors.Is(err, io.EOF) {
		return n, c.resetErr
	}
	return n, err
}

type enotconnCloseWriteConn struct {
	net.Conn
	calls *atomic.Int32
}

func (c *enotconnCloseWriteConn) CloseWrite() error {
	c.calls.Add(1)
	return syscall.ENOTCONN
}

type notifyOnWriteConn struct {
	net.Conn
	match   []byte
	once    sync.Once
	entered chan struct{}
}

func (c *notifyOnWriteConn) Write(p []byte) (int, error) {
	if len(c.match) == 0 || bytes.Contains(p, c.match) {
		c.once.Do(func() { close(c.entered) })
	}
	return c.Conn.Write(p)
}

func TestAcceptFriendsCancelUnblocksStalledIngress(t *testing.T) {
	cert := testSelfSignedTLSCert(t)

	t.Run("stalled_in_writeJSON_preface", func(t *testing.T) {
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		tlsLn := tls.NewListener(rawLn, &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
		})
		defer tlsLn.Close()

		writeEntered := make(chan struct{})
		a, b := net.Pipe()
		defer b.Close()
		defer a.Close()

		host := &funcFriendsHost{
			dial: func(context.Context) (net.Conn, error) {
				return &notifyOnWriteConn{Conn: a, entered: writeEntered}, nil
			},
		}

		ctx, cancel := context.WithCancel(context.Background())
		acceptDone := make(chan struct{})
		go func() {
			defer close(acceptDone)
			acceptFriends(ctx, tlsLn, host)
		}()
		t.Cleanup(func() {
			cancel()
			_ = tlsLn.Close()
			_ = b.Close()
			select {
			case <-acceptDone:
			case <-time.After(5 * time.Second):
				t.Error("acceptFriends did not exit on cleanup")
			}
		})

		cliTLS, err := tls.Dial("tcp", rawLn.Addr().String(), &tls.Config{
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true,
		})
		if err != nil {
			t.Fatalf("tls.Dial: %v", err)
		}
		defer cliTLS.Close()

		select {
		case <-writeEntered:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for handler to enter writeJSON(local)")
		}

		cancel()
		_ = tlsLn.Close()

		select {
		case <-acceptDone:
		case <-time.After(2 * time.Second):
			t.Fatal("acceptFriends blocked on stalled writeJSON(local) after cancel")
		}
	})

	t.Run("stalled_in_bridgeFriends_local_write", func(t *testing.T) {
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		tlsLn := tls.NewListener(rawLn, &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
		})
		defer tlsLn.Close()

		writeEntered := make(chan struct{})
		prefaceRead := make(chan error, 1)
		a, b := net.Pipe()
		defer b.Close()
		defer a.Close()

		go func() {
			var line []byte
			var ch [1]byte
			for {
				n, err := b.Read(ch[:])
				if n > 0 {
					line = append(line, ch[0])
					if ch[0] == '\n' {
						break
					}
				}
				if err != nil {
					prefaceRead <- err
					return
				}
			}
			var preface struct {
				Address string `json:"address"`
			}
			if err := json.Unmarshal(line, &preface); err != nil {
				prefaceRead <- err
				return
			}
			if preface.Address == "" {
				prefaceRead <- errors.New("missing friends preface address")
				return
			}
			// Intentionally stop reading without closing b so bridgeFriends's
			// local.Write blocks indefinitely unless cancellation closes local.
			prefaceRead <- nil
		}()

		host := &funcFriendsHost{
			dial: func(context.Context) (net.Conn, error) {
				return &notifyOnWriteConn{
					Conn:    a,
					match:   []byte("POST /upload"),
					entered: writeEntered,
				}, nil
			},
		}

		ctx, cancel := context.WithCancel(context.Background())
		acceptDone := make(chan struct{})
		go func() {
			defer close(acceptDone)
			acceptFriends(ctx, tlsLn, host)
		}()
		t.Cleanup(func() {
			cancel()
			_ = tlsLn.Close()
			_ = b.Close()
			select {
			case <-acceptDone:
			case <-time.After(5 * time.Second):
				t.Error("acceptFriends did not exit on cleanup")
			}
		})

		cliTLS, err := tls.Dial("tcp", rawLn.Addr().String(), &tls.Config{
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true,
		})
		if err != nil {
			t.Fatalf("tls.Dial: %v", err)
		}
		defer cliTLS.Close()

		select {
		case err := <-prefaceRead:
			if err != nil {
				t.Fatalf("read friends preface: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for ingress to consume preface")
		}

		upload := "POST /upload HTTP/1.1\r\nHost: friends.invalid\r\nContent-Length: 64\r\n\r\n" + strings.Repeat("u", 64)
		if _, err := io.WriteString(cliTLS, upload); err != nil {
			t.Fatalf("write upload: %v", err)
		}

		select {
		case <-writeEntered:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for bridgeFriends to enter local.Write")
		}

		cancel()
		_ = tlsLn.Close()

		select {
		case <-acceptDone:
		case <-time.After(2 * time.Second):
			t.Fatal("acceptFriends blocked on stalled bridgeFriends local.Write after cancel")
		}
	})

	t.Run("direct_bridgeFriends_cancel_unblocks_stalled_local_write", func(t *testing.T) {
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer rawLn.Close()

		srvCh := make(chan *tls.Conn, 1)
		srvErr := make(chan error, 1)
		go func() {
			rawSrv, err := rawLn.Accept()
			if err != nil {
				srvErr <- err
				return
			}
			srvTLS := tls.Server(rawSrv, &tls.Config{
				MinVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{cert},
			})
			if err := srvTLS.Handshake(); err != nil {
				_ = rawSrv.Close()
				srvErr <- err
				return
			}
			srvCh <- srvTLS
		}()

		cliTLS, err := tls.Dial("tcp", rawLn.Addr().String(), &tls.Config{
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true,
		})
		if err != nil {
			t.Fatalf("tls.Dial: %v", err)
		}
		defer cliTLS.Close()

		var srvTLS *tls.Conn
		select {
		case err := <-srvErr:
			t.Fatalf("server handshake: %v", err)
		case srvTLS = <-srvCh:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for server TLS handshake")
		}
		defer forceCloseConn(srvTLS)

		writeEntered := make(chan struct{})
		a, b := net.Pipe()
		defer b.Close()
		defer a.Close()

		ctx, cancel := context.WithCancel(context.Background())
		bridgeDone := make(chan struct{})
		go func() {
			defer close(bridgeDone)
			bridgeFriends(ctx, srvTLS, &notifyOnWriteConn{
				Conn:    a,
				match:   []byte("POST /direct"),
				entered: writeEntered,
			}, friendsGracefulCloseTimeout)
		}()
		t.Cleanup(func() {
			cancel()
			_ = b.Close()
			select {
			case <-bridgeDone:
			case <-time.After(5 * time.Second):
				t.Error("bridgeFriends did not exit on cleanup")
			}
		})

		upload := "POST /direct HTTP/1.1\r\nHost: friends.invalid\r\nContent-Length: 64\r\n\r\n" + strings.Repeat("d", 64)
		if _, err := io.WriteString(cliTLS, upload); err != nil {
			t.Fatalf("write upload: %v", err)
		}

		select {
		case <-writeEntered:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for direct bridgeFriends to enter local.Write")
		}

		cancel()

		select {
		case <-bridgeDone:
		case <-time.After(2 * time.Second):
			t.Fatal("direct bridgeFriends blocked on stalled local.Write after cancel")
		}
	})
}
