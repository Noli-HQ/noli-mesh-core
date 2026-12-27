package mesh

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"testing"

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

type funnelWaitBackend struct {
	*testBackend
	stopped chan struct{}
}

func (b *funnelWaitBackend) close() { close(b.stopped) }

func TestMeshShutdownClosesBackendBeforeWaitingForFunnel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := &funnelWaitBackend{stopped: make(chan struct{})}
	r := &networkRun{backend: b, ctx: ctx, cancel: cancel, started: make(chan struct{}), friendsDone: b.stopped}
	close(r.started)
	h := &Node{}
	h.stopRun(r)
	if ctx.Err() == nil {
		t.Fatal("worker still allowed to publish after shutdown")
	}
}

type friendsHost struct{ testHost }

func (*friendsHost) DialFriendsIngress(context.Context) (net.Conn, error) { return nil, net.ErrClosed }

func TestPublicNameSurvivesRestartWithoutOptingIn(t *testing.T) {
	dir := t.TempDir()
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
	h, err := Open(t.TempDir(), "desktop", &friendsHost{})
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
	h.store.syncFile = persistenceSyncFault(false)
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
