package mesh

import (
	"context"
	"golang.org/x/time/rate"
	"net"
	"net/netip"
	"testing"
)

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
