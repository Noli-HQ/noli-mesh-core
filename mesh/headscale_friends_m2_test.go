//go:build unix && !ios && !android && !ts_omit_serve && !ts_omit_acme

package mesh

import (
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestSetControlServerAndTailscaleSignOutPreserveIdentityAndLiveLAN(t *testing.T) {
	ingress, _ := echoIngress(t)
	server := openLANTestHost(t, "srv", ingress)
	// Attach a FriendsHost so we can test Headscale Friends short-circuit & MTU!
	server.host = &friendsHost{testHost: *server.host.(*testHost)}
	server.mu.Lock()
	server.friends = FriendsStatus{State: "off"}
	server.mu.Unlock()

	client := openLANTestController(t, "cli")
	pairOverLAN(t, client, server)

	// Add a live Tailscale slot on server alongside LAN, plus a PeerID on client's Outgoing grant.
	var tsBuilds atomic.Int32
	server.newBackend = func() networkBackend {
		tsBuilds.Add(1)
		return &friendsLifecycleBackend{initialState: "online"}
	}
	if err := server.Enable(true); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return server.Status().Tailscale.State == "online" })

	// Open a live LAN RPC mux stream BEFORE any Tailscale transitions.
	lanConn, err := client.Dial(server.id)
	if err != nil {
		t.Fatalf("LAN dial: %v", err)
	}
	defer lanConn.Close()
	assertEcho(t, lanConn)

	// 1. SetFriends(true) on default Tailscale restarts ONLY tsSlot (1200 -> 1280)
	// while keeping live LAN stream 100% untouched!
	pub := "sharehost"
	if err := server.SetFriends(true, &pub); err != nil {
		t.Fatalf("SetFriends(true) on default Tailscale: %v", err)
	}
	await(t, func() bool { return server.Status().Tailscale.State == "online" })
	server.mu.Lock()
	mtuOnTailscale := server.run.ts.mtu
	server.mu.unlockQuiet()
	if mtuOnTailscale != friendsGatewayMTU {
		t.Fatalf("Friends on default Tailscale mtu=%q, want %q", mtuOnTailscale, friendsGatewayMTU)
	}
	assertEcho(t, lanConn)

	// Seed a tailscale state file and PeerID on Outgoing/Peers to verify SetControlServer wipes both.
	tsDir := filepath.Join(server.store.dir, "tailscale")
	if err := os.MkdirAll(tsDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tsDir, "tailscaled.state"), []byte("ts-creds"), 0600); err != nil {
		t.Fatal(err)
	}
	spkiOther := []byte("other-peer-spki")
	otherID := fingerprint(spkiOther)
	server.mu.Lock()
	server.disk.Outgoing[otherID] = outgoingGrant{
		PairedServer: PairedServer{InstanceID: otherID, PeerID: "123", Name: "Other"},
		SPKI:         spkiOther,
	}
	server.disk.Peers[otherID] = Peer{InstanceID: otherID, PeerID: "123", Name: "Other", Online: false}
	_ = server.store.save(server.disk)
	origID := server.id
	server.mu.Unlock()

	// 2. Switch to self-hosted Headscale!
	if err := server.SetControlServer("https://hs.example.com:443/"); err != nil {
		t.Fatalf("SetControlServer: %v", err)
	}
	await(t, func() bool { return server.Status().Tailscale.State == "online" })

	// Live LAN stream MUST still be alive and echoing!
	assertEcho(t, lanConn)

	st := server.Status()
	if server.id != origID {
		t.Fatal("SetControlServer rotated Ed25519 identity")
	}
	if st.Tailscale.ControlURL != "https://hs.example.com" {
		t.Fatalf("ControlURL = %q, want https://hs.example.com", st.Tailscale.ControlURL)
	}
	if st.Friends == nil || st.Friends.State != "unsupported" {
		t.Fatalf("Friends state on Headscale = %+v, want unsupported", st.Friends)
	}
	if _, err := os.Stat(tsDir); !os.IsNotExist(err) {
		t.Fatalf("SetControlServer did not wipe tailscale/: %v", err)
	}
	// PeerIDs on Outgoing AND Peers must both be cleared (Headscale small-integer collision defense).
	server.mu.Lock()
	if server.disk.Outgoing[otherID].PeerID != "" || server.disk.Peers[otherID].PeerID != "" {
		server.mu.unlockQuiet()
		t.Fatal("SetControlServer did not clear PeerID on Outgoing and Peers")
	}
	hsMTU := server.run.ts.mtu
	server.mu.unlockQuiet()
	if hsMTU != vpnTunnelSafeMTU {
		t.Fatalf("Headscale run mtu=%q, want %q (Friends must not bump MTU on Headscale)", hsMTU, vpnTunnelSafeMTU)
	}

	// SetFriends(true, &pub) on Headscale MUST short-circuit cleanly with "unsupported" and ZERO restart!
	buildsBefore := tsBuilds.Load()
	if err := server.SetFriends(true, &pub); err != nil {
		t.Fatalf("SetFriends(true) on Headscale: %v", err)
	}
	if tsBuilds.Load() != buildsBefore {
		t.Fatal("SetFriends(true) on Headscale restarted tsSlot")
	}
	if server.Status().Friends.State != "unsupported" {
		t.Fatalf("Friends state after SetFriends(true) on Headscale = %q, want unsupported", server.Status().Friends.State)
	}
	// SetFriends(false, nil) on Headscale is a clean no-op!
	if err := server.SetFriends(false, nil); err != nil {
		t.Fatalf("SetFriends(false) on Headscale: %v", err)
	}

	// EnableWithAuthKey while already online must return ErrAlreadyEnrolled.
	if err := server.EnableWithAuthKey("hskey-fresh-123"); !errors.Is(err, ErrAlreadyEnrolled) {
		t.Fatalf("EnableWithAuthKey while online = %v, want ErrAlreadyEnrolled", err)
	}

	// 3. TailscaleSignOut preserves identity, ControlURL, pairings, AND live LAN stream!
	if err := server.TailscaleSignOut(); err != nil {
		t.Fatalf("TailscaleSignOut: %v", err)
	}
	assertEcho(t, lanConn)
	st = server.Status()
	if st.State != "online" || st.LAN.State != "online" || st.Tailscale.State != "disabled" || st.Tailscale.Enabled {
		t.Fatalf("unexpected status after TailscaleSignOut with live LAN: state=%q lan=%q ts=%+v", st.State, st.LAN.State, st.Tailscale)
	}
	if st.Tailscale.ControlURL != "https://hs.example.com" || len(st.Controllers) != 1 || len(st.Servers) != 1 {
		t.Fatalf("TailscaleSignOut lost ControlURL or grants: control=%q ctrls=%d srvs=%d", st.Tailscale.ControlURL, len(st.Controllers), len(st.Servers))
	}
}

func TestR1_FriendsRecoversFromUnsupportedOnOfficialTailscale(t *testing.T) {
	dir := privateTemp(t)
	fh := &testFriendsHost{}
	n, err := Open(dir, "friends-rec", fh)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Close)
	n.lanDisableMDNS = true
	n.lanListenAddrOverride = "127.0.0.1:0"
	if err := n.SetLANEnabled(true); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return n.Status().LAN.State == "online" })

	pub := "mybox"
	if err := n.SetFriends(true, &pub); err != nil {
		t.Fatalf("SetFriends in LAN-only mode: %v", err)
	}
	if st := n.Status(); st.Friends == nil || st.Friends.State != "unsupported" {
		t.Fatalf("expected Friends.State=unsupported in LAN-only mode, got %+v", st.Friends)
	}
	netw := newNetwork()
	n.newBackend = func() networkBackend {
		return &testBackend{network: netw, id: "friends-rec"}
	}
	if err := n.Enable(true); err != nil {
		t.Fatalf("Enable(true) to official Tailscale: %v", err)
	}
	if st := n.Status(); st.Friends == nil || st.Friends.State != "off" {
		t.Fatalf("expected Friends.State=off after moving to official Tailscale, got %+v", st.Friends)
	}
}
