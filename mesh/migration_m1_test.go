//go:build unix

package mesh

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestStateV1ToV2MigrationPlainAndSealed(t *testing.T) {
	makeV1Payload := func(t *testing.T, enabled, resetPending bool) ([]byte, string, string) {
		t.Helper()
		key, cert, err := makeIdentity()
		if err != nil {
			t.Fatal(err)
		}
		spkiA := []byte("server-a-spki-v1")
		idA := fingerprint(spkiA)
		spkiB := []byte("server-b-spki-v1")
		idB := fingerprint(spkiB)
		// Two legacy PeerID entries sharing idA to test deterministic dedup
		// (must prefer the one matching Outgoing[idA].PeerID = "peer-z").
		rawV1 := map[string]any{
			"version":       1,
			"enabled":       enabled,
			"reset_pending": resetPending,
			"private_key":   key,
			"certificate":   cert,
			"outgoing": map[string]any{
				idA: map[string]any{
					"instance_id": idA,
					"peer_id":     "peer-z",
					"name":        "Server A",
					"spki":        spkiA,
				},
				idB: map[string]any{
					"instance_id": idB,
					"peer_id":     "peer-b",
					"name":        "Server B",
					"spki":        spkiB,
				},
			},
			"incoming": map[string]any{},
			"peers": map[string]any{
				"peer-a": map[string]any{
					"peer_id":     "peer-a",
					"instance_id": idA,
					"name":        "Stale A",
					"online":      true,
				},
				"peer-z": map[string]any{
					"peer_id":     "peer-z",
					"instance_id": idA,
					"name":        "Server A",
					"online":      true,
				},
				"peer-stranger": map[string]any{
					"peer_id":     "peer-stranger",
					"instance_id": fingerprint([]byte("unpaired")),
					"name":        "Stranger",
					"online":      true,
				},
			},
		}
		data, err := json.Marshal(rawV1)
		if err != nil {
			t.Fatal(err)
		}
		return data, idA, idB
	}

	t.Run("plain_v1_enrolled_disconnected_preserves_tailscale_enabled_and_no_v1_bak", func(t *testing.T) {
		dir := privateTemp(t)
		data, idA, _ := makeV1Payload(t, false, false)
		if err := os.WriteFile(filepath.Join(dir, "state.json"), data, 0600); err != nil {
			t.Fatal(err)
		}
		// Simulate an enrolled user who disconnected before upgrading (Enabled=false,
		// tailscale/tailscaled.state intact on disk).
		tsDir := filepath.Join(dir, "tailscale")
		if err := os.MkdirAll(tsDir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tsDir, "tailscaled.state"), []byte(`{"_current-profile":"1"}`), 0600); err != nil {
			t.Fatal(err)
		}

		h, err := Open(dir, "desktop", nil)
		if err != nil {
			t.Fatalf("open migrated v1 state: %v", err)
		}
		defer h.Close()

		// Verify no plaintext v1 backup was created.
		if _, err := os.Stat(filepath.Join(dir, "state.json.v1.bak")); !os.IsNotExist(err) {
			t.Fatalf("unexpected state.json.v1.bak file created: %v", err)
		}
		persisted := readPersistedState(t, dir)
		if persisted.Version != 2 {
			t.Fatalf("persisted version = %d, want 2", persisted.Version)
		}
		if !persisted.TailscaleEnabled {
			t.Fatal("v1 enrolled-but-disconnected user lost TailscaleEnabled on upgrade")
		}
		if persisted.LAN.Enabled {
			t.Fatal("upgrade unexpectedly auto-enabled LAN")
		}
		if len(persisted.LAN.LocalSalt) != 32 {
			t.Fatalf("LocalSalt len = %d, want 32", len(persisted.LAN.LocalSalt))
		}
		if p, ok := persisted.Peers[idA]; !ok || p.PeerID != "peer-z" || p.Online {
			t.Fatalf("duplicate InstanceID peer did not merge deterministically to Outgoing.PeerID offline: %+v", persisted.Peers)
		}
		if len(persisted.Peers) != 1 {
			t.Fatalf("expected unpaired peer dropped on migration, got %d peers", len(persisted.Peers))
		}

		// Calling Enable(false) must reconnect Tailscale non-interactively!
		var interactiveSeen atomic.Bool
		var started atomic.Bool
		h.newBackend = func() networkBackend {
			return &callbackTestBackend{
				onStart: func(interactive bool, update func(string, string)) error {
					started.Store(true)
					interactiveSeen.Store(interactive)
					update("online", "")
					return nil
				},
			}
		}
		if err := h.Enable(false); err != nil {
			t.Fatalf("Enable(false) after v1 upgrade: %v", err)
		}
		await(t, func() bool { return h.Status().Tailscale.State == "online" })
		if !started.Load() || interactiveSeen.Load() {
			t.Fatalf("Enable(false) started=%v interactive=%v, want true/false", started.Load(), interactiveSeen.Load())
		}
		// Disconnect MUST preserve TailscaleEnabled!
		if err := h.Disconnect(); err != nil {
			t.Fatal(err)
		}
		if !h.Status().Tailscale.Enabled {
			t.Fatal("Disconnect cleared TailscaleEnabled")
		}
	})

	t.Run("sealed_v1_enrolled_disconnected_preserves_tailscale_enabled", func(t *testing.T) {
		dir := protectedDir(t)
		keys := newTestProtector()
		// Open once to create a valid key generation, then overwrite state.sealed
		// with a v1 document and create tailscale/tailscaled.state.sealed.
		h0 := openProtected(t, dir, keys)
		h0.mu.Lock()
		dk := h0.store.key
		h0.mu.unlockQuiet()
		data, idA, _ := makeV1Payload(t, false, false)
		envBytes, err := dk.seal(purposeState, data)
		if err != nil {
			t.Fatal(err)
		}
		h0.close()
		if err := os.WriteFile(filepath.Join(dir, sealedStateName), envBytes, 0600); err != nil {
			t.Fatal(err)
		}
		tsDir := filepath.Join(dir, "tailscale")
		if err := os.MkdirAll(tsDir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tsDir, "tailscaled.state.sealed"), []byte("sealed"), 0600); err != nil {
			t.Fatal(err)
		}

		h, err := OpenController(dir, "phone", WithKeyProtector(keys))
		if err != nil {
			t.Fatalf("open migrated sealed v1 state: %v", err)
		}
		defer h.Close()

		st := h.Status()
		if !st.Tailscale.Enabled {
			t.Fatal("sealed v1 enrolled+disconnected lost TailscaleEnabled")
		}
		if len(st.Servers) != 2 {
			t.Fatalf("expected 2 outgoing servers after sealed migration, got %d", len(st.Servers))
		}
		h.mu.Lock()
		p, ok := h.disk.Peers[idA]
		h.mu.unlockQuiet()
		if !ok || p.PeerID != "peer-z" || p.Online {
			t.Fatalf("sealed migration peer merge mismatch: ok=%v p=%+v", ok, p)
		}
	})

	t.Run("v1_reset_pending_clears_tailscale_and_sets_tailscale_enabled_false", func(t *testing.T) {
		dir := privateTemp(t)
		data, _, _ := makeV1Payload(t, false, true)
		if err := os.WriteFile(filepath.Join(dir, "state.json"), data, 0600); err != nil {
			t.Fatal(err)
		}
		tsDir := filepath.Join(dir, "tailscale")
		if err := os.MkdirAll(tsDir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tsDir, "tailscaled.state"), []byte("stale"), 0600); err != nil {
			t.Fatal(err)
		}
		h, err := Open(dir, "desktop", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		if h.Status().Tailscale.Enabled {
			t.Fatal("ResetPending v1 state unexpectedly marked TailscaleEnabled=true")
		}
		if _, err := os.Stat(tsDir); !os.IsNotExist(err) {
			t.Fatalf("ResetPending did not wipe tailscale/ on open: %v", err)
		}
	})

	t.Run("fail_closed_unsupported_versions_and_logout_stamps_v2", func(t *testing.T) {
		for _, badVer := range []int{0, 3, 99} {
			raw, _ := json.Marshal(map[string]any{"version": badVer})
			if _, _, err := decodeState(raw); !errors.Is(err, ErrStateUnreadable) {
				t.Fatalf("version %d accepted, want ErrStateUnreadable (got %v)", badVer, err)
			}
		}
		dir := privateTemp(t)
		h, err := Open(dir, "desktop", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		if err := h.Logout(); err != nil {
			t.Fatal(err)
		}
		persisted := readPersistedState(t, dir)
		if persisted.Version != 2 {
			t.Fatalf("Logout wrote version %d, want 2", persisted.Version)
		}
	})
}

func TestEmptyPeerIDPinCollisionAndLANRepairPreservesPeerID(t *testing.T) {
	network := newNetwork()
	ingress, _ := echoIngress(t)
	srvA := startNode(t, network, "srv-a", "", ingress)
	srvB := startNode(t, network, "srv-b", "", ingress)
	cli := startNode(t, network, "cli", "", ingress)

	// Seed two LAN-only paired servers (both with PeerID == "").
	cli.Node.mu.Lock()
	cli.Node.disk.Outgoing[srvA.Node.id] = outgoingGrant{
		PairedServer: PairedServer{InstanceID: srvA.Node.id, PeerID: "", Name: "A"},
		SPKI:         bytes.Clone(srvA.Node.identity.Leaf.RawSubjectPublicKeyInfo),
	}
	cli.Node.disk.Outgoing[srvB.Node.id] = outgoingGrant{
		PairedServer: PairedServer{InstanceID: srvB.Node.id, PeerID: "", Name: "B"},
		SPKI:         bytes.Clone(srvB.Node.identity.Leaf.RawSubjectPublicKeyInfo),
	}
	_ = cli.Node.store.save(cli.Node.disk)
	cli.Node.mu.Unlock()

	// Discovery over Tailscale must skip empty PeerID pins (never colliding "" == "")
	// and cleanly learn srvA's real Tailscale PeerID without breaking srvB.
	if err := cli.Node.Discover(); err != nil {
		t.Fatalf("Discover with empty-PeerID outgoing grants: %v", err)
	}
	cli.Node.mu.Lock()
	gotA := cli.Node.disk.Outgoing[srvA.Node.id]
	gotB := cli.Node.disk.Outgoing[srvB.Node.id]
	cli.Node.mu.unlockQuiet()
	if gotA.PeerID != "srv-a" || gotB.PeerID != "srv-b" {
		t.Fatalf("expected learned PeerIDs (srv-a, srv-b), got (%q, %q)", gotA.PeerID, gotB.PeerID)
	}
}

func TestFinishOutgoingLANRepairPreservesPeerID(t *testing.T) {
	ingress, _ := echoIngress(t)
	server := openLANTestHost(t, "srv-repair", ingress)
	client := openLANTestController(t, "cli-repair")
	pairOverLAN(t, client, server)

	// Simulate the client having previously learned server's Tailscale PeerID.
	client.mu.Lock()
	g := client.disk.Outgoing[server.id]
	g.PeerID = "stable-ts-id"
	client.disk.Outgoing[server.id] = g
	_ = client.store.save(client.disk)
	client.mu.Unlock()

	// Re-pair over LAN (where server PeerID is "") -> MUST preserve "stable-ts-id"!
	pairOverLAN(t, client, server)

	client.mu.Lock()
	got := client.disk.Outgoing[server.id]
	client.mu.unlockQuiet()
	if got.PeerID != "stable-ts-id" {
		t.Fatalf("LAN re-pair overwrote PeerID: got %q, want %q", got.PeerID, "stable-ts-id")
	}
}

func TestIsolatedTailscaleStorageFailureLeavesLANAlive(t *testing.T) {
	ingress, _ := echoIngress(t)
	server := openLANTestHost(t, "srv", ingress)
	client := openLANTestController(t, "cli")
	pairOverLAN(t, client, server)

	// Start a Tailscale slot alongside live LAN on the server, then inject stateStorageFailed.
	var updateFn atomic.Value
	server.newBackend = func() networkBackend {
		return &callbackTestBackend{
			onStart: func(_ bool, update func(string, string)) error {
				updateFn.Store(update)
				update("online", "")
				return nil
			},
		}
	}
	if err := server.Enable(true); err != nil {
		t.Fatalf("enable ts alongside LAN: %v", err)
	}
	await(t, func() bool { return server.Status().Tailscale.State == "online" })

	// Open a live LAN mux stream BEFORE Tailscale storage fails.
	lanConn, err := client.Dial(server.id)
	if err != nil {
		t.Fatalf("LAN dial before tsStorageFailed: %v", err)
	}
	defer lanConn.Close()
	assertEcho(t, lanConn)

	// Trigger isolated tsnet sealed-store failure!
	updateFn.Load().(func(string, string))(stateStorageFailed, "")
	await(t, func() bool { return server.Status().Tailscale.State == "error" })

	st := server.Status()
	if st.LAN.State != "online" || st.State != "online" {
		t.Fatalf("isolated tsStorageFailed took down LAN: state=%q lan=%q ts=%q", st.State, st.LAN.State, st.Tailscale.State)
	}
	// Existing LAN stream MUST survive completely untouched!
	assertEcho(t, lanConn)
}

func TestTailscaleResetPendingBlocksStartUntilWipeSucceeds(t *testing.T) {
	dir := privateTemp(t)
	h, err := Open(dir, "desktop", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Create a non-empty read-only parent obstruction OR mark TailscaleResetPending
	// and verify startup recovery wipes tailscale/ ONLY while keeping identity/grants.
	origID := h.id
	spki := []byte("preserved-server-spki")
	srvID := fingerprint(spki)
	h.mu.Lock()
	h.disk.Outgoing[srvID] = outgoingGrant{
		PairedServer: PairedServer{InstanceID: srvID, PeerID: "", Name: "Preserved"},
		SPKI:         spki,
	}
	h.disk.ControlURL = "https://hs.example.com"
	h.disk.TailscaleResetPending = true
	if err := h.store.save(h.disk); err != nil {
		h.mu.Unlock()
		t.Fatal(err)
	}
	h.mu.Unlock()
	tsDir := filepath.Join(dir, "tailscale")
	if err := os.MkdirAll(tsDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tsDir, "tailscaled.state"), []byte("old-creds"), 0600); err != nil {
		t.Fatal(err)
	}
	h.Close()

	// Reopen: openNode must wipe tailscale/ ONLY, clear TailscaleResetPending,
	// and preserve identity, ControlURL, and pairings!
	h2, err := Open(dir, "desktop", nil)
	if err != nil {
		t.Fatalf("reopen after crash with TailscaleResetPending: %v", err)
	}
	defer h2.Close()
	if _, err := os.Stat(tsDir); !os.IsNotExist(err) {
		t.Fatalf("openNode did not wipe tailscale/ on TailscaleResetPending: %v", err)
	}
	st := h2.Status()
	if h2.id != origID || st.Tailscale.ControlURL != "https://hs.example.com" || len(st.Servers) != 1 {
		t.Fatalf("TailscaleResetPending recovery corrupted state: id=%v control=%q servers=%d", h2.id == origID, st.Tailscale.ControlURL, len(st.Servers))
	}
	persisted := readPersistedState(t, dir)
	if persisted.TailscaleResetPending {
		t.Fatal("TailscaleResetPending was not cleared after successful wipe")
	}
}
