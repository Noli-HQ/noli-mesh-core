//go:build unix && !ios && !android && !ts_omit_serve && !ts_omit_acme

package mesh

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/net/tstun"
)

func TestOperatorTSDebugMTUOverride(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"1200", "1400"} {
		t.Run("override_"+want, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, "-test.run=^TestOperatorTSDebugMTUOverrideChild$", "-test.v")
			cmd.Env = append(
				envWithout(tunnelMTUKnob, "NOLI_TEST_OP_MTU_CHILD", "NOLI_TEST_OP_MTU_WANT"),
				tunnelMTUKnob+"="+want,
				"NOLI_TEST_OP_MTU_CHILD=1",
				"NOLI_TEST_OP_MTU_WANT="+want,
			)
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("operator override %s child failed: %v\n%s", want, err, output)
			}
		})
	}
}

func TestOperatorTSDebugMTUOverrideChild(t *testing.T) {
	if os.Getenv("NOLI_TEST_OP_MTU_CHILD") != "1" {
		t.Skip("helper subprocess for TestOperatorTSDebugMTUOverride")
	}
	want := os.Getenv("NOLI_TEST_OP_MTU_WANT")
	if !tunnelMTUOperatorSet || tunnelMTUOperatorValue != want {
		t.Fatalf("operator capture = (%v, %q), want (true, %q)", tunnelMTUOperatorSet, tunnelMTUOperatorValue, want)
	}
	if got := desiredTunnelMTU(false); got != want {
		t.Fatalf("desiredTunnelMTU(false) = %q, want %q", got, want)
	}
	if got := desiredTunnelMTU(true); got != want {
		t.Fatalf("desiredTunnelMTU(true) = %q, want %q", got, want)
	}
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
	if err := h.Enable(false); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return h.Status().State == "online" })
	h.mu.Lock()
	firstTS := h.run.ts
	firstMTU := firstTS.mtu
	h.mu.Unlock()
	if firstMTU != want || builds != 1 {
		t.Fatalf("initial run mtu=%q builds=%d, want %q and 1", firstMTU, builds, want)
	}
	name := "share"
	if err := h.SetFriends(true, &name); err != nil {
		t.Fatal(err)
	}
	if builds != 2 {
		t.Fatalf("rename should restart once, builds=%d", builds)
	}
	h.mu.Lock()
	secondTS := h.run.ts
	secondMTU := secondTS.mtu
	h.mu.Unlock()
	if secondMTU != want {
		t.Fatalf("renamed run mtu=%q, want %q", secondMTU, want)
	}
	for range 2 {
		if err := h.SetFriends(true, &name); err != nil {
			t.Fatal(err)
		}
	}
	h.mu.Lock()
	afterTS := h.run.ts
	h.mu.Unlock()
	if afterTS != secondTS || builds != 2 {
		t.Fatalf("repeated SetFriends(true) under operator override restarted: builds=%d", builds)
	}
	if got := os.Getenv(tunnelMTUKnob); got != want {
		t.Fatalf("TS_DEBUG_MTU mutated to %q, want %q", got, want)
	}
}

func TestTsnetEnvMTUCoordination(t *testing.T) {
	if !allowRuntimeTunnelMTUMutation {
		t.Skip("runtime tunnel MTU switching is disabled on mobile")
	}
	if tunnelMTUOperatorSet {
		t.Skip("TS_DEBUG_MTU is explicitly overridden in test environment")
	}
	// Register cleanup FIRST (LIFO) so it runs strictly after every node/backend
	// created below has closed, restoring both envknob and activeTsnetMTU.
	t.Cleanup(func() {
		tsnetEnvMu.Lock()
		active, pending := activeTsnetServers, len(pendingTsnetRes)
		if active == 0 {
			envknob.Setenv(tunnelMTUKnob, vpnTunnelSafeMTU)
			activeTsnetMTU = vpnTunnelSafeMTU
		}
		tsnetEnvMu.Unlock()
		if active != 0 || pending != 0 {
			t.Errorf("tsnet env state leaked on cleanup: active=%d pending=%d", active, pending)
		}
	})

	control := startTestControl(t)
	// Keep test nodes in NeedsMachineAuth ("needs_approval") so watchFriends
	// does not invoke QueryFeature("funnel") (unhandled by testcontrol) or ACME
	// while still starting full tsnet.Server stacks against testcontrol.
	control.RequireMachineAuth = true
	openRealNode := func(label string) *Node {
		t.Helper()
		h, err := Open(privateTemp(t), label, &friendsHost{})
		if err != nil {
			t.Fatal(err)
		}
		base := h.newBackend
		h.newBackend = func() networkBackend {
			b := base().(*tailscaleBackend)
			b.server.ControlURL = control.HTTPTestServer.URL
			return b
		}
		t.Cleanup(h.Close)
		return h
	}

	nodeA := openRealNode("node-a")
	nodeB := openRealNode("node-b")
	if err := nodeA.Enable(false); err != nil {
		t.Fatal(err)
	}
	if err := nodeB.Enable(false); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool {
		return nodeA.Status().State == "needs_approval" && nodeB.Status().State == "needs_approval"
	})

	tsnetEnvMu.Lock()
	active := activeTsnetServers
	tsnetEnvMu.Unlock()
	if active != 2 || tstun.DefaultTUNMTU() != 1200 {
		t.Fatalf("active=%d mtu=%d, want 2 and 1200", active, tstun.DefaultTUNMTU())
	}

	nodeB.mu.Lock()
	origBRun := nodeB.run
	nodeB.mu.Unlock()

	// Concurrent opt-in and direct 1280 backend starts while nodeA runs at 1200
	// must all fail cleanly with errConflictingTunnelMTU without mutating env.
	var wg sync.WaitGroup
	errs := make(chan error, 6)
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := "share"
			errs <- nodeB.SetFriends(true, &name)
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			b := newTailscaleBackend(privateTemp(t), "conflict-1280").(*tailscaleBackend)
			b.server.ControlURL = control.HTTPTestServer.URL
			b.mtu = friendsGatewayMTU
			defer b.close()
			errs <- b.start(context.Background(), false, func(string, string) {})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if !errors.Is(err, errConflictingTunnelMTU) {
			t.Fatalf("conflicting 1280 opt-in/start error = %v, want %v", err, errConflictingTunnelMTU)
		}
	}
	if tstun.DefaultTUNMTU() != 1200 || os.Getenv(tunnelMTUKnob) != vpnTunnelSafeMTU {
		t.Fatalf("TS_DEBUG_MTU mutated during conflict: env=%q mtu=%d", os.Getenv(tunnelMTUKnob), tstun.DefaultTUNMTU())
	}
	nodeB.mu.Lock()
	stillOrigBRun := nodeB.run == origBRun
	nodeB.mu.Unlock()
	if !stillOrigBRun || nodeB.Status().Friends.PublicName != "" {
		t.Fatalf("failed conflict opt-in disturbed nodeB run or persisted name: %+v", nodeB.Status().Friends)
	}
	tsnetEnvMu.Lock()
	active, pending := activeTsnetServers, len(pendingTsnetRes)
	tsnetEnvMu.Unlock()
	if active != 2 || pending != 0 {
		t.Fatalf("after conflicts active=%d pending=%d, want 2 and 0", active, pending)
	}

	// Stop nodeA so nodeB is the sole running node.
	nodeA.Close()
	tsnetEnvMu.Lock()
	active = activeTsnetServers
	tsnetEnvMu.Unlock()
	if active != 1 {
		t.Fatalf("after closing nodeA active=%d, want 1", active)
	}

	// Deterministic reservation-window conflict: pause nodeB inside writePrivateFile
	// sync while holding its 1280 reservation and prove another node cannot acquire 1200.
	syncEntered := make(chan struct{})
	releaseSync := make(chan struct{})
	var syncOnce sync.Once
	nodeB.mu.Lock()
	nodeB.store.syncFile = func(f *os.File) error {
		syncOnce.Do(func() {
			close(syncEntered)
			<-releaseSync
		})
		return f.Sync()
	}
	nodeB.mu.Unlock()

	setFriendsDone := make(chan error, 1)
	go func() {
		name := "gateway"
		setFriendsDone <- nodeB.SetFriends(true, &name)
	}()
	<-syncEntered

	// While nodeB holds the pending 1280 reservation, another node trying 1200 is refused.
	racer := newTailscaleBackend(privateTemp(t), "racer-1200").(*tailscaleBackend)
	racer.server.ControlURL = control.HTTPTestServer.URL
	racer.mtu = vpnTunnelSafeMTU
	if err := racer.start(context.Background(), false, func(string, string) {}); !errors.Is(err, errConflictingTunnelMTU) {
		racer.close()
		close(releaseSync)
		t.Fatalf("concurrent 1200 start during 1280 reservation = %v, want %v", err, errConflictingTunnelMTU)
	}
	racer.close()

	close(releaseSync)
	if err := <-setFriendsDone; err != nil {
		t.Fatalf("nodeB SetFriends(true) failed: %v", err)
	}
	nodeB.mu.Lock()
	nodeB.store.syncFile = nil
	nodeB.mu.Unlock()
	await(t, func() bool { return nodeB.Status().State == "needs_approval" })

	tsnetEnvMu.Lock()
	active, pending = activeTsnetServers, len(pendingTsnetRes)
	tsnetEnvMu.Unlock()
	if active != 1 || pending != 0 || tstun.DefaultTUNMTU() != 1280 || os.Getenv(tunnelMTUKnob) != friendsGatewayMTU {
		t.Fatalf("gateway start state: active=%d pending=%d mtu=%d env=%q", active, pending, tstun.DefaultTUNMTU(), os.Getenv(tunnelMTUKnob))
	}

	// While nodeB runs at 1280, an ordinary non-gateway Node C calling Enable(false)
	// must fail cleanly with errConflictingTunnelMTU in Status().Error without mutating MTU.
	nodeC := openRealNode("node-c")
	if err := nodeC.Enable(false); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return nodeC.Status().State == "error" })
	if st := nodeC.Status(); st.Error == nil || *st.Error != errConflictingTunnelMTU.Error() {
		t.Fatalf("nodeC conflict status = %+v, want error %q", st, errConflictingTunnelMTU.Error())
	}
	if tstun.DefaultTUNMTU() != 1280 {
		t.Fatalf("MTU changed while gateway running: %d", tstun.DefaultTUNMTU())
	}
	nodeC.Close()

	// Close gateway nodeB; activeTsnetServers returns to 0.
	nodeB.Close()
	tsnetEnvMu.Lock()
	active, pending = activeTsnetServers, len(pendingTsnetRes)
	tsnetEnvMu.Unlock()
	if active != 0 || pending != 0 {
		t.Fatalf("after closing nodeB active=%d pending=%d, want 0 and 0", active, pending)
	}

	// Owning-backend pass-through: a node's own SetFriends(true) reservation
	// must not fail its own still-starting 1200 run (e.g. if writePrivateFile
	// subsequently fails), while an unrelated 1200 backend is still refused.
	owner := newTailscaleBackend(privateTemp(t), "owner-1200").(*tailscaleBackend)
	owner.server.ControlURL = control.HTTPTestServer.URL
	owner.mtu = vpnTunnelSafeMTU
	defer owner.close()
	res, err := reserveTunnelMTU(&networkRun{ts: &tsSlot{backend: owner}}, friendsGatewayMTU)
	if err != nil {
		t.Fatal(err)
	}
	defer res.release()

	outsider := newTailscaleBackend(privateTemp(t), "outsider-1200").(*tailscaleBackend)
	outsider.server.ControlURL = control.HTTPTestServer.URL
	outsider.mtu = vpnTunnelSafeMTU
	if err := outsider.start(context.Background(), false, func(string, string) {}); !errors.Is(err, errConflictingTunnelMTU) {
		outsider.close()
		t.Fatalf("unrelated 1200 start during reservation = %v, want %v", err, errConflictingTunnelMTU)
	}
	outsider.close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := owner.start(ctx, false, func(string, string) {}); err != nil {
		t.Fatalf("owning backend failed against its own node's reservation: %v", err)
	}
	// Simulate writePrivateFile failing so the reservation is released while owner survives.
	res.release()
	if tstun.DefaultTUNMTU() != 1200 || os.Getenv(tunnelMTUKnob) != vpnTunnelSafeMTU {
		t.Fatalf("owner run did not revert MTU to 1200: mtu=%d env=%q", tstun.DefaultTUNMTU(), os.Getenv(tunnelMTUKnob))
	}
	cancel()
	owner.close()
	tsnetEnvMu.Lock()
	active, pending = activeTsnetServers, len(pendingTsnetRes)
	tsnetEnvMu.Unlock()
	if active != 0 || pending != 0 {
		t.Fatalf("final tsnet env state: active=%d pending=%d, want 0 and 0", active, pending)
	}
}
