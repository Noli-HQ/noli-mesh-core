//go:build unix

package mesh

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"tailscale.com/envknob"
	"tailscale.com/hostinfo"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
)

func TestPackageInitSetsNoLogsNoSupport(t *testing.T) {
	if !envknob.NoLogsNoSupport() {
		t.Fatal("package init did not enable Tailscale no-logs-no-support")
	}
	if !hostinfo.New().NoLogsNoSupport {
		t.Fatal("Hostinfo sent to control does not report the log opt-out")
	}
}

func TestRemoveTailscaleLogStateCleansStaleFiles(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"tailscaled.log.conf": `{"PrivateID":"stale","PublicID":"stale","Collection":"tailnode.log.tailscale.io"}`,
		"tailscaled.log1.txt": `{"text":"stale buffered line"}` + "\n",
		"tailscaled.log2.txt": `{"text":"older stale buffered line"}` + "\n",
		"tailscaled.state":    "node identity must survive",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := removeTailscaleLogState(dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range tailscaleLogFiles {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s survived log state removal", name)
		}
	}
	if data, err := os.ReadFile(filepath.Join(dir, "tailscaled.state")); err != nil || string(data) != "node identity must survive" {
		t.Fatal("log state removal touched the node identity")
	}
	if err := removeTailscaleLogState(dir); err != nil {
		t.Fatal("removing already absent log state failed")
	}
}

func TestTailnetRequiresLogsFromNodeCapability(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status *ipnstate.Status
		want   bool
	}{
		{"cap map", &ipnstate.Status{Self: &ipnstate.PeerStatus{CapMap: tailcfg.NodeCapMap{tailcfg.CapabilityDataPlaneAuditLogs: nil}}}, true},
		{"legacy capability list", &ipnstate.Status{Self: &ipnstate.PeerStatus{Capabilities: []tailcfg.NodeCapability{tailcfg.CapabilityDataPlaneAuditLogs}}}, true},
		{"unrelated capability", &ipnstate.Status{Self: &ipnstate.PeerStatus{CapMap: tailcfg.NodeCapMap{tailcfg.CapabilityAdmin: nil}}}, false},
		{"no capabilities", &ipnstate.Status{Self: &ipnstate.PeerStatus{}}, false},
		{"no self node", &ipnstate.Status{}, false},
		{"no status", nil, false},
	} {
		if got := tailnetRequiresLogs(tc.status); got != tc.want {
			t.Errorf("%s: tailnetRequiresLogs = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// policyBackend reports what tailscaleBackend reports for an audit-log tailnet.
type policyBackend struct {
	testBackend
	starts atomic.Int64
}

func (b *policyBackend) start(_ context.Context, _ bool, update func(string, string)) error {
	b.starts.Add(1)
	update(statePolicyRequiresLogs, "")
	return nil
}

func TestPolicyRequiresLogsIsTerminalForRun(t *testing.T) {
	h, err := openHelper(filepath.Join(privateTemp(t), "state"), "policy", "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	h.mu.Lock()
	h.disk.Enabled = true
	err = h.store.save(h.disk)
	h.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	backend := &policyBackend{testBackend: testBackend{network: newNetwork(), id: "policy"}}
	h.startRun(backend, false)
	await(t, func() bool { return h.status().State == statePolicyRequiresLogs })
	s := h.status()
	if s.Error == nil || *s.Error != policyRequiresLogsMessage || s.AuthURL != nil {
		t.Fatal("policy status lacks the actionable log-policy message")
	}
	h.mu.Lock()
	run := h.run
	h.mu.Unlock()
	// Connect (automatic or interactive) must not restart into the same refusal.
	for _, interactive := range []bool{false, true} {
		if err := h.enable(interactive); err != nil {
			t.Fatal(err)
		}
	}
	h.mu.Lock()
	restarted := h.run != run
	h.mu.Unlock()
	if restarted || backend.starts.Load() != 1 || h.status().State != statePolicyRequiresLogs {
		t.Fatal("log-policy refusal restarted the embedded node")
	}
	// Background and foreground keep the refusal instead of re-running it.
	if err := h.Suspend(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := h.Resume(); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	restarted = h.run != run
	h.mu.Unlock()
	if restarted || backend.starts.Load() != 1 || h.status().State != statePolicyRequiresLogs {
		t.Fatal("suspend/resume restarted the log-policy refusal")
	}
}
