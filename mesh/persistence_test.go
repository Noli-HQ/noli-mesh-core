//go:build unix

package mesh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"
)

var errPersistenceFault = errors.New("injected filesystem sync failure")

func persistenceSyncFault(afterRename bool) func(*os.File) error {
	return func(file *os.File) error {
		info, err := file.Stat()
		if err != nil {
			return err
		}
		if info.IsDir() == afterRename {
			return errPersistenceFault
		}
		return file.Sync()
	}
}

func persistenceErrorMessage(afterRename bool) string {
	if afterRename {
		return "mesh state committed but directory sync failed; durability is uncertain"
	}
	return "cannot persist mesh state"
}

func injectPersistenceFault(t *testing.T, h *Node, afterRename bool) func() {
	t.Helper()
	// Exclude background discovery so each injected save belongs to the
	// operation under test, rather than an unrelated peer refresh.
	h.discovery.Lock()
	h.mu.Lock()
	h.store.syncFile = persistenceSyncFault(afterRename)
	h.mu.Unlock()
	restored := false
	restore := func() {
		if restored {
			return
		}
		restored = true
		h.mu.Lock()
		h.store.syncFile = nil
		h.mu.Unlock()
		h.discovery.Unlock()
	}
	t.Cleanup(restore)
	return restore
}

func assertPersistenceError(t *testing.T, err error, afterRename bool) {
	t.Helper()
	if err == nil || err.Error() != persistenceErrorMessage(afterRename) {
		t.Fatalf("expected redacted persistence failure, got %v", err)
	}
}

func readPersistedState(t *testing.T, dir string) diskState {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal("cannot read persisted test state")
	}
	var state diskState
	if json.Unmarshal(data, &state) != nil {
		t.Fatal("invalid persisted test state")
	}
	return state
}

func assertVisibleStatePersisted(t *testing.T, h *Node) {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	state := readPersistedState(t, h.store.dir)
	if !reflect.DeepEqual(state, h.disk) {
		// Do not print state: it contains the private application identity.
		t.Fatal("visible state differs from the committed file")
	}
}

func assertRestartedGrantState(t *testing.T, n *testNode) *Node {
	t.Helper()
	before := n.Node.status()
	n.close()
	restarted, err := openHelper(n.Node.store.dir, n.Node.name, n.Node.host.(*testHost).ingress)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.close)
	after := restarted.status()
	if before.Enabled != after.Enabled || !reflect.DeepEqual(before.Servers, after.Servers) || !reflect.DeepEqual(before.Controllers, after.Controllers) {
		t.Fatal("restart changed visible grants or enabled state")
	}
	return restarted
}

func TestStateSaveCommitOutcome(t *testing.T) {
	for _, stage := range []struct {
		name        string
		afterRename bool
	}{{"before_rename", false}, {"after_rename", true}} {
		t.Run(stage.name, func(t *testing.T) {
			store, state, err := openStore(privateTemp(t), nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(store.close)
			store.syncFile = persistenceSyncFault(stage.afterRename)
			state.Enabled = true
			err = store.save(state)
			assertPersistenceError(t, err, stage.afterRename)
			if !errors.Is(err, errPersistenceFault) || stateSaveCommitted(err) != stage.afterRename {
				t.Fatal("save error lost the I/O cause or commit outcome")
			}
			persisted := readPersistedState(t, store.dir)
			if persisted.Enabled != stage.afterRename {
				t.Fatal("save outcome does not describe the committed file")
			}
			entries, err := os.ReadDir(store.dir)
			if err != nil {
				t.Fatal("cannot inspect persistence test directory")
			}
			for _, entry := range entries {
				if entry.Name() != "lock" && entry.Name() != "state.json" {
					t.Fatal("failed save left a temporary state file")
				}
			}
			store.close()
			reopened, persisted, err := openStore(store.dir, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.close()
			if persisted.Enabled != stage.afterRename {
				t.Fatal("restart did not preserve the commit outcome")
			}
		})
	}
}

func TestStateSaveDirectoryOpenFailure(t *testing.T) {
	store, state, err := openStore(privateTemp(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.close()
	dir := store.dir
	// A regular file cannot be opened as a parent directory, independently of
	// permissions or the account running the test.
	store.dir = filepath.Join(dir, "state.json", "not-a-directory")
	synced := false
	store.syncFile = func(file *os.File) error {
		synced = true
		return file.Sync()
	}
	state.Enabled = true
	err = store.save(state)
	assertPersistenceError(t, err, false)
	if stateSaveCommitted(err) || synced || readPersistedState(t, dir).Enabled {
		t.Fatal("directory open failure occurred after modifying persisted state")
	}
}

func TestPairingSaveFailure(t *testing.T) {
	for _, direction := range []string{"incoming", "outgoing"} {
		for _, stage := range []struct {
			name        string
			afterRename bool
		}{{"before_rename", false}, {"after_rename", true}} {
			t.Run(direction+"/"+stage.name, func(t *testing.T) {
				network := newNetwork()
				a := startNode(t, network, "a", "", "")
				b := startNode(t, network, "b", "", "")
				p := beginPair(t, a, b)
				mustControl(t, b, controlRequest{Op: "pair_approve", RequestID: p.RequestID}, nil)
				await(t, func() bool { return findPair(a.Node, p.RequestID).State == "approved" })
				affected := a
				if direction == "incoming" {
					affected = b
				}
				restore := injectPersistenceFault(t, affected.Node, stage.afterRename)
				// Confirmation queues an asynchronous transaction; its final result
				// must be a pairing error, not a durable-success acknowledgement.
				mustControl(t, a, controlRequest{Op: "pair_confirm", RequestID: p.RequestID}, nil)
				await(t, func() bool { return findPair(affected.Node, p.RequestID).State == "error" })
				failed := findPair(affected.Node, p.RequestID)
				if failed.Error == nil || *failed.Error != persistenceErrorMessage(stage.afterRename) || failed.Code != "" {
					t.Fatal("pairing did not surface the redacted storage failure")
				}
				if direction == "incoming" {
					await(t, func() bool { return findPair(a.Node, p.RequestID).State == "error" })
					if len(a.Node.status().Servers) != 0 {
						t.Fatal("target storage error acknowledged durable pairing")
					}
				} else if findPair(b.Node, p.RequestID).State != "complete" || len(b.Node.status().Controllers) != 1 {
					t.Fatal("initiator storage failure changed the target grant")
				}
				status := affected.Node.status()
				grants := len(status.Servers)
				if direction == "incoming" {
					grants = len(status.Controllers)
				}
				if (grants == 1) != stage.afterRename || grants > 1 {
					t.Fatal("failed pairing grant visibility does not match commit outcome")
				}
				assertVisibleStatePersisted(t, affected.Node)
				restore()
				restarted := assertRestartedGrantState(t, affected)
				if stage.afterRename {
					var err error
					if direction == "incoming" {
						err = restarted.revoke(a.Node.id)
					} else {
						err = restarted.forget(b.Node.id)
					}
					if err != nil {
						t.Fatal("postcommit pairing grant was not revocable", err)
					}
					if len(restarted.status().Servers) != 0 || len(restarted.status().Controllers) != 0 {
						t.Fatal("postcommit pairing grant survived removal")
					}
					assertVisibleStatePersisted(t, restarted)
				}
			})
		}
	}
}

func TestGrantRemovalSaveFailure(t *testing.T) {
	for _, operation := range []string{"revoke", "forget", "disconnect"} {
		for _, stage := range []struct {
			name        string
			afterRename bool
		}{{"before_rename", false}, {"after_rename", true}} {
			t.Run(operation+"/"+stage.name, func(t *testing.T) {
				network := newNetwork()
				ingress, _ := echoIngress(t)
				a := startNode(t, network, "a", "", ingress)
				b := startNode(t, network, "b", "", ingress)
				pairNodes(t, a, b)
				conn := controlDial(t, a, b.Node.id)
				defer conn.Close()
				assertEcho(t, conn)
				pending := beginPair(t, a, b)
				affected := a
				req := controlRequest{Op: operation}
				switch operation {
				case "revoke":
					affected = b
					req.ControllerID = a.Node.id
				case "forget":
					req.InstanceID = b.Node.id
				}
				restore := injectPersistenceFault(t, affected.Node, stage.afterRename)
				err := controlCall(t, affected, req, nil)
				assertPersistenceError(t, err, stage.afterRename)
				status := affected.Node.status()
				switch operation {
				case "revoke":
					if (len(status.Controllers) == 0) != stage.afterRename || len(a.Node.status().Servers) != 1 {
						t.Fatal("revoke changed the wrong visible grants")
					}
				case "forget":
					if (len(status.Servers) == 0) != stage.afterRename || len(b.Node.status().Controllers) != 1 {
						t.Fatal("forget changed the wrong visible grants")
					}
				case "disconnect":
					if status.Enabled == stage.afterRename || len(status.Servers) != 1 {
						t.Fatal("disconnect state does not match commit outcome")
					}
					if stage.afterRename && (status.State != "disabled" || status.Error == nil || *status.Error != persistenceErrorMessage(true)) {
						t.Fatal("disconnect hid the durability failure")
					}
				}
				assertVisibleStatePersisted(t, affected.Node)
				if stage.afterRename {
					assertClosed(t, conn)
					if findPair(affected.Node, pending.RequestID).State != "rejected" {
						t.Fatal("committed removal did not close pending pairing")
					}
					switch operation {
					case "revoke":
						if rawConnect(t, a, b) != 403 {
							t.Fatal("committed revoke permitted another tunnel")
						}
					case "forget":
						if tunnel, err := a.Node.dialTunnel(b.Node.id); err == nil {
							tunnel.Close()
							t.Fatal("committed forget permitted another tunnel")
						}
					case "disconnect":
						if _, err := a.Node.currentRun(); err == nil {
							t.Fatal("committed disconnect kept networking available")
						}
						network.mu.Lock()
						_, online := network.addresses[a.backend.id]
						network.mu.Unlock()
						if online {
							t.Fatal("committed disconnect did not stop the network backend")
						}
					}
				} else {
					assertEcho(t, conn)
					if findPair(affected.Node, pending.RequestID).State != "pending" || status.State != "online" {
						t.Fatal("uncommitted removal closed active state")
					}
				}
				restore()
				assertRestartedGrantState(t, affected)
			})
		}
	}
}

func TestEnableSaveFailure(t *testing.T) {
	for _, stage := range []struct {
		name        string
		afterRename bool
	}{{"before_rename", false}, {"after_rename", true}} {
		t.Run(stage.name, func(t *testing.T) {
			h, err := openHelper(privateTemp(t), "enable-test", "")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(h.close)
			restore := injectPersistenceFault(t, h, stage.afterRename)
			err = h.enable(true)
			assertPersistenceError(t, err, stage.afterRename)
			if !errors.Is(err, errPersistenceFault) {
				t.Fatal("enable lost the persistence error")
			}
			status := h.status()
			if status.Enabled != stage.afterRename || h.run != nil {
				t.Fatal("failed enable diverged from storage or started networking")
			}
			if stage.afterRename && (status.State != "error" || status.Error == nil || *status.Error != persistenceErrorMessage(true)) {
				t.Fatal("enable hid the durability failure")
			}
			assertVisibleStatePersisted(t, h)
			restore()
			h.close()
			restarted, err := openHelper(h.store.dir, h.name, "")
			if err != nil {
				t.Fatal(err)
			}
			defer restarted.close()
			if restarted.status().Enabled != stage.afterRename {
				t.Fatal("restart changed failed enable outcome")
			}
		})
	}
}

func TestDiscoverySaveFailure(t *testing.T) {
	for _, stage := range []struct {
		name        string
		afterRename bool
	}{{"before_rename", false}, {"after_rename", true}} {
		t.Run(stage.name, func(t *testing.T) {
			h, err := openHelper(privateTemp(t), "discovery-test", "")
			if err != nil {
				t.Fatal(err)
			}
			// An empty test roster makes discovery drop the saved, unpaired peer,
			// without any background loop or real Tailscale enrollment.
			r := &networkRun{
				ctx:     context.Background(),
				ts:      &tsSlot{gen: 1, backend: &testBackend{network: newNetwork()}},
				tsPeers: map[string]Peer{"missing": {PeerID: "missing", InstanceID: h.id, Name: "saved peer", Online: true}},
			}
			h.run, h.tsState, h.disk.Enabled = r, "online", true
			h.disk.Peers[h.id] = Peer{PeerID: "missing", InstanceID: h.id, Name: "saved peer", Online: true}
			t.Cleanup(func() {
				h.run = nil
				h.close()
			})
			if err := h.store.save(h.disk); err != nil {
				t.Fatal(err)
			}
			h.store.syncFile = persistenceSyncFault(stage.afterRename)
			err = h.discover(r)
			assertPersistenceError(t, err, stage.afterRename)
			if !errors.Is(err, errPersistenceFault) || h.disk.Peers[h.id].Online == stage.afterRename {
				t.Fatal("discovery lost its error or rolled back the wrong state")
			}
			status := h.status()
			if status.Error == nil || *status.Error != persistenceErrorMessage(stage.afterRename) {
				t.Fatal("discovery hid its persistence failure")
			}
			assertVisibleStatePersisted(t, h)
		})
	}
}

func fileInode(t *testing.T, info os.FileInfo) uint64 {
	t.Helper()
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("expected *syscall.Stat_t")
	}
	return st.Ino
}

func TestOpenSkipsUnchangedPlaintextRewrite(t *testing.T) {
	dir := privateTemp(t)
	statePath := filepath.Join(dir, "state.json")

	// 1. First open (!found): saves once, no duplicate rewrite in finalizeOpen.
	var fileSyncs int
	openSyncFile = func(file *os.File) error {
		info, err := file.Stat()
		if err != nil {
			return err
		}
		if !info.IsDir() {
			fileSyncs++
		}
		return file.Sync()
	}
	t.Cleanup(func() { openSyncFile = nil })

	h, err := openHelper(dir, "desktop", "")
	if err != nil {
		t.Fatal(err)
	}
	if fileSyncs != 1 {
		t.Fatalf("first open synced state file %d times, want 1", fileSyncs)
	}
	h.close()
	openSyncFile = nil

	infoBefore, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	rawBefore, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	inoBefore := fileInode(t, infoBefore)

	// 2. Clean reopen: inode, modtime, and exact bytes must stay unchanged.
	var reopenFileSyncs, reopenDirSyncs int
	openSyncFile = func(file *os.File) error {
		info, err := file.Stat()
		if err != nil {
			return err
		}
		if info.IsDir() {
			reopenDirSyncs++
		} else {
			reopenFileSyncs++
		}
		return file.Sync()
	}
	h2, err := openHelper(dir, "desktop", "")
	if err != nil {
		t.Fatal(err)
	}
	h2.close()
	openSyncFile = nil

	infoAfter, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	rawAfter, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if fileInode(t, infoAfter) != inoBefore || !infoAfter.ModTime().Equal(infoBefore.ModTime()) || !bytes.Equal(rawAfter, rawBefore) {
		t.Fatal("clean plaintext reopen rewrote unchanged state.json")
	}
	if reopenFileSyncs != 0 || reopenDirSyncs != 1 {
		t.Fatalf("clean reopen syncs: file=%d dir=%d, want file=0 dir=1", reopenFileSyncs, reopenDirSyncs)
	}

	// 3. Clean reopen with directory sync fault fails closed preserving cause & committed flag.
	openSyncFile = persistenceSyncFault(true)
	_, err = openHelper(dir, "desktop", "")
	openSyncFile = nil
	if err == nil || !stateSaveCommitted(err) || !errors.Is(err, errPersistenceFault) {
		t.Fatalf("clean reopen dir sync fault: got %v, want committed errPersistenceFault", err)
	}

	// 4. Legacy v1 file with unpaired peer must compare unequal and rewrite cleanly.
	state := readPersistedState(t, dir)
	state.Version = 1
	state.Peers["unpaired-peer"] = Peer{PeerID: "unpaired-peer", InstanceID: fingerprint([]byte("stranger")), Name: "Stranger", Online: true}
	rawLegacy, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, rawLegacy, 0600); err != nil {
		t.Fatal(err)
	}
	h3, err := openHelper(dir, "desktop", "")
	if err != nil {
		t.Fatal(err)
	}
	h3.close()
	rewritten := readPersistedState(t, dir)
	if _, ok := rewritten.Peers["unpaired-peer"]; ok {
		t.Fatal("legacy unpaired peer was not rewritten out of state.json on open")
	}
	if rewritten.Version != currentStateVersion {
		t.Fatalf("legacy state was not upgraded to version %d", currentStateVersion)
	}

	// 5. Legacy v1 file with Online: true paired peer must compare unequal and rewrite cleanly.
	spki := []byte("paired-server-spki")
	serverID := fingerprint(spki)
	state = readPersistedState(t, dir)
	state.Version = 1
	state.Outgoing[serverID] = outgoingGrant{PairedServer: PairedServer{InstanceID: serverID, PeerID: "srv", Name: "Srv"}, SPKI: spki}
	state.Peers["srv"] = Peer{PeerID: "srv", InstanceID: serverID, Name: "Srv", Online: true}
	rawOnline, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, rawOnline, 0600); err != nil {
		t.Fatal(err)
	}
	h4, err := openHelper(dir, "desktop", "")
	if err != nil {
		t.Fatal(err)
	}
	h4.close()
	rewritten = readPersistedState(t, dir)
	if p, ok := rewritten.Peers[serverID]; !ok || p.Online || p.PeerID != "srv" {
		t.Fatalf("legacy Online: true paired peer was not migrated and rewritten offline on open: %+v", p)
	}

	// 6. Expiring certificate (<30d): loadIdentity renews cert and open rewrites cleanly.
	state = readPersistedState(t, dir)
	parsedKey, err := x509.ParsePKCS8PrivateKey(state.Key)
	if err != nil {
		t.Fatal(err)
	}
	edKey := parsedKey.(ed25519.PrivateKey)
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	expiringTmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "Noli application identity"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(7 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	shortCert, err := x509.CreateCertificate(rand.Reader, expiringTmpl, expiringTmpl, edKey.Public(), edKey)
	if err != nil {
		t.Fatal(err)
	}
	state.Certificate = shortCert
	rawExpiring, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, rawExpiring, 0600); err != nil {
		t.Fatal(err)
	}
	h5, err := openHelper(dir, "desktop", "")
	if err != nil {
		t.Fatal(err)
	}
	h5.close()
	rewritten = readPersistedState(t, dir)
	if bytes.Equal(rewritten.Certificate, shortCert) {
		t.Fatal("expiring certificate was renewed in memory but not rewritten to disk")
	}
}

func BenchmarkOpenCleanReopen(b *testing.B) {
	b.Run("plaintext", func(b *testing.B) {
		dir := filepath.Join(b.TempDir(), "state")
		h, err := OpenController(dir, "bench")
		if err != nil {
			b.Fatal(err)
		}
		h.Close()
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			n, err := OpenController(dir, "bench")
			if err != nil {
				b.Fatal(err)
			}
			n.Close()
		}
	})
	b.Run("sealed", func(b *testing.B) {
		keys := newTestProtector()
		dir := filepath.Join(b.TempDir(), "state")
		h, err := OpenController(dir, "bench", WithKeyProtector(keys))
		if err != nil {
			b.Fatal(err)
		}
		h.Close()
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			n, err := OpenController(dir, "bench", WithKeyProtector(keys))
			if err != nil {
				b.Fatal(err)
			}
			n.Close()
		}
	})
}
