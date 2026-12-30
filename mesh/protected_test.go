//go:build unix

package mesh

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"syscall"
	"testing"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/ipn"
)

// testProtector models a platform keystore: wrapping keys never leave it and
// it can be locked, fail, or lose keys. It is test-only; production protectors
// are native adapters behind the C ABI.
type testProtector struct {
	mu          sync.Mutex
	keys        map[string][]byte
	locked      bool
	unavailable bool
	// Per-operation faults, for failures after earlier calls succeeded.
	wrapErr       error
	countErr      error
	countOverride bool
	countVal      int
	pruneErr      error
	wrapCalls     int
	countCalls    int
	pruneCalls    int
	dataKeys      [][]byte
}

var errNativeDetail = errors.New("native keystore detail that must stay out of diagnostics")

func newTestProtector() *testProtector { return &testProtector{keys: map[string][]byte{}} }

func (p *testProtector) fail() error {
	if p.locked {
		return ErrKeyLocked
	}
	if p.unavailable {
		return errNativeDetail
	}
	return nil
}

func (p *testProtector) Wrap(generation string, dataKey []byte) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.wrapCalls++
	if err := p.fail(); err != nil {
		return nil, err
	}
	if p.wrapErr != nil {
		return nil, p.wrapErr
	}
	key := p.keys[generation]
	if key == nil {
		key = make([]byte, 32)
		rand.Read(key)
		p.keys[generation] = key
	}
	p.dataKeys = append(p.dataKeys, bytes.Clone(dataKey))
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	nonce := make([]byte, aead.NonceSize())
	rand.Read(nonce)
	return aead.Seal(nonce, nonce, dataKey, []byte(generation)), nil
}

func (p *testProtector) Unwrap(generation string, wrapped []byte) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.fail(); err != nil {
		return nil, err
	}
	key := p.keys[generation]
	if key == nil || len(wrapped) < 12 {
		return nil, ErrKeyMissing
	}
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	plain, err := aead.Open(nil, wrapped[:12], wrapped[12:], []byte(generation))
	if err != nil {
		return nil, ErrKeyMissing
	}
	return plain, nil
}

func (p *testProtector) Count(except string) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.countCalls++
	if err := p.fail(); err != nil {
		return 0, err
	}
	if p.countErr != nil {
		return 0, p.countErr
	}
	if p.countOverride {
		return p.countVal, nil
	}
	count := 0
	for generation := range p.keys {
		if generation != except {
			count++
		}
	}
	return count, nil
}

func (p *testProtector) Prune(keep string) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pruneCalls++
	if err := p.fail(); err != nil {
		return 0, err
	}
	if p.pruneErr != nil {
		return 0, p.pruneErr
	}
	removed := 0
	for generation := range p.keys {
		if generation != keep {
			delete(p.keys, generation)
			removed++
		}
	}
	return removed, nil
}

func (p *testProtector) generations() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	result := make([]string, 0, len(p.keys))
	for generation := range p.keys {
		result = append(result, generation)
	}
	sort.Strings(result)
	return result
}

func (p *testProtector) set(locked, unavailable bool) {
	p.mu.Lock()
	p.locked, p.unavailable = locked, unavailable
	p.mu.Unlock()
}

func (p *testProtector) faults(wrapErr, pruneErr error) {
	p.mu.Lock()
	p.wrapErr, p.pruneErr = wrapErr, pruneErr
	p.mu.Unlock()
}

// secretForms returns every synthetic secret in raw, base64 and hex form: the
// Noli private key, the keystore's wrapping keys and every issued data key.
func secretForms(h *Node, p *testProtector, extra ...[]byte) [][]byte {
	h.mu.Lock()
	values := [][]byte{bytes.Clone(h.disk.Key)}
	h.mu.Unlock()
	values = append(values, extra...)
	p.mu.Lock()
	for _, key := range p.keys {
		values = append(values, bytes.Clone(key))
	}
	values = append(values, p.dataKeys...)
	p.mu.Unlock()
	var forms [][]byte
	for _, value := range values {
		forms = append(forms, value, []byte(base64.StdEncoding.EncodeToString(value)), []byte(hex.EncodeToString(value)))
	}
	return forms
}

func containsSecret(data []byte, secrets [][]byte) bool {
	for _, secret := range secrets {
		if len(secret) != 0 && bytes.Contains(data, secret) {
			return true
		}
	}
	return false
}

// scanForSecrets reports the files under dir that contain any secret form.
func scanForSecrets(t *testing.T, dir string, secrets [][]byte) []string {
	t.Helper()
	var found []string
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !entry.Type().IsRegular() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if containsSecret(data, secrets) {
			rel, _ := filepath.Rel(dir, path)
			found = append(found, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal("cannot scan state directory")
	}
	return found
}

func openProtected(t *testing.T, dir string, p *testProtector) *Node {
	t.Helper()
	h, err := openHelper(dir, "phone", "", WithKeyProtector(p))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func protectedDir(t *testing.T) string { return filepath.Join(privateTemp(t), "state") }

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("cannot read test file")
	}
	return data
}

func TestProtectedStateRoundTrip(t *testing.T) {
	keys := newTestProtector()
	dir := protectedDir(t)
	h := openProtected(t, dir, keys)
	h.mu.Lock()
	grant := outgoingGrant{PairedServer: PairedServer{PeerID: "peer", Name: "server"}, SPKI: []byte("server spki")}
	grant.InstanceID = fingerprint(grant.SPKI)
	h.disk.Outgoing[grant.InstanceID] = grant
	h.disk.Enabled = true
	err := h.store.save(h.disk)
	before := h.disk
	h.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if found := scanForSecrets(t, dir, secretForms(h, keys)); len(found) != 0 {
		t.Fatalf("protected state left secrets in plaintext: %v", found)
	}
	if _, err := os.Lstat(filepath.Join(dir, "state.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("protected store wrote a plaintext state document")
	}
	id := h.id
	h.close()
	reopened := openProtected(t, dir, keys)
	defer reopened.close()
	if reopened.id != id || !bytes.Equal(reopened.disk.Key, before.Key) || !reopened.disk.Enabled ||
		len(reopened.disk.Outgoing) != 1 || reopened.status().StateReset != "" {
		t.Fatal("sealed state did not round trip identity, grants or enabled state")
	}
	if len(keys.generations()) != 1 {
		t.Fatal("reopen created or kept extra key generations")
	}
}

func TestProtectedStateWrongKey(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		// Another device, or this one after a signing-team change: no key for
		// this generation exists, so the container cannot become a live node.
		dir := protectedDir(t)
		h := openProtected(t, dir, newTestProtector())
		oldID := h.id
		h.close()
		other := newTestProtector()
		reopened := openProtected(t, dir, other)
		defer reopened.close()
		status := reopened.status()
		if reopened.id == oldID || status.StateReset != StateResetKeyMissing || len(other.generations()) != 1 {
			t.Fatal("state without its key was not replaced by a new identity with a named reset")
		}
	})
	t.Run("wrong", func(t *testing.T) {
		// A keystore that unwraps to a different key is not proof that the key
		// is gone; the authenticated state must fail closed and stay intact.
		dir := protectedDir(t)
		keys := newTestProtector()
		h := openProtected(t, dir, keys)
		h.close()
		sealed := readFile(t, filepath.Join(dir, sealedStateName))
		keys.mu.Lock()
		for generation := range keys.keys {
			block, _ := aes.NewCipher(keys.keys[generation])
			aead, _ := cipher.NewGCM(block)
			wrong := make([]byte, dataKeySize)
			rand.Read(wrong)
			nonce := make([]byte, 12)
			envelope, _ := parseEnvelope(sealed)
			envelope.WrappedKey = aead.Seal(nonce, nonce, wrong, []byte(generation))
			sealed, _ = json.Marshal(envelope)
		}
		keys.mu.Unlock()
		if err := os.WriteFile(filepath.Join(dir, sealedStateName), sealed, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := openHelper(dir, "phone", "", WithKeyProtector(keys)); !errors.Is(err, ErrStateUnreadable) {
			t.Fatalf("wrong data key did not fail closed: %v", err)
		}
		if !bytes.Equal(readFile(t, filepath.Join(dir, sealedStateName)), sealed) || len(keys.generations()) != 1 {
			t.Fatal("failed open modified state or keys")
		}
	})
}

func TestProtectedStateCorruption(t *testing.T) {
	keys := newTestProtector()
	dir := protectedDir(t)
	h := openProtected(t, dir, keys)
	tsDir := filepath.Join(dir, "tailscale")
	if err := privateDir(tsDir); err != nil {
		t.Fatal(err)
	}
	ts, err := openSealedTailscaleStore(tsDir, h.store.key, (*os.File).Sync, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.WriteState("_machinekey", []byte("privkey:synthetic")); err != nil {
		t.Fatal(err)
	}
	h.close()
	path := filepath.Join(dir, sealedStateName)
	good := readFile(t, path)
	envelope, err := parseEnvelope(good)
	if err != nil {
		t.Fatal(err)
	}
	tsSealed := readFile(t, filepath.Join(tsDir, sealedTSName))
	flip := func(envelope sealedEnvelope) []byte {
		envelope.Ciphertext = bytes.Clone(envelope.Ciphertext)
		envelope.Ciphertext[len(envelope.Ciphertext)/2] ^= 1
		data, _ := json.Marshal(envelope)
		return data
	}
	swapped, _ := parseEnvelope(tsSealed)
	swapped.WrappedKey = envelope.WrappedKey
	swappedData, _ := json.Marshal(swapped)
	for name, data := range map[string][]byte{
		"flipped_ciphertext": flip(envelope),
		"truncated":          good[:len(good)/2],
		"empty":              {},
		// A sealed tsnet document under the same key must not open as state.
		"purpose_swapped": swappedData,
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			_, err := openHelper(dir, "phone", "", WithKeyProtector(keys))
			if !errors.Is(err, ErrStateUnreadable) || err.Error() != "cannot read mesh state" {
				t.Fatalf("corrupt state did not fail closed: %v", err)
			}
			if !bytes.Equal(readFile(t, path), data) || len(keys.generations()) != 1 {
				t.Fatal("failed open repaired, replaced or rekeyed corrupt state")
			}
		})
	}
	if err := os.WriteFile(path, good, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tsDir, sealedTSName), flip(swapped), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := openSealedTailscaleStore(tsDir, h.store.key, (*os.File).Sync, nil); !errors.Is(err, ErrStateUnreadable) {
		t.Fatal("corrupt tsnet state opened")
	}
	// The intact state still opens: failures above changed nothing.
	h = openProtected(t, dir, keys)
	if err := DiscardProtectedState(dir, keys); err == nil {
		t.Fatal("discard ran while a node owned the state")
	}
	oldID := h.id
	h.close()
	// Explicit recovery from unreadable state: discard, then a new identity.
	if err := os.WriteFile(path, flip(envelope), 0600); err != nil {
		t.Fatal(err)
	}
	if err := DiscardProtectedState(dir, keys); err != nil {
		t.Fatal(err)
	}
	if len(keys.generations()) != 0 {
		t.Fatal("discard kept wrapping keys")
	}
	h = openProtected(t, dir, keys)
	defer h.close()
	if h.id == oldID || h.status().StateReset != "" {
		t.Fatal("discarded state was reused or reported as an unexpected reset")
	}
	if _, err := os.Lstat(tsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("discard kept tsnet state")
	}
}

func TestProtectedKeyFailuresFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name        string
		locked      bool
		unavailable bool
		want        error
	}{{"locked", true, false, ErrKeyLocked}, {"unavailable", false, true, ErrKeyUnavailable}} {
		t.Run(tc.name, func(t *testing.T) {
			keys := newTestProtector()
			dir := protectedDir(t)
			h := openProtected(t, dir, keys)
			id := h.id
			h.close()
			sealed := readFile(t, filepath.Join(dir, sealedStateName))
			generations := keys.generations()
			keys.set(tc.locked, tc.unavailable)
			_, err := openHelper(dir, "phone", "", WithKeyProtector(keys))
			if !errors.Is(err, tc.want) || err.Error() != tc.want.Error() || errors.Is(err, ErrKeyMissing) {
				t.Fatalf("open with %s key returned %v", tc.name, err)
			}
			if !bytes.Equal(readFile(t, filepath.Join(dir, sealedStateName)), sealed) || !slices.Equal(keys.generations(), generations) {
				t.Fatal("failed open modified state or keys")
			}
			// A fresh install cannot start without a usable keystore either.
			if _, err := openHelper(protectedDir(t), "phone", "", WithKeyProtector(keys)); !errors.Is(err, tc.want) {
				t.Fatal("fresh protected state was created without a usable keystore")
			}
			keys.set(false, false)
			h = openProtected(t, dir, keys)
			defer h.close()
			if h.id != id {
				t.Fatal("identity changed after the keystore recovered")
			}
			// Reset needs a new generation; a locked keystore leaves everything as is.
			sealed = readFile(t, filepath.Join(dir, sealedStateName))
			keys.set(tc.locked, tc.unavailable)
			if err := h.logout(); !errors.Is(err, tc.want) {
				t.Fatalf("reset with %s key returned %v", tc.name, err)
			}
			keys.set(false, false)
			if h.id != id || !bytes.Equal(readFile(t, filepath.Join(dir, sealedStateName)), sealed) {
				t.Fatal("failed reset changed identity or state")
			}
		})
	}
	if _, err := Open(protectedDir(t), "phone", nil, WithKeyProtector(nil)); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatal("nil protector fell back to plaintext state")
	}
}

func TestProtectedReinstallWithSurvivingKey(t *testing.T) {
	keys := newTestProtector()
	dir := protectedDir(t)
	h := openProtected(t, dir, keys)
	oldID := h.id
	stale := keys.generations()
	h.close()
	// App deletion removes the container; iOS may keep Keychain items.
	if err := os.RemoveAll(filepath.Dir(dir)); err != nil {
		t.Fatal(err)
	}
	h = openProtected(t, dir, keys)
	if h.id == oldID || h.status().StateReset != StateResetKeyWithoutState {
		t.Fatal("reinstall reused or silently replaced the old identity")
	}
	if generations := keys.generations(); len(generations) != 1 || generations[0] == stale[0] {
		t.Fatal("reinstall kept the stale wrapping key")
	}
	if err := h.AcknowledgeStateReset(); err != nil || h.status().StateReset != "" {
		t.Fatal("acknowledgement did not clear the reset condition")
	}
	h.close()
	h = openProtected(t, dir, keys)
	defer h.close()
	if h.status().StateReset != "" {
		t.Fatal("acknowledged reset condition was reported again")
	}
}

func TestProtectedRestoreDoesNotCloneIdentity(t *testing.T) {
	keys := newTestProtector()
	source := protectedDir(t)
	h := openProtected(t, source, keys)
	defer h.close()
	// Backup or device transfer copies the container but not device-only keys.
	target := protectedDir(t)
	if err := privateDir(target); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, sealedStateName), readFile(t, filepath.Join(source, sealedStateName)), 0600); err != nil {
		t.Fatal(err)
	}
	restored := openProtected(t, target, newTestProtector())
	defer restored.close()
	if restored.id == h.id || restored.status().StateReset != StateResetKeyMissing {
		t.Fatal("restored container cloned the live identity")
	}
}

func TestProtectedDiscardsUnprotectedState(t *testing.T) {
	dir := protectedDir(t)
	desktop, err := openHelper(dir, "spike", "")
	if err != nil {
		t.Fatal(err)
	}
	plainKey, plainID := bytes.Clone(desktop.disk.Key), desktop.id
	desktop.close()
	if err := os.MkdirAll(filepath.Join(dir, "tailscale"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tailscale", "tailscaled.state"), []byte(`{"_machinekey":"privkey:plain"}`), 0600); err != nil {
		t.Fatal(err)
	}
	keys := newTestProtector()
	h := openProtected(t, dir, keys)
	defer h.close()
	if h.id == plainID || h.status().StateReset != StateResetUnprotected {
		t.Fatal("protected open reused plaintext identity")
	}
	secrets := append(secretForms(h, keys, plainKey), []byte("privkey:plain"))
	if found := scanForSecrets(t, dir, secrets); len(found) != 0 {
		t.Fatalf("plaintext state survived protected open: %v", found)
	}
}

func TestProtectedInterruptedReset(t *testing.T) {
	seed := func(t *testing.T, h *Node) {
		t.Helper()
		tsDir := filepath.Join(h.store.dir, "tailscale")
		if err := privateDir(tsDir); err != nil {
			t.Fatal(err)
		}
		ts, err := openSealedTailscaleStore(tsDir, h.store.key, (*os.File).Sync, nil)
		if err != nil || ts.WriteState(ipn.MachineKeyStateKey, []byte("privkey:old-machine")) != nil {
			t.Fatal("cannot seed tsnet state")
		}
	}
	t.Run("before_commit", func(t *testing.T) {
		keys := newTestProtector()
		dir := protectedDir(t)
		h := openProtected(t, dir, keys)
		id, generation := h.id, h.store.key.generation
		if _, err := h.store.newKey(); err != nil {
			t.Fatal(err)
		}
		h.close() // Crash after the platform created the next key.
		h = openProtected(t, dir, keys)
		defer h.close()
		if h.id != id || !slices.Equal(keys.generations(), []string{generation}) {
			t.Fatal("uncommitted reset changed identity or kept its key")
		}
	})
	t.Run("after_commit", func(t *testing.T) {
		keys := newTestProtector()
		dir := protectedDir(t)
		h := openProtected(t, dir, keys)
		seed(t, h)
		oldID := h.id
		backup := readFile(t, filepath.Join(dir, sealedStateName))
		state, err := newDiskState()
		if err != nil {
			t.Fatal(err)
		}
		state.ResetPending = true
		next, err := h.store.newKey()
		if err != nil {
			t.Fatal(err)
		}
		h.mu.Lock()
		err = h.store.rotate(state, next)
		h.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		h.close() // Crash before tsnet state was cleared or the old key pruned.
		h = openProtected(t, dir, keys)
		newID := h.id
		if newID == oldID || h.disk.ResetPending || !slices.Equal(keys.generations(), []string{next.generation}) {
			t.Fatal("restart did not finish the committed reset")
		}
		if _, err := os.Lstat(filepath.Join(dir, "tailscale")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("restart kept tsnet state from before the reset")
		}
		h.close()
		// Restoring the pre-reset document cannot bring the old node back.
		if err := os.WriteFile(filepath.Join(dir, sealedStateName), backup, 0600); err != nil {
			t.Fatal(err)
		}
		h = openProtected(t, dir, keys)
		defer h.close()
		if h.id == oldID || h.id == newID || h.status().StateReset != StateResetKeyMissing {
			t.Fatal("restored pre-reset state resurrected an old identity")
		}
	})
	t.Run("logout_commit_sync_failure", func(t *testing.T) {
		keys := newTestProtector()
		h := openProtected(t, protectedDir(t), keys)
		seed(t, h)
		oldID, oldGeneration := h.id, h.store.key.generation
		restore := injectPersistenceFault(t, h, true)
		if err := h.logout(); err == nil {
			t.Fatal("reset hid the durability failure")
		}
		if h.id == oldID || !h.disk.ResetPending || h.enable(false) == nil {
			t.Fatal("committed reset allowed old credentials")
		}
		restore()
		if err := h.logout(); err != nil || h.disk.ResetPending {
			t.Fatal("retry did not finish the reset", err)
		}
		if slices.Contains(keys.generations(), oldGeneration) || len(keys.generations()) != 1 {
			t.Fatal("reset kept the old wrapping key")
		}
		h.close()
	})
}

func TestProtectedTailscaleStore(t *testing.T) {
	keys := newTestProtector()
	h := openProtected(t, protectedDir(t), keys)
	defer h.close()
	dir := filepath.Join(h.store.dir, "tailscale")
	if err := privateDir(dir); err != nil {
		t.Fatal(err)
	}
	for _, stage := range []struct {
		name        string
		afterRename bool
	}{{"before_rename", false}, {"after_rename", true}} {
		t.Run(stage.name, func(t *testing.T) {
			failures := 0
			store, err := openSealedTailscaleStore(dir, h.store.key, (*os.File).Sync, func() { failures++ })
			if err != nil {
				t.Fatal(err)
			}
			if err := store.WriteState("a", []byte("one")); err != nil {
				t.Fatal(err)
			}
			store.sync = persistenceSyncFault(stage.afterRename)
			err = store.WriteState("a", []byte("two"))
			assertPersistenceError(t, err, stage.afterRename)
			if failures != 1 {
				t.Fatal("persistence failure was not reported to the run")
			}
			want := map[bool]string{false: "one", true: "two"}[stage.afterRename]
			if value, _ := store.ReadState("a"); string(value) != want {
				t.Fatal("memory diverged from the commit outcome")
			}
			reopened, err := openSealedTailscaleStore(dir, h.store.key, (*os.File).Sync, nil)
			if err != nil {
				t.Fatal(err)
			}
			if value, _ := reopened.ReadState("a"); string(value) != want {
				t.Fatal("reopened store diverged from the commit outcome")
			}
			if err := reopened.WriteState("a", nil); err != nil {
				t.Fatal(err)
			}
			if _, err := reopened.ReadState("a"); !errors.Is(err, ipn.ErrStateNotExist) {
				t.Fatal("deleted key still readable")
			}
		})
	}
	other, err := newDataKey(keys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openSealedTailscaleStore(dir, other, (*os.File).Sync, nil); !errors.Is(err, ErrStateUnreadable) {
		t.Fatal("tsnet state opened under another key generation")
	}
}

// capturingBackend exposes the run's update callback, through which the real
// backend reports a sealed-store failure.
type capturingBackend struct {
	*testBackend
	update chan func(string, string)
}

func (b *capturingBackend) start(ctx context.Context, interactive bool, update func(string, string)) error {
	b.update <- update
	return b.testBackend.start(ctx, interactive, update)
}

func TestProtectedStorageFailureClosesRun(t *testing.T) {
	network := newNetwork()
	ingress, _ := echoIngress(t)
	a := startNode(t, network, "a", "", ingress, WithKeyProtector(newTestProtector()))
	b := startNode(t, network, "b", "", ingress, WithKeyProtector(newTestProtector()))
	a.Node.mu.Lock()
	old := a.Node.run
	a.Node.run = nil
	a.Node.mu.Unlock()
	a.Node.stopRun(old)
	capture := &capturingBackend{testBackend: &testBackend{network: network, id: "a"}, update: make(chan func(string, string), 1)}
	a.backend = capture.testBackend
	a.Node.startRun(capture, false)
	update := <-capture.update
	await(t, func() bool { return a.Node.status().State == "online" })
	pairNodes(t, a, b)
	conn := controlDial(t, a, b.Node.id)
	defer conn.Close()
	assertEcho(t, conn)
	update(stateStorageFailed, "")
	// A later bus notification must not revive a run with unsaved keys.
	update("online", "")
	assertClosed(t, conn)
	status := a.Node.status()
	if status.State != "error" || status.Error == nil || *status.Error != "cannot persist protected Tailscale state; disconnect and reconnect to retry" {
		t.Fatal("storage failure was not reported explicitly")
	}
	if tunnel, err := a.Node.dialTunnel(b.Node.id); err == nil {
		tunnel.Close()
		t.Fatal("run with unsaved tsnet state still dialed")
	}
}

func TestProtectedContainerHoldsNoPlaintextSecrets(t *testing.T) {
	// A protected start turns tsnet's netmap disk cache off process-wide;
	// restore it so later tests in this binary keep the desktop default.
	previous := os.Getenv("TS_USE_CACHED_NETMAP")
	t.Cleanup(func() { envknob.Setenv("TS_USE_CACHED_NETMAP", previous) })
	for _, protected := range []bool{true, false} {
		t.Run(map[bool]string{true: "protected", false: "desktop_negative_control"}[protected], func(t *testing.T) {
			keys := newTestProtector()
			dir := protectedDir(t)
			var options []Option
			if protected {
				options = append(options, WithKeyProtector(keys))
			}
			h, err := openHelper(dir, "scan", "", options...)
			if err != nil {
				t.Fatal(err)
			}
			defer h.close()
			control := httptest.NewServer(http.NotFoundHandler())
			defer control.Close()
			backend := h.store.newBackend("scan").(*tailscaleBackend)
			backend.server.ControlURL = control.URL
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			updates := make(chan string, 64)
			report := func(state, _ string) {
				if state == stateStorageFailed {
					updates <- state
				}
			}
			if err := backend.start(ctx, false, report); err != nil {
				t.Fatal(err)
			}
			defer backend.close()
			var machineKey []byte
			await(t, func() bool {
				var err error
				machineKey, err = backend.server.Store.ReadState(ipn.MachineKeyStateKey)
				return err == nil && len(machineKey) != 0
			})
			found := scanForSecrets(t, dir, secretForms(h, keys, machineKey))
			if protected {
				if len(found) != 0 {
					t.Fatalf("app container holds plaintext secrets: %v", found)
				}
				if _, err := os.Lstat(filepath.Join(dir, "tailscale", "tailscaled.state")); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("tsnet wrote its plaintext FileStore")
				}
				if envknob.BoolDefaultTrue("TS_USE_CACHED_NETMAP") {
					t.Fatal("protected start left tsnet's plaintext netmap cache enabled")
				}
				// A failed tsnet write reaches the run through the backend's callback.
				store := backend.server.Store.(*sealedTailscaleStore)
				store.mu.Lock()
				store.sync = persistenceSyncFault(false)
				store.mu.Unlock()
				if store.WriteState("probe", []byte("value")) == nil {
					t.Fatal("injected tsnet persistence failure succeeded")
				}
				select {
				case state := <-updates:
					if state != stateStorageFailed {
						t.Fatalf("backend reported %q instead of a storage failure", state)
					}
				default:
					t.Fatal("tsnet persistence failure was not reported to the run")
				}
			} else if !slices.Contains(found, "state.json") || !slices.Contains(found, filepath.Join("tailscale", "tailscaled.state")) {
				t.Fatalf("scanner missed desktop plaintext secrets: %v", found)
			}
		})
	}
}

func TestDesktopStoreStaysPlaintextFormat(t *testing.T) {
	dir := protectedDir(t)
	h, err := openHelper(dir, "desktop", "")
	if err != nil {
		t.Fatal(err)
	}
	backend := h.store.newBackend("desktop").(*tailscaleBackend)
	if backend.protected != nil || backend.server.Store != nil {
		t.Fatal("desktop backend replaced tsnet's FileStore")
	}
	h.close()
	first := readFile(t, filepath.Join(dir, "state.json"))
	var fields map[string]json.RawMessage
	if json.Unmarshal(first, &fields) != nil {
		t.Fatal("invalid desktop state")
	}
	for _, name := range []string{"state_reset", "generation", "wrapped_key"} {
		if _, ok := fields[name]; ok {
			t.Fatal("desktop state gained protected-state fields")
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, sealedStateName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("desktop store wrote sealed state")
	}
	h, err = openHelper(dir, "desktop", "")
	if err != nil {
		t.Fatal(err)
	}
	h.close()
	if !bytes.Equal(readFile(t, filepath.Join(dir, "state.json")), first) {
		t.Fatal("reopening desktop state rewrote it differently")
	}
}

// assertSealedStatePersisted is assertVisibleStatePersisted for sealed state.
func assertSealedStatePersisted(t *testing.T, h *Node) {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	envelope, err := parseEnvelope(readFile(t, filepath.Join(h.store.dir, sealedStateName)))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := h.store.key.open(purposeState, envelope)
	if err != nil {
		t.Fatal(err)
	}
	state, _, err := decodeState(plain)
	if err != nil || !bytes.Equal(state.Key, h.disk.Key) || len(state.Outgoing) != len(h.disk.Outgoing) ||
		len(state.Incoming) != len(h.disk.Incoming) || state.Enabled != h.disk.Enabled || state.ResetPending != h.disk.ResetPending {
		// Do not print state: it contains the private application identity.
		t.Fatal("visible state differs from the committed sealed file")
	}
}

// TestProtectedLifecycleRace runs each trust transition against concurrent
// dials, discovery, status reads and pairing on protected nodes, then checks
// closure, persistence and that no diagnostic carries a synthetic secret.
func TestProtectedLifecycleRace(t *testing.T) {
	for _, operation := range []string{"pair", "revoke", "forget", "disconnect", "reset", "shutdown"} {
		t.Run(operation, func(t *testing.T) {
			keysA, keysB := newTestProtector(), newTestProtector()
			network := newNetwork()
			ingress, _ := echoIngress(t)
			a := startNode(t, network, "a", "", ingress, WithKeyProtector(keysA))
			b := startNode(t, network, "b", "", ingress, WithKeyProtector(keysB))
			pairNodes(t, a, b)
			active := controlDial(t, a, b.Node.id)
			defer active.Close()
			assertEcho(t, active)
			secrets := append(secretForms(a.Node, keysA), secretForms(b.Node, keysB)...)

			var diagnostics sync.Mutex
			var messages []string
			record := func(values ...string) {
				diagnostics.Lock()
				messages = append(messages, values...)
				diagnostics.Unlock()
			}
			stop := make(chan struct{})
			var workers sync.WaitGroup
			loop := func(body func()) {
				workers.Add(1)
				go func() {
					defer workers.Done()
					for {
						select {
						case <-stop:
							return
						default:
						}
						body()
						time.Sleep(time.Millisecond)
					}
				}()
			}
			for range 4 {
				loop(func() {
					conn, err := a.Node.dialTunnel(b.Node.id)
					if err != nil {
						record(err.Error())
						return
					}
					conn.Close()
				})
			}
			loop(func() {
				if err := a.Node.Discover(); err != nil {
					record(err.Error())
				}
			})
			loop(func() {
				for _, n := range []*Node{a.Node, b.Node} {
					data, _ := json.Marshal(n.status())
					record(string(data))
				}
			})

			switch operation {
			case "pair":
				// Reverse pairing commits a new grant on both sides mid-traffic.
				pairNodes(t, b, a)
			case "revoke":
				if err := b.Node.revoke(a.Node.id); err != nil {
					t.Fatal(err)
				}
			case "forget":
				if err := a.Node.forget(b.Node.id); err != nil {
					t.Fatal(err)
				}
			case "disconnect":
				if err := a.Node.disconnect(); err != nil {
					t.Fatal(err)
				}
			case "reset":
				if err := a.Node.logout(); err != nil {
					t.Fatal(err)
				}
			case "shutdown":
				a.close()
			}
			if operation == "pair" {
				assertEcho(t, active)
			} else {
				assertClosed(t, active)
				var err error
				var conn interface{ Close() error }
				if operation == "revoke" {
					// The controller keeps its pin; the server refuses the tunnel.
					if rawConnect(t, a, b) != 403 {
						t.Fatal("revoked controller opened another tunnel")
					}
				} else if conn, err = a.Node.dialTunnel(b.Node.id); err == nil {
					conn.Close()
					t.Fatal("transition left the tunnel available")
				}
			}
			close(stop)
			workers.Wait()
			for _, n := range []*testNode{a, b} {
				if !n.closed {
					record(func() string { data, _ := json.Marshal(n.Node.status()); return string(data) }())
					assertSealedStatePersisted(t, n.Node)
				}
			}
			diagnostics.Lock()
			defer diagnostics.Unlock()
			if len(messages) == 0 {
				t.Fatal("no diagnostics were collected")
			}
			for _, message := range messages {
				if containsSecret([]byte(message), secrets) {
					t.Fatal("a diagnostic contains a synthetic secret value")
				}
			}
		})
	}
}

// A reset whose rename committed but whose directory sync failed may still
// lose its new document to a crash. Until a sync succeeds, the previous
// generation must survive both the reset and a recovering Open.
func TestProtectedRecoveryKeepsKeysUntilDurable(t *testing.T) {
	keys := newTestProtector()
	dir := protectedDir(t)
	h := openProtected(t, dir, keys)
	oldGeneration := h.store.key.generation
	restore := injectPersistenceFault(t, h, true)
	if err := h.logout(); !stateSaveCommitted(err) {
		t.Fatalf("reset did not report an uncertain commit: %v", err)
	}
	restore()
	newGeneration := h.store.key.generation
	if !slices.Contains(keys.generations(), oldGeneration) {
		t.Fatal("reset pruned the previous key before its new document was durable")
	}
	h.close()

	openSyncFile = persistenceSyncFault(true)
	t.Cleanup(func() { openSyncFile = nil })
	if _, err := openHelper(dir, "phone", "", WithKeyProtector(keys)); err == nil {
		t.Fatal("open succeeded without a directory sync")
	}
	if !slices.Contains(keys.generations(), oldGeneration) {
		t.Fatal("recovering open pruned the previous key before any durable sync")
	}
	openSyncFile = nil
	h = openProtected(t, dir, keys)
	defer h.close()
	if h.store.key.generation != newGeneration || !slices.Equal(keys.generations(), []string{newGeneration}) || h.disk.ResetPending {
		t.Fatal("durable open did not finish the reset and prune the previous key")
	}
}

// Surviving keys are the only evidence of a reinstall until the new state
// records the reason, so detection must not destroy them first.
func TestProtectedReinstallNoticeSurvivesInterruption(t *testing.T) {
	survivor := func(t *testing.T) (*testProtector, string) {
		t.Helper()
		keys := newTestProtector()
		dir := protectedDir(t)
		openProtected(t, dir, keys).close()
		if err := os.Remove(filepath.Join(dir, sealedStateName)); err != nil {
			t.Fatal(err)
		}
		return keys, dir
	}
	t.Run("wrap_fails_after_detection", func(t *testing.T) {
		keys, dir := survivor(t)
		stale := keys.generations()
		keys.faults(ErrKeyUnavailable, nil)
		if _, err := openHelper(dir, "phone", "", WithKeyProtector(keys)); !errors.Is(err, ErrKeyUnavailable) {
			t.Fatalf("open with a failing wrap returned %v", err)
		}
		if !slices.Equal(keys.generations(), stale) {
			t.Fatal("failed open destroyed the surviving keys")
		}
		keys.faults(nil, nil)
		h := openProtected(t, dir, keys)
		defer h.close()
		if h.status().StateReset != StateResetKeyWithoutState {
			t.Fatal("interrupted reinstall lost its reset notice")
		}
	})
	t.Run("prune_fails_after_commit", func(t *testing.T) {
		keys, dir := survivor(t)
		keys.faults(nil, ErrKeyUnavailable)
		if _, err := openHelper(dir, "phone", "", WithKeyProtector(keys)); !errors.Is(err, ErrKeyUnavailable) {
			t.Fatalf("open with a failing prune returned %v", err)
		}
		keys.faults(nil, nil)
		h := openProtected(t, dir, keys)
		defer h.close()
		if h.status().StateReset != StateResetKeyWithoutState || len(keys.generations()) != 1 {
			t.Fatal("reinstall notice or stale key cleanup was lost across the interruption")
		}
		if err := h.AcknowledgeStateReset(); err != nil || h.status().StateReset != "" {
			t.Fatal("acknowledgement did not clear the notice")
		}
	})
}

// A keystore failure after the reset commit point is not an unchanged
// failure: the old identity, pairings and streams are gone.
func TestProtectedResetKeyFailureAfterCommit(t *testing.T) {
	for _, fault := range []error{ErrKeyLocked, ErrKeyUnavailable} {
		t.Run(map[error]string{ErrKeyLocked: "locked", ErrKeyUnavailable: "unavailable"}[fault], func(t *testing.T) {
			keys := newTestProtector()
			network := newNetwork()
			ingress, _ := echoIngress(t)
			a := startNode(t, network, "a", "", ingress, WithKeyProtector(keys))
			b := startNode(t, network, "b", "", ingress, WithKeyProtector(newTestProtector()))
			pairNodes(t, a, b)
			conn := controlDial(t, a, b.Node.id)
			defer conn.Close()
			assertEcho(t, conn)
			oldID, oldGeneration := a.Node.id, a.Node.store.key.generation
			keys.faults(nil, fault)
			err := a.Node.logout()
			if !errors.Is(err, ErrResetIncomplete) || err.Error() != ErrResetIncomplete.Error() {
				t.Fatalf("post-commit keystore failure returned %v", err)
			}
			assertClosed(t, conn)
			status := a.Node.status()
			if a.Node.id == oldID || len(status.Servers) != 0 || !a.Node.disk.ResetPending || status.Error == nil || *status.Error != ErrResetIncomplete.Error() {
				t.Fatal("incomplete reset misreported identity, pairings or status")
			}
			if a.Node.enable(false) == nil {
				t.Fatal("incomplete reset allowed networking")
			}
			assertSealedStatePersisted(t, a.Node)
			keys.faults(nil, nil)
			if err := a.Node.logout(); err != nil || a.Node.disk.ResetPending || slices.Contains(keys.generations(), oldGeneration) || len(keys.generations()) != 1 {
				t.Fatal("retried reset did not finish", err)
			}
		})
	}
}

func TestOpenSkipsUnchangedSealedRewriteAndDurabilityBarrier(t *testing.T) {
	t.Run("clean_reopen_skips_save_and_prune", func(t *testing.T) {
		keys := newTestProtector()
		dir := protectedDir(t)
		h := openProtected(t, dir, keys)
		h.close()

		sealedPath := filepath.Join(dir, sealedStateName)
		infoBefore, err := os.Stat(sealedPath)
		if err != nil {
			t.Fatal(err)
		}
		inoBefore := infoBefore.Sys().(*syscall.Stat_t).Ino
		rawBefore, err := os.ReadFile(sealedPath)
		if err != nil {
			t.Fatal(err)
		}

		keys.mu.Lock()
		keys.wrapCalls, keys.countCalls, keys.pruneCalls = 0, 0, 0
		keys.mu.Unlock()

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
		t.Cleanup(func() { openSyncFile = nil })
		h2 := openProtected(t, dir, keys)
		h2.close()
		openSyncFile = nil

		infoAfter, err := os.Stat(sealedPath)
		if err != nil {
			t.Fatal(err)
		}
		rawAfter, err := os.ReadFile(sealedPath)
		if err != nil {
			t.Fatal(err)
		}
		if infoAfter.Sys().(*syscall.Stat_t).Ino != inoBefore || !infoAfter.ModTime().Equal(infoBefore.ModTime()) || !bytes.Equal(rawAfter, rawBefore) {
			t.Fatal("clean sealed reopen rewrote unchanged state.sealed")
		}
		if reopenFileSyncs != 0 || reopenDirSyncs != 1 {
			t.Fatalf("clean sealed reopen syncs: file=%d dir=%d, want file=0 dir=1", reopenFileSyncs, reopenDirSyncs)
		}
		keys.mu.Lock()
		w, c, pr := keys.wrapCalls, keys.countCalls, keys.pruneCalls
		keys.mu.Unlock()
		if w != 0 || c != 1 || pr != 0 {
			t.Fatalf("clean sealed reopen protector calls: wrap=%d count=%d prune=%d, want 0/1/0", w, c, pr)
		}

		// Clean sealed reopen directory sync fault must fail closed preserving cause & committed flag.
		openSyncFile = persistenceSyncFault(true)
		_, err = openHelper(dir, "phone", "", WithKeyProtector(keys))
		openSyncFile = nil
		if err == nil || !errors.Is(err, errPersistenceFault) || !stateSaveCommitted(err) {
			t.Fatalf("clean sealed reopen dir sync fault: got %v, want committed errPersistenceFault", err)
		}
	})

	t.Run("legacy_sealed_unpaired_and_online_peers_rewrite_on_open", func(t *testing.T) {
		keys := newTestProtector()
		dir := protectedDir(t)
		h := openProtected(t, dir, keys)
		spki := []byte("sealed-paired-server")
		serverID := fingerprint(spki)
		strangerID := fingerprint([]byte("stranger"))
		h.disk.Outgoing[serverID] = outgoingGrant{PairedServer: PairedServer{InstanceID: serverID, PeerID: "srv", Name: "Srv"}, SPKI: spki}
		h.disk.Peers[serverID] = Peer{PeerID: "srv", InstanceID: serverID, Name: "Srv", Online: true}
		h.disk.Peers[strangerID] = Peer{PeerID: "stranger", InstanceID: strangerID, Name: "Stranger", Online: true}
		if err := h.store.save(h.disk); err != nil {
			t.Fatal(err)
		}
		h.close()

		sealedPath := filepath.Join(dir, sealedStateName)
		rawBefore, err := os.ReadFile(sealedPath)
		if err != nil {
			t.Fatal(err)
		}
		h2 := openProtected(t, dir, keys)
		defer h2.close()
		rawAfter, err := os.ReadFile(sealedPath)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(rawAfter, rawBefore) {
			t.Fatal("legacy sealed state with unpaired/online peers was not rewritten on open")
		}
		if _, ok := h2.disk.Peers[strangerID]; ok {
			t.Fatal("stranger peer survived open")
		}
		if p, ok := h2.disk.Peers[serverID]; !ok || p.Online {
			t.Fatalf("paired peer not normalized offline: %+v", p)
		}
	})

	t.Run("stray_key_with_unchanged_state_forces_durable_save_before_prune", func(t *testing.T) {
		for _, afterRename := range []bool{false, true} {
			name := "before_rename"
			if afterRename {
				name = "after_rename"
			}
			t.Run(name, func(t *testing.T) {
				keys := newTestProtector()
				dir := protectedDir(t)
				h := openProtected(t, dir, keys)
				currentGen := h.store.key.generation
				h.close()

				// Inject a stray alternate wrapping key while sealed state on disk is completely unchanged.
				strayGen := "00000000000000000000000000000001"
				keys.mu.Lock()
				keys.keys[strayGen] = bytes.Repeat([]byte{0x42}, 32)
				keys.pruneCalls = 0
				keys.mu.Unlock()

				openSyncFile = persistenceSyncFault(afterRename)
				t.Cleanup(func() { openSyncFile = nil })
				_, err := openHelper(dir, "phone", "", WithKeyProtector(keys))
				openSyncFile = nil
				if err == nil || !errors.Is(err, errPersistenceFault) || stateSaveCommitted(err) != afterRename {
					t.Fatalf("stray key open sync fault (afterRename=%v): got %v", afterRename, err)
				}
				keys.mu.Lock()
				pruned := keys.pruneCalls
				keys.mu.Unlock()
				if pruned != 0 || !slices.Contains(keys.generations(), strayGen) {
					t.Fatalf("open pruned stray key before durable save succeeded: pruneCalls=%d gens=%v", pruned, keys.generations())
				}

				// If Prune itself fails after durable save, retry on next Open completes cleanup.
				keys.faults(nil, ErrKeyUnavailable)
				if _, err := openHelper(dir, "phone", "", WithKeyProtector(keys)); !errors.Is(err, ErrKeyUnavailable) {
					t.Fatalf("expected ErrKeyUnavailable on prune failure, got %v", err)
				}
				if !slices.Contains(keys.generations(), strayGen) {
					t.Fatal("stray key vanished despite prune failure")
				}
				keys.faults(nil, nil)

				h2 := openProtected(t, dir, keys)
				defer h2.close()
				if !slices.Equal(keys.generations(), []string{currentGen}) {
					t.Fatalf("durable open did not prune stray key: gens=%v want=[%s]", keys.generations(), currentGen)
				}
			})
		}
	})

	t.Run("count_error_fails_closed_without_pruning", func(t *testing.T) {
		for _, fault := range []error{ErrKeyLocked, ErrKeyUnavailable} {
			keys := newTestProtector()
			dir := protectedDir(t)
			h := openProtected(t, dir, keys)
			h.close()

			strayGen := "00000000000000000000000000000002"
			keys.mu.Lock()
			keys.keys[strayGen] = bytes.Repeat([]byte{0x24}, 32)
			keys.countErr = fault
			keys.pruneCalls = 0
			keys.mu.Unlock()

			_, err := openHelper(dir, "phone", "", WithKeyProtector(keys))
			if !errors.Is(err, fault) {
				t.Fatalf("Count fault %v: open returned %v", fault, err)
			}
			keys.mu.Lock()
			pruned := keys.pruneCalls
			keys.countErr = nil
			keys.mu.Unlock()
			if pruned != 0 || !slices.Contains(keys.generations(), strayGen) {
				t.Fatalf("Count failure still pruned keys: pruneCalls=%d gens=%v", pruned, keys.generations())
			}
		}
	})

	t.Run("negative_count_fails_closed_without_writes_or_pruning", func(t *testing.T) {
		t.Run("absent_sealed_state", func(t *testing.T) {
			keys := newTestProtector()
			keys.mu.Lock()
			keys.countOverride = true
			keys.countVal = -1
			keys.mu.Unlock()

			dir := protectedDir(t)
			_, err := openHelper(dir, "phone", "", WithKeyProtector(keys))
			if !errors.Is(err, ErrKeyUnavailable) {
				t.Fatalf("negative Count on absent sealed state: got %v, want ErrKeyUnavailable", err)
			}
			keys.mu.Lock()
			w, pr, nKeys := keys.wrapCalls, keys.pruneCalls, len(keys.keys)
			keys.mu.Unlock()
			if w != 0 || pr != 0 || nKeys != 0 {
				t.Fatalf("negative Count on absent state mutated keystore: wrap=%d prune=%d keys=%d", w, pr, nKeys)
			}
			if _, statErr := os.Stat(filepath.Join(dir, sealedStateName)); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("negative Count on absent state wrote %s: %v", sealedStateName, statErr)
			}
		})

		t.Run("existing_sealed_state", func(t *testing.T) {
			keys := newTestProtector()
			dir := protectedDir(t)
			h := openProtected(t, dir, keys)
			h.close()

			sealedPath := filepath.Join(dir, sealedStateName)
			infoBefore, err := os.Stat(sealedPath)
			if err != nil {
				t.Fatal(err)
			}
			rawBefore, err := os.ReadFile(sealedPath)
			if err != nil {
				t.Fatal(err)
			}
			strayGen := "00000000000000000000000000000003"
			keys.mu.Lock()
			keys.keys[strayGen] = bytes.Repeat([]byte{0x33}, 32)
			keys.countOverride = true
			keys.countVal = -1
			keys.wrapCalls, keys.pruneCalls = 0, 0
			keys.mu.Unlock()

			_, err = openHelper(dir, "phone", "", WithKeyProtector(keys))
			if !errors.Is(err, ErrKeyUnavailable) {
				t.Fatalf("negative Count on existing sealed state: got %v, want ErrKeyUnavailable", err)
			}
			keys.mu.Lock()
			w, pr := keys.wrapCalls, keys.pruneCalls
			keys.countOverride = false
			keys.mu.Unlock()
			if w != 0 || pr != 0 || !slices.Contains(keys.generations(), strayGen) {
				t.Fatalf("negative Count on existing state mutated keystore: wrap=%d prune=%d gens=%v", w, pr, keys.generations())
			}
			infoAfter, err := os.Stat(sealedPath)
			if err != nil {
				t.Fatal(err)
			}
			rawAfter, err := os.ReadFile(sealedPath)
			if err != nil {
				t.Fatal(err)
			}
			if infoAfter.Sys().(*syscall.Stat_t).Ino != infoBefore.Sys().(*syscall.Stat_t).Ino || !bytes.Equal(rawAfter, rawBefore) {
				t.Fatal("negative Count on existing state rewrote state.sealed")
			}
		})
	})

	t.Run("missing_key_recovery_count_failures_fail_closed", func(t *testing.T) {
		cases := []struct {
			name     string
			countErr error
			override bool
			countVal int
			want     error
		}{
			{"negative_count", nil, true, -1, ErrKeyUnavailable},
			{"count_locked", ErrKeyLocked, false, 0, ErrKeyLocked},
			{"count_unavailable", ErrKeyUnavailable, false, 0, ErrKeyUnavailable},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				keys := newTestProtector()
				dir := protectedDir(t)
				h := openProtected(t, dir, keys)
				oldGen := h.store.key.generation
				h.close()

				sealedPath := filepath.Join(dir, sealedStateName)
				infoBefore, err := os.Stat(sealedPath)
				if err != nil {
					t.Fatal(err)
				}
				rawBefore, err := os.ReadFile(sealedPath)
				if err != nil {
					t.Fatal(err)
				}

				// Delete the wrapping key for state.sealed so Unwrap returns
				// ErrKeyMissing, while keeping another unrelated key generation.
				otherGen := "00000000000000000000000000000004"
				keys.mu.Lock()
				delete(keys.keys, oldGen)
				keys.keys[otherGen] = bytes.Repeat([]byte{0x44}, 32)
				keys.countErr = tc.countErr
				keys.countOverride = tc.override
				keys.countVal = tc.countVal
				keys.wrapCalls, keys.pruneCalls = 0, 0
				keys.mu.Unlock()

				_, err = openHelper(dir, "phone", "", WithKeyProtector(keys))
				if !errors.Is(err, tc.want) {
					t.Fatalf("%s: got %v, want %v", tc.name, err, tc.want)
				}
				keys.mu.Lock()
				w, pr := keys.wrapCalls, keys.pruneCalls
				keys.countErr = nil
				keys.countOverride = false
				keys.mu.Unlock()
				if w != 0 || pr != 0 || !slices.Equal(keys.generations(), []string{otherGen}) {
					t.Fatalf("%s mutated keystore: wrap=%d prune=%d gens=%v", tc.name, w, pr, keys.generations())
				}
				infoAfter, err := os.Stat(sealedPath)
				if err != nil {
					t.Fatal(err)
				}
				rawAfter, err := os.ReadFile(sealedPath)
				if err != nil {
					t.Fatal(err)
				}
				if infoAfter.Sys().(*syscall.Stat_t).Ino != infoBefore.Sys().(*syscall.Stat_t).Ino || !bytes.Equal(rawAfter, rawBefore) {
					t.Fatalf("%s rewrote state.sealed before Count succeeded", tc.name)
				}
			})
		}
	})
}
