package mesh

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sort"
)

const (
	maxStateBytes       = 4 << 20
	currentStateVersion = 2
	maxTrustedNetworks  = 64
)

type PairedServer struct {
	InstanceID string `json:"instance_id"`
	PeerID     string `json:"peer_id"`
	Name       string `json:"name"`
}

// Controller roles a host chooses when it approves an incoming pairing
// (noli-mobile#16 Q32). The set is closed: state holding any other role is
// unreadable, and a new role is a desktop IPC and state contract change.
// RoleControlNoSSH ("chat only") grants everything RoleControl does except SSH:
// the SSH routes refuse it with sshRoleRefusal, never 403.
const (
	RoleControl          = "control"
	RoleControlFleetSync = "control_fleet_sync"
	RoleControlNoSSH     = "control_no_ssh"
)

func approvableRole(role string) bool {
	return role == RoleControl || role == RoleControlFleetSync || role == RoleControlNoSSH
}

type Controller struct {
	ControllerID string `json:"controller_id"`
	Name         string `json:"name"`
	CreatedMS    int64  `json:"created_ms"`
	Generation   string `json:"generation"`
	// RequestID is the pairing request whose approval and confirmation created
	// this grant, and Role the host's choice for that request.
	RequestID string `json:"request_id"`
	Role      string `json:"role"`
}

// boundGrant validates the request binding and controller generation.
func boundGrant(c Controller) bool {
	_, err := hex.DecodeString(c.RequestID)
	_, generationErr := hex.DecodeString(c.Generation)
	return approvableRole(c.Role) && len(c.RequestID) == 64 && err == nil && len(c.Generation) == 64 && generationErr == nil
}

type outgoingGrant struct {
	PairedServer
	SPKI []byte `json:"spki"`
}

type incomingGrant struct {
	Controller
	SPKI []byte `json:"spki"`
}

type Peer struct {
	PeerID     string   `json:"peer_id"`
	InstanceID string   `json:"instance_id"`
	Name       string   `json:"name"`
	Online     bool     `json:"online"`
	Paired     bool     `json:"paired"`
	Transports []string `json:"transports,omitempty"`
}

type TrustedNetwork struct {
	ID            string `json:"id"`
	Label         string `json:"label"`
	Subnet        string `json:"subnet"`
	AddedMS       int64  `json:"added_ms"`
	VirtualRouter bool   `json:"virtual_router,omitempty"`
}

type LANNetworkCandidate struct {
	ID            string `json:"id"`
	IfaceName     string `json:"iface_name"`
	Subnet        string `json:"subnet"`
	GatewayIP     string `json:"gateway_ip"`
	WinCategory   string `json:"win_category,omitempty"`
	VirtualRouter bool   `json:"virtual_router,omitempty"`
	Trusted       bool   `json:"trusted"`
	Eligible      bool   `json:"eligible"`
}

type lanDiskConfig struct {
	Enabled         bool             `json:"enabled"`
	LocalSalt       []byte           `json:"local_salt,omitempty"`
	TrustedNetworks []TrustedNetwork `json:"trusted_networks,omitempty"`
}

type diskState struct {
	Version               int                      `json:"version"`
	Enabled               bool                     `json:"enabled"`
	ResetPending          bool                     `json:"reset_pending,omitempty"`
	TailscaleResetPending bool                     `json:"tailscale_reset_pending,omitempty"`
	ControlURL            string                   `json:"control_url,omitempty"`
	TailscaleEnabled      bool                     `json:"tailscale_enabled"`
	LAN                   lanDiskConfig            `json:"lan"`
	Key                   []byte                   `json:"private_key"`
	Certificate           []byte                   `json:"certificate"`
	Outgoing              map[string]outgoingGrant `json:"outgoing"`
	Incoming              map[string]incomingGrant `json:"incoming"`
	Peers                 map[string]Peer          `json:"peers"`
	// Protected state only: why a new identity replaced the old one. Desktop
	// state never sets it, so its JSON is unchanged.
	StateReset string `json:"state_reset,omitempty"`
}

// stateStore persists the state document. Desktop builds keep the original
// plaintext state.json and tsnet FileStore byte for byte. With a KeyProtector,
// the same document and tsnet's private state are sealed under a platform-
// wrapped data key, and no plaintext copy is written.
type stateStore struct {
	dir              string
	lock             *os.File
	syncFile         func(*os.File) error // nil uses File.Sync; overridden only by persistence tests.
	protector        KeyProtector         // nil: desktop plaintext files.
	key              *dataKey             // current generation when protector is set.
	loadedDigest     [sha256.Size]byte    // SHA-256 of raw pre-decodeState JSON loaded or initialized on open.
	hasDigest        bool
	durableDigest    [sha256.Size]byte // SHA-256 of the last durably persisted and dir-synced state JSON.
	hasDurableDigest bool
	syncedOnLoad     bool
	migrated         bool
}

// A successful rename commits the visible state even if directory sync fails.
// Callers must only roll back memory for errors before that commit point.
type stateSaveError struct {
	committed bool
	cause     error
}

func (e *stateSaveError) Error() string {
	if e.committed {
		return "mesh state committed but directory sync failed; durability is uncertain"
	}
	return "cannot persist mesh state"
}

func (e *stateSaveError) Unwrap() error { return e.cause }

func stateSaveCommitted(err error) bool {
	var saveErr *stateSaveError
	return errors.As(err, &saveErr) && saveErr.committed
}

func newLocalSalt() ([]byte, error) {
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return salt, nil
}

func newDiskState() (diskState, error) {
	salt, err := newLocalSalt()
	if err != nil {
		return diskState{}, err
	}
	state := diskState{
		Version:  currentStateVersion,
		LAN:      lanDiskConfig{LocalSalt: salt},
		Outgoing: map[string]outgoingGrant{},
		Incoming: map[string]incomingGrant{},
		Peers:    map[string]Peer{},
	}
	state.Key, state.Certificate, err = makeIdentity()
	return state, err
}

// lockStore takes the store directory's exclusive owner lock.
func lockStore(dir string) (*stateStore, error) {
	if err := privateDir(dir); err != nil {
		return nil, err
	}
	lock, err := lockFile(filepath.Join(dir, "lock"))
	if err != nil {
		return nil, err
	}
	return &stateStore{dir: dir, lock: lock}, nil
}

// openStore takes the exclusive lock and loads state. A nil protector selects
// the desktop file format.
func openStore(dir string, protector KeyProtector) (*stateStore, diskState, error) {
	var state diskState
	store, err := lockStore(dir)
	if err != nil {
		return nil, state, err
	}
	store.protector = protector
	if protector != nil {
		state, err = store.loadSealed()
	} else {
		state, err = store.loadPlain()
	}
	if err != nil {
		store.close()
		return nil, diskState{}, err
	}
	return store, state, nil
}

func (s *stateStore) loadPlain() (diskState, error) {
	data, found, err := readPrivateFile(filepath.Join(s.dir, "state.json"), maxStateBytes)
	if err != nil {
		return diskState{}, ErrStateUnreadable
	}
	if !found {
		state, err := newDiskState()
		if err != nil {
			return diskState{}, ErrStateUnreadable
		}
		plain, err := marshalState(state)
		if err != nil {
			return diskState{}, err
		}
		defer clear(plain)
		digest := sha256.Sum256(plain)
		if err := s.commitMarshaled(plain, nil); err != nil {
			return diskState{}, err
		}
		s.loadedDigest = digest
		s.hasDigest = true
		s.syncedOnLoad = true
		return state, nil
	}
	defer clear(data)
	s.loadedDigest = sha256.Sum256(data)
	s.hasDigest = true
	s.syncedOnLoad = false
	state, wasV1, err := decodeState(data)
	if err != nil {
		return diskState{}, err
	}
	if wasV1 {
		state.TailscaleEnabled = !state.ResetPending && (state.Enabled || s.hasTailscaleState())
		s.migrated = true
	}
	return state, nil
}

func isCanonicalHexID(id string) bool {
	decoded, err := hex.DecodeString(id)
	return err == nil && len(decoded) == 32 && hex.EncodeToString(decoded) == id
}

func decodeState(data []byte) (diskState, bool, error) {
	var state diskState
	if json.Unmarshal(data, &state) != nil || (state.Version != 1 && state.Version != currentStateVersion) || state.Outgoing == nil || state.Incoming == nil || state.Peers == nil {
		return diskState{}, false, ErrStateUnreadable
	}
	wasV1 := state.Version == 1
	if !wasV1 {
		normalized, err := normalizeControlURL(state.ControlURL)
		if err != nil {
			return diskState{}, false, ErrStateUnreadable
		}
		state.ControlURL = normalized
		if len(state.LAN.TrustedNetworks) > maxTrustedNetworks {
			return diskState{}, false, ErrStateUnreadable
		}
		seenNet := make(map[string]bool, len(state.LAN.TrustedNetworks))
		for _, tn := range state.LAN.TrustedNetworks {
			if tn.ID == "" || seenNet[tn.ID] {
				return diskState{}, false, ErrStateUnreadable
			}
			seenNet[tn.ID] = true
		}
	} else {
		state.ControlURL = ""
		state.TailscaleResetPending = false
		state.LAN = lanDiskConfig{Enabled: false}
	}
	if len(state.LAN.LocalSalt) != 32 {
		salt, err := newLocalSalt()
		if err != nil {
			return diskState{}, false, ErrStateUnreadable
		}
		state.LAN.LocalSalt = salt
	}
	for id, grant := range state.Outgoing {
		if id != grant.InstanceID || id != fingerprint(grant.SPKI) {
			return diskState{}, false, ErrStateUnreadable
		}
		if wasV1 && grant.PeerID == "" {
			return diskState{}, false, ErrStateUnreadable
		}
	}
	for id, grant := range state.Incoming {
		if id != grant.ControllerID || id != fingerprint(grant.SPKI) || !boundGrant(grant.Controller) {
			return diskState{}, false, ErrStateUnreadable
		}
	}
	// Re-key v1 Peers deterministically from PeerID -> InstanceID, and sanitize
	// v2 Peers. Unpaired peers are never remembered across a restart.
	if wasV1 {
		keys := make([]string, 0, len(state.Peers))
		for k := range state.Peers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		rekeyed := make(map[string]Peer, len(state.Peers))
		for _, k := range keys {
			peer := state.Peers[k]
			if !isCanonicalHexID(peer.InstanceID) || !state.pairedWith(peer.InstanceID) {
				continue
			}
			peer.Online = false
			peer.Transports = nil
			existing, dup := rekeyed[peer.InstanceID]
			if !dup {
				rekeyed[peer.InstanceID] = peer
				continue
			}
			// Prefer the entry matching Outgoing[id].PeerID, else keep the
			// lexicographically smallest PeerID (already visited first or tie-broken).
			if grant, ok := state.Outgoing[peer.InstanceID]; ok && grant.PeerID != "" {
				if peer.PeerID == grant.PeerID && existing.PeerID != grant.PeerID {
					rekeyed[peer.InstanceID] = peer
				}
				continue
			}
			if peer.PeerID != "" && (existing.PeerID == "" || peer.PeerID < existing.PeerID) {
				rekeyed[peer.InstanceID] = peer
			}
		}
		state.Peers = rekeyed
		state.Version = currentStateVersion
	} else {
		for id, peer := range state.Peers {
			if id != peer.InstanceID || !isCanonicalHexID(peer.InstanceID) {
				return diskState{}, false, ErrStateUnreadable
			}
			if !state.pairedWith(peer.InstanceID) {
				delete(state.Peers, id)
				continue
			}
			peer.Online = false
			peer.Transports = nil
			state.Peers[id] = peer
		}
	}
	return state, wasV1, nil
}

// hasTailscaleState reports whether tsnet persisted enrollment state on disk
// (used during v1 -> v2 migration so enrolled-but-disconnected users keep
// TailscaleEnabled = true and reconnect via Enable(false) without re-login).
func (s *stateStore) hasTailscaleState() bool {
	for _, name := range []string{
		filepath.Join("tailscale", "tailscaled.state"),
		filepath.Join("tailscale", "tailscaled.state.sealed"),
	} {
		if _, err := os.Lstat(filepath.Join(s.dir, name)); err == nil {
			return true
		}
	}
	return false
}

// pairedWith reports whether this node holds a grant in either direction for
// the application identity instanceID.
func (s *diskState) pairedWith(instanceID string) bool {
	_, outgoing := s.Outgoing[instanceID]
	_, incoming := s.Incoming[instanceID]
	return outgoing || incoming
}

// loadSealed opens protected state. Only a definitive missing key or absent
// state leads to a new identity; locked or unavailable keystores and
// unauthenticated files fail closed and leave every file untouched.
func (s *stateStore) loadSealed() (diskState, error) {
	data, found, err := readPrivateFile(filepath.Join(s.dir, sealedStateName), maxSealedBytes)
	if err != nil {
		return diskState{}, ErrStateUnreadable
	}
	if !found {
		// Observe surviving keys without deleting them: they are the only
		// evidence of the reinstall until the new state records the reason.
		// Open prunes them once that state is durable.
		reason := ""
		if surviving, err := s.countKeys(""); err != nil {
			return diskState{}, err
		} else if surviving > 0 {
			reason = StateResetKeyWithoutState
		}
		if s.unprotectedStatePresent() {
			reason = StateResetUnprotected
		}
		return s.freshSealed(reason)
	}
	envelope, err := parseEnvelope(data)
	if err != nil || len(envelope.WrappedKey) == 0 {
		return diskState{}, ErrStateUnreadable
	}
	key, err := unwrapDataKey(s.protector, envelope.Generation, envelope.WrappedKey)
	if errors.Is(err, ErrKeyMissing) {
		// Validate Count before replacing state.sealed so a broken or locked
		// keystore fails closed without creating a key or replacing identity.
		if _, err := s.countKeys(""); err != nil {
			return diskState{}, err
		}
		// The container outlived its key: nothing here can be opened again and
		// no partial identity may survive. Start over with a new one; Open
		// prunes leftover keys once the new state is durable.
		return s.freshSealed(StateResetKeyMissing)
	}
	if err != nil {
		return diskState{}, err
	}
	plain, err := key.open(purposeState, envelope)
	if err != nil {
		return diskState{}, err
	}
	defer clear(plain)
	s.loadedDigest = sha256.Sum256(plain)
	s.hasDigest = true
	s.syncedOnLoad = false
	state, wasV1, err := decodeState(plain)
	if err != nil {
		return diskState{}, err
	}
	if wasV1 {
		state.TailscaleEnabled = !state.ResetPending && (state.Enabled || s.hasTailscaleState())
		s.migrated = true
	}
	// Earlier generations stay until Open has made this document durable: a
	// reset whose rename was never synced may still lose it to a crash, and
	// then the previous document needs its key.
	s.key = key
	removed, err := s.removeUnprotected()
	if err != nil {
		return diskState{}, err
	}
	if removed {
		s.migrated = true
	}
	return state, nil
}

func (s *stateStore) unprotectedStatePresent() bool {
	for _, name := range []string{"state.json", filepath.Join("tailscale", "tailscaled.state")} {
		if _, err := os.Lstat(filepath.Join(s.dir, name)); err == nil {
			return true
		}
	}
	return false
}

// freshSealed commits a new identity under a new key generation. The reset
// marker makes Open delete any tsnet state before a backend can read it.
func (s *stateStore) freshSealed(reason string) (diskState, error) {
	state, err := newDiskState()
	if err != nil {
		return diskState{}, ErrStateUnreadable
	}
	state.ResetPending, state.StateReset = true, reason
	if s.key, err = newDataKey(s.protector); err != nil {
		return diskState{}, err
	}
	s.migrated = true
	if err := s.save(state); err != nil {
		return diskState{}, err
	}
	_, err = s.removeUnprotected()
	return state, err
}

// removeUnprotected deletes a plaintext state document left by an
// unprotected build. Plaintext tsnet state is cleared with the reset marker.
func (s *stateStore) removeUnprotected() (bool, error) {
	path := filepath.Join(s.dir, "state.json")
	if err := os.Remove(path); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, errors.New("cannot remove unprotected mesh state")
	}
	if err := s.syncDir(); err != nil {
		return false, err
	}
	return true, nil
}

// Remove only tsnet's app-owned directory, including all profiles, machine
// keys, login state, log identifiers and disk caches. Never follow a symlink.
func (s *stateStore) clearTailscale() error {
	if s.lock == nil {
		return ErrClosed
	}
	if err := os.RemoveAll(filepath.Join(s.dir, "tailscale")); err != nil {
		return errors.New("cannot clear local Tailscale configuration; retry Log out and reset")
	}
	dir, err := openDir(s.dir)
	if err != nil {
		return errors.New("cannot open mesh directory after clearing Tailscale configuration")
	}
	defer dir.Close()
	if err := s.sync(dir); err != nil {
		return errors.New("cannot sync cleared Tailscale configuration; retry Log out and reset")
	}
	return nil
}

func (s *stateStore) save(state diskState) error { return s.commit(state, s.key) }

// saveIfChanged persists state only when its serialized JSON differs from the
// last durably committed document (or when prior durability is uncertain).
// Key rotation always uses rotate(), never saveIfChanged().
func (s *stateStore) saveIfChanged(state diskState) (bool, error) {
	if s.lock == nil {
		return false, ErrClosed
	}
	plain, err := marshalState(state)
	if err != nil {
		return false, err
	}
	defer clear(plain)
	digest := sha256.Sum256(plain)
	if s.hasDurableDigest && digest == s.durableDigest {
		return false, nil
	}
	if err := s.commitMarshaled(plain, s.key); err != nil {
		return false, err
	}
	return true, nil
}

// newKey prepares the next key generation for a reset. Desktop stores have
// none. The platform key exists from here on, but nothing uses it until
// rotate commits; Open prunes it if the reset never commits.
func (s *stateStore) newKey() (*dataKey, error) {
	if s.protector == nil {
		return nil, nil
	}
	return newDataKey(s.protector)
}

// rotate commits state under next, which becomes current once the rename has
// happened, even if directory sync then fails.
func (s *stateStore) rotate(state diskState, next *dataKey) error {
	err := s.commit(state, next)
	if next != nil && (err == nil || stateSaveCommitted(err)) {
		s.key = next
	}
	return err
}

// prune destroys every platform key except the current generation, making
// state sealed under earlier generations permanently unreadable.
func (s *stateStore) prune() error {
	if s.protector == nil {
		return nil
	}
	if _, err := s.protector.Prune(s.key.generation); err != nil {
		return keyFailure(err)
	}
	return nil
}

func (s *stateStore) countKeys(except string) (int, error) {
	n, err := s.protector.Count(except)
	if err != nil {
		return 0, keyFailure(err)
	}
	if n < 0 {
		return 0, &protectedError{kind: ErrKeyUnavailable, cause: errors.New("negative key count")}
	}
	return n, nil
}

// finalizeOpen skips rewriting an unchanged state document on clean open while
// preserving the durability-before-prune invariant for protected stores.
// Protected opens intentionally query protector.Count on every open and fail
// closed before saving or pruning if the keystore cannot answer.
func (s *stateStore) finalizeOpen(state diskState, forceSave bool) error {
	if s.lock == nil {
		return ErrClosed
	}
	var strayKeys int
	if s.protector != nil {
		var err error
		strayKeys, err = s.countKeys(s.key.generation)
		if err != nil {
			return err
		}
	}
	plain, err := marshalState(state)
	if err != nil {
		return err
	}
	defer clear(plain)
	changed := forceSave || !s.hasDigest || s.migrated || sha256.Sum256(plain) != s.loadedDigest
	hasStray := s.protector != nil && strayKeys > 0
	if !changed && !hasStray {
		if !s.syncedOnLoad {
			if err := s.syncDirDurable(); err != nil {
				return err
			}
			s.syncedOnLoad = true
		}
		s.durableDigest = s.loadedDigest
		s.hasDurableDigest = true
		return nil
	}
	// Durability-before-prune barrier: even when state is unchanged, stray
	// generations require a durable commit before pruning recovery keys.
	if err := s.commitMarshaled(plain, s.key); err != nil {
		return err
	}
	if hasStray {
		return s.prune()
	}
	return nil
}

func marshalState(state diskState) ([]byte, error) {
	state.Version = currentStateVersion
	// Strip ephemeral runtime transport slices before persisting so LAN/Tailscale
	// route flaps never trigger unnecessary state saves or leave stale transport
	// lists on disk.
	if len(state.Peers) > 0 {
		persisted := make(map[string]Peer, len(state.Peers))
		for k, p := range state.Peers {
			p.Transports = nil
			persisted[k] = p
		}
		state.Peers = persisted
	}
	if len(state.LAN.TrustedNetworks) > 0 {
		state.LAN.TrustedNetworks = slices.Clone(state.LAN.TrustedNetworks)
	}
	data, err := json.Marshal(state)
	if err != nil || len(data) > maxStateBytes {
		clear(data)
		return nil, errors.New("mesh state exceeds storage limit")
	}
	return data, nil
}

func (s *stateStore) commit(state diskState, key *dataKey) error {
	if s.lock == nil {
		return ErrClosed
	}
	plain, err := marshalState(state)
	if err != nil {
		return err
	}
	defer clear(plain)
	return s.commitMarshaled(plain, key)
}

// commitMarshaled persists already-marshaled plaintext state. Callers own
// plain and are responsible for clearing it after this call returns.
func (s *stateStore) commitMarshaled(plain []byte, key *dataKey) error {
	// Without the exclusive lock another process or node may own the
	// directory; writing would overwrite its state.
	if s.lock == nil {
		return ErrClosed
	}
	digest := sha256.Sum256(plain)
	name := "state.json"
	data := plain
	if s.protector != nil {
		name = sealedStateName
		var err error
		data, err = key.seal(purposeState, plain)
		if err != nil {
			s.hasDurableDigest = false
			return &stateSaveError{cause: err}
		}
	}
	if err := writePrivateFile(s.dir, name, data, s.sync); err != nil {
		s.hasDurableDigest = false
		return err
	}
	s.durableDigest = digest
	s.hasDurableDigest = true
	return nil
}

// writePrivateFile atomically replaces dir/name with a mode 0600 file.
func writePrivateFile(dirPath, name string, data []byte, sync func(*os.File) error) error {
	// Open the directory before rename so an open failure cannot leave callers
	// uncertain whether the new file is already visible.
	dir, err := openDir(dirPath)
	if err != nil {
		return &stateSaveError{cause: err}
	}
	defer dir.Close()
	file, err := createPrivateTemp(dirPath, "."+name+"-")
	if err != nil {
		return &stateSaveError{cause: err}
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err = file.Chmod(0600); err == nil {
		_, err = file.Write(data)
	}
	if err == nil {
		err = sync(file)
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(file.Name(), filepath.Join(dirPath, name))
	}
	if err != nil {
		return &stateSaveError{cause: err}
	}
	if err := sync(dir); err != nil {
		return &stateSaveError{committed: true, cause: err}
	}
	return nil
}

func (s *stateStore) syncDir() error {
	dir, err := openDir(s.dir)
	if err != nil {
		return errors.New("cannot open mesh directory")
	}
	defer dir.Close()
	if err := s.sync(dir); err != nil {
		return errors.New("cannot sync mesh directory")
	}
	return nil
}

func (s *stateStore) syncDirDurable() error {
	dir, err := openDir(s.dir)
	if err != nil {
		return &stateSaveError{cause: err}
	}
	defer dir.Close()
	if err := s.sync(dir); err != nil {
		return &stateSaveError{committed: true, cause: err}
	}
	return nil
}

func (s *stateStore) sync(file *os.File) error {
	if s.syncFile != nil {
		return s.syncFile(file)
	}
	if openSyncFile != nil {
		return openSyncFile(file)
	}
	return file.Sync()
}

// openSyncFile replaces File.Sync for stores whose syncFile is unset. It is nil
// in production; persistence tests set it to fault the syncs that happen
// inside Open, before a test can reach the store.
var openSyncFile func(*os.File) error

func (s *stateStore) close() {
	if s.lock != nil {
		s.lock.Close()
		s.lock = nil
	}
}
