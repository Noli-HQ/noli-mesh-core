package main

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"sync"

	"github.com/Noli-HQ/noli-mesh-core/mesh"
	"tailscale.com/envknob"
	"tailscale.com/feature/buildfeatures"
)

// defaultMobileGOGC trims peak RSS proportionally to live heap without a
// fixed-ceiling GOMEMLIMIT GC death spiral.
const defaultMobileGOGC = 50

// applyMobileRuntimeTuning applies the mobile C ABI library's default GC target
// at library load. Unset or empty GOGC is treated as unset, matching Go's
// runtime; any non-empty value (including GOGC=off, numeric overrides, or
// malformed values) suppresses tuning so hosts and tests retain full control.
// Never alter GOMAXPROCS in the mobile library; the host app owns scheduler
// parallelism.
func applyMobileRuntimeTuning() {
	if v, ok := os.LookupEnv("GOGC"); !ok || v == "" {
		debug.SetGCPercent(defaultMobileGOGC)
	}
}

func init() {
	// The phone enrols only through the system browser. Ambient credentials or
	// control overrides must never enrol it implicitly (same list as the
	// desktop helper). Run once at library load (Go snapshots the environment
	// during runtime init, so later host setenv calls are not seen), and only
	// unset keys that are actually present to avoid unnecessary C unsetenv(3).
	for _, key := range []string{
		"TS_AUTHKEY", "TS_AUTH_KEY", "TS_CLIENT_SECRET", "TS_CLIENT_ID",
		"TS_ID_TOKEN", "TS_AUDIENCE", "TSNET_FORCE_LOGIN", "TS_CONTROL_URL", "TS_EXTRA_ARGS",
	} {
		if _, set := os.LookupEnv(key); set {
			os.Unsetenv(key)
		}
	}
	// Mobile C ABI is always protected-only; disable the plaintext netmap disk
	// cache once at library load so runtime opens never mutate env knobs.
	// Guard on current value so ios/android builds (where mesh's init already
	// set it) avoid a redundant second setenv(3).
	if v, ok := os.LookupEnv("TS_USE_CACHED_NETMAP"); !ok || v != "false" {
		envknob.Setenv("TS_USE_CACHED_NETMAP", "false")
	}
	applyMobileRuntimeTuning()
}

// handleTable owns the process's single node slot. Every export leases its
// node for the whole call; close stops admitting calls, closes the node (so
// admitted calls end promptly), waits for every lease and only then frees the
// slot. A call that raced close therefore always finishes before the same or
// another state directory can be opened again, and the process never runs two
// embedded nodes, not even while one is shutting down. Handles are never
// reused, so a stale handle cannot reach a later node.
type handleTable struct {
	mu               sync.Mutex
	nodes            map[uint64]*openNode
	last             uint64
	tmpDirConfigured bool
}

type openNode struct {
	node    *mesh.Node
	dir     string
	calls   sync.WaitGroup
	closing bool
}

var handles = &handleTable{nodes: map[uint64]*openNode{}}

// acquire leases the node behind handle; the caller must call release exactly
// once when the operation, including any use of its result, is complete.
func (t *handleTable) acquire(handle uint64) (n *openNode, release func(), err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	n = t.nodes[handle]
	if n == nil || n.closing {
		return nil, nil, errHandle
	}
	// Add happens under mu before close can set closing and Wait.
	n.calls.Add(1)
	return n, n.calls.Done, nil
}

func (t *handleTable) open(dir, name string, keys mesh.KeyProtector) (uint64, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.nodes) != 0 {
		return 0, errOneNode
	}
	node, err := t.openController(dir, name, keys)
	if err != nil {
		return 0, err
	}
	t.last++
	t.nodes[t.last] = &openNode{node: node, dir: dir}
	return t.last, nil
}

func (t *handleTable) close(handle uint64) error {
	t.mu.Lock()
	n := t.nodes[handle]
	if n == nil || n.closing {
		t.mu.Unlock()
		return errHandle
	}
	n.closing = true
	t.mu.Unlock()
	n.node.Close()
	n.calls.Wait()
	t.mu.Lock()
	delete(t.nodes, handle)
	t.mu.Unlock()
	return nil
}

// discard deletes protected state while holding the slot, so no open in this
// process can race it; a node that owns dir (even one still closing) keeps
// its lock and the discard fails with ErrStateInUse.
func (t *handleTable) discard(dir string, keys mesh.KeyProtector) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return mesh.DiscardProtectedState(dir, keys)
}

// openController configures runtime state for a newly opened controller.
// Caller holds t.mu.
func (t *handleTable) openController(dir, name string, keys mesh.KeyProtector) (*mesh.Node, error) {
	node, err := mesh.OpenController(dir, name, mesh.WithKeyProtector(keys))
	if err != nil {
		return nil, err
	}
	if buildfeatures.HasLogTail {
		wantLogsDir := logsDir(dir)
		if os.Getenv("TS_LOGS_DIR") != wantLogsDir {
			if os.Setenv("TS_LOGS_DIR", wantLogsDir) != nil {
				node.Close()
				return nil, abiError{codeInternal, "cannot configure mesh runtime"}
			}
		}
	}
	// Android's default temporary directory is not writable by apps. Hosts
	// should pre-set TMPDIR before loading the library; otherwise configure a
	// private fallback once.
	if !t.tmpDirConfigured && os.Getenv("TMPDIR") == "" {
		tmp := filepath.Join(dir, "tmp")
		if os.MkdirAll(tmp, 0700) != nil || os.Setenv("TMPDIR", tmp) != nil {
			node.Close()
			return nil, abiError{codeStorage, "cannot create mesh runtime directory"}
		}
		t.tmpDirConfigured = true
	}
	return node, nil
}
