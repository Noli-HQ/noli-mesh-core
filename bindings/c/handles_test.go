package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Noli-HQ/noli-mesh-core/mesh"
	"tailscale.com/envknob"
	"tailscale.com/feature/buildfeatures"
)

func TestInitDisablesCachedNetmap(t *testing.T) {
	if envknob.BoolDefaultTrue("TS_USE_CACHED_NETMAP") {
		t.Fatal("bindings/c init did not disable TS_USE_CACHED_NETMAP")
	}
}

func TestOpenLogsDirEnvFollowsLogTailFeature(t *testing.T) {
	prevLogs, hadPrevLogs := os.LookupEnv("TS_LOGS_DIR")
	prevTmp, hadPrevTmp := os.LookupEnv("TMPDIR")
	handles.mu.Lock()
	prevTmpConfigured := handles.tmpDirConfigured
	handles.mu.Unlock()
	t.Cleanup(func() {
		if hadPrevLogs {
			_ = os.Setenv("TS_LOGS_DIR", prevLogs)
		} else {
			_ = os.Unsetenv("TS_LOGS_DIR")
		}
		if hadPrevTmp {
			_ = os.Setenv("TMPDIR", prevTmp)
		} else {
			_ = os.Unsetenv("TMPDIR")
		}
		handles.mu.Lock()
		handles.tmpDirConfigured = prevTmpConfigured
		handles.mu.Unlock()
	})
	if err := os.Unsetenv("TS_LOGS_DIR"); err != nil {
		t.Fatal(err)
	}

	dir := filepath.Join(scratchDir(t), "state")
	handle, err := handles.open(dir, "Phone", newMemoryProtector())
	if err != nil {
		t.Fatal(err)
	}
	defer handles.close(handle)

	got, set := os.LookupEnv("TS_LOGS_DIR")
	if buildfeatures.HasLogTail {
		want := logsDir(dir)
		if !set || got != want {
			t.Fatalf("TS_LOGS_DIR = %q (set=%v), want %q when HasLogTail is true", got, set, want)
		}
	} else if set {
		t.Fatalf("TS_LOGS_DIR unexpectedly set to %q when ts_omit_logtail is active", got)
	}
}

func scratchDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "noli-mesh-handles-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func instanceID(t *testing.T, n *mesh.Node) string {
	t.Helper()
	data, _ := json.Marshal(n.Status())
	var status struct {
		InstanceID string `json:"instance_id"`
	}
	json.Unmarshal(data, &status)
	return status.InstanceID
}

// A call admitted before close keeps the process slot, so neither the same
// directory nor another can be opened, reset and then overwritten by the
// stale call when it resumes.
func TestCloseDrainsAdmittedCallsBeforeFreeingTheSlot(t *testing.T) {
	root := scratchDir(t)
	dir, other := filepath.Join(root, "state"), filepath.Join(root, "other")
	keys := newMemoryProtector()
	handle, err := handles.open(dir, "Phone", keys)
	if err != nil {
		t.Fatal(err)
	}
	original := instanceID(t, handles.nodes[handle].node)
	inFlight, release, err := handles.acquire(handle)
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	go func() { closed <- handles.close(handle) }()
	for start := time.Now(); ; time.Sleep(time.Millisecond) {
		_, done, err := handles.acquire(handle)
		if err != nil {
			break
		}
		done()
		if time.Since(start) > 5*time.Second {
			t.Fatal("close never started")
		}
	}
	// While the call is in flight: no new calls on the handle, and the slot
	// stays taken for both directories.
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if _, _, err := handles.acquire(handle); !errors.Is(err, errHandle) {
			t.Fatal("closing handle admitted a new call", err)
		}
		for _, d := range []string{dir, other} {
			if h, err := handles.open(d, "Phone", newMemoryProtector()); !errors.Is(err, errOneNode) {
				if err == nil {
					// What the race allows without draining: reopen and reset,
					// which the stale call below then overwrites.
					n := handles.nodes[h].node
					n.Logout()
					handles.close(h)
				}
				t.Fatalf("open of %s during close: %v", filepath.Base(d), err)
			}
		}
		select {
		case err := <-closed:
			t.Fatal("close returned while a call was in flight", err)
		default:
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := handles.close(handle); !errors.Is(err, errHandle) {
		t.Fatal("second close while closing", err)
	}

	// The stale call resumes after the node closed: it cannot write state.
	if err := inFlight.node.Disconnect(); !errors.Is(err, mesh.ErrClosed) || codeOf(err, codeStorage) != codeHandle {
		t.Fatal("stale disconnect after close", err)
	}
	release()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("close did not finish after the call completed")
	}

	again, err := handles.open(dir, "Phone", keys)
	if err != nil {
		t.Fatal(err)
	}
	defer handles.close(again)
	if again == handle {
		t.Fatal("handle reused")
	}
	n, done, err := handles.acquire(again)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	if id := instanceID(t, n.node); id != original {
		t.Fatal("identity changed across close and reopen")
	}
}

const mobileRuntimeResultMarker = "NOLI_MOBILE_RUNTIME_RESULT "

type mobileRuntimeResult struct {
	AfterInitGOGC  int `json:"after_init_gogc"`
	AfterInitProcs int `json:"after_init_procs"`
	DefaultProcs   int `json:"default_procs"`
}

func TestMobileRuntimeTuningSubprocess(t *testing.T) {
	if os.Getenv("NOLI_MESH_MOBILE_RUNTIME_SUBPROCESS") != "1" {
		t.Skip("subprocess helper")
	}
	// Package init() has already executed by the time this test runs.
	afterInitGOGC := debug.SetGCPercent(-1)
	debug.SetGCPercent(afterInitGOGC)
	afterInitProcs := runtime.GOMAXPROCS(0)
	runtime.SetDefaultGOMAXPROCS()
	defaultProcs := runtime.GOMAXPROCS(0)

	encoded, err := json.Marshal(mobileRuntimeResult{
		AfterInitGOGC:  afterInitGOGC,
		AfterInitProcs: afterInitProcs,
		DefaultProcs:   defaultProcs,
	})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println(mobileRuntimeResultMarker + string(encoded))
}

func runMobileRuntimeSubprocess(t *testing.T, overrides map[string]string) mobileRuntimeResult {
	t.Helper()
	strip := []string{"GOGC", "GOMAXPROCS", "NOLI_MESH_MOBILE_RUNTIME_SUBPROCESS"}
	var env []string
	for _, kv := range os.Environ() {
		key, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		skip := false
		for _, s := range strip {
			if strings.EqualFold(key, s) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "NOLI_MESH_MOBILE_RUNTIME_SUBPROCESS=1")
	keys := make([]string, 0, len(overrides))
	for k := range overrides {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		env = append(env, k+"="+overrides[k])
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestMobileRuntimeTuningSubprocess$", "-test.v")
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("mobile runtime subprocess failed: %v\n%s", err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(line, mobileRuntimeResultMarker); ok {
			var res mobileRuntimeResult
			if uErr := json.Unmarshal([]byte(rest), &res); uErr != nil {
				t.Fatalf("failed to decode subprocess result %q: %v", rest, uErr)
			}
			return res
		}
	}
	t.Fatalf("subprocess exited 0 without %q marker:\n%s", mobileRuntimeResultMarker, out)
	return mobileRuntimeResult{}
}

func TestMobileInitRuntimeTuning(t *testing.T) {
	t.Run("default_unset_sets_gogc_and_leaves_gomaxprocs_default", func(t *testing.T) {
		t.Parallel()
		res := runMobileRuntimeSubprocess(t, nil)
		if res.AfterInitGOGC != defaultMobileGOGC {
			t.Fatalf("GOGC after init = %d, want %d", res.AfterInitGOGC, defaultMobileGOGC)
		}
		if res.AfterInitProcs != res.DefaultProcs {
			t.Fatalf("GOMAXPROCS after init = %d, want unmodified Go default %d", res.AfterInitProcs, res.DefaultProcs)
		}
	})

	t.Run("empty_gogc_treated_as_unset", func(t *testing.T) {
		t.Parallel()
		res := runMobileRuntimeSubprocess(t, map[string]string{"GOGC": ""})
		if res.AfterInitGOGC != defaultMobileGOGC {
			t.Fatalf("GOGC=\"\" -> %d, want %d", res.AfterInitGOGC, defaultMobileGOGC)
		}
		if res.AfterInitProcs != res.DefaultProcs {
			t.Fatalf("GOMAXPROCS after init = %d, want unmodified Go default %d", res.AfterInitProcs, res.DefaultProcs)
		}
	})

	t.Run("explicit_gogc_overrides", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			env  string
			want int
		}{
			{"100", 100},
			{"200", 200},
			{"off", -1},
			{"0", 0},
			{"bogus", 100},
		}
		for _, tc := range cases {
			t.Run("GOGC="+tc.env, func(t *testing.T) {
				t.Parallel()
				res := runMobileRuntimeSubprocess(t, map[string]string{"GOGC": tc.env})
				if res.AfterInitGOGC != tc.want {
					t.Fatalf("GOGC=%q -> %d, want %d", tc.env, res.AfterInitGOGC, tc.want)
				}
				if res.AfterInitProcs != res.DefaultProcs {
					t.Fatalf("GOMAXPROCS after init = %d, want unmodified Go default %d", res.AfterInitProcs, res.DefaultProcs)
				}
			})
		}
	})

	t.Run("explicit_gomaxprocs_never_altered", func(t *testing.T) {
		t.Parallel()
		for _, want := range []int{1, 8} {
			t.Run("GOMAXPROCS="+strconv.Itoa(want), func(t *testing.T) {
				t.Parallel()
				res := runMobileRuntimeSubprocess(t, map[string]string{"GOMAXPROCS": strconv.Itoa(want)})
				if res.AfterInitProcs != want {
					t.Fatalf("GOMAXPROCS=%d -> %d, want %d", want, res.AfterInitProcs, want)
				}
				if res.AfterInitGOGC != defaultMobileGOGC {
					t.Fatalf("GOGC = %d, want %d", res.AfterInitGOGC, defaultMobileGOGC)
				}
			})
		}
	})
}

func TestMobileRuntimeGuardrailsAST(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	parsedFiles := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		parsedFiles++
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		aliases := map[string]string{}
		for _, imp := range file.Imports {
			importPath, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatalf("%s: unquote import %s: %v", name, imp.Path.Value, err)
			}
			var local string
			if imp.Name != nil {
				local = imp.Name.Name
				if local == "_" {
					continue
				}
				if local == "." {
					if importPath == "runtime" || importPath == "runtime/debug" {
						t.Fatalf("%s: dot import of %q is forbidden", name, importPath)
					}
					continue
				}
			} else {
				parts := strings.Split(importPath, "/")
				local = parts[len(parts)-1]
			}
			aliases[local] = importPath
		}
		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			ident, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			pkgPath := aliases[ident.Name]
			if pkgPath == "runtime" && (sel.Sel.Name == "GOMAXPROCS" || sel.Sel.Name == "SetDefaultGOMAXPROCS") {
				t.Errorf("%s: forbidden reference to runtime.%s in mobile C ABI package", name, sel.Sel.Name)
			}
			if pkgPath == "runtime/debug" && sel.Sel.Name == "SetMemoryLimit" {
				t.Errorf("%s: forbidden reference to debug.SetMemoryLimit (no hard GOMEMLIMIT)", name)
			}
			return true
		})
	}
	if parsedFiles == 0 {
		t.Fatal("parsed zero non-test Go files in bindings/c")
	}
}
