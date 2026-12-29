package main

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const runtimeResultMarker = "NOLI_RUNTIME_RESULT "

type runtimeSubprocessResult struct {
	InitialProcs int `json:"initial_procs"`
	PreProcs     int `json:"pre_procs"`
	AfterProcs   int `json:"after_procs"`
	AfterGOGC    int `json:"after_gogc"`
}

func TestRuntimeTuningSubprocess(t *testing.T) {
	if os.Getenv("NOLI_MESH_RUNTIME_SUBPROCESS") != "1" {
		t.Skip("subprocess helper")
	}
	initialProcs := runtime.GOMAXPROCS(0)
	if raw := os.Getenv("NOLI_MESH_PRE_PROCS"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			t.Fatalf("invalid NOLI_MESH_PRE_PROCS=%q", raw)
		}
		runtime.GOMAXPROCS(n)
	}
	preProcs := runtime.GOMAXPROCS(0)
	configureRuntime()
	afterProcs := runtime.GOMAXPROCS(0)
	afterGOGC := debug.SetGCPercent(-1)
	debug.SetGCPercent(afterGOGC)

	encoded, err := json.Marshal(runtimeSubprocessResult{
		InitialProcs: initialProcs,
		PreProcs:     preProcs,
		AfterProcs:   afterProcs,
		AfterGOGC:    afterGOGC,
	})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println(runtimeResultMarker + string(encoded))
}

func buildCleanEnv(overrides map[string]string, preProcs int) []string {
	strip := []string{"GOGC", "GOMAXPROCS", "NOLI_MESH_RUNTIME_SUBPROCESS", "NOLI_MESH_PRE_PROCS"}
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
	env = append(env, "NOLI_MESH_RUNTIME_SUBPROCESS=1")
	if preProcs > 0 {
		env = append(env, "NOLI_MESH_PRE_PROCS="+strconv.Itoa(preProcs))
	}
	keys := make([]string, 0, len(overrides))
	for k := range overrides {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		env = append(env, k+"="+overrides[k])
	}
	return env
}

func runRuntimeSubprocess(t *testing.T, overrides map[string]string, preProcs int, prefix ...string) (runtimeSubprocessResult, error, string) {
	t.Helper()
	args := append([]string{}, prefix...)
	args = append(args, os.Args[0], "-test.run=^TestRuntimeTuningSubprocess$", "-test.v")
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env = buildCleanEnv(overrides, preProcs)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return runtimeSubprocessResult{}, err, string(out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(line, runtimeResultMarker); ok {
			var res runtimeSubprocessResult
			if uErr := json.Unmarshal([]byte(rest), &res); uErr != nil {
				t.Fatalf("failed to decode subprocess result %q: %v", rest, uErr)
			}
			return res, nil, string(out)
		}
	}
	t.Fatalf("subprocess exited 0 without %q marker:\n%s", runtimeResultMarker, out)
	return runtimeSubprocessResult{}, nil, string(out)
}

func mustRunRuntimeSubprocess(t *testing.T, overrides map[string]string, preProcs int) runtimeSubprocessResult {
	t.Helper()
	res, err, out := runRuntimeSubprocess(t, overrides, preProcs)
	if err != nil {
		t.Fatalf("subprocess failed: %v\n%s", err, out)
	}
	return res
}

func expectedCappedProcs(before, limit int) int {
	if limit > 0 && before > limit {
		return limit
	}
	return before
}

func TestDefaultMaxProcsLimit(t *testing.T) {
	cases := map[string]int{
		"linux":   4,
		"darwin":  3,
		"windows": 0,
		"freebsd": 0,
		"android": 0,
		"ios":     0,
	}
	for goos, want := range cases {
		if got := defaultMaxProcsLimit(goos); got != want {
			t.Errorf("defaultMaxProcsLimit(%q) = %d, want %d", goos, got, want)
		}
	}
}

func TestParentTestProcessUnmutatedByPackageInit(t *testing.T) {
	// configureRuntime runs in main(), not init(), so package loading must not
	// silently mutate go test's own GC target.
	if v, ok := os.LookupEnv("GOGC"); ok && v != "" {
		t.Skipf("ambient GOGC=%q set in test environment", v)
	}
	got := debug.SetGCPercent(-1)
	debug.SetGCPercent(got)
	if got != 100 {
		t.Fatalf("parent test process GOGC = %d, want 100 (package init must not mutate parent)", got)
	}
}

func TestConfigureRuntimeSubprocess(t *testing.T) {
	limit := defaultMaxProcsLimit(runtime.GOOS)

	t.Run("default_unset", func(t *testing.T) {
		t.Parallel()
		res := mustRunRuntimeSubprocess(t, nil, 0)
		if res.AfterGOGC != defaultGOGC {
			t.Fatalf("GOGC = %d, want %d", res.AfterGOGC, defaultGOGC)
		}
		wantProcs := expectedCappedProcs(res.InitialProcs, limit)
		if res.AfterProcs != wantProcs {
			t.Fatalf("GOMAXPROCS = %d, want %d (initial=%d, limit=%d)", res.AfterProcs, wantProcs, res.InitialProcs, limit)
		}
	})

	t.Run("empty_env_treated_as_unset", func(t *testing.T) {
		t.Parallel()
		res := mustRunRuntimeSubprocess(t, map[string]string{"GOGC": "", "GOMAXPROCS": ""}, 0)
		if res.AfterGOGC != defaultGOGC {
			t.Fatalf("GOGC = %d, want %d for empty GOGC", res.AfterGOGC, defaultGOGC)
		}
		wantProcs := expectedCappedProcs(res.InitialProcs, limit)
		if res.AfterProcs != wantProcs {
			t.Fatalf("GOMAXPROCS = %d, want %d for empty GOMAXPROCS (initial=%d, limit=%d)", res.AfterProcs, wantProcs, res.InitialProcs, limit)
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
				res := mustRunRuntimeSubprocess(t, map[string]string{"GOGC": tc.env}, 0)
				if res.AfterGOGC != tc.want {
					t.Fatalf("GOGC=%q -> %d, want %d", tc.env, res.AfterGOGC, tc.want)
				}
			})
		}
	})

	t.Run("explicit_gomaxprocs_overrides", func(t *testing.T) {
		t.Parallel()
		for _, want := range []int{1, 8} {
			t.Run("GOMAXPROCS="+strconv.Itoa(want), func(t *testing.T) {
				t.Parallel()
				res := mustRunRuntimeSubprocess(t, map[string]string{"GOMAXPROCS": strconv.Itoa(want)}, 0)
				if res.AfterProcs != want {
					t.Fatalf("GOMAXPROCS=%d -> %d, want %d", want, res.AfterProcs, want)
				}
				if res.AfterGOGC != defaultGOGC {
					t.Fatalf("GOGC = %d, want %d", res.AfterGOGC, defaultGOGC)
				}
			})
		}
	})

	t.Run("malformed_or_zero_gomaxprocs_suppresses_cap", func(t *testing.T) {
		t.Parallel()
		pre := 8
		if limit > 0 {
			pre = limit + 4
		}
		for _, raw := range []string{"0", "abc"} {
			t.Run("GOMAXPROCS="+raw, func(t *testing.T) {
				t.Parallel()
				res := mustRunRuntimeSubprocess(t, map[string]string{"GOMAXPROCS": raw}, pre)
				if res.AfterProcs != pre {
					t.Fatalf("GOMAXPROCS=%q lowered %d -> %d, want unchanged %d", raw, pre, res.AfterProcs, pre)
				}
			})
		}
	})

	t.Run("deterministic_lowering_above_limit", func(t *testing.T) {
		t.Parallel()
		pre := 8
		want := 8
		if limit > 0 {
			pre = limit + 4
			want = limit
		}
		res := mustRunRuntimeSubprocess(t, nil, pre)
		if res.PreProcs != pre {
			t.Fatalf("preProcs = %d, want %d", res.PreProcs, pre)
		}
		if res.AfterProcs != want {
			t.Fatalf("GOMAXPROCS after configureRuntime() from %d = %d, want %d (limit=%d)", pre, res.AfterProcs, want, limit)
		}
	})

	t.Run("never_raises_below_limit", func(t *testing.T) {
		t.Parallel()
		for _, lower := range []int{1, 2} {
			t.Run("pre="+strconv.Itoa(lower), func(t *testing.T) {
				t.Parallel()
				res := mustRunRuntimeSubprocess(t, nil, lower)
				if res.PreProcs != lower {
					t.Fatalf("preProcs = %d, want %d", res.PreProcs, lower)
				}
				if res.AfterProcs != lower {
					t.Fatalf("configureRuntime() raised GOMAXPROCS %d -> %d", lower, res.AfterProcs)
				}
			})
		}
	})
}

func parseCPUList(spec string) ([]int, error) {
	var cpus []int
	for _, part := range strings.Split(strings.TrimSpace(spec), ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if loStr, hiStr, isRange := strings.Cut(part, "-"); isRange {
			lo, err := strconv.Atoi(loStr)
			if err != nil {
				return nil, err
			}
			hi, err := strconv.Atoi(hiStr)
			if err != nil || hi < lo {
				return nil, fmt.Errorf("invalid cpu range %q", part)
			}
			for cpu := lo; cpu <= hi; cpu++ {
				cpus = append(cpus, cpu)
			}
		} else {
			cpu, err := strconv.Atoi(part)
			if err != nil {
				return nil, err
			}
			cpus = append(cpus, cpu)
		}
	}
	return cpus, nil
}

func allowedLinuxCPUs() ([]int, error) {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, "Cpus_allowed_list:"); ok {
			return parseCPUList(rest)
		}
	}
	return nil, fmt.Errorf("Cpus_allowed_list not found in /proc/self/status")
}

func TestConfigureRuntimeRespectsLinuxCPUAffinity(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only affinity test")
	}
	tasksetPath, err := exec.LookPath("taskset")
	if err != nil {
		t.Skip("taskset unavailable")
	}
	cpus, err := allowedLinuxCPUs()
	if err != nil {
		t.Skipf("cannot read Cpus_allowed_list: %v", err)
	}
	if len(cpus) < 2 {
		t.Skipf("need at least 2 allowed CPUs, have %v", cpus)
	}
	cpuArg := fmt.Sprintf("%d,%d", cpus[0], cpus[1])
	res, runErr, out := runRuntimeSubprocess(t, nil, 0, tasksetPath, "-c", cpuArg)
	if runErr != nil {
		if strings.Contains(out, "Operation not permitted") || strings.Contains(out, "failed to set pid") {
			t.Skipf("taskset affinity restriction denied in environment: %v\n%s", runErr, out)
		}
		t.Fatalf("taskset -c %s subprocess failed: %v\n%s", cpuArg, runErr, out)
	}
	if res.InitialProcs != 2 {
		t.Fatalf("initial GOMAXPROCS under taskset -c %s = %d, want 2", cpuArg, res.InitialProcs)
	}
	if res.AfterProcs != 2 {
		t.Fatalf("after configureRuntime() under taskset -c %s = %d, want 2 (must never raise)", cpuArg, res.AfterProcs)
	}
	if res.AfterGOGC != defaultGOGC {
		t.Fatalf("after configureRuntime() GOGC = %d, want %d", res.AfterGOGC, defaultGOGC)
	}
}

func TestRuntimeGuardrailsAST(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	foundMain := false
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
			if pkgPath == "runtime" && sel.Sel.Name == "NumCPU" {
				t.Errorf("%s: forbidden reference to runtime.NumCPU (must never raise GOMAXPROCS above cgroup/affinity default)", name)
			}
			if pkgPath == "runtime/debug" && sel.Sel.Name == "SetMemoryLimit" {
				t.Errorf("%s: forbidden reference to debug.SetMemoryLimit (no hard GOMEMLIMIT)", name)
			}
			return true
		})

		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Name.Name != "main" {
				continue
			}
			foundMain = true
			configureIdx := -1
			runIdx := -1
			for i, stmt := range fn.Body.List {
				if exprStmt, ok := stmt.(*ast.ExprStmt); ok {
					if call, ok := exprStmt.X.(*ast.CallExpr); ok {
						if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "configureRuntime" && len(call.Args) == 0 {
							if configureIdx == -1 {
								configureIdx = i
							}
						}
					}
				}
				ast.Inspect(stmt, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					if x, ok := sel.X.(*ast.Ident); ok && aliases[x.Name] == "github.com/Noli-HQ/noli-mesh-core/internal/desktop" && sel.Sel.Name == "Run" {
						if runIdx == -1 {
							runIdx = i
						}
					}
					return true
				})
			}
			if configureIdx < 0 {
				t.Fatalf("%s: main() must invoke configureRuntime() as an unconditional top-level call", name)
			}
			if runIdx < 0 {
				t.Fatalf("%s: main() did not invoke desktop.Run", name)
			}
			if configureIdx >= runIdx {
				t.Fatalf("%s: main() invokes configureRuntime() at stmt %d, must precede desktop.Run at stmt %d", name, configureIdx, runIdx)
			}
		}
	}
	if parsedFiles == 0 {
		t.Fatal("parsed zero non-test Go files in cmd/noli-mesh")
	}
	if !foundMain {
		t.Fatal("did not find func main() in cmd/noli-mesh")
	}
}
