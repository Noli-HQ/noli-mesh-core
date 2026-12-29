package main

import (
	"os"
	"runtime"
	"runtime/debug"
)

// defaultGOGC trims peak RSS proportionally to live heap without a
// fixed-ceiling GOMEMLIMIT GC death spiral.
const defaultGOGC = 50

// defaultMaxProcsLimit returns the desktop helper's upper bound on GOMAXPROCS
// for goos, or 0 to leave Go's runtime default untouched.
//
// Tailscale v1.106.8 sizes wireguard-go crypto/handshake workers (3*GOMAXPROCS)
// and inbound/outbound packet queues (min(1024, 4*GOMAXPROCS)) from GOMAXPROCS.
// Capping Linux at 4 (empirically validated on the post-v1.106.8 / noli-mux/1
// stack) and macOS at 3 avoids worker and GC mark contention on high-core
// desktops while keeping Windows at Go's default.
func defaultMaxProcsLimit(goos string) int {
	switch goos {
	case "linux":
		return 4
	case "darwin":
		return 3
	default:
		return 0
	}
}

// configureRuntime applies the desktop helper's default GC and scheduler tuning
// unless overridden via environment variables.
//
// Unset or empty GOGC / GOMAXPROCS values are treated as unset, matching the Go
// runtime's empty-string fallback. Any non-empty value (including malformed
// values or GOMAXPROCS=0, where Go itself falls back to its own default)
// suppresses application tuning so operators and tests retain full control.
//
// GOMAXPROCS is strictly lowered relative to runtime.GOMAXPROCS(0) (never
// runtime.NumCPU()), so Go 1.27's cgroup CPU quota and CPU affinity limits are
// never raised. When cur <= limit we skip calling runtime.GOMAXPROCS(limit),
// preserving Go 1.27's automatic updatemaxprocs tracking. When cur > limit,
// calling runtime.GOMAXPROCS(limit) marks GOMAXPROCS as custom in the Go
// runtime, which disables automatic updatemaxprocs for any subsequent runtime
// cgroup quota reduction below limit (no cap-preserving Go runtime API exists).
func configureRuntime() {
	if v, ok := os.LookupEnv("GOGC"); !ok || v == "" {
		debug.SetGCPercent(defaultGOGC)
	}
	if limit := defaultMaxProcsLimit(runtime.GOOS); limit > 0 {
		if v, ok := os.LookupEnv("GOMAXPROCS"); !ok || v == "" {
			if cur := runtime.GOMAXPROCS(0); cur > limit {
				runtime.GOMAXPROCS(limit)
			}
		}
	}
}
