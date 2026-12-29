//go:build ios || android

package mesh

import "tailscale.com/envknob"

func init() {
	// Mobile builds are always protected-only; disable Tailscale's plaintext
	// netmap disk cache once at init so runtime code never mutates env vars.
	envknob.Setenv("TS_USE_CACHED_NETMAP", "false")
}
