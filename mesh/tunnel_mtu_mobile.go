//go:build ios || android

package mesh

// allowRuntimeTunnelMTUMutation is false on mobile CGO builds, where Friends
// gateways are unused and mutating process environment variables at runtime
// would race with host Swift/Kotlin/C threads calling getenv.
const allowRuntimeTunnelMTUMutation = false
