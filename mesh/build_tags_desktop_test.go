//go:build !ios && !android && !ts_omit_serve && !ts_omit_acme

package mesh

import (
	"testing"

	"tailscale.com/feature/buildfeatures"
)

// TestDesktopBuildFeatureFlags asserts that untagged and DESKTOP_TAGS builds
// retain every Tailscale feature required by the desktop helper (including
// PeerAPIServer for Funnel /v0/ingress, Serve, ACME, PortMapper, GRO and
// CacheNetMap).
func TestDesktopBuildFeatureFlags(t *testing.T) {
	checks := []struct {
		name string
		have bool
	}{
		{"HasServe", buildfeatures.HasServe},
		{"HasACME", buildfeatures.HasACME},
		{"HasCloud", buildfeatures.HasCloud},
		{"HasPeerAPIServer", buildfeatures.HasPeerAPIServer},
		{"HasPortMapper", buildfeatures.HasPortMapper},
		{"HasIPNBus", buildfeatures.HasIPNBus},
		{"HasListenRawDisco", buildfeatures.HasListenRawDisco},
		{"HasNATTraversal", buildfeatures.HasNATTraversal},
		{"HasUDPTransport", buildfeatures.HasUDPTransport},
		{"HasGRO", buildfeatures.HasGRO},
		{"HasBakedRoots", buildfeatures.HasBakedRoots},
		{"HasCacheNetMap", buildfeatures.HasCacheNetMap},
		{"HasDNS", buildfeatures.HasDNS},
		{"HasUseProxy", buildfeatures.HasUseProxy},
		{"HasHealth", buildfeatures.HasHealth},
		{"HasTailnetLock", buildfeatures.HasTailnetLock},
		{"HasNetstack", buildfeatures.HasNetstack},
	}
	for _, c := range checks {
		if !c.have {
			t.Errorf("desktop build missing required feature %s", c.name)
		}
	}
}
