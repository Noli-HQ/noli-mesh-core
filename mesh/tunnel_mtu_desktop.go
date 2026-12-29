//go:build !ios && !android

package mesh

// allowRuntimeTunnelMTUMutation permits switching TS_DEBUG_MTU between
// vpnTunnelSafeMTU (1200) and friendsGatewayMTU (1280) at run boundaries when
// no tsnet.Server is active. Desktop helpers opt in and out of Friends
// gateways; mobile builds keep the init-time MTU permanently.
const allowRuntimeTunnelMTUMutation = true
