package mesh

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"
)

var (
	rfc1918Net10  = netip.MustParsePrefix("10.0.0.0/8")
	rfc1918Net172 = netip.MustParsePrefix("172.16.0.0/12")
	rfc1918Net192 = netip.MustParsePrefix("192.168.0.0/16")
)

type interfaceTrustDecision struct {
	IfaceIndex    int
	IfaceName     string
	LocalAddrs    []netip.Prefix
	Subnet        netip.Prefix
	GatewayIP     netip.Addr
	GatewayMAC    string
	WinCategory   string // "private" | "domain" | "public" | "" (non-Windows)
	VirtualRouter bool
	FingerprintID string
	Trusted       bool
	Eligible      bool
}

type platformGatewayInfo struct {
	GatewayIP   netip.Addr
	GatewayMAC  string
	WinCategory string
}

// isRFC1918IPv4 reports whether ip is a strict private RFC 1918 IPv4 address
// (excluding loopback, link-local, CGNAT 100.64.0.0/10, multicast, and public IPs).
func isRFC1918IPv4(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if !ip.Is4() || ip.Zone() != "" {
		return false
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || cgnatPrefix.Contains(ip) {
		return false
	}
	return rfc1918Net10.Contains(ip) || rfc1918Net172.Contains(ip) || rfc1918Net192.Contains(ip)
}

func remoteIPInSubnet(ip net.IP, subnet netip.Prefix) bool {
	if len(ip) == 0 || !subnet.IsValid() {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	return isRFC1918IPv4(addr) && subnet.Contains(addr)
}

func remoteAddrInSubnet(remoteAddr string, subnet netip.Prefix) bool {
	if !subnet.IsValid() {
		return false
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return isRFC1918IPv4(addr) && subnet.Contains(addr)
}

func isExcludedInterfaceName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return true
	}
	// Exact "lo" or numbered loopback ("lo0", "lo1", ...) without excluding
	// Windows "Local Area Connection".
	if lower == "lo" || (strings.HasPrefix(lower, "lo") && len(lower) > 2 && lower[2] >= '0' && lower[2] <= '9') {
		return true
	}
	// Exclude Linux container veth* pairs without rejecting Windows external
	// Hyper-V switches named "vEthernet (...)".
	if strings.HasPrefix(lower, "veth") && !strings.HasPrefix(lower, "vethernet") {
		return true
	}
	excludedPrefixes := []string{
		"utun", "tun", "tap", "wg", "tailscale", "ts",
		"cloudflarewarp", "warp", "zt", "nordlynx", "mullvad",
		"ppp", "ipsec", "gif", "stf", "awdl", "llw", "anpi",
		"docker", "br-", "virbr", "cni", "flannel",
		"podman", "kube", "calico", "cilium", "vboxnet", "vmnet",
		"lxcbr", "incusbr", "vethernet (wsl)", "vethernet (default switch)",
	}
	for _, prefix := range excludedPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	if strings.Contains(lower, "hyper-v") || strings.Contains(lower, "wsl") || strings.Contains(lower, "virtualbox") || strings.Contains(lower, "vmware") || strings.Contains(lower, "loopback") {
		return true
	}
	return false
}

// localIPForSubnet returns the local IPv4 address from addrs that belongs to
// subnet (so multi-address interfaces always bind the address matching their
// gateway subnet rather than blindly binding addrs[0]).
func localIPForSubnet(addrs []netip.Prefix, subnet netip.Prefix) (netip.Addr, bool) {
	if len(addrs) == 0 {
		return netip.Addr{}, false
	}
	if subnet.IsValid() {
		for _, p := range addrs {
			ip := p.Addr().Unmap()
			if ip.Is4() && subnet.Contains(ip) {
				return ip, true
			}
		}
	}
	ip := addrs[0].Addr().Unmap()
	if !ip.Is4() {
		return netip.Addr{}, false
	}
	return ip, true
}

// normalizeMAC validates and lowercases a 6-byte Ethernet MAC address,
// rejecting all-zeros, broadcast, and multicast addresses.
func normalizeMAC(raw string) (string, bool) {
	cleaned := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(raw), "-", ":"))
	hw, err := net.ParseMAC(cleaned)
	if err != nil || len(hw) != 6 {
		return "", false
	}
	allZero := true
	allFF := true
	for _, b := range hw {
		if b != 0x00 {
			allZero = false
		}
		if b != 0xff {
			allFF = false
		}
	}
	if allZero || allFF || hw[0]&0x01 != 0 {
		return "", false
	}
	return hw.String(), true
}

// isVirtualRouterMAC reports whether mac matches standard shared virtual router
// MAC OUIs (VRRP, HSRP v1/v2, GLBP).
func isVirtualRouterMAC(mac string) bool {
	return strings.HasPrefix(mac, "00:00:5e:00:01:") || // VRRP IPv4
		strings.HasPrefix(mac, "00:00:0c:07:ac:") || // HSRP v1
		strings.HasPrefix(mac, "00:00:0c:9f:f") || // HSRP v2
		strings.HasPrefix(mac, "00:07:b4:00:") // GLBP
}

func lanNetworkFingerprint(localSalt []byte, mac string, gwIP netip.Addr, subnet netip.Prefix) string {
	h := sha256.New()
	h.Write(localSalt)
	h.Write([]byte("noli-lan-net-v1"))
	h.Write([]byte(mac))
	h.Write([]byte("|"))
	h.Write([]byte(gwIP.Unmap().String()))
	h.Write([]byte("|"))
	h.Write([]byte(subnet.Masked().String()))
	return hex.EncodeToString(h.Sum(nil))
}

func nudgeGatewayARP(gwIP netip.Addr) {
	if !gwIP.IsValid() || !gwIP.Unmap().Is4() {
		return
	}
	conn, err := net.DialTimeout("udp4", net.JoinHostPort(gwIP.Unmap().String(), "53"), 50*time.Millisecond)
	if err != nil {
		return
	}
	_, _ = conn.Write([]byte{0})
	_ = conn.Close()
}

// evaluateLANInterfacesWithContext evaluates physical interfaces on this host
// using zero-permission gateway L2 MAC + gateway IP + subnet fingerprinting
// (plus Windows NLM Public/Private/Domain profile on Windows).
func evaluateLANInterfacesWithContext(ctx context.Context, localSalt []byte, trusted []TrustedNetwork) []interfaceTrustDecision {
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) == 0 {
		return nil
	}

	type candIface struct {
		iface      net.Interface
		localAddrs []netip.Prefix
	}
	var cands []candIface
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagPointToPoint != 0 {
			continue
		}
		// Reject interfaces that aren't running when FlagRunning is exposed.
		if iface.Flags&net.FlagRunning == 0 {
			continue
		}
		if isExcludedInterfaceName(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		var v4 []netip.Prefix
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if !isRFC1918IPv4(addr) {
				continue
			}
			ones, bits := ipNet.Mask.Size()
			if bits == 128 && ones >= 96 {
				ones -= 96
				bits = 32
			}
			if bits != 32 || ones < 8 || ones > 30 {
				continue
			}
			v4 = append(v4, netip.PrefixFrom(addr, ones))
		}
		if len(v4) == 0 {
			continue
		}
		cands = append(cands, candIface{iface: iface, localAddrs: v4})
	}
	if len(cands) == 0 {
		return nil
	}

	gwByIface := platformInterfaceGateways()
	// Cold ARP handling: if any physical interface has a gateway IP but an
	// absent/incomplete ARP entry, nudge gateway:53 and re-read at 300 ms and
	// 1.2 s (cancellable by ctx).
	needsNudge := func(gws map[int]platformGatewayInfo) []netip.Addr {
		var missing []netip.Addr
		for _, c := range cands {
			if info, ok := gws[c.iface.Index]; ok && info.GatewayIP.IsValid() && info.GatewayMAC == "" {
				missing = append(missing, info.GatewayIP)
			}
		}
		return missing
	}
	if missing := needsNudge(gwByIface); len(missing) > 0 {
		for _, ip := range missing {
			nudgeGatewayARP(ip)
		}
		for _, wait := range []time.Duration{300 * time.Millisecond, 900 * time.Millisecond} {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}
			gwByIface = platformInterfaceGateways()
			if len(needsNudge(gwByIface)) == 0 {
				break
			}
		}
	}

	trustedSet := make(map[string]TrustedNetwork, len(trusted))
	for _, tn := range trusted {
		trustedSet[tn.ID] = tn
	}

	var decisions []interfaceTrustDecision
	for _, c := range cands {
		info, hasGW := gwByIface[c.iface.Index]
		if !hasGW || !info.GatewayIP.IsValid() {
			continue
		}
		gwIP := info.GatewayIP.Unmap()
		if !gwIP.Is4() {
			continue
		}
		// Pick the local RFC 1918 prefix containing the gateway (or first prefix).
		subnet := c.localAddrs[0].Masked()
		for _, pfx := range c.localAddrs {
			if pfx.Contains(gwIP) {
				subnet = pfx.Masked()
				break
			}
		}
		mac, validMAC := normalizeMAC(info.GatewayMAC)
		vr := validMAC && isVirtualRouterMAC(mac)
		var fpID string
		if validMAC {
			fpID = lanNetworkFingerprint(localSalt, mac, gwIP, subnet)
		}
		tn, isTrusted := trustedSet[fpID]
		// Fail closed:
		// - Must have valid non-zero gateway MAC and computed FingerprintID.
		// - Windows "public" unconditionally overrides any remembered trust.
		// - Virtual router MACs only become eligible if explicitly trusted with VirtualRouter acknowledged.
		eligible := validMAC && fpID != "" && isTrusted && info.WinCategory != "public" && (!vr || tn.VirtualRouter)
		decisions = append(decisions, interfaceTrustDecision{
			IfaceIndex:    c.iface.Index,
			IfaceName:     c.iface.Name,
			LocalAddrs:    c.localAddrs,
			Subnet:        subnet,
			GatewayIP:     gwIP,
			GatewayMAC:    mac,
			WinCategory:   info.WinCategory,
			VirtualRouter: vr,
			FingerprintID: fpID,
			Trusted:       isTrusted,
			Eligible:      eligible,
		})
	}
	sort.Slice(decisions, func(i, j int) bool {
		if decisions[i].IfaceIndex != decisions[j].IfaceIndex {
			return decisions[i].IfaceIndex < decisions[j].IfaceIndex
		}
		return decisions[i].IfaceName < decisions[j].IfaceName
	})
	return decisions
}

func decisionsToCandidates(decisions []interfaceTrustDecision) []LANNetworkCandidate {
	if len(decisions) == 0 {
		return nil
	}
	out := make([]LANNetworkCandidate, 0, len(decisions))
	for _, d := range decisions {
		if d.FingerprintID == "" {
			continue
		}
		out = append(out, LANNetworkCandidate{
			ID:            d.FingerprintID,
			IfaceName:     d.IfaceName,
			Subnet:        d.Subnet.String(),
			GatewayIP:     d.GatewayIP.String(),
			WinCategory:   d.WinCategory,
			VirtualRouter: d.VirtualRouter,
			Trusted:       d.Trusted,
			Eligible:      d.Eligible,
		})
	}
	return out
}
