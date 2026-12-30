package mesh

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"unicode"

	"tailscale.com/net/netmon"
)

// Network is the device network as the app's platform callbacks report it
// (Android ConnectivityManager/LinkProperties, iOS NWPathMonitor). The embedded
// node keeps its own sockets; this only tells its network monitor what the OS
// hides from it or reports late. Nothing here is invented: an empty report
// means no network, never a placeholder interface.
type Network struct {
	// Interfaces is the complete interface list. Required on Android, where
	// apps cannot enumerate interfaces themselves (SDK 30+); must be nil on
	// every other platform, which enumerate the OS list. An empty, non-nil
	// list reports that no interface exists.
	Interfaces []NetworkInterface
	// DefaultInterface names the interface carrying the default route, or ""
	// when there is none. Android only; other platforms, including iOS, read
	// the routing table and require "".
	DefaultInterface string
	// Gateway is the default route's gateway IP address from LinkProperties,
	// or "" when unknown (for example cellular). Android only.
	Gateway string
}

// NetworkInterface is one interface of Network.Interfaces. MTU is the value
// the platform reports, 0 to 2^31-1 (65536 on loopback).
type NetworkInterface struct {
	Name         string
	Index        int
	MTU          int
	Up           bool
	Broadcast    bool
	Loopback     bool
	PointToPoint bool
	Multicast    bool
	// Addrs are the interface's addresses with prefix length, without zones.
	Addrs []netip.Prefix
}

// maxInterfaceMTU is the largest MTU a platform can report: the kernel's
// ifr_mtu and Java's NetworkInterface.getMTU are 32-bit signed ints. Real
// values above 65535 exist (Linux and Android loopback report 65536; virtual
// and jumbo-frame interfaces go higher), so only values no platform can
// produce are refused.
const maxInterfaceMTU = 1<<31 - 1

const (
	maxNetworkInterfaces = 256
	maxInterfaceAddrs    = 64
	maxInterfaceName     = 64
)

var (
	// ErrInvalidNetwork marks a network report that is malformed or not
	// accepted on this platform.
	ErrInvalidNetwork = errors.New("invalid network report")
	// ErrNetworkUnknown is returned by Enable and Resume on platforms whose
	// interface list comes from the app (Android) until the app reported it.
	ErrNetworkUnknown = errors.New("report the device network before connecting")
)

type invalidNetwork string

func (e invalidNetwork) Error() string        { return string(e) }
func (e invalidNetwork) Is(target error) bool { return target == ErrInvalidNetwork }

// networkPlatform is what the pinned Tailscale netmon accepts from an app on
// this OS. It is chosen at build time (platform_network_*.go).
type networkPlatform struct {
	// hostInterfaces: netmon reads interfaces only from the app's report. The
	// getter is registered at package initialization, before any node exists.
	hostInterfaces bool
	// gateway: a default-gateway hook exists.
	gateway bool
	// defaultRoute records the reported default route; nil where netmon reads
	// it from the OS.
	defaultRoute func(ifName, gateway string)
}

var reported struct {
	mu         sync.Mutex
	known      bool
	interfaces []netmon.Interface
	digest     [sha256.Size]byte
	gen        uint64
}

var errInterfacesUnknown = errors.New("the app has not reported network interfaces")

// reportedInterfaces is the netmon interface getter on hostInterfaces
// platforms. Before the first report it fails instead of inventing a list;
// netmon then sees no usable interface.
func reportedInterfaces() ([]netmon.Interface, error) {
	reported.mu.Lock()
	defer reported.mu.Unlock()
	if !reported.known {
		return nil, errInterfacesUnknown
	}
	return append([]netmon.Interface(nil), reported.interfaces...), nil
}

func networkReady() error {
	if !platform.hostInterfaces {
		return nil
	}
	reported.mu.Lock()
	defer reported.mu.Unlock()
	if !reported.known {
		return ErrNetworkUnknown
	}
	return nil
}

func validName(name string) bool {
	if name == "" || len(name) > maxInterfaceName {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.IsSpace(r) || r == unicode.ReplacementChar {
			return false
		}
	}
	return true
}

// convert validates a report against the platform and builds netmon's list.
func (p networkPlatform) convert(n Network) ([]netmon.Interface, error) {
	if n.DefaultInterface != "" && (p.defaultRoute == nil || !validName(n.DefaultInterface)) {
		return nil, invalidNetwork("default interface is not accepted here or is malformed")
	}
	if n.Gateway != "" {
		addr, err := netip.ParseAddr(n.Gateway)
		if !p.gateway || err != nil || addr.Zone() != "" || addr.IsUnspecified() {
			return nil, invalidNetwork("default gateway is not accepted here or is not an IP address")
		}
	}
	if !p.hostInterfaces {
		if n.Interfaces != nil {
			return nil, invalidNetwork("this platform reads network interfaces itself")
		}
		return nil, nil
	}
	if n.Interfaces == nil {
		return nil, invalidNetwork("network interfaces are required on this platform")
	}
	if len(n.Interfaces) > maxNetworkInterfaces {
		return nil, invalidNetwork("too many network interfaces")
	}
	names, indexes := map[string]bool{}, map[int]bool{}
	list := make([]netmon.Interface, 0, len(n.Interfaces))
	for _, in := range n.Interfaces {
		if !validName(in.Name) || in.Index <= 0 || in.MTU < 0 || in.MTU > maxInterfaceMTU {
			return nil, invalidNetwork("network interface needs a name, a positive index and a valid MTU")
		}
		if names[in.Name] || indexes[in.Index] {
			return nil, invalidNetwork("duplicate network interface")
		}
		names[in.Name], indexes[in.Index] = true, true
		if len(in.Addrs) > maxInterfaceAddrs {
			return nil, invalidNetwork("too many interface addresses")
		}
		var flags net.Flags
		if in.Up {
			flags |= net.FlagUp | net.FlagRunning
		}
		if in.Broadcast {
			flags |= net.FlagBroadcast
		}
		if in.Loopback {
			flags |= net.FlagLoopback
		}
		if in.PointToPoint {
			flags |= net.FlagPointToPoint
		}
		if in.Multicast {
			flags |= net.FlagMulticast
		}
		addrs := make([]net.Addr, 0, len(in.Addrs))
		for _, prefix := range in.Addrs {
			if !prefix.IsValid() {
				return nil, invalidNetwork("interface address must be a valid IP prefix")
			}
			addr := prefix.Addr()
			addrs = append(addrs, &net.IPNet{IP: net.IP(addr.AsSlice()), Mask: net.CIDRMask(prefix.Bits(), addr.BitLen())})
		}
		list = append(list, netmon.Interface{
			Interface: &net.Interface{Index: in.Index, MTU: in.MTU, Name: in.Name, Flags: flags},
			AltAddrs:  addrs,
		})
	}
	if n.DefaultInterface != "" && !names[n.DefaultInterface] {
		return nil, invalidNetwork("default interface is not in the interface list")
	}
	return list, nil
}

// testHookBeforePublish runs, in tests only, just before a report is
// published, to force interleavings with run start-up and other reports.
var testHookBeforePublish func()

// networkDigest hashes all Android-reported fields in canonical order without
// mutating caller-owned slices.
func networkDigest(n Network) [sha256.Size]byte {
	h := sha256.New()
	var buf [8]byte
	putUint64 := func(v uint64) {
		binary.LittleEndian.PutUint64(buf[:], v)
		h.Write(buf[:])
	}
	putBytes := func(b []byte) {
		putUint64(uint64(len(b)))
		h.Write(b)
	}
	putString := func(s string) {
		putUint64(uint64(len(s)))
		h.Write([]byte(s))
	}

	putString(n.DefaultInterface)
	putString(n.Gateway)

	ifaces := slices.Clone(n.Interfaces)
	slices.SortFunc(ifaces, func(a, b NetworkInterface) int {
		return cmp.Compare(a.Index, b.Index)
	})
	putUint64(uint64(len(ifaces)))
	for _, in := range ifaces {
		putUint64(uint64(in.Index))
		putString(in.Name)
		putUint64(uint64(in.MTU))
		var flags byte
		if in.Up {
			flags |= 1 << 0
		}
		if in.Broadcast {
			flags |= 1 << 1
		}
		if in.Loopback {
			flags |= 1 << 2
		}
		if in.PointToPoint {
			flags |= 1 << 3
		}
		if in.Multicast {
			flags |= 1 << 4
		}
		h.Write([]byte{flags})
		addrs := slices.Clone(in.Addrs)
		slices.SortFunc(addrs, func(a, b netip.Prefix) int {
			if c := a.Addr().Compare(b.Addr()); c != 0 {
				return c
			}
			return cmp.Compare(a.Bits(), b.Bits())
		})
		putUint64(uint64(len(addrs)))
		for _, prefix := range addrs {
			putBytes(prefix.Addr().AsSlice())
			putUint64(uint64(prefix.Bits()))
		}
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return sum
}

// setNetwork publishes the report (process-wide, like netmon itself) and
// makes a running node re-read the network now. Publication and the choice
// of run to kick happen under h.mu, which every run start takes to install
// itself: a run that starts later reads the new report in Start, and a run
// that already exists is kicked (a kick during Start is replayed). The
// interface list and default route of one report are published together
// under reported.mu, so concurrent reports never mix. Lock order:
// r.networkMu (Android only), then h.mu, then reported.mu.
func (h *Node) setNetwork(n Network) error {
	list, err := platform.convert(n)
	if err != nil {
		return err
	}
	var digest [sha256.Size]byte
	if platform.hostInterfaces {
		digest = networkDigest(n)
	}
	h.mu.Lock()
	if h.closed {
		h.mu.unlockQuiet()
		return ErrClosed
	}
	if testHookBeforePublish != nil {
		testHookBeforePublish()
	}
	reported.mu.Lock()
	r := h.run
	var gen, epoch uint64
	if r != nil {
		epoch = r.networkEpoch
	}
	if platform.hostInterfaces && reported.known && reported.digest == digest {
		gen = reported.gen
		if r == nil || r.notifiedGen == gen {
			reported.mu.Unlock()
			h.mu.unlockQuiet()
			return nil
		}
		reported.mu.Unlock()
		h.mu.unlockQuiet()
	} else {
		if platform.hostInterfaces {
			reported.known, reported.interfaces = true, list
			reported.digest = digest
			reported.gen++
			gen = reported.gen
		}
		if platform.defaultRoute != nil {
			platform.defaultRoute(n.DefaultInterface, n.Gateway)
		}
		reported.mu.Unlock()
		h.mu.unlockQuiet()
		if r == nil {
			return nil
		}
	}
	if !platform.hostInterfaces {
		// Clear stale LAN peers on network change and re-evaluate LAN trust on desktop.
		h.onNetworkChanged(r)
		h.mu.Lock()
		tsBackend := r.tsBackendLocked()
		h.mu.unlockQuiet()
		if tsBackend == nil {
			return nil
		}
		return tsBackend.networkChanged()
	}
	h.onNetworkChanged(r)
	r.networkMu.Lock()
	defer r.networkMu.Unlock()
	h.mu.Lock()
	reported.mu.Lock()
	if r.notifiedGen >= gen && r.networkEpoch == epoch {
		reported.mu.Unlock()
		h.mu.unlockQuiet()
		return nil
	}
	curGen := reported.gen
	curEpoch := r.networkEpoch
	tsBackend := r.tsBackendLocked()
	reported.mu.Unlock()
	h.mu.unlockQuiet()
	if tsBackend == nil {
		return nil
	}
	if err := tsBackend.networkChanged(); err != nil {
		return err
	}
	h.mu.Lock()
	if r.networkEpoch == curEpoch && curGen > r.notifiedGen {
		r.notifiedGen = curGen
	}
	h.mu.unlockQuiet()
	return nil
}
