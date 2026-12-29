//go:build unix

package mesh

import (
	"context"
	"crypto/sha256"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/net/netmon"
	"tailscale.com/util/eventbus"
)

// pinnedTailscale is the only tailscale.com version whose tsnet.Server.Sys,
// tsd.System.NetMon, netmon.Monitor.InjectEvent and netmon interface/route
// hooks were read and exercised for the network change hooks (README.md,
// "Network change hooks"). Moving the pin means re-reading those APIs,
// rerunning this test and repeating the Android roaming device check.
const pinnedTailscale = "v1.106.8"

type routeReport struct{ ifName, gateway string }

// appInterfaces makes the test binary's one interface getter read the app's report.
var appInterfaces atomic.Bool

// netmon keeps its getter in a plain global, which a closed node's last goroutine
// may still have read, so registering one per test is a data race. Register once,
// before any node runs, and switch it; off, it reads what netmon would without it.
func init() {
	if platform.hostInterfaces {
		return
	}
	netmon.RegisterInterfaceGetter(func() ([]netmon.Interface, error) {
		if appInterfaces.Load() {
			return reportedInterfaces()
		}
		list, err := net.Interfaces()
		if err != nil {
			return nil, err
		}
		interfaces := make([]netmon.Interface, len(list))
		for i := range list {
			interfaces[i].Interface = &list[i]
		}
		return interfaces, nil
	})
}

// useAppInterfaces makes this process behave like Android: netmon reads the
// app-reported interfaces, and default-route reports are recorded.
func useAppInterfaces(t *testing.T) *[]routeReport {
	t.Helper()
	var mu sync.Mutex
	routes := &[]routeReport{}
	saved := platform
	platform = networkPlatform{hostInterfaces: true, gateway: true, defaultRoute: func(ifName, gateway string) {
		mu.Lock()
		*routes = append(*routes, routeReport{ifName, gateway})
		mu.Unlock()
	}}
	appInterfaces.Store(true)
	resetReported()
	t.Cleanup(func() {
		platform = saved
		appInterfaces.Store(false)
		resetReported()
	})
	return routes
}

func resetReported() {
	reported.mu.Lock()
	reported.known, reported.interfaces, reported.digest = false, nil, [sha256.Size]byte{}
	reported.gen++
	reported.mu.Unlock()
}

func wlan(name string, index int, addr string) NetworkInterface {
	return NetworkInterface{Name: name, Index: index, MTU: 1500, Up: true, Broadcast: true, Multicast: true,
		Addrs: []netip.Prefix{netip.MustParsePrefix(addr)}}
}

func TestNetworkReportIsValidatedAgainstThePlatform(t *testing.T) {
	android := networkPlatform{hostInterfaces: true, gateway: true, defaultRoute: func(string, string) {}}
	desktop := networkPlatform{} // also iOS: it reads the routing table itself

	list, err := android.convert(Network{Interfaces: []NetworkInterface{
		{Name: "wlan0", Index: 30, MTU: 1500, Up: true, Multicast: true, Addrs: []netip.Prefix{
			netip.MustParsePrefix("192.168.50.7/24"), netip.MustParsePrefix("2001:db8::7/64")}},
		{Name: "rmnet0", Index: 31, MTU: 1400},
	}, DefaultInterface: "wlan0", Gateway: "192.168.50.1"})
	if err != nil {
		t.Fatal(err)
	}
	addrs, _ := list[0].Addrs()
	if len(list) != 2 || !list[0].IsUp() || list[1].IsUp() || len(addrs) != 2 || addrs[0].String() != "192.168.50.7/24" || addrs[1].String() != "2001:db8::7/64" {
		t.Fatalf("report not carried faithfully: %+v %v", list, addrs)
	}
	if empty, err := android.convert(Network{Interfaces: []NetworkInterface{}}); err != nil || empty == nil || len(empty) != 0 {
		t.Fatal("an honest empty report (no network) was refused", err)
	}

	for name, c := range map[string]struct {
		p networkPlatform
		n Network
	}{
		"android without list":        {android, Network{}},
		"android unnamed":             {android, Network{Interfaces: []NetworkInterface{{Index: 1}}}},
		"android zero index":          {android, Network{Interfaces: []NetworkInterface{{Name: "a"}}}},
		"android control in name":     {android, Network{Interfaces: []NetworkInterface{{Name: "a\n", Index: 1}}}},
		"android duplicate name":      {android, Network{Interfaces: []NetworkInterface{{Name: "a", Index: 1}, {Name: "a", Index: 2}}}},
		"android duplicate index":     {android, Network{Interfaces: []NetworkInterface{{Name: "a", Index: 1}, {Name: "b", Index: 1}}}},
		"android negative mtu":        {android, Network{Interfaces: []NetworkInterface{{Name: "a", Index: 1, MTU: -1}}}},
		"android mtu beyond int32":    {android, Network{Interfaces: []NetworkInterface{{Name: "a", Index: 1, MTU: 1 << 31}}}},
		"android invalid prefix":      {android, Network{Interfaces: []NetworkInterface{{Name: "a", Index: 1, Addrs: []netip.Prefix{{}}}}}},
		"android default not in list": {android, Network{Interfaces: []NetworkInterface{}, DefaultInterface: "wlan0"}},
		"android gateway not an IP":   {android, Network{Interfaces: []NetworkInterface{}, Gateway: "router"}},
		"android unspecified gateway": {android, Network{Interfaces: []NetworkInterface{}, Gateway: "0.0.0.0"}},
		"desktop gateway":             {desktop, Network{Gateway: "192.168.1.1"}},
		"desktop default interface":   {desktop, Network{DefaultInterface: "en0"}},
		"desktop list":                {desktop, Network{Interfaces: []NetworkInterface{}}},
		"android too many addresses":  {android, Network{Interfaces: []NetworkInterface{{Name: "a", Index: 1, Addrs: make([]netip.Prefix, maxInterfaceAddrs+1)}}}},
		"android too many interfaces": {android, Network{Interfaces: make([]NetworkInterface, maxNetworkInterfaces+1)}},
	} {
		if _, err := c.p.convert(c.n); !errors.Is(err, ErrInvalidNetwork) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := desktop.convert(Network{}); err != nil {
		t.Fatal("empty desktop report refused", err)
	}
}

// Where the app owns the interface list, the node must not start before the
// app reported it, and a rejected report changes nothing.
func TestAppInterfacesAreRequiredAndKeptOnBadReports(t *testing.T) {
	routes := useAppInterfaces(t)
	network := newNetwork()
	h, err := OpenController(filepath.Join(privateTemp(t), "state"), "phone")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	var built int
	backend := &testBackend{network: network, id: "phone"}
	h.newBackend = func() networkBackend { built++; return backend }

	if _, err := netmon.GetInterfaceList(); err == nil {
		t.Fatal("netmon got interfaces the app never reported")
	}
	if err := h.Enable(false); !errors.Is(err, ErrNetworkUnknown) {
		t.Fatal("enabled before the network was reported", err)
	}
	if err := h.Resume(); err != nil {
		t.Fatal("resume of a disabled node", err)
	}
	if built != 0 || h.Status().State != "disabled" {
		t.Fatal("a node started without a network report")
	}

	good := Network{Interfaces: []NetworkInterface{wlan("wlan0", 30, "192.168.50.7/24")}, DefaultInterface: "wlan0", Gateway: "192.168.50.1"}
	if err := h.SetNetwork(good); err != nil {
		t.Fatal(err)
	}
	if err := h.SetNetwork(Network{Interfaces: []NetworkInterface{{Name: "", Index: 1}}, DefaultInterface: "x"}); !errors.Is(err, ErrInvalidNetwork) {
		t.Fatal("bad report accepted", err)
	}
	list, err := netmon.GetInterfaceList()
	if err != nil || len(list) != 1 || list[0].Name != "wlan0" {
		t.Fatalf("last good report lost: %v %v", list, err)
	}
	if len(*routes) != 1 || (*routes)[0] != (routeReport{"wlan0", "192.168.50.1"}) {
		t.Fatalf("default route reports %v", *routes)
	}
	if backend.kicks.Load() != 0 {
		t.Fatal("kicked a node that is not running")
	}
	if err := h.Enable(false); err != nil || built != 1 {
		t.Fatal("enable after the report", err, built)
	}
	await(t, func() bool { return h.Status().State == "online" })
	// No network at all is a valid report; it reaches the running node.
	if err := h.SetNetwork(Network{Interfaces: []NetworkInterface{}}); err != nil || backend.kicks.Load() != 1 {
		t.Fatal("offline report did not reach the running node", err, backend.kicks.Load())
	}
	if (*routes)[1] != (routeReport{"", ""}) {
		t.Fatal("loss of the default network was not reported", *routes)
	}
	h.Close()
	if err := h.SetNetwork(good); !errors.Is(err, ErrClosed) {
		t.Fatal("report accepted after close", err)
	}
}

// TestPinnedTailscaleNetworkHooks is the pin-and-test check for the
// unstable path tsnet.Server.Sys().NetMon -> Monitor.InjectEvent and for
// netmon.RegisterInterfaceGetter. It runs a real embedded node (control is
// unreachable; nothing enrols) and fails on any other tailscale.com version.
func TestPinnedTailscaleNetworkHooks(t *testing.T) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("no build info")
	}
	version := ""
	for _, dep := range info.Deps {
		if dep.Path == "tailscale.com" {
			version = dep.Version
			if dep.Replace != nil {
				version = "replaced"
			}
		}
	}
	if version != pinnedTailscale {
		t.Fatalf("tailscale.com %s: the network hooks were verified only against %s; re-read tsnet.Server.Sys, tsd.System.NetMon and net/netmon, rerun this test and the Android roaming check before moving the pin", version, pinnedTailscale)
	}

	// Negative control for the assertion below: a monitor without the app
	// getter sees the OS interfaces, never the reported one.
	if !platform.hostInterfaces {
		bus := eventbus.New()
		monitor, err := netmon.New(bus, t.Logf)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := monitor.InterfaceState().Interface["wlan0-noli-test"]; ok || len(monitor.InterfaceState().Interface) == 0 {
			t.Fatal("OS monitor did not read OS interfaces")
		}
		monitor.Close()
		bus.Close()
	}

	useAppInterfaces(t)
	h, err := OpenController(filepath.Join(privateTemp(t), "state"), "pin")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	backend := newTailscaleBackend(h.store.dir, "pin").(*tailscaleBackend)
	backend.server.ControlURL = "http://127.0.0.1:9" // nothing listens; never enrols
	h.newBackend = func() networkBackend { return backend }
	first := Network{Interfaces: []NetworkInterface{wlan("wlan0-noli-test", 30, "192.168.50.7/24")}, DefaultInterface: "wlan0-noli-test", Gateway: "192.168.50.1"}
	if err := h.SetNetwork(first); err != nil {
		t.Fatal(err)
	}
	if err := h.Enable(false); err != nil {
		t.Fatal(err)
	}
	await10 := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal(what)
			}
		}
	}
	await10("embedded node did not start", func() bool {
		backend.mu.RLock()
		defer backend.mu.RUnlock()
		return backend.started
	})
	monitor, ok := backend.server.Sys().NetMon.GetOK()
	if !ok {
		t.Fatal("pinned tsnet no longer exposes its monitor via Sys().NetMon")
	}
	ms, ok := backend.server.Sys().MagicSock.GetOK()
	if !ok || ms == nil {
		t.Fatal("pinned tsnet no longer exposes MagicSock via Sys().MagicSock")
	}
	if port := ms.LocalPort(); port == 0 {
		t.Fatal("pinned tsnet MagicSock.LocalPort() returned 0 after Start")
	}
	// The getter was in place before Start: the node's own monitor has read
	// the reported list from its first read, and nothing from the OS.
	if s := monitor.InterfaceState(); len(s.Interface) != 1 || s.Interface["wlan0-noli-test"].Interface == nil {
		t.Fatalf("running node's monitor ignored the reported interfaces: %v", s)
	}
	changes := make(chan *netmon.ChangeDelta, 16)
	unregister := monitor.RegisterChangeCallback(func(d *netmon.ChangeDelta) { changes <- d })
	defer unregister()

	second := Network{Interfaces: []NetworkInterface{wlan("rmnet0-noli-test", 31, "10.20.30.40/32")}, DefaultInterface: "rmnet0-noli-test"}
	moved := func(d *netmon.ChangeDelta) bool {
		_, now := d.CurrentState().Interface["rmnet0-noli-test"]
		_, before := d.CurrentState().Interface["wlan0-noli-test"]
		return now && !before
	}
	// Negative control: the new report alone, without the kick, is not seen
	// (Android's monitor would wait for its 10-minute poll). Desktop
	// monitors also re-read on OS routing events, which can land in the
	// window by chance, so a surfaced change is retried from a restored
	// state; only a change surfacing in every attempt (publication itself
	// notifying the monitor) fails.
	secondList, err := platform.convert(second)
	if err != nil {
		t.Fatal(err)
	}
	firstList, err := platform.convert(first)
	if err != nil {
		t.Fatal(err)
	}
	publishOnly := func(list []netmon.Interface) {
		reported.mu.Lock()
		reported.interfaces = list
		reported.mu.Unlock()
	}
	quietWithoutKick := func() bool {
		publishOnly(secondList)
		quiet := time.After(1500 * time.Millisecond)
		for {
			select {
			case d := <-changes:
				if moved(d) {
					return false
				}
			case <-quiet:
				return true
			}
		}
	}
	const attempts = 5
	for attempt := 1; ; attempt++ {
		if quietWithoutKick() {
			break
		}
		if attempt == attempts {
			t.Fatalf("interface change surfaced without the kick in all %d attempts; publication itself notifies the monitor", attempts)
		}
		t.Logf("attempt %d: an OS network event re-read the report; restoring and retrying", attempt)
		publishOnly(firstList)
		monitor.InjectEvent()
		for restored := time.After(10 * time.Second); ; {
			if _, back := monitor.InterfaceState().Interface["wlan0-noli-test"]; back {
				break
			}
			select {
			case <-changes:
			case <-restored:
				t.Fatal("could not restore the first report")
			}
		}
		for drained := false; !drained; {
			select {
			case <-changes:
			case <-time.After(200 * time.Millisecond):
				drained = true
			}
		}
	}
	start := time.Now()
	if err := h.SetNetwork(second); err != nil {
		t.Fatal(err)
	}
	for deadline := time.After(10 * time.Second); ; {
		select {
		case d := <-changes:
			if moved(d) {
				// Subscribers (magicsock, control) act on these: a moved
				// address set is a major link change. The host's routing
				// table, not the report, names the default route here, so
				// RebindLikelyRequired is asserted on Android only.
				if !d.InterfaceIPsChanged || (runtime.GOOS == "android" && !d.RebindLikelyRequired) {
					t.Fatalf("kick did not report a major link change: %+v", d)
				}
				t.Logf("kick delivered the new network in %v", time.Since(start))
				return
			}
		case <-deadline:
			t.Fatal("SetNetwork's kick did not reach the running node's monitor")
		}
	}
}

func TestKickDuringStartIsReplayed(t *testing.T) {
	b := newTailscaleBackend(t.TempDir(), "kick").(*tailscaleBackend)
	if err := b.networkChanged(); err != nil || b.pendingKick {
		t.Fatal("a backend that never started recorded a kick")
	}
	b.initialized = true // Start under way
	if err := b.networkChanged(); err != nil || !b.pendingKick {
		t.Fatal("a kick during Start was dropped", err)
	}
}

// viewBackend records the interface list it sees when it starts and on every
// kick, as a node's monitor reads the getter at Start and on InjectEvent.
type viewBackend struct {
	*testBackend
	mu    sync.Mutex
	views [][]string
}

func (b *viewBackend) read() {
	list, _ := reportedInterfaces()
	var names []string
	for _, in := range list {
		names = append(names, in.Name)
	}
	b.mu.Lock()
	b.views = append(b.views, names)
	b.mu.Unlock()
}
func (b *viewBackend) start(ctx context.Context, interactive bool, update func(string, string)) error {
	b.read()
	return b.testBackend.start(ctx, interactive, update)
}
func (b *viewBackend) networkChanged() error {
	b.read()
	return nil
}
func (b *viewBackend) current() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.views) == 0 {
		return nil
	}
	return b.views[len(b.views)-1]
}

// A report published while a run starts must reach that run: either Start
// reads it or the run is kicked after it is installed.
func TestReportRacingStartReachesTheNewRun(t *testing.T) {
	useAppInterfaces(t)
	t.Cleanup(func() { testHookBeforePublish = nil })
	h, err := OpenController(filepath.Join(privateTemp(t), "state"), "phone")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	network := newNetwork()
	var latest atomic.Pointer[viewBackend]
	h.newBackend = func() networkBackend {
		b := &viewBackend{testBackend: &testBackend{network: network, id: "phone"}}
		latest.Store(b)
		return b
	}
	if err := h.SetNetwork(Network{Interfaces: []NetworkInterface{wlan("wlan0", 30, "192.168.50.7/24")}}); err != nil {
		t.Fatal(err)
	}
	enabled := make(chan error, 1)
	// Start a run in the middle of the next report, and give it every chance
	// to read the old report before the new one is installed.
	testHookBeforePublish = func() {
		testHookBeforePublish = nil
		go func() { enabled <- h.Enable(false) }()
		deadline := time.Now().Add(300 * time.Millisecond)
		for time.Now().Before(deadline) && (latest.Load() == nil || latest.Load().current() == nil) {
			time.Sleep(5 * time.Millisecond)
		}
	}
	if err := h.SetNetwork(Network{Interfaces: []NetworkInterface{wlan("rmnet0", 31, "10.20.30.40/32")}}); err != nil {
		t.Fatal(err)
	}
	if err := <-enabled; err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return h.Status().State == "online" })
	if view := latest.Load().current(); len(view) != 1 || view[0] != "rmnet0" {
		t.Fatalf("the new run is left on a stale network: %v", view)
	}
}

// Two concurrent reports never leave the interface list of one and the
// default route of the other.
func TestConcurrentReportsAreNotMixed(t *testing.T) {
	useAppInterfaces(t)
	var mu sync.Mutex
	route, entered, otherDone := "", make(chan struct{}), make(chan struct{})
	platform.defaultRoute = func(ifName, _ string) {
		if ifName == "a0" {
			close(entered)
			// Give the other report every chance to complete in between.
			select {
			case <-otherDone:
			case <-time.After(300 * time.Millisecond):
			}
		}
		mu.Lock()
		route = ifName
		mu.Unlock()
	}
	h, err := OpenController(filepath.Join(privateTemp(t), "state"), "phone")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	first := make(chan error, 1)
	go func() {
		first <- h.SetNetwork(Network{Interfaces: []NetworkInterface{wlan("a0", 1, "192.168.1.2/24")}, DefaultInterface: "a0"})
	}()
	<-entered
	second := make(chan error, 1)
	go func() {
		second <- h.SetNetwork(Network{Interfaces: []NetworkInterface{wlan("b0", 2, "10.0.0.2/24")}, DefaultInterface: "b0"})
		close(otherDone)
	}()
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if err := <-second; err != nil {
		t.Fatal(err)
	}
	list, err := reportedInterfaces()
	mu.Lock()
	defer mu.Unlock()
	if err != nil || len(list) != 1 || list[0].Name != route {
		t.Fatalf("interfaces from one report, default route %q from another: %v %v", route, list, err)
	}
}

// An Android emulator's real report (Android 36): loopback reports MTU
// 65536; the complete report must accept this kernel-reported MTU
// (noli-mesh-core#11). Real values, including jumbo frames, are carried as
// reported; only values no platform can produce are refused.
func TestAndroidReportKeepsRealInterfaceMTUs(t *testing.T) {
	android := networkPlatform{hostInterfaces: true, gateway: true, defaultRoute: func(string, string) {}}
	report := Network{Interfaces: []NetworkInterface{
		{Name: "lo", Index: 1, MTU: 65536, Up: true, Loopback: true, Addrs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8"), netip.MustParsePrefix("::1/128")}},
		{Name: "eth0", Index: 15, MTU: 1500, Up: true, Broadcast: true, Multicast: true, Addrs: []netip.Prefix{netip.MustParsePrefix("10.0.2.15/24")}},
		{Name: "wlan0", Index: 16, MTU: 1500, Up: true, Broadcast: true, Multicast: true, Addrs: []netip.Prefix{netip.MustParsePrefix("10.0.2.16/24"), netip.MustParsePrefix("fec0::5054:ff:fe12:3456/64")}},
		{Name: "dummy0", Index: 3, MTU: 0},
		{Name: "jumbo0", Index: 4, MTU: 9000, Up: true},
		{Name: "veth0", Index: 5, MTU: maxInterfaceMTU},
	}, DefaultInterface: "wlan0", Gateway: "10.0.2.2"}
	list, err := android.convert(report)
	if err != nil {
		t.Fatal("real Android report refused:", err)
	}
	for i, in := range list {
		if in.Name != report.Interfaces[i].Name || in.MTU != report.Interfaces[i].MTU {
			t.Fatalf("%s: MTU %d, reported %d", in.Name, in.MTU, report.Interfaces[i].MTU)
		}
	}
	// Negative control: one impossible MTU still refuses the report.
	for _, mtu := range []int{-1, maxInterfaceMTU + 1} {
		bad := report
		bad.Interfaces = append([]NetworkInterface(nil), report.Interfaces...)
		bad.Interfaces[0].MTU = mtu
		if _, err := android.convert(bad); !errors.Is(err, ErrInvalidNetwork) {
			t.Fatalf("MTU %d accepted: %v", mtu, err)
		}
	}
}

type hookKickBackend struct {
	*testBackend
	onKick func() error
}

func (b *hookKickBackend) networkChanged() error {
	b.kicks.Add(1)
	if b.onKick != nil {
		return b.onKick()
	}
	return nil
}

func TestAndroidSetNetworkDedupAndEdgeCases(t *testing.T) {
	t.Run("dedup_reordered_does_not_mutate_and_detects_single_field_changes", func(t *testing.T) {
		routes := useAppInterfaces(t)
		network := newNetwork()
		h, err := OpenController(filepath.Join(privateTemp(t), "state"), "phone")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(h.Close)
		backend := &testBackend{network: network, id: "phone"}
		h.newBackend = func() networkBackend { return backend }

		base := Network{
			Interfaces: []NetworkInterface{
				{Name: "rmnet0", Index: 31, MTU: 1400, Up: true, PointToPoint: true, Addrs: []netip.Prefix{
					netip.MustParsePrefix("2001:db8::2/64"),
					netip.MustParsePrefix("10.0.0.2/24"),
				}},
				{Name: "wlan0", Index: 30, MTU: 1500, Up: true, Broadcast: true, Multicast: true, Addrs: []netip.Prefix{
					netip.MustParsePrefix("192.168.50.7/24"),
				}},
			},
			DefaultInterface: "wlan0",
			Gateway:          "192.168.50.1",
		}
		if err := h.SetNetwork(base); err != nil {
			t.Fatal(err)
		}
		if err := h.Enable(false); err != nil {
			t.Fatal(err)
		}
		await(t, func() bool { return h.Status().State == "online" })

		// First report on the new run kicks once (global digest matches, run has not been kicked yet).
		if err := h.SetNetwork(base); err != nil {
			t.Fatal(err)
		}
		if backend.kicks.Load() != 1 || len(*routes) != 1 {
			t.Fatalf("after first active report: kicks=%d routes=%d", backend.kicks.Load(), len(*routes))
		}
		if base.Interfaces[0].Name != "rmnet0" || base.Interfaces[0].Addrs[0].String() != "2001:db8::2/64" {
			t.Fatal("SetNetwork mutated caller-owned non-canonical base slices")
		}

		// Permute both interface order (wlan0 before rmnet0) and rmnet0's address
		// order (IPv4 before IPv6) relative to base: canonical digesting must
		// deduplicate without mutating caller slices.
		reordered := Network{
			Interfaces: []NetworkInterface{
				{Name: "wlan0", Index: 30, MTU: 1500, Up: true, Broadcast: true, Multicast: true, Addrs: []netip.Prefix{
					netip.MustParsePrefix("192.168.50.7/24"),
				}},
				{Name: "rmnet0", Index: 31, MTU: 1400, Up: true, PointToPoint: true, Addrs: []netip.Prefix{
					netip.MustParsePrefix("10.0.0.2/24"),
					netip.MustParsePrefix("2001:db8::2/64"),
				}},
			},
			DefaultInterface: "wlan0",
			Gateway:          "192.168.50.1",
		}
		if err := h.SetNetwork(reordered); err != nil {
			t.Fatal(err)
		}
		if backend.kicks.Load() != 1 || len(*routes) != 1 {
			t.Fatalf("duplicate reordered snapshot was not deduplicated: kicks=%d routes=%d", backend.kicks.Load(), len(*routes))
		}
		if reordered.Interfaces[0].Name != "wlan0" || reordered.Interfaces[1].Addrs[0].String() != "10.0.0.2/24" {
			t.Fatal("SetNetwork mutated caller-owned reordered Interfaces/Addrs slices")
		}

		// Every single-field change must NOT be deduplicated.
		cloneBase := func() Network {
			out := base
			out.Interfaces = append([]NetworkInterface(nil), base.Interfaces...)
			for i := range out.Interfaces {
				out.Interfaces[i].Addrs = append([]netip.Prefix(nil), base.Interfaces[i].Addrs...)
			}
			return out
		}
		mutations := []struct {
			name   string
			mutate func(*Network)
		}{
			{"up_flag", func(n *Network) { n.Interfaces[1].Up = false }},
			{"broadcast_flag", func(n *Network) { n.Interfaces[1].Broadcast = false }},
			{"loopback_flag", func(n *Network) { n.Interfaces[1].Loopback = true }},
			{"p2p_flag", func(n *Network) { n.Interfaces[1].PointToPoint = true }},
			{"multicast_flag", func(n *Network) { n.Interfaces[1].Multicast = false }},
			{"mtu", func(n *Network) { n.Interfaces[1].MTU = 1420 }},
			{"name", func(n *Network) { n.Interfaces[0].Name = "rmnet1" }},
			{"index", func(n *Network) { n.Interfaces[0].Index = 32 }},
			{"gateway", func(n *Network) { n.Gateway = "192.168.50.254" }},
			{"default_iface", func(n *Network) { n.DefaultInterface = "rmnet0" }},
			{"host_ip_same_subnet", func(n *Network) { n.Interfaces[1].Addrs[0] = netip.MustParsePrefix("192.168.50.8/24") }},
			{"prefix_length", func(n *Network) { n.Interfaces[1].Addrs[0] = netip.MustParsePrefix("192.168.50.7/16") }},
			{"ipv4_mapped_ipv6", func(n *Network) {
				n.Interfaces[1].Addrs[0] = netip.PrefixFrom(netip.AddrFrom16([16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 50, 7}), 120)
			}},
		}
		expectedKicks := int32(1)
		for _, tc := range mutations {
			mut := cloneBase()
			tc.mutate(&mut)
			if err := h.SetNetwork(mut); err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			expectedKicks++
			if got := backend.kicks.Load(); got != expectedKicks {
				t.Fatalf("%s was falsely deduplicated: kicks=%d want=%d", tc.name, got, expectedKicks)
			}
			// Reset back to base for next isolated single-field test.
			if err := h.SetNetwork(base); err != nil {
				t.Fatal(err)
			}
			expectedKicks++
		}
	})

	t.Run("overlapping_identical_reports_with_failed_first_kick", func(t *testing.T) {
		useAppInterfaces(t)
		network := newNetwork()
		h, err := OpenController(filepath.Join(privateTemp(t), "state"), "phone")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(h.Close)

		firstEntered := make(chan struct{})
		releaseFirst := make(chan struct{})
		var attempt atomic.Int32
		kickErr := errors.New("injected networkChanged failure")
		backend := &hookKickBackend{
			testBackend: &testBackend{network: network, id: "phone"},
			onKick: func() error {
				if attempt.Add(1) == 1 {
					close(firstEntered)
					<-releaseFirst
					return kickErr
				}
				return nil
			},
		}
		h.newBackend = func() networkBackend { return backend }
		snap := Network{Interfaces: []NetworkInterface{wlan("wlan0", 30, "192.168.50.7/24")}, DefaultInterface: "wlan0"}
		if err := h.SetNetwork(snap); err != nil {
			t.Fatal(err)
		}
		if err := h.Enable(false); err != nil {
			t.Fatal(err)
		}
		await(t, func() bool { return h.Status().State == "online" })

		err1 := make(chan error, 1)
		go func() { err1 <- h.SetNetwork(snap) }()
		<-firstEntered

		err2 := make(chan error, 1)
		go func() { err2 <- h.SetNetwork(snap) }()
		// Ensure second call does not falsely return nil while first is in flight and about to fail.
		select {
		case e := <-err2:
			t.Fatalf("overlapping call returned prematurely while first kick was in flight: %v", e)
		case <-time.After(40 * time.Millisecond):
		}
		close(releaseFirst)
		if e := <-err1; !errors.Is(e, kickErr) {
			t.Fatalf("first call err=%v, want %v", e, kickErr)
		}
		if e := <-err2; e != nil {
			t.Fatalf("second call should have retried and succeeded, got %v", e)
		}
		if backend.kicks.Load() != 2 {
			t.Fatalf("kicks=%d, want 2", backend.kicks.Load())
		}
		// Now that second succeeded, a third identical call deduplicates.
		if err := h.SetNetwork(snap); err != nil || backend.kicks.Load() != 2 {
			t.Fatalf("third identical call was not deduplicated: err=%v kicks=%d", err, backend.kicks.Load())
		}
	})

	t.Run("overlapping_A_B_A_delivers_final_A", func(t *testing.T) {
		useAppInterfaces(t)
		network := newNetwork()
		h, err := OpenController(filepath.Join(privateTemp(t), "state"), "phone")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(h.Close)

		var mu sync.Mutex
		var seen [][]string
		firstStarted := make(chan struct{})
		releaseFirst := make(chan struct{})
		var kicks atomic.Int32
		backend := &hookKickBackend{
			testBackend: &testBackend{network: network, id: "phone"},
			onKick: func() error {
				if kicks.Add(1) == 1 {
					close(firstStarted)
					<-releaseFirst
				}
				list, _ := reportedInterfaces()
				var names []string
				for _, in := range list {
					names = append(names, in.Name)
				}
				mu.Lock()
				seen = append(seen, names)
				mu.Unlock()
				return nil
			},
		}
		h.newBackend = func() networkBackend { return backend }
		snapA := Network{Interfaces: []NetworkInterface{wlan("wlan0", 30, "192.168.50.7/24")}, DefaultInterface: "wlan0"}
		snapB := Network{Interfaces: []NetworkInterface{wlan("rmnet0", 31, "10.0.0.2/24")}, DefaultInterface: "rmnet0"}
		if err := h.SetNetwork(snapA); err != nil {
			t.Fatal(err)
		}
		if err := h.Enable(false); err != nil {
			t.Fatal(err)
		}
		await(t, func() bool { return h.Status().State == "online" })

		done1 := make(chan error, 1)
		go func() { done1 <- h.SetNetwork(snapA) }()
		<-firstStarted
		// While first A kick is running, publish B then publish A again.
		doneB := make(chan error, 1)
		go func() { doneB <- h.SetNetwork(snapB) }()
		await(t, func() bool {
			list, _ := reportedInterfaces()
			return len(list) == 1 && list[0].Name == "rmnet0"
		})
		doneA2 := make(chan error, 1)
		go func() { doneA2 <- h.SetNetwork(snapA) }()
		await(t, func() bool {
			list, _ := reportedInterfaces()
			return len(list) == 1 && list[0].Name == "wlan0"
		})
		close(releaseFirst)
		if err := <-done1; err != nil {
			t.Fatal(err)
		}
		if err := <-doneB; err != nil {
			t.Fatal(err)
		}
		if err := <-doneA2; err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		last := seen[len(seen)-1]
		mu.Unlock()
		if len(last) != 1 || last[0] != "wlan0" {
			t.Fatalf("final observed interface after A->B->A=%v, want [wlan0]", last)
		}
	})

	t.Run("two_node_process_wide_A_D1_B_D2_A_D1", func(t *testing.T) {
		useAppInterfaces(t)
		network := newNetwork()
		nodeA, err := OpenController(filepath.Join(privateTemp(t), "a"), "node-a")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(nodeA.Close)
		nodeB, err := OpenController(filepath.Join(privateTemp(t), "b"), "node-b")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(nodeB.Close)
		backendA := &testBackend{network: network, id: "a"}
		backendB := &testBackend{network: network, id: "b"}
		nodeA.newBackend = func() networkBackend { return backendA }
		nodeB.newBackend = func() networkBackend { return backendB }

		d1 := Network{Interfaces: []NetworkInterface{wlan("wlan0", 30, "192.168.50.7/24")}, DefaultInterface: "wlan0"}
		d2 := Network{Interfaces: []NetworkInterface{wlan("rmnet0", 31, "10.0.0.2/24")}, DefaultInterface: "rmnet0"}
		if err := nodeA.SetNetwork(d1); err != nil {
			t.Fatal(err)
		}
		if err := nodeA.Enable(false); err != nil {
			t.Fatal(err)
		}
		if err := nodeB.Enable(false); err != nil {
			t.Fatal(err)
		}
		await(t, func() bool { return nodeA.Status().State == "online" && nodeB.Status().State == "online" })

		if err := nodeA.SetNetwork(d1); err != nil {
			t.Fatal(err)
		}
		if err := nodeB.SetNetwork(d2); err != nil {
			t.Fatal(err)
		}
		// Now process-wide state is d2. Node A reporting d1 again MUST NOT be suppressed.
		if err := nodeA.SetNetwork(d1); err != nil {
			t.Fatal(err)
		}
		list, err := reportedInterfaces()
		if err != nil || len(list) != 1 || list[0].Name != "wlan0" {
			t.Fatalf("process-wide state stuck on d2: %v %v", list, err)
		}
		if backendA.kicks.Load() != 2 {
			t.Fatalf("nodeA second d1 kick was suppressed: kicks=%d want=2", backendA.kicks.Load())
		}
	})

	t.Run("new_run_and_resume_reset_dedup", func(t *testing.T) {
		useAppInterfaces(t)
		network := newNetwork()
		h, err := OpenController(filepath.Join(privateTemp(t), "state"), "phone")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(h.Close)

		var latest atomic.Pointer[testBackend]
		h.newBackend = func() networkBackend {
			b := &testBackend{network: network, id: "phone"}
			latest.Store(b)
			return b
		}
		snap := Network{Interfaces: []NetworkInterface{wlan("wlan0", 30, "192.168.50.7/24")}, DefaultInterface: "wlan0"}
		if err := h.SetNetwork(snap); err != nil {
			t.Fatal(err)
		}
		if err := h.Enable(false); err != nil {
			t.Fatal(err)
		}
		await(t, func() bool { return h.Status().State == "online" })
		if err := h.SetNetwork(snap); err != nil || latest.Load().kicks.Load() != 1 {
			t.Fatalf("first run kick failed: err=%v kicks=%d", err, latest.Load().kicks.Load())
		}
		if err := h.SetNetwork(snap); err != nil || latest.Load().kicks.Load() != 1 {
			t.Fatalf("duplicate kick not suppressed: err=%v kicks=%d", err, latest.Load().kicks.Load())
		}

		// Disconnect + Enable starts a new run: dedup resets.
		if err := h.Disconnect(); err != nil {
			t.Fatal(err)
		}
		if err := h.Enable(false); err != nil {
			t.Fatal(err)
		}
		await(t, func() bool { return h.Status().State == "online" })
		if err := h.SetNetwork(snap); err != nil || latest.Load().kicks.Load() != 1 {
			t.Fatalf("new run after Disconnect+Enable suppressed first kick: err=%v kicks=%d", err, latest.Load().kicks.Load())
		}

		// Suspend + Resume starts a new run: dedup resets.
		if err := h.Suspend(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := h.Resume(); err != nil {
			t.Fatal(err)
		}
		await(t, func() bool { return h.Status().State == "online" })
		if err := h.SetNetwork(snap); err != nil || latest.Load().kicks.Load() != 1 {
			t.Fatalf("new run after Suspend+Resume suppressed first kick: err=%v kicks=%d", err, latest.Load().kicks.Load())
		}

		// Retained needs_login run: Resume() ALWAYS calls networkChanged() AND resets dedup.
		h.mu.Lock()
		old := h.run
		h.mu.unlockQuiet()
		h.stopRun(old)
		signin := &signinBackend{testBackend: &testBackend{network: network, id: "phone"}}
		h.startRun(signin, true)
		await(t, func() bool { return h.Status().State == "needs_login" })
		if err := h.SetNetwork(snap); err != nil || signin.kicks.Load() != 1 {
			t.Fatalf("needs_login kick: err=%v kicks=%d", err, signin.kicks.Load())
		}
		if err := h.Suspend(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := h.Resume(); err != nil || signin.kicks.Load() != 2 {
			t.Fatalf("Resume on retained needs_login run did not force networkChanged: err=%v kicks=%d", err, signin.kicks.Load())
		}
		// Next SetNetwork(snap) after Resume must NOT be deduplicated because Resume reset dedup.
		if err := h.SetNetwork(snap); err != nil || signin.kicks.Load() != 3 {
			t.Fatalf("post-Resume SetNetwork was falsely suppressed: err=%v kicks=%d", err, signin.kicks.Load())
		}
	})
}

func TestIOSSetNetworkNeverDeduplicates(t *testing.T) {
	if platform.hostInterfaces {
		t.Skip("hostInterfaces platform")
	}
	network := newNetwork()
	h, err := OpenController(filepath.Join(privateTemp(t), "state"), "iphone")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	backend := &testBackend{network: network, id: "iphone"}
	h.newBackend = func() networkBackend { return backend }
	if err := h.Enable(false); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return h.Status().State == "online" })

	for i := int32(1); i <= 3; i++ {
		if err := h.SetNetwork(Network{}); err != nil {
			t.Fatal(err)
		}
		if got := backend.kicks.Load(); got != i {
			t.Fatalf("iOS empty Network{} nudge %d suppressed: kicks=%d", i, got)
		}
	}
}

func BenchmarkAndroidSetNetworkDedup(b *testing.B) {
	saved := platform
	platform = networkPlatform{hostInterfaces: true, gateway: true, defaultRoute: func(string, string) {}}
	appInterfaces.Store(true)
	resetReported()
	b.Cleanup(func() {
		platform = saved
		appInterfaces.Store(false)
		resetReported()
	})
	network := newNetwork()
	h, err := OpenController(filepath.Join(b.TempDir(), "state"), "bench")
	if err != nil {
		b.Fatal(err)
	}
	defer h.Close()
	backend := &testBackend{network: network, id: "bench"}
	h.newBackend = func() networkBackend { return backend }
	snapA := Network{
		Interfaces: []NetworkInterface{
			wlan("wlan0", 30, "192.168.50.7/24"),
			wlan("rmnet0", 31, "10.0.0.2/24"),
		},
		DefaultInterface: "wlan0",
		Gateway:          "192.168.50.1",
	}
	snapB := Network{
		Interfaces: []NetworkInterface{
			wlan("wlan0", 30, "192.168.50.8/24"),
			wlan("rmnet0", 31, "10.0.0.2/24"),
		},
		DefaultInterface: "wlan0",
		Gateway:          "192.168.50.1",
	}
	if err := h.SetNetwork(snapA); err != nil {
		b.Fatal(err)
	}
	if err := h.Enable(false); err != nil {
		b.Fatal(err)
	}
	for h.Status().State != "online" {
		time.Sleep(time.Millisecond)
	}
	if err := h.SetNetwork(snapA); err != nil {
		b.Fatal(err)
	}

	b.Run("duplicate_snapshot_dedup", func(b *testing.B) {
		kicksBefore := backend.kicks.Load()
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			if err := h.SetNetwork(snapA); err != nil {
				b.Fatal(err)
			}
		}
		b.StopTimer()
		if backend.kicks.Load() != kicksBefore {
			b.Fatalf("duplicate snapshot caused %d kicks", backend.kicks.Load()-kicksBefore)
		}
	})
	b.Run("changed_snapshot_kicks", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := range b.N {
			snap := snapA
			if i%2 == 0 {
				snap = snapB
			}
			if err := h.SetNetwork(snap); err != nil {
				b.Fatal(err)
			}
		}
	})
}
