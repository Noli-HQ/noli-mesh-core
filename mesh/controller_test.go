//go:build unix

package mesh

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Noli-HQ/noli-mesh-core/internal/fdbridge"
)

type controllerNode struct {
	Node    *Node
	backend *testBackend
	address string
}

// startController runs a controller-only node on the loopback test network.
// Like a phone on a real tailnet it has a routable mesh address, but nothing
// may listen there.
func startController(t *testing.T, network *testNetwork, id string) *controllerNode {
	t.Helper()
	h, err := OpenController(filepath.Join(privateTemp(t), "state"), id)
	if err != nil {
		t.Fatal(err)
	}
	reserved, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := reserved.Addr().String()
	reserved.Close()
	network.mu.Lock()
	network.addresses[id] = address
	network.mu.Unlock()
	c := &controllerNode{Node: h, backend: &testBackend{network: network, id: id}, address: address}
	h.mu.Lock()
	h.disk.Enabled = true
	h.disk.TailscaleEnabled = true
	err = h.store.save(h.disk)
	h.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	h.startRun(c.backend, false)
	t.Cleanup(h.close)
	await(t, func() bool { return h.status().State == "online" })
	return c
}

func discoverPeer(t *testing.T, h *Node, peerID string) {
	t.Helper()
	await(t, func() bool {
		if h.Discover() != nil {
			return false
		}
		for _, p := range h.Status().Peers {
			if p.PeerID == peerID && p.Online {
				return true
			}
		}
		return false
	})
}

// pairController runs the phone-initiated flow: server approval, then phone
// confirmation of the channel-bound code.
func pairController(t *testing.T, c *controllerNode, b *testNode) Pairing {
	t.Helper()
	discoverPeer(t, c.Node, b.backend.id)
	p, err := c.Node.StartPair(b.backend.id)
	if err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return findPair(b.Node, p.RequestID).State == "pending" })
	if len(p.Code) != 19 || p.Code != findPair(b.Node, p.RequestID).Code {
		t.Fatal("controller and server compare codes differ")
	}
	if c.Node.DecidePair(p.RequestID, "confirm") == nil {
		t.Fatal("controller confirmed before server approval")
	}
	mustControl(t, b, controlRequest{Op: "pair_approve", RequestID: p.RequestID}, nil)
	await(t, func() bool { return findPair(c.Node, p.RequestID).State == "approved" })
	if len(b.Node.status().Controllers) != 0 || len(c.Node.Status().Servers) != 0 {
		t.Fatal("server approval alone created trust")
	}
	if err := c.Node.DecidePair(p.RequestID, "confirm"); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool {
		return findPair(c.Node, p.RequestID).State == "complete" && findPair(b.Node, p.RequestID).State == "complete"
	})
	return p
}

func dialFD(t *testing.T, h *Node, instanceID string) int {
	t.Helper()
	conn, err := h.Dial(instanceID)
	if err != nil {
		t.Fatal(err)
	}
	return bridgeFD(t, conn)
}

// bridgeFD hands a stream to a descriptor as the C ABI does, then sets 5 s
// I/O timeouts on it so a broken test fails instead of hanging.
func bridgeFD(t *testing.T, conn net.Conn) int {
	t.Helper()
	fd, err := fdbridge.Bridge(conn)
	if err != nil {
		t.Fatal(err)
	}
	tv := unix.NsecToTimeval((5 * time.Second).Nanoseconds())
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &tv)
	return fd
}

func fdEcho(fd int, payload []byte) error {
	if _, err := unix.Write(fd, payload); err != nil {
		return err
	}
	got := make([]byte, len(payload))
	for n := 0; n < len(got); {
		m, err := unix.Read(fd, got[n:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if m == 0 {
			return io.ErrUnexpectedEOF
		}
		n += m
	}
	if !bytes.Equal(got, payload) {
		return errors.New("echo mismatch")
	}
	return nil
}

func fdAwaitEOF(t *testing.T, fd int) {
	t.Helper()
	var one [1]byte
	for {
		n, err := unix.Read(fd, one[:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || n != 0 {
			t.Fatalf("descriptor stayed open: n=%d err=%v", n, err)
		}
		return
	}
}

func hasPeer(h *Node, peerID string) bool {
	for _, p := range h.Status().Peers {
		if p.PeerID == peerID && p.Online {
			return true
		}
	}
	return false
}

func TestControllerOnlyAcceptsNoConnectionsAndDiscoversOnlyOnRequest(t *testing.T) {
	network := newNetwork()
	server := startNode(t, network, "server", "", "")
	c := startController(t, network, "phone")
	// Negative control: a full node starts its listener and its background
	// discovery loop, which probes the network at once.
	full := startNode(t, network, "full", "", "")
	await(t, func() bool { return full.backend.dials.Load() > 0 })
	if full.backend.listens.Load() != 1 {
		t.Fatal("negative control: full node did not listen")
	}
	time.Sleep(500 * time.Millisecond)
	if n := c.backend.listens.Load(); n != 0 {
		t.Fatalf("controller-only node called listen %d times", n)
	}
	if n := c.backend.dials.Load(); n != 0 {
		t.Fatalf("controller-only node made %d discovery probes without a request", n)
	}

	// Its mesh address refuses TCP, so a peer cannot reach /v1/pair, RPC,
	// context or SSH on it.
	var dialer net.Dialer
	if conn, err := dialer.Dial("tcp", c.address); err == nil {
		conn.Close()
		t.Fatal("controller mesh port accepted a TCP connection")
	} else if !errors.Is(err, unix.ECONNREFUSED) {
		t.Fatal("unexpected dial failure", err)
	}
	// The server's discovery probes the phone's address too, and finds only
	// the full node.
	discoverPeer(t, server.Node, "full")
	if hasPeer(server.Node, "phone") {
		t.Fatal("discovery from a server found the controller")
	}
	// Even a server that believes the phone is a discovered Noli peer cannot
	// deliver a pair offer to it.
	server.Node.mu.Lock()
	server.Node.disk.Peers["phone"] = Peer{PeerID: "phone", InstanceID: c.Node.id, Name: "phone", Online: true}
	server.Node.mu.Unlock()
	if _, err := server.Node.StartPair("phone"); err == nil {
		t.Fatal("server delivered a pair offer to a controller-only node")
	}
	if len(c.Node.Status().Pairings) != 0 || len(c.Node.Status().Controllers) != 0 {
		t.Fatal("controller recorded an incoming pairing")
	}

	// On request, discovery is bounded and finds Noli servers.
	before := c.backend.dials.Load()
	discoverPeer(t, c.Node, "server")
	if c.backend.dials.Load() == before {
		t.Fatal("requested discovery made no probe")
	}
	if hasPeer(c.Node, "phone") {
		t.Fatal("controller discovered itself")
	}
}

func TestControllerRefusesServerAndSSHOperations(t *testing.T) {
	network := newNetwork()
	ingress, _ := echoIngress(t)
	server := startNode(t, network, "server", "", ingress)
	c := startController(t, network, "phone")
	pairController(t, c, server)
	if err := c.Node.Revoke(server.Node.id); !errors.Is(err, ErrControllerOnly) {
		t.Fatal("controller accepted revoke", err)
	}
	if _, err := c.Node.DialSSH(server.Node.id); !errors.Is(err, ErrControllerOnly) {
		t.Fatal("controller opened an SSH tunnel to a paired server", err)
	}
	if _, err := c.Node.SSHInfo(server.Node.id); !errors.Is(err, ErrControllerOnly) {
		t.Fatal("controller fetched SSH metadata", err)
	}
	payload := json.RawMessage(`{"op":"inspect","reference_id":"r"}`)
	if _, err := c.Node.ContextRequest(context.Background(), server.Node.id, payload); !errors.Is(err, ErrControllerOnly) {
		t.Fatal("controller made a context request", err)
	}
	status := c.Node.Status()
	if status.ContextAPI != 0 || len(status.Controllers) != 0 {
		t.Fatal("controller advertises server capabilities")
	}
	// Direct bypass: even an injected incoming request cannot be approved.
	server.Node.mu.Lock()
	spki := bytes.Clone(server.Node.identity.Leaf.RawSubjectPublicKeyInfo)
	server.Node.mu.Unlock()
	local, remote := net.Pipe()
	defer remote.Close()
	c.Node.mu.Lock()
	c.Node.pairs["injected"] = &pendingPair{view: Pairing{RequestID: "injected", Direction: "incoming", State: "pending",
		InstanceID: fingerprint(spki), ExpiresMS: time.Now().Add(time.Minute).UnixMilli()}, spki: spki, conn: local, decision: make(chan string, 1)}
	c.Node.mu.Unlock()
	if err := c.Node.ApprovePair("injected", RoleControlFleetSync); !errors.Is(err, ErrControllerOnly) {
		t.Fatal("controller approved an incoming pairing", err)
	}
	if findPair(c.Node, "injected").State != "pending" || len(c.Node.Status().Controllers) != 0 {
		t.Fatal("refused approval changed state")
	}
}

func TestControllerRefusesStateWithIncomingGrants(t *testing.T) {
	network := newNetwork()
	ingress, _ := echoIngress(t)
	server := startNode(t, network, "server", "", ingress)
	c := startController(t, network, "phone")
	pairController(t, c, server)
	dir := server.Node.store.dir
	server.close()
	if _, err := OpenController(dir, "server"); !errors.Is(err, ErrControllerOnly) {
		t.Fatal("controller-only node opened state holding incoming grants", err)
	}
	// Negative control: the same state is valid for a full node.
	full, err := Open(dir, "server", nil)
	if err != nil {
		t.Fatal(err)
	}
	full.Close()
}

func TestControllerPairsOutwardAndDialsOwnedDescriptor(t *testing.T) {
	network := newNetwork()
	ingress, controllers := echoIngress(t)
	server := startNode(t, network, "server", "", ingress)
	c := startController(t, network, "phone")
	if _, err := c.Node.Dial(server.Node.id); !errors.Is(err, ErrNotPaired) {
		t.Fatal("dial before pairing", err)
	}
	pairController(t, c, server)
	if len(c.Node.Status().Servers) != 1 || len(server.Node.status().Controllers) != 1 || len(server.Node.status().Servers) != 0 {
		t.Fatal("pairing did not create exactly one directional grant")
	}
	// The server has no outgoing grant for the phone, and the phone has no
	// listener: the reverse direction cannot exist.
	if _, err := server.Node.dialTunnel(c.Node.id); !errors.Is(err, ErrNotPaired) {
		t.Fatal("server dialed the phone", err)
	}

	fd := dialFD(t, c.Node, server.Node.id)
	defer unix.Close(fd)
	select {
	case id := <-controllers:
		if id != c.Node.id {
			t.Fatal("ingress identity is not the phone's authenticated key")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("missing ingress preface")
	}
	// Partial reads and writes of a large payload through the whole path.
	payload := make([]byte, 1<<20)
	rand.Read(payload)
	writeErr := make(chan error, 1)
	go func() {
		for offset := 0; offset < len(payload); {
			n, err := unix.Write(fd, payload[offset:min(offset+3000, len(payload))])
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil {
				writeErr <- err
				return
			}
			offset += n
		}
		writeErr <- nil
	}()
	echoed := make([]byte, len(payload))
	for n := 0; n < len(echoed); {
		m, err := unix.Read(fd, echoed[n:min(n+1777, len(echoed))])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || m == 0 {
			t.Fatalf("read after %d bytes: m=%d err=%v", n, m, err)
		}
		n += m
	}
	if err := <-writeErr; err != nil || !bytes.Equal(echoed, payload) {
		t.Fatal("RPC bytes were not carried intact", err)
	}

	// Server-side revoke closes the live descriptor and denies new dials.
	mustControl(t, server, controlRequest{Op: "revoke", ControllerID: c.Node.id}, nil)
	fdAwaitEOF(t, fd)
	if _, err := c.Node.Dial(server.Node.id); !errors.Is(err, ErrDenied) {
		t.Fatal("revoked controller was not denied by the server", err)
	}
	if len(c.Node.Status().Servers) != 1 {
		t.Fatal("server revoke removed the phone's own pin")
	}
}

// The phone's two dials as the C ABI makes them, a controller-only node's
// stream bridged to a descriptor: noli_mesh_dial_forwarded (DialForwarded)
// is marked in the server's ingress preface, and noli_mesh_dial (Dial) omits
// the key.
func TestControllerForwardedDescriptorIsMarkedInThePreface(t *testing.T) {
	network := newNetwork()
	ingress, prefaces := prefaceIngress(t)
	server := startNode(t, network, "server", "", ingress)
	c := startController(t, network, "phone")
	pairController(t, c, server)
	for _, forwarded := range []bool{false, true} {
		dial := c.Node.Dial
		if forwarded {
			dial = c.Node.DialForwarded
		}
		conn, err := dial(server.Node.id)
		if err != nil {
			t.Fatal(err)
		}
		fd := bridgeFD(t, conn)
		if err := fdEcho(fd, []byte("rpc")); err != nil {
			t.Fatal(err)
		}
		preface := nextPreface(t, prefaces)
		mark, marked := preface["forwarded"]
		if preface["controller_id"] != c.Node.id || marked != forwarded || (forwarded && mark != true) {
			t.Fatalf("forwarded=%v dial: preface %v", forwarded, preface)
		}
		unix.Close(fd)
	}
}

// A dial is ErrDenied only when the pinned server itself refuses the phone.
// Unreachable and stopped servers stay retryable, and pairing again ends the
// denial.
func TestControllerDialIsDeniedOnlyByTheServersRefusal(t *testing.T) {
	network := newNetwork()
	ingress, _ := echoIngress(t)
	server := startNode(t, network, "server", "", ingress)
	c := startController(t, network, "phone")
	pairController(t, c, server)

	network.mu.Lock()
	address := network.addresses["server"]
	delete(network.addresses, "server")
	network.mu.Unlock()
	if _, err := c.Node.Dial(server.Node.id); err == nil || errors.Is(err, ErrDenied) {
		t.Fatal("an unreachable server was reported as a refusal", err)
	}
	network.mu.Lock()
	network.addresses["server"] = address
	network.mu.Unlock()

	mustControl(t, server, controlRequest{Op: "revoke", ControllerID: c.Node.id}, nil)
	for range 2 {
		if _, err := c.Node.Dial(server.Node.id); !errors.Is(err, ErrDenied) {
			t.Fatal("a revoked phone was not denied", err)
		}
	}
	// Pair again: the phone kept its pin, so pairController's "no trust
	// before confirmation" check does not apply; the server's new grant does.
	p, err := c.Node.StartPair(server.backend.id)
	if err != nil {
		t.Fatal(err)
	}
	await(t, func() bool { return findPair(server.Node, p.RequestID).State == "pending" })
	mustControl(t, server, controlRequest{Op: "pair_approve", RequestID: p.RequestID}, nil)
	await(t, func() bool { return findPair(c.Node, p.RequestID).State == "approved" })
	if err := c.Node.DecidePair(p.RequestID, "confirm"); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool {
		return findPair(c.Node, p.RequestID).State == "complete" && findPair(server.Node, p.RequestID).State == "complete"
	})
	fd := dialFD(t, c.Node, server.Node.id)
	if err := fdEcho(fd, []byte("paired again")); err != nil {
		t.Fatal(err)
	}
	unix.Close(fd)

	// The server turns its mesh off: it refuses nothing, it is just gone.
	if err := server.Node.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Node.Dial(server.Node.id); err == nil || errors.Is(err, ErrDenied) {
		t.Fatal("a stopped server was reported as a refusal", err)
	}
}

func TestControllerForgetDisconnectAndResetCloseDescriptors(t *testing.T) {
	network := newNetwork()
	ingress, _ := echoIngress(t)
	server := startNode(t, network, "server", "", ingress)
	c := startController(t, network, "phone")
	pairController(t, c, server)
	for _, step := range []string{"forget", "disconnect", "reset"} {
		t.Run(step, func(t *testing.T) {
			if len(c.Node.Status().Servers) == 0 {
				mustControl(t, server, controlRequest{Op: "revoke", ControllerID: c.Node.id}, nil)
				pairController(t, c, server)
			}
			fd := dialFD(t, c.Node, server.Node.id)
			defer unix.Close(fd)
			if err := fdEcho(fd, []byte("ready")); err != nil {
				t.Fatal(err)
			}
			var err error
			switch step {
			case "forget":
				err = c.Node.Forget(server.Node.id)
			case "disconnect":
				err = c.Node.Disconnect()
			case "reset":
				err = c.Node.Logout()
			}
			if err != nil {
				t.Fatal(err)
			}
			fdAwaitEOF(t, fd)
			_, err = c.Node.Dial(server.Node.id)
			want := map[string]error{"forget": ErrNotPaired, "disconnect": ErrOffline, "reset": ErrOffline}[step]
			if !errors.Is(err, want) {
				t.Fatalf("dial after %s: %v", step, err)
			}
			if step != "forget" {
				c.Node.mu.Lock()
				c.Node.disk.Enabled = true
				c.Node.mu.Unlock()
				c.backend = &testBackend{network: network, id: "phone"}
				c.Node.startRun(c.backend, false)
				await(t, func() bool { return c.Node.Status().State == "online" })
			}
		})
	}
}

// Every dial racing a forget either fails or is closed by it: no stream to
// a forgotten server survives, and nothing dials after forget returns.
func TestControllerForgetRacesConcurrentDials(t *testing.T) {
	network := newNetwork()
	ingress, _ := echoIngress(t)
	server := startNode(t, network, "server", "", ingress)
	c := startController(t, network, "phone")
	pairController(t, c, server)
	var (
		mu  sync.Mutex
		fds []int
		wg  sync.WaitGroup
	)
	forgotten := make(chan struct{})
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-forgotten:
					return
				default:
				}
				conn, err := c.Node.Dial(server.Node.id)
				if err != nil {
					continue
				}
				fd, err := fdbridge.Bridge(conn)
				if err != nil {
					continue
				}
				mu.Lock()
				fds = append(fds, fd)
				mu.Unlock()
			}
		}()
	}
	await(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(fds) >= 8 })
	if err := c.Node.Forget(server.Node.id); err != nil {
		t.Fatal(err)
	}
	close(forgotten)
	wg.Wait()
	if _, err := c.Node.Dial(server.Node.id); !errors.Is(err, ErrNotPaired) {
		t.Fatal("dial after forget", err)
	}
	for _, fd := range fds {
		tv := unix.NsecToTimeval((3 * time.Second).Nanoseconds())
		unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
		fdAwaitEOF(t, fd)
		unix.Close(fd)
	}
	c.Node.mu.Lock()
	open := len(c.Node.outbound[server.Node.id])
	c.Node.mu.Unlock()
	if open != 0 {
		t.Fatalf("%d streams to the forgotten server remain registered", open)
	}
}

// openDescriptorCount lists names only. /dev/fd includes the descriptor that
// reads it, and Go 1.26's os.ReadDir on macOS (the darwin-amd64 floor
// toolchain) stats entries and fails with "fstatat /dev/fd: bad file
// descriptor".
func openDescriptorCount(t *testing.T) int {
	t.Helper()
	dir, err := os.Open("/dev/fd")
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	names, err := dir.Readdirnames(-1)
	if err != nil {
		t.Fatal(err)
	}
	return len(names)
}

func TestControllerDialCloseCyclesReleaseResources(t *testing.T) {
	network := newNetwork()
	ingress, controllers := echoIngress(t)
	server := startNode(t, network, "server", "", ingress)
	c := startController(t, network, "phone")
	pairController(t, c, server)
	go func() {
		for range controllers {
		}
	}()
	settle := func() (int, int) {
		time.Sleep(200 * time.Millisecond)
		return runtime.NumGoroutine(), openDescriptorCount(t)
	}
	fd := dialFD(t, c.Node, server.Node.id)
	fdEcho(fd, []byte("warm"))
	unix.Close(fd)
	baseGoroutines, baseFDs := settle()
	const cycles = 1000
	for i := range cycles {
		fd := dialFD(t, c.Node, server.Node.id)
		if err := fdEcho(fd, []byte(fmt.Sprintf("cycle %d", i))); err != nil {
			t.Fatalf("cycle %d: %v", i, err)
		}
		unix.Close(fd)
	}
	await(t, func() bool {
		c.Node.mu.Lock()
		defer c.Node.mu.Unlock()
		return len(c.Node.connections) == 0 && len(c.Node.outbound[server.Node.id]) == 0
	})
	await(t, func() bool { return runtime.NumGoroutine() <= baseGoroutines })
	await(t, func() bool { return openDescriptorCount(t) <= baseFDs })
	t.Logf("%d dial/close cycles: goroutines %d -> %d, descriptors %d -> %d", cycles, baseGoroutines, runtime.NumGoroutine(), baseFDs, openDescriptorCount(t))
}

// gatedBackend holds every probe dial until released. Discovery runs 16
// probe workers, each dialling its job before taking another, so once 16
// dials are held no further job can be taken: the held set is exactly the
// first 16 jobs in hand-out order, whatever order the workers were scheduled.
type gatedBackend struct {
	testBackend
	peerList []networkPeer
	release  chan struct{}
	once     sync.Once
	mu       sync.Mutex
	held     []string
}

func (b *gatedBackend) peers(context.Context) ([]networkPeer, error) { return b.peerList, nil }

// dial ignores its context on purpose: a probe deadline expiring under a slow
// race run must not free a worker before the wave is captured. Cleanup always
// releases the gate.
func (b *gatedBackend) dial(_ context.Context, address string) (net.Conn, error) {
	b.mu.Lock()
	b.held = append(b.held, address)
	b.mu.Unlock()
	<-b.release
	return nil, errors.New("unreachable")
}
func (b *gatedBackend) open() { b.once.Do(func() { close(b.release) }) }

// firstWave waits until the 16 workers are all held and returns the
// addresses they hold, then lets discovery finish.
func (b *gatedBackend) firstWave(t *testing.T) []string {
	t.Helper()
	await(t, func() bool { b.mu.Lock(); defer b.mu.Unlock(); return len(b.held) >= 16 })
	b.mu.Lock()
	wave := slices.Clone(b.held)
	b.mu.Unlock()
	b.open()
	if len(wave) != 16 {
		t.Fatalf("%d probes started before any finished; want one per worker (16)", len(wave))
	}
	return wave
}

func TestDiscoveryProbesPairedServersFirst(t *testing.T) {
	// Forty strangers sort before the paired server by node ID.
	peers := []networkPeer{{ID: "zz-paired", Addresses: []string{"paired:7443"}, Online: true}}
	for i := range 40 {
		peers = append(peers, networkPeer{ID: fmt.Sprintf("a%02d", i), Addresses: []string{fmt.Sprintf("stranger-%02d:7443", i)}, Online: true})
	}
	spki := []byte("paired server key")
	run := func(t *testing.T, h *Node) *gatedBackend {
		h.mu.Lock()
		h.disk.Enabled = true
		h.disk.Outgoing[fingerprint(spki)] = outgoingGrant{PairedServer: PairedServer{InstanceID: fingerprint(spki), PeerID: "zz-paired", Name: "s"}, SPKI: spki}
		h.mu.Unlock()
		backend := &gatedBackend{testBackend: testBackend{network: newNetwork(), id: "self"}, peerList: peers, release: make(chan struct{})}
		t.Cleanup(h.close)
		t.Cleanup(backend.open) // runs first: never leave a probe held
		h.startRun(backend, false)
		await(t, func() bool { return h.status().State == "online" })
		return backend
	}
	controller, err := OpenController(filepath.Join(privateTemp(t), "state"), "phone")
	if err != nil {
		t.Fatal(err)
	}
	backend := run(t, controller)
	discovered := make(chan error, 1)
	go func() { discovered <- controller.Discover() }()
	if wave := backend.firstWave(t); !slices.Contains(wave, "paired:7443") {
		t.Fatalf("paired server not in the first wave: %v", wave)
	}
	if err := <-discovered; err != nil {
		t.Fatal(err)
	}
	// A full node's background discovery does the same, so a desktop finds the
	// servers it controls first after a start.
	full, err := openHelper(filepath.Join(privateTemp(t), "state"), "desktop", "")
	if err != nil {
		t.Fatal(err)
	}
	if wave := run(t, full).firstWave(t); !slices.Contains(wave, "paired:7443") {
		t.Fatalf("full node: paired server not in the first wave: %v", wave)
	}
}

func TestWaitServerSignalsPairedServerReadiness(t *testing.T) {
	network := newNetwork()
	ingress, _ := echoIngress(t)
	server := startNode(t, network, "server", "", ingress)
	c := startController(t, network, "phone")
	ctx := func(d time.Duration) context.Context {
		ctx, cancel := context.WithTimeout(context.Background(), d)
		t.Cleanup(cancel)
		return ctx
	}
	if err := c.Node.WaitServer(ctx(time.Second), server.Node.id); !errors.Is(err, ErrNotPaired) {
		t.Fatal("unpaired server reported ready", err)
	}
	pairController(t, c, server)
	if err := c.Node.WaitServer(ctx(time.Second), server.Node.id); err != nil {
		t.Fatal("present server not ready", err)
	}
	// A zero timeout (an already expired ctx) still checks once.
	expired, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.Node.WaitServer(expired, server.Node.id); err != nil {
		t.Fatal("zero-timeout check missed a present server", err)
	}

	// Cold-start gap: control is reached before the server's node arrives in
	// the network map. Dial fails then; readiness says so instead of "online".
	network.mu.Lock()
	address := network.addresses["server"]
	delete(network.addresses, "server")
	network.mu.Unlock()
	if c.Node.Status().State != "online" {
		t.Fatal("phone is not online")
	}
	if err := c.Node.WaitServer(ctx(300*time.Millisecond), server.Node.id); !errors.Is(err, ErrServerNotReady) {
		t.Fatal("absent server reported ready", err)
	}
	if _, err := c.Node.Dial(server.Node.id); err == nil {
		t.Fatal("dial succeeded without the server in the network map")
	}
	go func() {
		time.Sleep(300 * time.Millisecond)
		network.mu.Lock()
		network.addresses["server"] = address
		network.mu.Unlock()
	}()
	if err := c.Node.WaitServer(ctx(5*time.Second), server.Node.id); err != nil {
		t.Fatal("server arrival not signalled", err)
	}
	fd := dialFD(t, c.Node, server.Node.id)
	if err := fdEcho(fd, []byte("ready")); err != nil {
		t.Fatal(err)
	}
	unix.Close(fd)

	// Present but reported offline by control is not ready either.
	network.mu.Lock()
	network.offline = map[string]bool{"server": true}
	network.mu.Unlock()
	if err := c.Node.WaitServer(ctx(300*time.Millisecond), server.Node.id); !errors.Is(err, ErrServerNotReady) {
		t.Fatal("offline server reported ready", err)
	}
	network.mu.Lock()
	network.offline = nil
	network.mu.Unlock()

	if err := c.Node.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if err := c.Node.WaitServer(ctx(time.Second), server.Node.id); !errors.Is(err, ErrOffline) {
		t.Fatal("disconnected node waited", err)
	}
}

// stalledIngress accepts the server's RPC connections, reads the preface and
// then never reads again, like a server application that stopped consuming.
func stalledIngress(t *testing.T) string {
	t.Helper()
	path := filepath.Join(privateTemp(t), "ingress.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var held []net.Conn
	t.Cleanup(func() {
		listener.Close()
		mu.Lock()
		for _, c := range held {
			c.Close()
		}
		mu.Unlock()
	})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			bufio.NewReader(conn).ReadString('\n')
			mu.Lock()
			held = append(held, conn)
			mu.Unlock()
		}
	}()
	return path
}

// With real TLS: the server stops reading, the phone fills every buffer so the
// bridge is blocked writing the tunnel, and then closes its descriptor. The
// tunnel must be released without the server or the node intervening.
func TestControllerDescriptorCloseReleasesBackpressuredTunnel(t *testing.T) {
	network := newNetwork()
	server := startNode(t, network, "server", "", stalledIngress(t))
	c := startController(t, network, "phone")
	pairController(t, c, server)
	fd := dialFD(t, c.Node, server.Node.id)
	tv := unix.NsecToTimeval((300 * time.Millisecond).Nanoseconds())
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &tv)
	chunk := make([]byte, 64<<10)
	total := 0
	for total < 256<<20 {
		n, err := unix.Write(fd, chunk)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			break
		}
		total += n
	}
	if total >= 256<<20 {
		t.Fatal("writes never blocked; the server is reading")
	}
	c.Node.mu.Lock()
	open := len(c.Node.outbound[server.Node.id])
	c.Node.mu.Unlock()
	if open != 1 {
		t.Fatalf("%d tunnels open before close", open)
	}
	unix.Close(fd)
	await(t, func() bool {
		c.Node.mu.Lock()
		defer c.Node.mu.Unlock()
		return len(c.Node.outbound[server.Node.id]) == 0 && len(c.Node.connections) == 0
	})
	t.Logf("tunnel released after %d buffered bytes", total)
}

// slowPeersBackend's peer list takes delay (honouring its context, like
// LocalClient.Status) and never contains the server.
type slowPeersBackend struct {
	testBackend
	delay time.Duration
	calls atomic.Int32
}

func (b *slowPeersBackend) peers(ctx context.Context) ([]networkPeer, error) {
	b.calls.Add(1)
	select {
	case <-time.After(b.delay):
		return nil, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// A failed check slower than the poll interval must not be followed by
// another once the caller's deadline has passed: timeout 0 checks once, and
// a positive timeout overruns by at most one check.
func TestWaitServerStopsAfterDeadlineWithSlowChecks(t *testing.T) {
	spki := []byte("paired server key")
	serverID := fingerprint(spki)
	h, err := OpenController(filepath.Join(privateTemp(t), "state"), "phone")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.close)
	h.mu.Lock()
	h.disk.Enabled = true
	h.disk.Outgoing[serverID] = outgoingGrant{PairedServer: PairedServer{InstanceID: serverID, PeerID: "server", Name: "s"}, SPKI: spki}
	h.mu.Unlock()
	backend := &slowPeersBackend{testBackend: testBackend{network: newNetwork(), id: "phone"}, delay: 300 * time.Millisecond}
	h.startRun(backend, false)
	await(t, func() bool { return h.status().State == "online" })

	// select picks randomly between ready cases, so repeat to make a second
	// check near-certain if the deadline is not checked first.
	for range 8 {
		backend.calls.Store(0)
		expired, cancel := context.WithCancel(context.Background())
		cancel()
		if err := h.WaitServer(expired, serverID); !errors.Is(err, ErrServerNotReady) {
			t.Fatal("absent server reported ready", err)
		}
		if n := backend.calls.Load(); n != 1 {
			t.Fatalf("zero timeout made %d checks", n)
		}
	}
	for range 4 {
		backend.calls.Store(0)
		deadline, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		start := time.Now()
		err := h.WaitServer(deadline, serverID)
		cancel()
		if !errors.Is(err, ErrServerNotReady) {
			t.Fatal("absent server reported ready", err)
		}
		if n := backend.calls.Load(); n != 1 {
			t.Fatalf("deadline expiring during a check led to %d checks", n)
		}
		if elapsed := time.Since(start); elapsed > 100*time.Millisecond+backend.delay+200*time.Millisecond {
			t.Fatalf("returned %v after a 100 ms deadline", elapsed)
		}
	}
}

// controlledPeersBackend lets tests drive state transitions, block peers(),
// and count peers() invocations deterministically.
type controlledPeersBackend struct {
	*testBackend
	mu        sync.Mutex
	update    func(string, string)
	peerList  []networkPeer
	onPeers   func(context.Context) ([]networkPeer, error)
	onClose   func()
	peerCalls atomic.Int32
}

func (b *controlledPeersBackend) start(_ context.Context, _ bool, update func(string, string)) error {
	b.mu.Lock()
	b.update = update
	b.mu.Unlock()
	return nil
}

func (b *controlledPeersBackend) report(state, auth string) {
	b.mu.Lock()
	update := b.update
	b.mu.Unlock()
	update(state, auth)
}

func (b *controlledPeersBackend) peers(ctx context.Context) ([]networkPeer, error) {
	b.peerCalls.Add(1)
	b.mu.Lock()
	fn := b.onPeers
	list := slices.Clone(b.peerList)
	b.mu.Unlock()
	if fn != nil {
		return fn(ctx)
	}
	return list, nil
}

func (b *controlledPeersBackend) close() {
	if b.onClose != nil {
		b.onClose()
	}
	b.testBackend.close()
}

func TestWaitServerLocalTransitionsReplacementAndRevalidation(t *testing.T) {
	newPreparedNode := func(t *testing.T, serverPeerID string) (*Node, string, *controlledPeersBackend) {
		t.Helper()
		spki := []byte("paired-server-key-" + serverPeerID)
		serverID := fingerprint(spki)
		h, err := OpenController(filepath.Join(privateTemp(t), "state"), "phone")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(h.Close)
		h.mu.Lock()
		h.disk.Enabled = true
		h.disk.Outgoing[serverID] = outgoingGrant{
			PairedServer: PairedServer{InstanceID: serverID, PeerID: serverPeerID, Name: "srv"},
			SPKI:         spki,
		}
		// Long poll interval so every prompt wakeup proves changedLocked() worked.
		h.waitServerPoll = 5 * time.Second
		h.mu.unlockQuiet()
		b := &controlledPeersBackend{testBackend: &testBackend{network: newNetwork(), id: "phone"}}
		h.startRun(b, false)
		await(t, func() bool {
			b.mu.Lock()
			defer b.mu.Unlock()
			return b.update != nil
		})
		return h, serverID, b
	}

	t.Run("wakes_immediately_on_starting_to_online", func(t *testing.T) {
		h, serverID, b := newPreparedNode(t, "srv-peer")
		b.mu.Lock()
		b.peerList = []networkPeer{{ID: "srv-peer", Online: true}}
		b.mu.Unlock()

		done := make(chan error, 1)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		go func() { done <- h.WaitServer(ctx, serverID) }()
		await(t, func() bool {
			h.mu.Lock()
			w := h.mu.wake
			h.mu.unlockQuiet()
			return w != nil
		})
		b.report("online", "")
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("WaitServer: %v", err)
			}
		case <-time.After(1 * time.Second):
			t.Fatal("WaitServer did not wake promptly on starting -> online")
		}
	})

	t.Run("wakes_immediately_on_local_terminal_transitions", func(t *testing.T) {
		cases := []struct {
			name    string
			trigger func(*Node, string)
			want    error
		}{
			{"disconnect", func(h *Node, _ string) { _ = h.Disconnect() }, ErrOffline},
			{"suspend", func(h *Node, _ string) { _ = h.Suspend(context.Background()) }, ErrOffline},
			{"forget", func(h *Node, id string) { _ = h.Forget(id) }, ErrNotPaired},
			{"close", func(h *Node, _ string) { h.Close() }, ErrClosed},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				h, serverID, b := newPreparedNode(t, "srv-peer")
				b.report("online", "")
				await(t, func() bool { return h.Status().State == "online" })

				done := make(chan error, 1)
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				go func() { done <- h.WaitServer(ctx, serverID) }()
				await(t, func() bool { return b.peerCalls.Load() >= 1 })
				await(t, func() bool {
					h.mu.Lock()
					w := h.mu.wake
					h.mu.unlockQuiet()
					return w != nil
				})
				tc.trigger(h, serverID)
				select {
				case err := <-done:
					if !errors.Is(err, tc.want) {
						t.Fatalf("%s: got %v, want %v", tc.name, err, tc.want)
					}
				case <-time.After(1 * time.Second):
					t.Fatalf("%s: WaitServer did not wake promptly", tc.name)
				}
			})
		}
	})

	t.Run("wakes_on_outgoing_grant_peer_id_update", func(t *testing.T) {
		h, serverID, b := newPreparedNode(t, "old-peer")
		b.mu.Lock()
		b.peerList = []networkPeer{{ID: "new-peer", Online: true}}
		b.mu.Unlock()
		b.report("online", "")
		await(t, func() bool { return h.Status().State == "online" })

		done := make(chan error, 1)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		go func() { done <- h.WaitServer(ctx, serverID) }()
		await(t, func() bool { return b.peerCalls.Load() == 1 })
		await(t, func() bool {
			h.mu.Lock()
			w := h.mu.wake
			h.mu.unlockQuiet()
			return w != nil
		})
		h.mu.Lock()
		g := h.disk.Outgoing[serverID]
		g.PeerID = "new-peer"
		h.disk.Outgoing[serverID] = g
		h.mu.Unlock()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("grant PeerID update: %v", err)
			}
		case <-time.After(1 * time.Second):
			t.Fatal("WaitServer did not wake on outgoing grant PeerID update")
		}
	})

	t.Run("unrelated_loud_unlocks_while_online_do_not_trigger_extra_peers_calls", func(t *testing.T) {
		h, serverID, b := newPreparedNode(t, "srv-peer")
		b.report("online", "")
		await(t, func() bool { return h.Status().State == "online" })

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		done := make(chan error, 1)
		go func() { done <- h.WaitServer(ctx, serverID) }()
		await(t, func() bool { return b.peerCalls.Load() == 1 })
		await(t, func() bool {
			h.mu.Lock()
			w := h.mu.wake
			h.mu.unlockQuiet()
			return w != nil
		})

		// Trigger 5 unrelated loud unlocks while online.
		for range 5 {
			h.mu.Lock()
			h.mu.Unlock()
			await(t, func() bool {
				h.mu.Lock()
				w := h.mu.wake
				h.mu.unlockQuiet()
				return w != nil
			})
		}
		if calls := b.peerCalls.Load(); calls != 1 {
			cancel()
			<-done
			t.Fatalf("unrelated loud unlocks caused %d peers() calls, want 1", calls)
		}
		cancel()
		if err := <-done; !errors.Is(err, ErrServerNotReady) {
			t.Fatalf("got %v, want ErrServerNotReady", err)
		}
	})

	t.Run("transient_online_starting_online_on_same_run_rechecks", func(t *testing.T) {
		h, serverID, b := newPreparedNode(t, "srv-peer")
		b.report("online", "")
		await(t, func() bool { return h.Status().State == "online" })

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- h.WaitServer(ctx, serverID) }()
		await(t, func() bool { return b.peerCalls.Load() == 1 })
		await(t, func() bool {
			h.mu.Lock()
			w := h.mu.wake
			h.mu.unlockQuiet()
			return w != nil
		})

		// Drop to starting so waitServer clears checkedRun, add peer, return online.
		b.report("starting", "")
		await(t, func() bool { return h.Status().State == "starting" })
		await(t, func() bool {
			h.mu.Lock()
			w := h.mu.wake
			h.mu.unlockQuiet()
			return w != nil
		})
		b.mu.Lock()
		b.peerList = []networkPeer{{ID: "srv-peer", Online: true}}
		b.mu.Unlock()
		b.report("online", "")
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("transient online bounce: %v", err)
			}
		case <-time.After(1 * time.Second):
			t.Fatal("WaitServer did not recheck promptly after starting -> online on same run")
		}
	})

	t.Run("survives_run_replacement_with_blocking_close", func(t *testing.T) {
		modes := []struct {
			name         string
			initialState string
			friends      bool
			trigger      func(*Node) error
		}{
			{"interactive_enable_from_needs_login", "needs_login", false, func(h *Node) error { return h.Enable(true) }},
			{"retry_enable_from_error", "error", false, func(h *Node) error { return h.Enable(false) }},
			{"friends_rename_restart", "online", true, func(h *Node) error {
				pub := "new-public-label"
				return h.SetFriends(true, &pub)
			}},
		}
		for _, tc := range modes {
			t.Run(tc.name, func(t *testing.T) {
				if tc.friends && !friendsSupported {
					t.Skip("friends unavailable in this build")
				}
				spki := []byte("paired-replace-" + tc.name)
				serverID := fingerprint(spki)
				var (
					h   *Node
					err error
				)
				if tc.friends {
					h, err = Open(filepath.Join(privateTemp(t), "state"), "host", &testFriendsHost{})
				} else {
					h, err = OpenController(filepath.Join(privateTemp(t), "state"), "phone")
				}
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(h.Close)

				closeEntered := make(chan struct{})
				releaseClose := make(chan struct{})
				var releaseOnce sync.Once
				unblockClose := func() { releaseOnce.Do(func() { close(releaseClose) }) }
				t.Cleanup(unblockClose)

				oldBackend := &controlledPeersBackend{
					testBackend: &testBackend{network: newNetwork(), id: "node"},
					onClose: func() {
						close(closeEntered)
						<-releaseClose
					},
				}
				newBackend := &controlledPeersBackend{
					testBackend: &testBackend{network: newNetwork(), id: "node"},
					peerList:    []networkPeer{{ID: "srv-peer", Online: true}},
				}
				h.newBackend = func() networkBackend { return newBackend }
				h.mu.Lock()
				h.disk.Enabled = true
				h.disk.Outgoing[serverID] = outgoingGrant{
					PairedServer: PairedServer{InstanceID: serverID, PeerID: "srv-peer", Name: "srv"},
					SPKI:         spki,
				}
				h.waitServerPoll = 5 * time.Second
				h.mu.unlockQuiet()

				h.startRun(oldBackend, false)
				await(t, func() bool {
					oldBackend.mu.Lock()
					defer oldBackend.mu.Unlock()
					return oldBackend.update != nil
				})
				if tc.initialState == "needs_login" {
					oldBackend.report("needs_login", "https://login.tailscale.com/a/abc123")
				} else {
					oldBackend.report(tc.initialState, "")
				}
				await(t, func() bool { return h.Status().State == tc.initialState })

				waitDone := make(chan error, 1)
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				go func() { waitDone <- h.WaitServer(ctx, serverID) }()
				await(t, func() bool {
					h.mu.Lock()
					w := h.mu.wake
					h.mu.unlockQuiet()
					return w != nil
				})

				replaceDone := make(chan error, 1)
				go func() { replaceDone <- tc.trigger(h) }()
				<-closeEntered

				// Old run is stopping while h.run == nil and h.replacing == true.
				// WaitServer MUST stay parked and NOT return ErrOffline.
				select {
				case err := <-waitDone:
					t.Fatalf("WaitServer returned prematurely during run replacement: %v", err)
				case <-time.After(80 * time.Millisecond):
				}

				unblockClose()
				if err := <-replaceDone; err != nil {
					t.Fatalf("replacement failed: %v", err)
				}
				await(t, func() bool {
					newBackend.mu.Lock()
					defer newBackend.mu.Unlock()
					return newBackend.update != nil
				})
				newBackend.report("online", "")
				select {
				case err := <-waitDone:
					if err != nil {
						t.Fatalf("WaitServer after replacement: %v", err)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("WaitServer did not succeed after replacement came online")
				}
			})
		}
	})

	t.Run("revalidates_stale_in_flight_peers_result", func(t *testing.T) {
		cases := []struct {
			name     string
			trigger  func(*Node, string)
			want     error
			minCalls int32
		}{
			{"forget_during_peers", func(h *Node, id string) { _ = h.Forget(id) }, ErrNotPaired, 1},
			{"disconnect_during_peers", func(h *Node, _ string) { _ = h.Disconnect() }, ErrOffline, 1},
			{"close_during_peers", func(h *Node, _ string) { h.Close() }, ErrClosed, 1},
			{"grant_spki_only_replaced_during_peers", func(h *Node, id string) {
				h.mu.Lock()
				g := h.disk.Outgoing[id]
				g.SPKI = []byte("rotated-spki-same-peer")
				h.disk.Outgoing[id] = g
				h.mu.Unlock()
			}, ErrServerNotReady, 2},
			{"grant_spki_and_peer_replaced_during_peers", func(h *Node, id string) {
				h.mu.Lock()
				g := h.disk.Outgoing[id]
				g.SPKI = []byte("rotated-spki")
				g.PeerID = "other-absent-peer"
				h.disk.Outgoing[id] = g
				h.mu.Unlock()
			}, ErrServerNotReady, 2},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				h, serverID, b := newPreparedNode(t, "srv-peer")
				peersEntered := make(chan struct{})
				releasePeers := make(chan struct{})
				secondCallDone := make(chan struct{})
				var releaseOnce, secondOnce sync.Once
				unblock := func() { releaseOnce.Do(func() { close(releasePeers) }) }
				t.Cleanup(unblock)

				var callCount atomic.Int32
				b.mu.Lock()
				b.onPeers = func(ctx context.Context) ([]networkPeer, error) {
					n := callCount.Add(1)
					if n == 1 {
						close(peersEntered)
						<-releasePeers
						return []networkPeer{{ID: "srv-peer", Online: true}}, nil
					}
					secondOnce.Do(func() { close(secondCallDone) })
					return nil, nil
				}
				b.mu.Unlock()
				b.report("online", "")
				await(t, func() bool { return h.Status().State == "online" })

				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				done := make(chan error, 1)
				go func() { done <- h.WaitServer(ctx, serverID) }()
				<-peersEntered

				tc.trigger(h, serverID)
				unblock()

				if tc.minCalls >= 2 {
					select {
					case <-secondCallDone:
						cancel()
					case <-time.After(2 * time.Second):
						t.Fatalf("%s: WaitServer did not re-check peers() after stale result", tc.name)
					}
				}

				select {
				case err := <-done:
					if !errors.Is(err, tc.want) {
						t.Fatalf("%s: got %v, want %v (must not return stale nil)", tc.name, err, tc.want)
					}
					if got := callCount.Load(); got < tc.minCalls {
						t.Fatalf("%s: peers() calls=%d, want >=%d", tc.name, got, tc.minCalls)
					}
				case <-time.After(2 * time.Second):
					t.Fatalf("%s: WaitServer hung", tc.name)
				}
			})
		}
	})
}
