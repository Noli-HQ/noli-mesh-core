package desktop

import (
	"context"
	"errors"
	"io"
	"net"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/Noli-HQ/noli-mesh-core/mesh"
)

const (
	maxForwardListeners         = 64
	forwardedDeniedWriteTimeout = 2 * time.Second
	forwardedDeniedDrainTimeout = 100 * time.Millisecond
	forwardedDeniedDrainLimit   = 64 << 10
)

var (
	isStorageError       = mesh.IsStorageError
	forwardedDeniedBody  = mesh.ErrDenied.Error()
	forwardedDeniedReply = []byte("HTTP/1.1 403 Forbidden\r\n" +
		"content-type: text/plain; charset=utf-8\r\n" +
		"content-length: " + strconv.Itoa(len(forwardedDeniedBody)) + "\r\n" +
		"connection: close\r\n\r\n" +
		forwardedDeniedBody)
)

type forwardReply struct {
	InstanceID string `json:"instance_id"`
	Port       int    `json:"port"`
}

type forwardEntry struct {
	instanceID string
	port       int
	listener   net.Listener
	closed     bool
	active     map[net.Conn]struct{}
}

// forwardManager owns loopback TCP forwarders for paired mesh servers.
// Lock order is strictly opMu -> mu -> node.mu (mesh.Node never calls back
// into forwardManager). watchStatus, reconcile, closePermanent, handleConn,
// acceptLoop, closeInstance, and list never acquire opMu.
type forwardManager struct {
	node    controlNode
	tunnels chan struct{}
	opMu    sync.Mutex
	mu      sync.Mutex
	closed  bool
	entries map[string]*forwardEntry
}

func newForwardManager(node controlNode, tunnels chan struct{}) *forwardManager {
	return &forwardManager{
		node:    node,
		tunnels: tunnels,
		entries: map[string]*forwardEntry{},
	}
}

func statusAllowsForward(status mesh.Status) bool {
	return status.Enabled && status.State != "disabled" && status.State != "suspended"
}

func hasPairedServer(status mesh.Status, instanceID string) bool {
	for _, s := range status.Servers {
		if s.InstanceID == instanceID {
			return true
		}
	}
	return false
}

func (f *forwardManager) open(instanceID string) (forwardReply, error) {
	f.opMu.Lock()
	defer f.opMu.Unlock()

	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return forwardReply{}, mesh.ErrClosed
	}
	status := f.node.Status()
	if !statusAllowsForward(status) {
		f.mu.Unlock()
		return forwardReply{}, mesh.ErrOffline
	}
	if !hasPairedServer(status, instanceID) {
		f.mu.Unlock()
		return forwardReply{}, mesh.ErrNotPaired
	}
	if existing, ok := f.entries[instanceID]; ok {
		reply := forwardReply{InstanceID: instanceID, Port: existing.port}
		f.mu.Unlock()
		return reply, nil
	}
	if len(f.entries) >= maxForwardListeners {
		f.mu.Unlock()
		return forwardReply{}, errors.New("active forward listener limit reached")
	}
	f.mu.Unlock()

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return forwardReply{}, errors.New("cannot open forward listener")
	}
	port := listener.Addr().(*net.TCPAddr).Port

	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		listener.Close()
		return forwardReply{}, mesh.ErrClosed
	}
	status = f.node.Status()
	if !statusAllowsForward(status) {
		f.mu.Unlock()
		listener.Close()
		return forwardReply{}, mesh.ErrOffline
	}
	if !hasPairedServer(status, instanceID) {
		f.mu.Unlock()
		listener.Close()
		return forwardReply{}, mesh.ErrNotPaired
	}
	if existing, ok := f.entries[instanceID]; ok {
		reply := forwardReply{InstanceID: instanceID, Port: existing.port}
		f.mu.Unlock()
		listener.Close()
		return reply, nil
	}
	if len(f.entries) >= maxForwardListeners {
		f.mu.Unlock()
		listener.Close()
		return forwardReply{}, errors.New("active forward listener limit reached")
	}
	entry := &forwardEntry{
		instanceID: instanceID,
		port:       port,
		listener:   listener,
		active:     map[net.Conn]struct{}{},
	}
	f.entries[instanceID] = entry
	f.mu.Unlock()

	go f.acceptLoop(entry)
	return forwardReply{InstanceID: instanceID, Port: port}, nil
}

func (f *forwardManager) list() []forwardReply {
	f.mu.Lock()
	out := make([]forwardReply, 0, len(f.entries))
	for id, entry := range f.entries {
		out = append(out, forwardReply{InstanceID: id, Port: entry.port})
	}
	f.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].InstanceID < out[j].InstanceID })
	return out
}

func drainEntryLocked(entry *forwardEntry) (net.Listener, []net.Conn) {
	if entry == nil || entry.closed {
		return nil, nil
	}
	entry.closed = true
	ln := entry.listener
	conns := make([]net.Conn, 0, len(entry.active))
	for c := range entry.active {
		conns = append(conns, c)
	}
	clear(entry.active)
	return ln, conns
}

func closeDrained(listeners []net.Listener, conns []net.Conn) {
	for _, ln := range listeners {
		if ln != nil {
			_ = ln.Close()
		}
	}
	for _, c := range conns {
		if c != nil {
			_ = c.Close()
		}
	}
}

func (f *forwardManager) closeInstance(instanceID string) {
	f.mu.Lock()
	entry := f.entries[instanceID]
	delete(f.entries, instanceID)
	ln, conns := drainEntryLocked(entry)
	f.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	closeDrained(nil, conns)
}

func (f *forwardManager) closeEntry(instanceID string, target *forwardEntry) {
	if target == nil {
		return
	}
	f.mu.Lock()
	if f.entries[instanceID] == target {
		delete(f.entries, instanceID)
	}
	ln, conns := drainEntryLocked(target)
	f.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	closeDrained(nil, conns)
}

func (f *forwardManager) closeEntries(entries []*forwardEntry) {
	if len(entries) == 0 {
		return
	}
	var listeners []net.Listener
	var conns []net.Conn
	f.mu.Lock()
	for _, entry := range entries {
		if entry == nil {
			continue
		}
		if f.entries[entry.instanceID] == entry {
			delete(f.entries, entry.instanceID)
		}
		ln, active := drainEntryLocked(entry)
		if ln != nil {
			listeners = append(listeners, ln)
		}
		conns = append(conns, active...)
	}
	f.mu.Unlock()
	closeDrained(listeners, conns)
}

// closePermanent marks the manager permanently closed and tears down all
// listeners and active forwarded connections. It never waits on watchStatus.
func (f *forwardManager) closePermanent() {
	var listeners []net.Listener
	var conns []net.Conn
	f.mu.Lock()
	f.closed = true
	for id, entry := range f.entries {
		delete(f.entries, id)
		ln, active := drainEntryLocked(entry)
		if ln != nil {
			listeners = append(listeners, ln)
		}
		conns = append(conns, active...)
	}
	f.mu.Unlock()
	closeDrained(listeners, conns)
}

// reconcile re-reads live Node.Status() while holding f.mu so stale WaitStatus
// snapshots can never retire a freshly reopened listener.
func (f *forwardManager) reconcile() {
	var listeners []net.Listener
	var conns []net.Conn
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return
	}
	status := f.node.Status()
	if !statusAllowsForward(status) {
		for id, entry := range f.entries {
			delete(f.entries, id)
			ln, active := drainEntryLocked(entry)
			if ln != nil {
				listeners = append(listeners, ln)
			}
			conns = append(conns, active...)
		}
	} else if len(f.entries) > 0 {
		paired := make(map[string]struct{}, len(status.Servers))
		for _, s := range status.Servers {
			paired[s.InstanceID] = struct{}{}
		}
		for id, entry := range f.entries {
			if _, ok := paired[id]; !ok {
				delete(f.entries, id)
				ln, active := drainEntryLocked(entry)
				if ln != nil {
					listeners = append(listeners, ln)
				}
				conns = append(conns, active...)
			}
		}
	}
	f.mu.Unlock()
	closeDrained(listeners, conns)
}

// runDestructive serializes forget/disconnect/logout against forward_open via
// opMu, snapshots pre-existing entries before the mutation, retires those exact
// entries by pointer identity if the operation succeeded or returned a storage
// error (or rotated identity on logout), and unconditionally reconciles against
// live node state.
func (f *forwardManager) runDestructive(instanceID string, all bool, op func() error) error {
	f.opMu.Lock()
	defer f.opMu.Unlock()

	f.mu.Lock()
	var snap []*forwardEntry
	if all {
		snap = make([]*forwardEntry, 0, len(f.entries))
		for _, entry := range f.entries {
			snap = append(snap, entry)
		}
	} else if entry := f.entries[instanceID]; entry != nil {
		snap = []*forwardEntry{entry}
	}
	beforeID := f.node.Status().InstanceID
	f.mu.Unlock()

	err := op()

	retire := err == nil || isStorageError(err)
	if !retire && all && f.node.Status().InstanceID != beforeID {
		retire = true
	}
	if retire {
		f.closeEntries(snap)
	}
	f.reconcile()
	return err
}

func (f *forwardManager) watchStatus(ctx context.Context) {
	var seq uint64
	for {
		_, nextSeq, err := f.node.WaitStatus(ctx, seq)
		if err != nil {
			if errors.Is(err, mesh.ErrClosed) {
				f.closePermanent()
			}
			return
		}
		seq = nextSeq
		f.reconcile()
	}
}

func (f *forwardManager) isEntryClosed(entry *forwardEntry) bool {
	f.mu.Lock()
	closed := f.closed || entry.closed
	f.mu.Unlock()
	return closed
}

func (f *forwardManager) acceptLoop(entry *forwardEntry) {
	backoff := 5 * time.Millisecond
	for {
		client, err := entry.listener.Accept()
		if err != nil {
			if f.isEntryClosed(entry) {
				return
			}
			if isTemporaryAcceptError(err) {
				time.Sleep(backoff)
				backoff = min(backoff*2, 100*time.Millisecond)
				continue
			}
			f.closeEntry(entry.instanceID, entry)
			return
		}
		backoff = 5 * time.Millisecond
		select {
		case f.tunnels <- struct{}{}:
			go f.handleConn(entry, client)
		default:
			_ = client.Close()
		}
	}
}

func (f *forwardManager) handleConn(entry *forwardEntry, client net.Conn) {
	releasePermit := sync.OnceFunc(func() { <-f.tunnels })
	defer releasePermit()

	f.mu.Lock()
	if f.closed || entry.closed || f.entries[entry.instanceID] != entry {
		f.mu.Unlock()
		_ = client.Close()
		return
	}
	entry.active[client] = struct{}{}
	f.mu.Unlock()

	var tunnel net.Conn
	defer func() {
		f.mu.Lock()
		delete(entry.active, client)
		if tunnel != nil {
			delete(entry.active, tunnel)
		}
		f.mu.Unlock()
		_ = client.Close()
		if tunnel != nil {
			_ = tunnel.Close()
		}
	}()

	// Mandatory forwarded marker: loopback forwarders MUST dial via DialForwarded.
	dialed, err := f.node.DialForwarded(entry.instanceID)
	if err != nil {
		switch {
		case errors.Is(err, mesh.ErrDenied):
			f.mu.Lock()
			delete(entry.active, client)
			f.mu.Unlock()
			releasePermit()
			f.closeEntry(entry.instanceID, entry)
			writeForwardedDenied(client)
		case errors.Is(err, mesh.ErrNotPaired):
			f.closeEntry(entry.instanceID, entry)
		case errors.Is(err, mesh.ErrClosed):
			f.closePermanent()
		}
		return
	}

	f.mu.Lock()
	if f.closed || entry.closed || f.entries[entry.instanceID] != entry {
		f.mu.Unlock()
		_ = dialed.Close()
		return
	}
	tunnel = dialed
	entry.active[tunnel] = struct{}{}
	f.mu.Unlock()

	bridge(client, tunnel)
}

func writeForwardedDenied(client net.Conn) {
	_ = client.SetWriteDeadline(time.Now().Add(forwardedDeniedWriteTimeout))
	if _, err := client.Write(forwardedDeniedReply); err != nil {
		return
	}
	if cw, ok := client.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	// Drain any already-sent request bytes briefly so closing does not emit TCP
	// RST before the HTTP client reads the 403 response.
	_ = client.SetReadDeadline(time.Now().Add(forwardedDeniedDrainTimeout))
	_, _ = io.Copy(io.Discard, io.LimitReader(client, forwardedDeniedDrainLimit))
}
