package desktop

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Noli-HQ/noli-mesh-core/mesh"
)

// TestStatusChangesCoversEveryMeshStatusField ensures every exported field on
// mesh.Status has a corresponding JSON field on statusChanges so new Status
// fields can never be silently dropped by status_stream deltas.
func TestStatusChangesCoversEveryMeshStatusField(t *testing.T) {
	statusType := reflect.TypeOf(mesh.Status{})
	changesType := reflect.TypeOf(statusChanges{})

	changesByJSON := make(map[string]string, changesType.NumField())
	for i := range changesType.NumField() {
		f := changesType.Field(i)
		tag := strings.Split(f.Tag.Get("json"), ",")[0]
		if tag == "" || tag == "-" {
			t.Fatalf("statusChanges field %s has no json tag", f.Name)
		}
		changesByJSON[tag] = f.Name
	}

	if statusType.NumField() != changesType.NumField() {
		t.Fatalf("mesh.Status has %d fields, statusChanges has %d fields", statusType.NumField(), changesType.NumField())
	}
	for i := range statusType.NumField() {
		f := statusType.Field(i)
		tag := strings.Split(f.Tag.Get("json"), ",")[0]
		if _, ok := changesByJSON[tag]; !ok {
			t.Fatalf("mesh.Status.%s (json %q) missing from statusChanges", f.Name, tag)
		}
	}
}

// applyStatusDelta reconstructs a full mesh.Status from prev + changes following
// the documented desktop_ipc 8 client reconstruction rules.
func applyStatusDelta(prev mesh.Status, c statusChanges) mesh.Status {
	out := prev
	if c.ShareAPI != nil {
		out.ShareAPI = *c.ShareAPI
	}
	if c.Tailnet != nil {
		out.Tailnet = *c.Tailnet
	}
	if c.Friends != nil {
		out.Friends = cloneFriends(c.Friends.Value)
	}
	if c.Enabled != nil {
		out.Enabled = *c.Enabled
	}
	if c.State != nil {
		out.State = *c.State
	}
	if c.AuthURL != nil {
		out.AuthURL = cloneOptString(c.AuthURL.Value)
	}
	if c.Error != nil {
		out.Error = cloneOptString(c.Error.Value)
	}
	if c.InstanceID != nil {
		out.InstanceID = *c.InstanceID
	}
	if c.Name != nil {
		out.Name = *c.Name
	}
	if c.ContextAPI != nil {
		out.ContextAPI = *c.ContextAPI
	}
	if c.StateReset != nil {
		out.StateReset = *c.StateReset
	}
	if c.Tailscale != nil {
		out.Tailscale = *cloneTailscaleStatus(*c.Tailscale)
	}
	if c.LAN != nil {
		out.LAN = *cloneLANStatus(*c.LAN)
	}
	if c.Peers != nil {
		out.Peers = applyKeyedPatch(out.Peers, c.Peers, func(x mesh.Peer) string { return x.InstanceID })
	}
	if c.Servers != nil {
		out.Servers = applyKeyedPatch(out.Servers, c.Servers, func(x mesh.PairedServer) string { return x.InstanceID })
	}
	if c.Controllers != nil {
		out.Controllers = applyKeyedPatch(out.Controllers, c.Controllers, func(x mesh.Controller) string { return x.ControllerID })
	}
	if c.Pairings != nil {
		out.Pairings = applyKeyedPatch(out.Pairings, c.Pairings, func(x mesh.Pairing) string { return x.RequestID })
	}
	return out
}

func applyKeyedPatch[T any](prev []T, patch *listPatch[T], keyOf func(T) string) []T {
	m := make(map[string]T, len(prev)+len(patch.Upsert))
	for _, item := range prev {
		m[keyOf(item)] = item
	}
	for _, k := range patch.Remove {
		delete(m, k)
	}
	for _, item := range patch.Upsert {
		m[keyOf(item)] = item
	}
	res := make([]T, 0, len(m))
	for _, item := range m {
		res = append(res, item)
	}
	sort.Slice(res, func(i, j int) bool { return keyOf(res[i]) < keyOf(res[j]) })
	return res
}

type streamTestNode struct {
	fakeControlNode
	dialControlCalls atomic.Int32
	dialBulkCalls    atomic.Int32
	dialForwardedCnt atomic.Int32
	dialFn           func(lane, instanceID string) (net.Conn, error)
}

func cloneTestStatus(s mesh.Status) mesh.Status {
	cp := s
	if s.AuthURL != nil {
		v := *s.AuthURL
		cp.AuthURL = &v
	}
	if s.Error != nil {
		v := *s.Error
		cp.Error = &v
	}
	if s.Peers != nil {
		cp.Peers = make([]mesh.Peer, len(s.Peers))
		copy(cp.Peers, s.Peers)
	}
	if s.Servers != nil {
		cp.Servers = make([]mesh.PairedServer, len(s.Servers))
		copy(cp.Servers, s.Servers)
	}
	if s.Controllers != nil {
		cp.Controllers = make([]mesh.Controller, len(s.Controllers))
		copy(cp.Controllers, s.Controllers)
	}
	if s.Pairings != nil {
		cp.Pairings = make([]mesh.Pairing, len(s.Pairings))
		for i, p := range s.Pairings {
			if p.Error != nil {
				v := *p.Error
				p.Error = &v
			}
			cp.Pairings[i] = p
		}
	}
	return cp
}

func newStreamTestNode(initial mesh.Status) *streamTestNode {
	n := &streamTestNode{}
	n.status = cloneTestStatus(initial)
	n.seq = 1
	return n
}

func (n *streamTestNode) Status() mesh.Status {
	n.mu.Lock()
	defer n.mu.Unlock()
	return cloneTestStatus(n.status)
}

func (n *streamTestNode) WaitStatus(ctx context.Context, after uint64) (mesh.Status, uint64, error) {
	for {
		n.mu.Lock()
		if n.closed {
			n.mu.Unlock()
			return mesh.Status{}, 0, mesh.ErrClosed
		}
		if n.seq != after {
			cp := cloneTestStatus(n.status)
			seq := n.seq
			hook := n.waitHook
			n.mu.Unlock()
			if hook != nil {
				hook(seq)
			}
			return cp, seq, nil
		}
		if n.wake == nil {
			n.wake = make(chan struct{})
		}
		ch := n.wake
		n.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return mesh.Status{}, 0, ctx.Err()
		}
	}
}

func (n *streamTestNode) pushStatus(next mesh.Status, jump uint64) uint64 {
	n.mu.Lock()
	n.status = cloneTestStatus(next)
	if jump == 0 {
		jump = 1
	}
	n.seq += jump
	seq := n.seq
	if n.wake != nil {
		close(n.wake)
		n.wake = nil
	}
	n.mu.Unlock()
	return seq
}

func (n *streamTestNode) Dial(id string) (net.Conn, error) {
	n.dialControlCalls.Add(1)
	if n.dialFn != nil {
		return n.dialFn("control", id)
	}
	return nil, errors.New("unused")
}

func (n *streamTestNode) DialBulk(id string) (net.Conn, error) {
	n.dialBulkCalls.Add(1)
	if n.dialFn != nil {
		return n.dialFn("bulk", id)
	}
	return nil, errors.New("unused")
}

func (n *streamTestNode) DialForwarded(id string) (net.Conn, error) {
	n.dialForwardedCnt.Add(1)
	if n.dialFn != nil {
		return n.dialFn("forwarded", id)
	}
	return nil, errors.New("unused")
}

func readStreamLine(t *testing.T, conn net.Conn, reader *bufio.Reader) (bool, statusStreamFrame, string) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := readLine(reader, maxControlLine)
	if err != nil {
		t.Fatalf("readStreamLine: %v", err)
	}
	var env struct {
		OK    bool              `json:"ok"`
		Value statusStreamFrame `json:"value"`
		Error string            `json:"error"`
	}
	if err := json.Unmarshal(line, &env); err != nil {
		t.Fatalf("invalid stream json %q: %v", line, err)
	}
	return env.OK, env.Value, env.Error
}

func startStreamControlServer(t *testing.T, node controlNode) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = serveControl(node, ln)
	}()
	stop := func() {
		_ = ln.Close()
		<-done
	}
	t.Cleanup(stop)
	return ln.Addr().String(), stop
}

func TestStatusStreamLosslessDeltaReconstructionAndResync(t *testing.T) {
	strPtr := func(s string) *string { return &s }
	base := mesh.Status{
		Enabled:     false,
		State:       "disabled",
		InstanceID:  strings.Repeat("a", 64),
		Name:        "Desktop",
		Peers:       []mesh.Peer{},
		Servers:     []mesh.PairedServer{},
		Controllers: []mesh.Controller{},
		Pairings:    []mesh.Pairing{},
		ContextAPI:  1,
	}
	node := newStreamTestNode(base)
	addr, _ := startStreamControlServer(t, node)

	conn, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, `{"op":"status_stream"}`+"\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)

	// 1. Initial full snapshot.
	ok, frame, errMsg := readStreamLine(t, conn, reader)
	if !ok || errMsg != "" || frame.Type != "snapshot" || frame.Seq != 1 || frame.Status == nil {
		t.Fatalf("unexpected initial frame: ok=%v err=%q frame=%+v", ok, errMsg, frame)
	}
	reconstructed := *frame.Status

	// 2. Contiguous updates exercising every single field + Pairing.Error value equality.
	pairErrA := strPtr("pairing closed")
	pairErrB := strPtr("pairing closed") // distinct pointer, identical value
	steps := []mesh.Status{
		// Set AuthURL, Error, Friends, ShareAPI, Tailnet, StateReset, Name, and populate all 4 lists.
		{
			ShareAPI:   1,
			Tailnet:    "example.ts.net",
			Friends:    &mesh.FriendsStatus{State: "on", PublicName: "alice", Address: "https://alice.example.ts.net"},
			Enabled:    true,
			State:      "needs_login",
			AuthURL:    strPtr("https://login.tailscale.com/a/123"),
			Error:      strPtr("transient warning"),
			InstanceID: strings.Repeat("a", 64),
			Name:       "Desktop-2",
			Peers: []mesh.Peer{
				{PeerID: "p1", InstanceID: strings.Repeat("1", 64), Name: "P1", Online: true, Paired: false},
				{PeerID: "p2", InstanceID: strings.Repeat("2", 64), Name: "P2", Online: false, Paired: true},
			},
			Servers: []mesh.PairedServer{
				{InstanceID: strings.Repeat("2", 64), PeerID: "p2", Name: "P2"},
			},
			Controllers: []mesh.Controller{
				{ControllerID: strings.Repeat("3", 64), Name: "Phone", CreatedMS: 100, Generation: strings.Repeat("4", 64), RequestID: strings.Repeat("5", 64), Role: mesh.RoleControl},
			},
			Pairings: []mesh.Pairing{
				{RequestID: strings.Repeat("6", 64), PeerID: "p1", InstanceID: strings.Repeat("1", 64), Name: "P1", Direction: "outgoing", State: "error", ExpiresMS: 999, Error: pairErrA},
			},
			ContextAPI: 1,
			StateReset: "protected_key_missing",
		},
		// Modify only State, keeping Pairing.Error equal by value (different pointer):
		// Pairings MUST be omitted from delta changes (zero spurious upsert!).
		{
			ShareAPI:   1,
			Tailnet:    "example.ts.net",
			Friends:    &mesh.FriendsStatus{State: "on", PublicName: "alice", Address: "https://alice.example.ts.net"},
			Enabled:    true,
			State:      "online",
			AuthURL:    strPtr("https://login.tailscale.com/a/123"),
			Error:      strPtr("transient warning"),
			InstanceID: strings.Repeat("a", 64),
			Name:       "Desktop-2",
			Peers: []mesh.Peer{
				{PeerID: "p1", InstanceID: strings.Repeat("1", 64), Name: "P1", Online: true, Paired: false},
				{PeerID: "p2", InstanceID: strings.Repeat("2", 64), Name: "P2", Online: false, Paired: true},
			},
			Servers: []mesh.PairedServer{
				{InstanceID: strings.Repeat("2", 64), PeerID: "p2", Name: "P2"},
			},
			Controllers: []mesh.Controller{
				{ControllerID: strings.Repeat("3", 64), Name: "Phone", CreatedMS: 100, Generation: strings.Repeat("4", 64), RequestID: strings.Repeat("5", 64), Role: mesh.RoleControl},
			},
			Pairings: []mesh.Pairing{
				{RequestID: strings.Repeat("6", 64), PeerID: "p1", InstanceID: strings.Repeat("1", 64), Name: "P1", Direction: "outgoing", State: "error", ExpiresMS: 999, Error: pairErrB},
			},
			ContextAPI: 1,
			StateReset: "protected_key_missing",
		},
		// Clear AuthURL, Error, Friends to nil, clear Tailnet/StateReset/ShareAPI/ContextAPI,
		// update p1, remove p2, add p3, clear servers/controllers/pairings.
		{
			ShareAPI:    0,
			Tailnet:     "",
			Friends:     nil,
			Enabled:     false,
			State:       "disabled",
			AuthURL:     nil,
			Error:       nil,
			InstanceID:  strings.Repeat("b", 64),
			Name:        "Desktop-3",
			Peers:       []mesh.Peer{{PeerID: "p1", InstanceID: strings.Repeat("1", 64), Name: "P1-new", Online: false, Paired: true}, {PeerID: "p3", InstanceID: strings.Repeat("9", 64), Name: "P3", Online: true}},
			Servers:     []mesh.PairedServer{},
			Controllers: []mesh.Controller{},
			Pairings:    []mesh.Pairing{},
			ContextAPI:  0,
			StateReset:  "",
		},
	}

	prevSeq := uint64(1)
	for i, want := range steps {
		nextSeq := node.pushStatus(want, 1)
		ok, frame, errMsg := readStreamLine(t, conn, reader)
		if !ok || errMsg != "" || frame.Type != "delta" || frame.Seq != nextSeq || frame.BaseSeq != prevSeq || frame.Changes == nil {
			t.Fatalf("step %d: unexpected delta frame ok=%v err=%q frame=%+v", i, ok, errMsg, frame)
		}
		if i == 1 && frame.Changes.Pairings != nil {
			t.Fatalf("step 1 emitted spurious Pairings delta despite equal Pairing.Error string value: %+v", frame.Changes.Pairings)
		}
		if i == 1 && (frame.Changes.AuthURL != nil || frame.Changes.Error != nil) {
			t.Fatalf("step 1 emitted spurious AuthURL/Error delta despite equal string values: %+v", frame.Changes)
		}
		reconstructed = applyStatusDelta(reconstructed, *frame.Changes)
		gotJSON, _ := json.Marshal(reconstructed)
		wantJSON, _ := json.Marshal(want)
		if !bytes.Equal(gotJSON, wantJSON) {
			t.Fatalf("step %d reconstruction mismatch:\ngot:  %s\nwant: %s", i, gotJSON, wantJSON)
		}
		prevSeq = nextSeq
	}

	// 3. Sequence gap (jump by 3) MUST emit a full snapshot resync frame.
	resyncWant := base
	resyncWant.State = "online"
	resyncWant.Enabled = true
	resyncSeq := node.pushStatus(resyncWant, 3)
	ok, frame, errMsg = readStreamLine(t, conn, reader)
	if !ok || errMsg != "" || frame.Type != "snapshot" || frame.Seq != resyncSeq || frame.Status == nil {
		t.Fatalf("sequence gap did not emit resync snapshot: ok=%v err=%q frame=%+v", ok, errMsg, frame)
	}
	gotJSON, _ := json.Marshal(*frame.Status)
	wantJSON, _ := json.Marshal(resyncWant)
	if !bytes.Equal(gotJSON, wantJSON) {
		t.Fatalf("resync snapshot mismatch:\ngot:  %s\nwant: %s", gotJSON, wantJSON)
	}
}

func TestStatusStreamOverflowDeltaFallbackAndSnapshotClose(t *testing.T) {
	// Case A: Delta overflows maxControlLine (e.g., massive remove+upsert churn
	// where delta overhead slightly exceeds snapshot), falls back to snapshot
	// WITHOUT emitting a premature size-limit error frame.
	t.Run("delta_overflow_falls_back_to_snapshot_cleanly", func(t *testing.T) {
		// Create initial status with many peers totaling ~540 KiB, then replace all
		// peers with different IDs so delta contains BOTH all old remove IDs AND all
		// new upsert peers (> 1 MiB) while snapshot itself is ~540 KiB (< 1 MiB).
		makePeers := func(prefix string, n int) []mesh.Peer {
			peers := make([]mesh.Peer, n)
			for i := range n {
				peers[i] = mesh.Peer{
					PeerID:     prefix + strings.Repeat("x", 80) + string(rune('a'+(i/26)%26)) + string(rune('a'+i%26)) + string(rune('0'+(i/676)%10)),
					InstanceID: fmt.Sprintf("%s%063x", prefix[:1], i),
					Name:       strings.Repeat("n", 75),
					Online:     true,
				}
			}
			sort.Slice(peers, func(i, j int) bool { return peers[i].InstanceID < peers[j].InstanceID })
			return peers
		}
		initial := mesh.Status{
			State:       "online",
			InstanceID:  strings.Repeat("a", 64),
			Name:        "Desk",
			Peers:       makePeers("old-", 3000),
			Servers:     []mesh.PairedServer{},
			Controllers: []mesh.Controller{},
			Pairings:    []mesh.Pairing{},
		}
		next := initial
		next.Peers = makePeers("new-", 3000)

		// Verify preconditions: delta > maxControlLine, snapshot < maxControlLine.
		changes, _ := diffStatus(initial, next)
		var testBuf bytes.Buffer
		if !encodeControlFrame(&testBuf, statusStreamFrame{Type: "delta", Seq: 2, BaseSeq: 1, Changes: &changes}, nil) {
			t.Fatalf("test setup error: delta len %d did not overflow %d", testBuf.Len(), maxControlLine)
		}
		snapCopy := next
		if encodeControlFrame(&testBuf, statusStreamFrame{Type: "snapshot", Seq: 2, Status: &snapCopy}, nil) {
			t.Fatalf("test setup error: snapshot unexpectedly overflowed %d", maxControlLine)
		}

		node := newStreamTestNode(initial)
		addr, _ := startStreamControlServer(t, node)
		conn, err := net.Dial("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, `{"op":"status_stream"}`+"\n")
		reader := bufio.NewReader(conn)

		ok, frame, _ := readStreamLine(t, conn, reader)
		if !ok || frame.Type != "snapshot" || frame.Seq != 1 {
			t.Fatalf("initial frame: ok=%v frame=%+v", ok, frame)
		}

		node.pushStatus(next, 1)
		ok, frame, errMsg := readStreamLine(t, conn, reader)
		if !ok || errMsg != "" || frame.Type != "snapshot" || frame.Seq != 2 || frame.Status == nil {
			t.Fatalf("delta overflow did not fall back cleanly to snapshot: ok=%v err=%q type=%q seq=%d", ok, errMsg, frame.Type, frame.Seq)
		}
		if len(frame.Status.Peers) != 3000 || !strings.HasPrefix(frame.Status.Peers[0].PeerID, "new-") {
			t.Fatalf("fallback snapshot had wrong peers")
		}
	})

	// Case B: Snapshot itself overflows maxControlLine -> emits static size-limit
	// error line and immediately closes connection (never advances state).
	t.Run("snapshot_overflow_emits_error_and_closes", func(t *testing.T) {
		initial := mesh.Status{
			State:       "online",
			InstanceID:  strings.Repeat("a", 64),
			Name:        "Desk",
			Peers:       []mesh.Peer{},
			Servers:     []mesh.PairedServer{},
			Controllers: []mesh.Controller{},
			Pairings:    []mesh.Pairing{},
		}
		huge := initial
		huge.Name = strings.Repeat("Z", maxControlLine)

		node := newStreamTestNode(initial)
		addr, _ := startStreamControlServer(t, node)
		conn, err := net.Dial("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, `{"op":"status_stream"}`+"\n")
		reader := bufio.NewReader(conn)

		ok, frame, _ := readStreamLine(t, conn, reader)
		if !ok || frame.Type != "snapshot" || frame.Seq != 1 {
			t.Fatalf("initial frame: ok=%v frame=%+v", ok, frame)
		}

		node.pushStatus(huge, 1)
		ok, _, errMsg := readStreamLine(t, conn, reader)
		if ok || errMsg != "control response exceeds size limit" {
			t.Fatalf("expected size-limit error, got ok=%v err=%q", ok, errMsg)
		}
		// Stream MUST close immediately after the terminal error frame (EOF, not deadline timeout).
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := reader.ReadByte(); !errors.Is(err, io.EOF) {
			t.Fatalf("expected io.EOF after snapshot overflow, got %v", err)
		}
	})
}

func TestStatusStreamPermitsNonStarvationAndCleanTeardown(t *testing.T) {
	base := mesh.Status{
		State:       "online",
		InstanceID:  strings.Repeat("a", 64),
		Name:        "Desk",
		Peers:       []mesh.Peer{},
		Servers:     []mesh.PairedServer{},
		Controllers: []mesh.Controller{},
		Pairings:    []mesh.Pairing{},
	}
	node := newStreamTestNode(base)
	addr, _ := startStreamControlServer(t, node)
	beforeG := runtime.NumGoroutine()

	// Fill all 8 status_stream permits.
	conns := make([]net.Conn, maxControlStatusStreams)
	for i := range conns {
		c, err := net.Dial("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := io.WriteString(c, `{"op":"status_stream"}`+"\n"); err != nil {
			t.Fatal(err)
		}
		ok, frame, errMsg := readStreamLine(t, c, bufio.NewReader(c))
		if !ok || errMsg != "" || frame.Type != "snapshot" {
			t.Fatalf("stream %d failed: ok=%v err=%q", i, ok, errMsg)
		}
		conns[i] = c
	}

	// 9th status_stream MUST be refused with bounded permit error.
	extra, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(extra, `{"op":"status_stream"}`+"\n")
	ok, _, errMsg := readStreamLine(t, extra, bufio.NewReader(extra))
	_ = extra.Close()
	if ok || errMsg != "active status stream limit reached" {
		t.Fatalf("9th status_stream: ok=%v err=%q", ok, errMsg)
	}

	// Control ops (status, status_wait) MUST NOT be starved while all 8 streams are active.
	for _, opLine := range []string{`{"op":"status"}`, `{"op":"status_wait","after_seq":0,"timeout_ms":100}`} {
		c, err := net.Dial("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(c, opLine+"\n")
		line, err := readLine(bufio.NewReader(c), maxControlLine)
		_ = c.Close()
		if err != nil || !strings.Contains(string(line), `"ok":true`) {
			t.Fatalf("%s starved under full status_stream load: line=%q err=%v", opLine, line, err)
		}
	}

	// Close all 8 streams and confirm permits & EOF-watcher goroutines are released.
	for _, c := range conns {
		_ = c.Close()
	}

	deadline := time.Now().Add(3 * time.Second)
	for {
		reopened := make([]net.Conn, 0, maxControlStatusStreams)
		allOK := true
		for range maxControlStatusStreams {
			c, err := net.Dial("tcp4", addr)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.WriteString(c, `{"op":"status_stream"}`+"\n")
			ok, frame, _ := readStreamLine(t, c, bufio.NewReader(c))
			if !ok || frame.Type != "snapshot" {
				_ = c.Close()
				allOK = false
				break
			}
			reopened = append(reopened, c)
		}
		for _, c := range reopened {
			_ = c.Close()
		}
		if allOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("status_stream permits did not release after client disconnect")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Wait for the 8 reopened streams' server goroutines & permits to finish
	// draining before opening closingConn (avoids racing TCP FIN processing on
	// slower schedulers such as Windows ARM).
	drainDeadline := time.Now().Add(3 * time.Second)
	for runtime.NumGoroutine() > beforeG+2 && time.Now().Before(drainDeadline) {
		time.Sleep(15 * time.Millisecond)
	}

	// Verify node ErrClosed emits error frame and exits cleanly without leaking goroutines.
	var (
		closingConn net.Conn
		reader      *bufio.Reader
	)
	openDeadline := time.Now().Add(3 * time.Second)
	for {
		c, err := net.Dial("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(c, `{"op":"status_stream"}`+"\n")
		r := bufio.NewReader(c)
		ok, frame, errMsg := readStreamLine(t, c, r)
		if ok && frame.Type == "snapshot" {
			closingConn = c
			reader = r
			break
		}
		_ = c.Close()
		if errMsg == "active status stream limit reached" && time.Now().Before(openDeadline) {
			time.Sleep(15 * time.Millisecond)
			continue
		}
		t.Fatalf("closing test initial frame failed: ok=%v type=%q err=%q", ok, frame.Type, errMsg)
	}
	defer closingConn.Close()
	node.closeNode()
	ok, _, errMsg = readStreamLine(t, closingConn, reader)
	if ok || errMsg != mesh.ErrClosed.Error() {
		t.Fatalf("node close frame: ok=%v err=%q, want %q", ok, errMsg, mesh.ErrClosed.Error())
	}
	_ = closingConn.Close()
	deadline = time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > beforeG+2 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if afterG := runtime.NumGoroutine(); afterG > beforeG+2 {
		t.Fatalf("status_stream goroutines did not clean up after node close: before=%d after=%d", beforeG, afterG)
	}
}

func TestStatusStreamRejectsInvalidRequests(t *testing.T) {
	node := newStreamTestNode(mesh.Status{State: "online"})
	addr, _ := startStreamControlServer(t, node)
	badReqs := []string{
		`{"op":"status_stream","after_seq":0}`,
		`{"op":"status_stream","timeout_ms":1000}`,
		`{"op":"status_stream","lane":"control"}`,
		`{"op":"status_stream","op":"status_stream"}`,
		`{"OP":"status_stream"}`,
		`{"op":"status_stream","instance_id":""}`,
		`{"op":"status_stream","extra":null}`,
	}
	for _, req := range badReqs {
		c, err := net.Dial("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(c, req+"\n")
		line, err := readLine(bufio.NewReader(c), maxControlLine)
		_ = c.Close()
		if err != nil || !strings.Contains(string(line), `"error":"invalid control request"`) {
			t.Fatalf("bad status_stream %s accepted: line=%q err=%v", req, line, err)
		}
	}
}

func TestDialLaneHintRoutingAndStrictValidation(t *testing.T) {
	// Struct marshaling without Lane must omit "lane" completely.
	rawMarshaled, err := json.Marshal(controlRequest{Op: "status"})
	if err != nil || strings.Contains(string(rawMarshaled), "lane") {
		t.Fatalf("controlRequest without Lane emitted lane: %s %v", rawMarshaled, err)
	}

	node := newStreamTestNode(mesh.Status{State: "online"})
	var gotLanes []string
	var mu sync.Mutex
	node.dialFn = func(lane, instanceID string) (net.Conn, error) {
		mu.Lock()
		gotLanes = append(gotLanes, lane+":"+instanceID)
		mu.Unlock()
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			_, _ = io.Copy(b, b)
		}()
		return a, nil
	}
	addr, _ := startStreamControlServer(t, node)
	srv := strings.Repeat("a", 64)

	validCases := []struct {
		req      string
		wantFwd  bool
		wantLane string
	}{
		{`{"op":"dial","instance_id":"` + srv + `"}`, false, "control"},
		{`{"op":"dial","instance_id":"` + srv + `","lane":"control"}`, false, "control"},
		{`{"op":"dial","instance_id":"` + srv + `","forwarded":false,"lane":"control"}`, false, "control"},
		{`{"op":"dial","instance_id":"` + srv + `","lane":"bulk"}`, false, "bulk"},
		{`{"op":"dial","instance_id":"` + srv + `","forwarded":false,"lane":"bulk"}`, false, "bulk"},
		{`{"op":"dial","instance_id":"` + srv + `","forwarded":true}`, true, "forwarded"},
		{`{"op":"dial","instance_id":"` + srv + `","forwarded":true,"lane":"bulk"}`, true, "forwarded"},
	}

	for i, tc := range validCases {
		c, err := net.Dial("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = io.WriteString(c, tc.req+"\n")
		reader := bufio.NewReader(c)
		line, err := readLine(reader, maxControlLine)
		if err != nil {
			_ = c.Close()
			t.Fatalf("case %d (%s): read reply: %v", i, tc.req, err)
		}
		wantReply := `{"ok":true,"value":{"forwarded":false}}` + "\n"
		if tc.wantFwd {
			wantReply = `{"ok":true,"value":{"forwarded":true}}` + "\n"
		}
		if string(line) != wantReply {
			_ = c.Close()
			t.Fatalf("case %d (%s): reply=%q, want %q", i, tc.req, line, wantReply)
		}
		_, _ = io.WriteString(c, "ping")
		var buf [4]byte
		if _, err := io.ReadFull(reader, buf[:]); err != nil || string(buf[:]) != "ping" {
			_ = c.Close()
			t.Fatalf("case %d echo failed: %q %v", i, buf[:], err)
		}
		_ = c.Close()

		mu.Lock()
		last := gotLanes[len(gotLanes)-1]
		mu.Unlock()
		if last != tc.wantLane+":"+srv {
			t.Fatalf("case %d (%s): routed to %q, want %q", i, tc.req, last, tc.wantLane+":"+srv)
		}
	}

	// Strict D09 & fail-closed validation rejections.
	invalidCases := []string{
		`{"op":"dial","instance_id":"` + srv + `","forwarded":true,"lane":"control"}`,
		`{"op":"dial","instance_id":"` + srv + `","forwarded":true,"forwarded":false,"lane":"control"}`,
		`{"op":"dial","instance_id":"` + srv + `","forwarded":false,"forwarded":false}`,
		`{"op":"dial","instance_id":"` + srv + `","lane":"control","lane":"bulk"}`,
		`{"op":"dial","instance_id":"` + srv + `","lane":"control","\u006cane":"bulk"}`,
		`{"op":"dial","instance_id":"` + srv + `","LANE":"bulk"}`,
		`{"op":"dial","instance_id":"` + srv + `","Lane":"control"}`,
		`{"op":"dial","instance_id":"` + srv + `","Forwarded":true}`,
		`{"op":"dial","instance_id":"` + srv + `","lane":null}`,
		`{"op":"dial","instance_id":"` + srv + `","forwarded":null}`,
		`{"op":"dial","instance_id":"` + srv + `","lane":""}`,
		`{"op":"dial","instance_id":"` + srv + `","lane":"fast"}`,
		`{"op":"dial","instance_id":"` + srv + `","lane":1}`,
		`{"op":"dial","instance_id":null}`,
		`{"op":"ssh_dial","instance_id":"` + srv + `","lane":"bulk"}`,
		`{"op":"share_dial","instance_id":"` + srv + `","lane":"bulk"}`,
		`{"op":"status","lane":"control"}`,
		`{"op":"status_wait","lane":"control"}`,
	}
	beforeCalls := node.dialControlCalls.Load() + node.dialBulkCalls.Load() + node.dialForwardedCnt.Load()
	for _, req := range invalidCases {
		c, err := net.Dial("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(c, req+"\n")
		line, err := readLine(bufio.NewReader(c), maxControlLine)
		_ = c.Close()
		if err != nil || !strings.Contains(string(line), `"error":"invalid control request"`) {
			t.Fatalf("invalid dial request %s accepted: line=%q err=%v", req, line, err)
		}
	}
	afterCalls := node.dialControlCalls.Load() + node.dialBulkCalls.Load() + node.dialForwardedCnt.Load()
	if afterCalls != beforeCalls {
		t.Fatalf("rejected dial requests triggered %d dials", afterCalls-beforeCalls)
	}
}

// Compile-time check that statusWait's context usage stays intact alongside statusStream.
var _ = context.Background
