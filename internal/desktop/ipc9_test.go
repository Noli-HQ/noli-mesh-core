package desktop

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Noli-HQ/noli-mesh-core/mesh"
)

func TestStatusStreamTwoLANOnlyPeersAndTransportSubStatusDeltas(t *testing.T) {
	strPtr := func(s string) *string { return &s }
	idA := strings.Repeat("1", 64)
	idB := strings.Repeat("2", 64)

	base := mesh.Status{
		Enabled:     true,
		State:       "online",
		InstanceID:  strings.Repeat("a", 64),
		Name:        "Desk",
		Peers:       []mesh.Peer{},
		Servers:     []mesh.PairedServer{},
		Controllers: []mesh.Controller{},
		Pairings:    []mesh.Pairing{},
		Tailscale:   mesh.TailscaleStatus{Enabled: false, State: "disabled"},
		LAN:         mesh.LANStatus{Enabled: true, State: "online", Port: 7443},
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

	ok, frame, _ := readStreamLine(t, conn, reader)
	if !ok || frame.Type != "snapshot" || frame.Status == nil {
		t.Fatalf("unexpected initial frame: %+v", frame)
	}
	reconstructed := *frame.Status

	// Step 1: Add TWO LAN-only peers BOTH having PeerID == "" -> must NOT collide!
	step1 := base
	step1.Peers = []mesh.Peer{
		{PeerID: "", InstanceID: idA, Name: "Mac Mini", Online: true, Paired: false, Transports: []string{"lan"}},
		{PeerID: "", InstanceID: idB, Name: "Linux Box", Online: true, Paired: true, Transports: []string{"lan"}},
	}
	step1.LAN.PairingWindowUntil = 1799000000000
	step1.Tailscale = mesh.TailscaleStatus{
		Enabled:    true,
		State:      "needs_login",
		ControlURL: "https://hs.example.com",
		AuthURL:    strPtr("https://hs.example.com/register/abc"),
	}

	// Step 2: Update only peer B (adds tailscale transport + PeerID), remove peer A,
	// and transition Tailscale to online.
	step2 := step1
	step2.Peers = []mesh.Peer{
		{PeerID: "hs-42", InstanceID: idB, Name: "Linux Box", Online: true, Paired: true, Transports: []string{"lan", "tailscale"}},
	}
	step2.LAN.PairingWindowUntil = 0
	step2.Tailscale = mesh.TailscaleStatus{
		Enabled:    true,
		State:      "online",
		ControlURL: "https://hs.example.com",
		Tailnet:    "hs.example.com",
	}

	for i, want := range []mesh.Status{step1, step2} {
		node.pushStatus(want, 1)
		ok, frame, errMsg := readStreamLine(t, conn, reader)
		if !ok || errMsg != "" || frame.Type != "delta" || frame.Changes == nil {
			t.Fatalf("step %d: unexpected delta ok=%v err=%q frame=%+v", i, ok, errMsg, frame)
		}
		if i == 0 && (frame.Changes.Peers == nil || len(frame.Changes.Peers.Upsert) != 2) {
			t.Fatalf("step 0 did not upsert both empty-PeerID peers distinctly: %+v", frame.Changes.Peers)
		}
		if i == 1 && (frame.Changes.Peers == nil || len(frame.Changes.Peers.Remove) != 1 || frame.Changes.Peers.Remove[0] != idA) {
			t.Fatalf("step 1 did not remove peer A by InstanceID: %+v", frame.Changes.Peers)
		}
		reconstructed = applyStatusDelta(reconstructed, *frame.Changes)
		gotJSON, _ := json.Marshal(reconstructed)
		wantJSON, _ := json.Marshal(want)
		if !bytes.Equal(gotJSON, wantJSON) {
			t.Fatalf("step %d reconstruction mismatch:\ngot:  %s\nwant: %s", i, gotJSON, wantJSON)
		}
	}
}

func TestDesktopIPC9ValidationAndOperations(t *testing.T) {
	strPtr := func(s string) *string { return &s }
	boolPtr := func(b bool) *bool { return &b }
	int64Ptr := func(n int64) *int64 { return &n }

	// Reject fields used on the wrong op.
	invalidReqs := []controlRequest{
		{Op: "status", ControlURL: strPtr("https://hs.example.com")},
		{Op: "status", AuthKey: strPtr("hskey-123")},
		{Op: "status", Enabled: boolPtr(true)},
		{Op: "status", NetworkID: strings.Repeat("a", 64)},
		{Op: "status", Label: "Home"},
		{Op: "status", DurationMS: int64Ptr(1000)},
		{Op: "set_control_server"},
		{Op: "enable_with_auth_key"},
		{Op: "lan_set_enabled"},
		{Op: "lan_trust_network"},
		{Op: "lan_forget_network"},
		{Op: "lan_pairing_window_open", DurationMS: int64Ptr(-1)},
		{Op: "tailscale_sign_out", PeerID: "extra"},
	}
	for _, req := range invalidReqs {
		if validControlRequest(req) {
			t.Errorf("validControlRequest(%+v) = true, want false", req)
		}
	}

	// Exercise every new desktop_ipc 9 op over a real control server!
	node := &ipc9RecordingNode{fakeControlNode: *newFakeControlNode()}
	addr, _ := startStreamControlServer(t, node)

	call := func(t *testing.T, body string) bool {
		t.Helper()
		c, err := net.Dial("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.WriteString(c, body+"\n"); err != nil {
			t.Fatal(err)
		}
		line, err := readLine(bufio.NewReader(c), maxControlLine)
		if err != nil {
			t.Fatal(err)
		}
		var env struct {
			OK bool `json:"ok"`
		}
		if err := json.Unmarshal(line, &env); err != nil {
			t.Fatal(err)
		}
		return env.OK
	}

	netID := strings.Repeat("f", 64)
	instID := strings.Repeat("e", 64)
	if !call(t, `{"op":"set_control_server","control_url":"https://hs.example.com"}`) {
		t.Fatal("set_control_server failed")
	}
	if !call(t, `{"op":"tailscale_sign_out"}`) {
		t.Fatal("tailscale_sign_out failed")
	}
	if !call(t, `{"op":"enable_with_auth_key","auth_key":"hskey-abc"}`) {
		t.Fatal("enable_with_auth_key failed")
	}
	if !call(t, `{"op":"lan_set_enabled","enabled":true}`) {
		t.Fatal("lan_set_enabled failed")
	}
	if !call(t, `{"op":"lan_trust_network","network_id":"`+netID+`","label":"Home"}`) {
		t.Fatal("lan_trust_network failed")
	}
	if !call(t, `{"op":"lan_forget_network","network_id":"`+netID+`"}`) {
		t.Fatal("lan_forget_network failed")
	}
	if !call(t, `{"op":"lan_pairing_window_open","duration_ms":300000}`) {
		t.Fatal("lan_pairing_window_open failed")
	}
	if !call(t, `{"op":"lan_pairing_window_close"}`) {
		t.Fatal("lan_pairing_window_close failed")
	}
	if !call(t, `{"op":"lan_discover"}`) {
		t.Fatal("lan_discover failed")
	}
	if !call(t, `{"op":"pair_start","instance_id":"`+instID+`"}`) {
		t.Fatal("pair_start by instance_id failed")
	}
	if node.controlURL != "https://hs.example.com" || !node.signedOut || node.authKey != "hskey-abc" ||
		!node.lanEnabled || node.trustedID != netID || node.trustedLabel != "Home" ||
		node.forgottenID != netID || node.winDur != 300*time.Second || !node.winClosed ||
		!node.lanDiscovered || node.pairTarget != instID {
		t.Fatalf("recorded IPC 9 calls mismatch: %+v", node)
	}
}

type ipc9RecordingNode struct {
	fakeControlNode
	controlURL    string
	signedOut     bool
	authKey       string
	lanEnabled    bool
	trustedID     string
	trustedLabel  string
	forgottenID   string
	winDur        time.Duration
	winClosed     bool
	lanDiscovered bool
	pairTarget    string
}

func (n *ipc9RecordingNode) SetControlServer(u string) error         { n.controlURL = u; return nil }
func (n *ipc9RecordingNode) TailscaleSignOut() error                 { n.signedOut = true; return nil }
func (n *ipc9RecordingNode) EnableWithAuthKey(k string) error        { n.authKey = k; return nil }
func (n *ipc9RecordingNode) SetLANEnabled(e bool) error              { n.lanEnabled = e; return nil }
func (n *ipc9RecordingNode) TrustLANNetwork(id, label string) error  { n.trustedID, n.trustedLabel = id, label; return nil }
func (n *ipc9RecordingNode) ForgetLANNetwork(id string) error        { n.forgottenID = id; return nil }
func (n *ipc9RecordingNode) OpenPairingWindow(d time.Duration) (int64, error) { n.winDur = d; return 123, nil }
func (n *ipc9RecordingNode) ClosePairingWindow() error               { n.winClosed = true; return nil }
func (n *ipc9RecordingNode) DiscoverLAN() error                      { n.lanDiscovered = true; return nil }
func (n *ipc9RecordingNode) StartPair(target string) (mesh.Pairing, error) {
	n.pairTarget = target
	return mesh.Pairing{RequestID: strings.Repeat("1", 64), InstanceID: target}, nil
}
