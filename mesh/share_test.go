//go:build unix

package mesh

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func (h *testHost) DialShareIngress(ctx context.Context) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", h.ingress+".share")
}

func TestPrivateShareBetweenUnpairedMachines(t *testing.T) {
	network := newNetwork()
	ingress := filepath.Join(privateTemp(t), "ingress")
	listener, err := net.Listen("unix", ingress+".share")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	a := startNode(t, network, "gateway", "", "")
	b := startNode(t, network, "source", "", ingress)
	r, err := a.Node.currentRun()
	if err != nil {
		t.Fatal(err)
	}
	if err = a.Node.discover(r); err != nil {
		t.Fatal(err)
	}
	a.backend.foreign.Store(true)
	if conn, err := a.Node.DialShare(b.Node.id); err == nil {
		conn.Close()
		t.Fatal("dialed a device outside our current tailnet")
	}
	a.backend.foreign.Store(false)
	b.backend.foreign.Store(true)
	if conn, err := a.Node.DialShare(b.Node.id); err == nil {
		conn.Close()
		t.Fatal("source accepted a gateway outside its current tailnet")
	}
	b.backend.foreign.Store(false)
	conn, err := a.Node.DialShare(b.Node.id)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	private, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer private.Close()
	private.SetDeadline(time.Now().Add(3 * time.Second))
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	reader := bufio.NewReader(private)
	line, err := reader.ReadBytes('\n')
	var caller struct {
		Gateway string `json:"gateway"`
	}
	if err != nil || json.Unmarshal(line, &caller) != nil || caller.Gateway != a.Node.id {
		t.Fatal("missing gateway identity")
	}
	b.Node.mu.Lock()
	ingresses := len(b.Node.shareIngress)
	for ingress := range b.Node.shareIngress {
		if _, counted := b.Node.connections[ingress]; counted {
			b.Node.mu.Unlock()
			t.Fatal("local share counted as a second network connection")
		}
	}
	b.Node.mu.Unlock()
	if ingresses != 1 {
		t.Fatalf("tracked %d share ingresses, want one", ingresses)
	}
	// The source also has a public listener. Removing its last friend
	// while sharing is off clears the saved name on the same Mesh run.
	b.Node.mu.Lock()
	b.Node.friends = FriendsStatus{State: "on", PublicName: "public-demo"}
	b.Node.friendsEnabled = true
	b.Node.newBackend = func() networkBackend { return &testBackend{network: network, id: "source"} }
	run := b.Node.run
	b.Node.mu.Unlock()
	if err := b.Node.SetFriends(false, nil); err != nil {
		t.Fatal(err)
	}
	empty := ""
	if err := b.Node.SetFriends(false, &empty); err != nil {
		t.Fatal(err)
	}
	if got := b.Node.Status().Friends; got == nil || got.State != "off" || got.PublicName != "" || run.ctx.Err() != nil {
		t.Fatal("clearing the public name interrupted the private network", got)
	}
	if _, err = conn.Write([]byte("private\n")); err != nil {
		t.Fatal(err)
	}
	if value, err := reader.ReadString('\n'); err != nil || value != "private\n" {
		t.Fatal("private stream failed")
	}
	if len(a.Node.status().Servers) != 0 || len(b.Node.status().Controllers) != 0 {
		t.Fatal("unexpected pairing")
	}
}

func TestTailnetBoundary(t *testing.T) {
	if !sameTailnet("machine.home.example.", "home.example") ||
		!sameTailnet("machine.Home.example.", "home.EXAMPLE.") ||
		sameTailnet("machine.nothome.example.", "home.example") ||
		sameTailnet("machine.example.", "") || sameTailnet("", "home.example") {
		t.Fatal("expected a nonempty, full suffix and machine name")
	}
}
