//go:build unix && !ios && !android && !ts_omit_serve && !ts_omit_acme

package mesh

import "testing"

func assertFriendsWithdrawalKeepsShare(t *testing.T, network *testNetwork, b *testNode) {
	t.Helper()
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
}
