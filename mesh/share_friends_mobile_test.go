//go:build unix && (ios || android || ts_omit_serve || ts_omit_acme)

package mesh

import "testing"

func assertFriendsWithdrawalKeepsShare(t *testing.T, _ *testNetwork, b *testNode) {
	t.Helper()
	b.Node.mu.Lock()
	run := b.Node.run
	b.Node.mu.Unlock()
	if err := b.Node.SetFriends(false, nil); err == nil || err.Error() != "friends unavailable" {
		t.Fatalf("SetFriends(false, nil) = %v, want %q", err, "friends unavailable")
	}
	if run.ctx.Err() != nil {
		t.Fatal("SetFriends error interrupted the private network")
	}
}
