//go:build ios || android || ts_omit_serve || ts_omit_acme

package mesh

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
)

type stubFriendsHost struct{ testHost }

func (*stubFriendsHost) DialFriendsIngress(context.Context) (net.Conn, error) {
	return nil, net.ErrClosed
}

func TestFriendsFailsClosedWhenOmitted(t *testing.T) {
	dir := privateTemp(t)
	h, err := Open(dir, "mobile-build", &stubFriendsHost{})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	if got := h.Status().Friends; got != nil {
		t.Fatalf("omitted Friends build exposed Friends status: %+v", got)
	}
	name := "share"
	empty := ""
	for _, tc := range []struct {
		on   bool
		name *string
	}{
		{true, &name},
		{false, nil},
		{false, &empty},
	} {
		err := h.SetFriends(tc.on, tc.name)
		if err == nil || err.Error() != "friends unavailable" {
			t.Fatalf("SetFriends(%v, %v) = %v, want %q", tc.on, tc.name, err, "friends unavailable")
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "public-name")); !os.IsNotExist(err) {
		t.Fatalf("fail-closed SetFriends created public-name file: %v", err)
	}
	if got := h.Status().Friends; got != nil {
		t.Fatalf("fail-closed SetFriends mutated Friends status: %+v", got)
	}
}
