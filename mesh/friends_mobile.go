//go:build ios || android || ts_omit_serve || ts_omit_acme

package mesh

import (
	"context"
	"errors"
	"net"

	"tailscale.com/client/local"
)

const friendsSupported = false

// FriendsHost must never dial the authenticated Mesh ingress for public traffic.
type FriendsHost interface {
	DialFriendsIngress(context.Context) (net.Conn, error)
}

type FriendsStatus struct {
	State       string `json:"state"`
	PublicName  string `json:"public_name,omitempty"`
	Address     string `json:"address,omitempty"`
	ApprovalURL string `json:"approval_url,omitempty"`
	Check       string `json:"check,omitempty"`
}

func validPublicName(string) bool { return false }

func (ts *tsSlot) wakeFriends() {}

func (h *Node) resetFriendsLocked(string) {}

// SetFriends fails closed on builds that omit Serve/ACME or target mobile.
func (h *Node) SetFriends(bool, *string) error {
	if h.localOnly {
		return ErrLocalOnly
	}
	return errors.New("friends unavailable")
}

func (h *Node) watchFriends(_ *networkRun, ts *tsSlot, _ *tailscaleBackend) {
	if ts != nil && ts.friendsDone != nil {
		close(ts.friendsDone)
	}
}

func configureFunnelClient(*local.Client, *tailscaleBackend) {}
