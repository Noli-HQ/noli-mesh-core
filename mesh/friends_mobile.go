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

func (r *networkRun) wakeFriends() {}

func (h *Node) resetFriendsLocked(string) {}

// SetFriends fails closed on builds that omit Serve/ACME or target mobile.
func (h *Node) SetFriends(bool, *string) error {
	return errors.New("friends unavailable")
}

func (h *Node) watchFriends(r *networkRun, _ *tailscaleBackend) {
	if r != nil && r.friendsDone != nil {
		close(r.friendsDone)
	}
}

func configureFunnelClient(*local.Client, *tailscaleBackend) {}
