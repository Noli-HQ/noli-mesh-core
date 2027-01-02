package desktop

import (
	"context"
	"crypto"
	"net"

	"github.com/Noli-HQ/noli-mesh-core/internal/sshhost"
	"github.com/Noli-HQ/noli-mesh-core/mesh"
)

// Host connects trusted mesh RPC tunnels to the desktop's dedicated ingress
// (a Unix socket, or on Windows the named pipe its key file names) and
// delegates execution to the native SSH adapter. When configured with a
// restricted container broker client, it also supplies mesh.ContainerHost.
type Host struct {
	ingress string
	ssh     *sshhost.Host
	broker  *RestrictedBrokerClient
}

var _ mesh.Host = (*Host)(nil)
var _ mesh.ContextHost = (*Host)(nil)
var _ mesh.ContainerHost = (*Host)(nil)

func NewHost(ingress string) *Host {
	return &Host{ingress: ingress, ssh: sshhost.New()}
}

func NewHostWithContainerBroker(ingress string, broker *RestrictedBrokerClient) *Host {
	return &Host{ingress: ingress, ssh: sshhost.New(), broker: broker}
}

func (h *Host) ContainerBrokerConfigured() bool {
	return h != nil && h.broker != nil
}

func (h *Host) DialContainerLocal(ctx context.Context, purpose, threadID string, generation int64, targetPort uint16) (net.Conn, error) {
	if h == nil || h.broker == nil {
		return nil, mesh.ErrContainerUnavailable
	}
	return h.broker.DialContainerLocal(ctx, purpose, threadID, generation, targetPort)
}

func (h *Host) ServeContainerSSH(ctx context.Context, conn net.Conn, key crypto.PrivateKey, threadID string, generation int64) {
	if h == nil || h.broker == nil {
		_ = conn.Close()
		return
	}
	h.ssh.ServeContainerSSH(ctx, conn, key, h.broker, threadID, generation)
}

func (h *Host) DialIngress(ctx context.Context) (net.Conn, error) {
	return dialLocal(ctx, h.ingress)
}

func (h *Host) DialContextIngress(ctx context.Context) (net.Conn, error) {
	return dialLocal(ctx, h.ingress+".context")
}

func (h *Host) DialShareIngress(ctx context.Context) (net.Conn, error) {
	return dialLocal(ctx, h.ingress+".share")
}
func (h *Host) DialFriendsIngress(ctx context.Context) (net.Conn, error) {
	return dialLocal(ctx, h.ingress+".friends")
}

func (h *Host) ReserveSSH() (func(), bool) { return h.ssh.ReserveSSH() }

func (h *Host) ServeSSH(ctx context.Context, conn net.Conn, key crypto.PrivateKey) {
	h.ssh.ServeSSH(ctx, conn, key)
}
