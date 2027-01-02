package sshhost

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	maxSSHTunnels           = 64
	maxSSHChannels          = 128
	maxSSHChannelsPerTunnel = 32
	sshSetupTimeout         = 15 * time.Second
)

type equalPrivateKey interface {
	Equal(crypto.PrivateKey) bool
}

type cachedSSHSigner struct {
	key    equalPrivateKey
	signer ssh.Signer
}

// Host executes SSH sessions as the current, unprivileged desktop user.
// Application identity authentication and revocation belong to the mesh core.
type Host struct {
	tunnels  chan struct{}
	channels chan struct{}
	signer   atomic.Pointer[cachedSSHSigner]
}

func New() *Host {
	return &Host{tunnels: make(chan struct{}, maxSSHTunnels), channels: make(chan struct{}, maxSSHChannels)}
}

// ActiveChannels reports the number of channels currently holding execution permits.
func (h *Host) ActiveChannels() int { return len(h.channels) }

// ReserveSSH admits a tunnel before the core acknowledges CONNECT. The caller
// must release the permit after ServeSSH returns or setup fails.
func (h *Host) ReserveSSH() (release func(), ok bool) {
	select {
	case h.tunnels <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-h.tunnels }) }, true
	default:
		return nil, false
	}
}

// sshSigner returns a cached ssh.Signer for ed25519.PrivateKey (or
// *ed25519.PrivateKey) values, rebuilding automatically when the identity key
// rotates (e.g. across Node.Logout).
//
// ed25519.PrivateKey is a []byte and panics under interface == comparison, so
// lookups compare via Equal(crypto.PrivateKey) bool. Valid pointer inputs are
// normalized to values and cloned before constructing the signer so caller
// mutations cannot poison either the cached comparison key or the signer itself.
// Concurrent rotations follow atomic publication order while equality checks
// always preserve signing correctness; the cache retains the last ed25519 key
// until a subsequent ServeSSH observes a rotated key.
func (h *Host) sshSigner(key crypto.PrivateKey) (ssh.Signer, error) {
	if key == nil {
		return nil, errors.New("missing SSH host key")
	}
	if edPtr, ok := key.(*ed25519.PrivateKey); ok {
		if edPtr == nil {
			return nil, errors.New("missing SSH host key")
		}
		key = *edPtr
	}
	if ed, ok := key.(ed25519.PrivateKey); ok {
		if len(ed) != ed25519.PrivateKeySize {
			return nil, errors.New("invalid ed25519 private key")
		}
		if cached := h.signer.Load(); cached != nil && cached.key.Equal(ed) {
			return cached.signer, nil
		}
		cloned := ed25519.PrivateKey(bytes.Clone(ed))
		signer, err := ssh.NewSignerFromKey(cloned)
		if err != nil {
			return nil, err
		}
		h.signer.Store(&cachedSSHSigner{key: cloned, signer: signer})
		return signer, nil
	}
	if rv := reflect.ValueOf(key); rv.Kind() == reflect.Pointer && rv.IsNil() {
		return nil, errors.New("missing SSH host key")
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return nil, err
	}
	h.signer.Store(nil)
	return signer, nil
}

type channelBackend interface {
	AllowsChannel(string) bool
	ServeChannel(context.Context, ssh.NewChannel)
}

type nativeBackend struct{}

func (nativeBackend) AllowsChannel(kind string) bool {
	return kind == "session" || kind == "direct-tcpip" || kind == "direct-streamlocal@openssh.com"
}

func (nativeBackend) ServeChannel(ctx context.Context, channel ssh.NewChannel) {
	if channel.ChannelType() == "session" {
		serveSSHSession(ctx, channel)
	} else {
		serveSSHForward(ctx, channel)
	}
}

// ServeSSH consumes an already authenticated application tunnel. The private
// identity key stays within the native Go host and is used only as its SSH key.
func (h *Host) ServeSSH(parent context.Context, conn net.Conn, key crypto.PrivateKey) {
	h.serveSSHWithBackend(parent, conn, key, nativeBackend{})
}

func (h *Host) serveSSHWithBackend(parent context.Context, conn net.Conn, key crypto.PrivateKey, backend channelBackend) {
	defer conn.Close()
	if backend == nil || privilegedProcess() || parent.Err() != nil {
		return
	}
	signer, err := h.sshSigner(key)
	if err != nil {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	go func() { <-ctx.Done(); conn.Close() }()
	conn.SetDeadline(time.Now().Add(sshSetupTimeout))
	config := &ssh.ServerConfig{
		NoClientAuth: true,
		NoClientAuthCallback: func(metadata ssh.ConnMetadata) (*ssh.Permissions, error) {
			if metadata.User() != "noli" {
				return nil, errors.New("SSH user must be noli")
			}
			return nil, nil
		},
		ServerVersion: "SSH-2.0-Noli",
	}
	config.AddHostKey(signer)
	server, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	defer server.Close()
	conn.SetDeadline(time.Time{})
	go func() { server.Wait(); cancel() }()
	go ssh.DiscardRequests(requests) // Includes reverse, agent and X11 forwarding.
	permits := make(chan struct{}, maxSSHChannelsPerTunnel)
	var workers sync.WaitGroup
	defer workers.Wait()
	for channel := range channels {
		if !backend.AllowsChannel(channel.ChannelType()) {
			channel.Reject(ssh.UnknownChannelType, "unsupported SSH channel")
			continue
		}
		select {
		case permits <- struct{}{}:
		default:
			channel.Reject(ssh.ResourceShortage, "SSH channel limit reached")
			continue
		}
		select {
		case h.channels <- struct{}{}:
		default:
			<-permits
			channel.Reject(ssh.ResourceShortage, "SSH channel limit reached")
			continue
		}
		workers.Add(1)
		go func(channel ssh.NewChannel) {
			defer workers.Done()
			defer func() { <-permits; <-h.channels }()
			backend.ServeChannel(ctx, channel)
		}(channel)
	}
	cancel()
}
