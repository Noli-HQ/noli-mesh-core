//go:build unix

package mesh

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPiggybackedBannerAcrossDialPaths(t *testing.T) {
	paths := []struct {
		name      string
		wantPath  string
		wantFwd   bool
		dial      func(a *testNode, peerID string) (net.Conn, error)
		setupPeer func(a *testNode, serverID tls.Certificate, peerID string)
	}{
		{
			name:     "Dial",
			wantPath: "/v1/rpc",
			wantFwd:  false,
			dial:     func(a *testNode, id string) (net.Conn, error) { return a.Node.Dial(id) },
		},
		{
			name:     "DialBulk",
			wantPath: "/v1/rpc",
			wantFwd:  false,
			dial:     func(a *testNode, id string) (net.Conn, error) { return a.Node.DialBulk(id) },
		},
		{
			name:     "DialForwarded",
			wantPath: "/v1/rpc",
			wantFwd:  true,
			dial:     func(a *testNode, id string) (net.Conn, error) { return a.Node.DialForwarded(id) },
		},
		{
			name:     "DialSSH",
			wantPath: "/v1/ssh",
			wantFwd:  false,
			dial:     func(a *testNode, id string) (net.Conn, error) { return a.Node.DialSSH(id) },
		},
		{
			name:     "DialShare",
			wantPath: "/v1/share",
			wantFwd:  false,
			dial:     func(a *testNode, id string) (net.Conn, error) { return a.Node.DialShare(id) },
		},
	}

	for _, tc := range paths {
		t.Run(tc.name, func(t *testing.T) {
			network := newNetwork()
			ingress, _ := echoIngress(t)
			a := startNode(t, network, "ctrl", "", ingress)
			// Hold the discovery lock while this single-accept mock server is
			// registered so background discovery probes cannot steal ln.Accept().
			a.Node.discovery.Lock()
			defer a.Node.discovery.Unlock()
			srvCert := mustTestIdentity(t)
			srvID := fingerprint(srvCert.Leaf.RawSubjectPublicKeyInfo)

			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			network.mu.Lock()
			network.addresses["piggy-srv"] = ln.Addr().String()
			network.mu.Unlock()

			a.Node.mu.Lock()
			a.Node.disk.Outgoing[srvID] = outgoingGrant{
				PairedServer: PairedServer{InstanceID: srvID, PeerID: "piggy-srv", Name: "piggy"},
				SPKI:         bytes.Clone(srvCert.Leaf.RawSubjectPublicKeyInfo),
			}
			a.Node.disk.Peers[srvID] = Peer{PeerID: "piggy-srv", InstanceID: srvID, Name: "piggy", Online: true, Paired: true}
			if a.Node.run.tsPeers == nil {
				a.Node.run.tsPeers = map[string]Peer{}
			}
			a.Node.run.tsPeers["piggy-srv"] = Peer{PeerID: "piggy-srv", InstanceID: srvID, Name: "piggy", Online: true, Paired: true}
			if a.Node.run.sharePeers == nil {
				a.Node.run.sharePeers = map[string]string{}
			}
			a.Node.run.sharePeers["piggy-srv"] = srvID
			a.Node.mu.Unlock()

			banner := "SSH-2.0-Noli\r\n"
			follow := "AFTER-BANNER"
			reqSeen := make(chan string, 1)
			fwdSeen := make(chan bool, 1)
			go func() {
				raw, err := ln.Accept()
				if err != nil {
					return
				}
				defer raw.Close()
				srvRun := &networkRun{identity: srvCert}
				// This mock handler speaks raw HTTP/1.1 CONNECT only (legacy peer),
				// so advertise http/1.1 ALPN rather than noli-mux/1.
				tlsCfg := srvRun.serverTLS()
				tlsCfg.NextProtos = []string{"http/1.1"}
				tlsConn := tls.Server(raw, tlsCfg)
				if err := tlsConn.Handshake(); err != nil {
					return
				}
				req, err := http.ReadRequest(bufio.NewReader(tlsConn))
				if err != nil {
					return
				}
				reqSeen <- req.URL.Path
				_, fwd := req.Header[http.CanonicalHeaderKey(forwardedHeader)]
				fwdSeen <- fwd
				// Single TLS write containing HTTP 200 headers + piggybacked banner!
				_, _ = tlsConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n" + banner))
				buf := make([]byte, len(follow))
				if _, err := io.ReadFull(tlsConn, buf); err == nil {
					_, _ = tlsConn.Write(buf)
				}
			}()

			conn, err := tc.dial(a, srvID)
			if err != nil {
				t.Fatalf("%s failed: %v", tc.name, err)
			}
			defer conn.Close()

			if gotPath := <-reqSeen; gotPath != tc.wantPath {
				t.Fatalf("path=%q, want %q", gotPath, tc.wantPath)
			}
			if gotFwd := <-fwdSeen; gotFwd != tc.wantFwd {
				t.Fatalf("Noli-Forwarded header=%v, want %v", gotFwd, tc.wantFwd)
			}
			gotBanner := make([]byte, len(banner))
			if _, err := io.ReadFull(conn, gotBanner); err != nil || string(gotBanner) != banner {
				t.Fatalf("banner=%q err=%v", gotBanner, err)
			}
			if _, err := conn.Write([]byte(follow)); err != nil {
				t.Fatalf("write follow: %v", err)
			}
			gotFollow := make([]byte, len(follow))
			if _, err := io.ReadFull(conn, gotFollow); err != nil || string(gotFollow) != follow {
				t.Fatalf("follow=%q err=%v", gotFollow, err)
			}
		})
	}
}

type pipelinedSSHHost struct {
	Host
	share ShareHost
	got   chan string
}

func (h *pipelinedSSHHost) DialShareIngress(ctx context.Context) (net.Conn, error) {
	return h.share.DialShareIngress(ctx)
}

func (h *pipelinedSSHHost) ReserveSSH() (func(), bool) { return func() {}, true }
func (h *pipelinedSSHHost) ServeSSH(_ context.Context, conn net.Conn, _ crypto.PrivateKey) {
	defer conn.Close()
	buf := make([]byte, len("SSH-2.0-Client\r\n"))
	if _, err := io.ReadFull(conn, buf); err == nil {
		h.got <- string(buf)
		_, _ = conn.Write([]byte("SSH-2.0-Noli\r\n"))
	}
}

func TestServerSideHijackUnwrapPipelinedBytes(t *testing.T) {
	dir := privateTemp(t)
	ingressPath := filepath.Join(dir, "ingress.sock")

	// RPC ingress verifying forwarded=true and pipelined client bytes.
	rpcLn, err := net.Listen("unix", ingressPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rpcLn.Close()
	rpcGot := make(chan struct {
		forwarded bool
		payload   string
	}, 1)
	go func() {
		conn, err := rpcLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		var preface struct {
			Version      int    `json:"version"`
			ControllerID string `json:"controller_id"`
			Role         string `json:"role"`
			Generation   string `json:"generation"`
			Forwarded    bool   `json:"forwarded"`
			Transport    string `json:"transport,omitempty"`
		}
		if readJSON(r, &preface) != nil {
			return
		}
		buf := make([]byte, len("PIPELINED-RPC"))
		if _, err := io.ReadFull(r, buf); err != nil {
			return
		}
		rpcGot <- struct {
			forwarded bool
			payload   string
		}{preface.Forwarded, string(buf)}
		_, _ = conn.Write([]byte("RPC-ACK"))
	}()

	// Share ingress verifying pipelined client bytes.
	shareLn, err := net.Listen("unix", ingressPath+".share")
	if err != nil {
		t.Fatal(err)
	}
	defer shareLn.Close()
	shareGot := make(chan string, 1)
	go func() {
		conn, err := shareLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		var preface map[string]any
		if readJSON(r, &preface) != nil {
			return
		}
		buf := make([]byte, len("PIPELINED-SHARE"))
		if _, err := io.ReadFull(r, buf); err != nil {
			return
		}
		shareGot <- string(buf)
		_, _ = conn.Write([]byte("SHARE-ACK"))
	}()

	network := newNetwork()
	a := startNode(t, network, "client", "", ingressPath)
	b := startNode(t, network, "server", "", ingressPath)
	sshGot := make(chan string, 1)
	b.Node.host = &pipelinedSSHHost{Host: b.Node.host, share: b.Node.host.(ShareHost), got: sshGot}
	pairNodes(t, a, b)

	r, err := a.Node.currentRun()
	if err != nil {
		t.Fatal(err)
	}

	// 1. acceptTunnel with pipelined bytes + Noli-Forwarded header in one TLS write.
	{
		conn, err := a.Node.dialPeer(context.Background(), r, "server", b.Node.identity.Leaf.RawSubjectPublicKeyInfo)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		defer a.Node.untrack(conn)
		rawReq := "CONNECT /v1/rpc HTTP/1.1\r\nHost: noli.mesh\r\nContent-Length: 0\r\nNoli-Forwarded: 1\r\nConnection: close\r\n\r\nPIPELINED-RPC"
		if _, err := conn.Write([]byte(rawReq)); err != nil {
			t.Fatal(err)
		}
		reader := bufio.NewReader(conn)
		resp, err := http.ReadResponse(reader, &http.Request{Method: "CONNECT"})
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("RPC connect: resp=%v err=%v", resp, err)
		}
		ack := make([]byte, len("RPC-ACK"))
		if _, err := io.ReadFull(reader, ack); err != nil || string(ack) != "RPC-ACK" {
			t.Fatalf("RPC ack=%q err=%v", ack, err)
		}
		got := <-rpcGot
		if !got.forwarded || got.payload != "PIPELINED-RPC" {
			t.Fatalf("RPC ingress got %+v, want forwarded=true payload=PIPELINED-RPC", got)
		}
	}

	// 2. acceptShare with pipelined bytes in one TLS write.
	{
		conn, err := a.Node.dialPeer(context.Background(), r, "server", b.Node.identity.Leaf.RawSubjectPublicKeyInfo)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		defer a.Node.untrack(conn)
		rawReq := "CONNECT /v1/share HTTP/1.1\r\nHost: noli.mesh\r\nContent-Length: 0\r\nConnection: close\r\n\r\nPIPELINED-SHARE"
		if _, err := conn.Write([]byte(rawReq)); err != nil {
			t.Fatal(err)
		}
		reader := bufio.NewReader(conn)
		resp, err := http.ReadResponse(reader, &http.Request{Method: "CONNECT"})
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("Share connect: resp=%v err=%v", resp, err)
		}
		ack := make([]byte, len("SHARE-ACK"))
		if _, err := io.ReadFull(reader, ack); err != nil || string(ack) != "SHARE-ACK" {
			t.Fatalf("Share ack=%q err=%v", ack, err)
		}
		if got := <-shareGot; got != "PIPELINED-SHARE" {
			t.Fatalf("Share ingress got %q, want PIPELINED-SHARE", got)
		}
	}

	// 3. acceptSSH with pipelined client SSH banner in one TLS write.
	{
		if privilegedProcess() {
			t.Skip("SSH refuses privileged helpers")
		}
		conn, err := a.Node.dialPeer(context.Background(), r, "server", b.Node.identity.Leaf.RawSubjectPublicKeyInfo)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		defer a.Node.untrack(conn)
		rawReq := "CONNECT /v1/ssh HTTP/1.1\r\nHost: noli.mesh\r\nContent-Length: 0\r\nConnection: close\r\n\r\nSSH-2.0-Client\r\n"
		if _, err := conn.Write([]byte(rawReq)); err != nil {
			t.Fatal(err)
		}
		reader := bufio.NewReader(conn)
		resp, err := http.ReadResponse(reader, &http.Request{Method: "CONNECT"})
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("SSH connect: resp=%v err=%v", resp, err)
		}
		srvBanner := make([]byte, len("SSH-2.0-Noli\r\n"))
		if _, err := io.ReadFull(reader, srvBanner); err != nil || string(srvBanner) != "SSH-2.0-Noli\r\n" {
			t.Fatalf("SSH banner=%q err=%v", srvBanner, err)
		}
		if got := <-sshGot; got != "SSH-2.0-Client\r\n" {
			t.Fatalf("SSH server got %q, want SSH-2.0-Client\\r\\n", got)
		}
	}
}

func TestContextRequestCertificateValidationParity(t *testing.T) {
	// Serve /v1/context with a custom TLS certificate and verify that
	// ContextRequest enforces EVERY validCertificate + chain + identity check
	// even when the certificate's SPKI fingerprint matches instanceID.
	runCase := func(t *testing.T, serverCert tls.Certificate, queryID string) error {
		t.Helper()
		network := newNetwork()
		a := startNode(t, network, "source", "", "")
		// Hold the discovery lock so background discovery cannot overwrite our
		// synthetic ctx-peer entry mid-test.
		a.Node.discovery.Lock()
		defer a.Node.discovery.Unlock()

		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		srv := &http.Server{
			ErrorLog: log.New(io.Discard, "", 0),
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"ok":true,"value":true}`))
			}),
		}
		tlsCfg := &tls.Config{
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{serverCert},
			NextProtos:   []string{"http/1.1"},
		}
		go srv.Serve(tls.NewListener(ln, tlsCfg))
		defer srv.Close()

		network.mu.Lock()
		network.addresses["ctx-peer"] = ln.Addr().String()
		network.mu.Unlock()

		a.Node.mu.Lock()
		a.Node.disk.Peers[queryID] = Peer{
			PeerID:     "ctx-peer",
			InstanceID: queryID,
			Name:       "ctx-peer",
			Online:     true,
		}
		a.Node.mu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, err = a.Node.ContextRequest(ctx, queryID, json.RawMessage(`{"op":"check","reference_id":"ref"}`))
		return err
	}

	// Positive control: valid certificate matching instanceID succeeds.
	valid := mustTestIdentity(t)
	validID := fingerprint(valid.Leaf.RawSubjectPublicKeyInfo)
	if err := runCase(t, valid, validID); err != nil {
		t.Fatalf("positive ContextRequest failed: %v", err)
	}

	// Wrong instanceID rejected even with a valid certificate.
	wrongID := strings.Repeat("0", 64)
	if wrongID == validID {
		wrongID = strings.Repeat("1", 64)
	}
	if err := runCase(t, valid, wrongID); err == nil {
		t.Fatal("ContextRequest accepted wrong instanceID")
	}

	// Every invalid cert rejected EVEN WHEN instanceID matches its SPKI fingerprint.
	for _, tc := range invalidCertCases() {
		t.Run(tc.name, func(t *testing.T) {
			bad := tc.make(t)
			matchingID := fingerprint(bad.Leaf.RawSubjectPublicKeyInfo)
			if err := runCase(t, bad, matchingID); err == nil {
				t.Fatalf("ContextRequest accepted invalid server cert (%s)", tc.name)
			}
		})
	}
}
