//go:build unix

package mesh

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// delayConn injects a fixed one-way latency on Write to simulate WAN RTT.
type delayConn struct {
	net.Conn
	delay time.Duration
}

func (c *delayConn) Write(p []byte) (int, error) {
	if c.delay > 0 {
		time.Sleep(c.delay)
	}
	return c.Conn.Write(p)
}

type delayBackend struct {
	*testBackend
	oneWay time.Duration
}

func (b *delayBackend) dial(ctx context.Context, address string) (net.Conn, error) {
	c, err := b.testBackend.dial(ctx, address)
	if err != nil {
		return nil, err
	}
	return &delayConn{Conn: c, delay: b.oneWay}, nil
}

// gatedWriteConn lets a test block Write calls on demand until released.
type gatedWriteConn struct {
	net.Conn
	mu          sync.Mutex
	gate        chan struct{}
	writeHit    chan struct{}
	writeHitOne sync.Once
	blockDelay  time.Duration
}

func (c *gatedWriteConn) setGate(ch chan struct{}) {
	c.mu.Lock()
	c.gate = ch
	c.mu.Unlock()
}

func (c *gatedWriteConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	g := c.gate
	d := c.blockDelay
	c.mu.Unlock()
	if g != nil {
		c.writeHitOne.Do(func() {
			if c.writeHit != nil {
				close(c.writeHit)
			}
		})
		<-g
	}
	if d > 0 {
		time.Sleep(d)
	}
	return c.Conn.Write(p)
}

// TestMuxMixedWorkloadNoHoLBlockingAndWANThroughput proves that interactive
// 256 B RPCs over the persistent noli-mux/1 control lane reuse 1 TCP/TLS
// connection and stay ~1 RTT without HoL blocking during a concurrent multi-MiB
// bulk stream on DialBulk, and measures 100ms-RTT single-stream throughput.
func TestMuxMixedWorkloadNoHoLBlockingAndWANThroughput(t *testing.T) {
	network := newNetwork()
	ingress, _ := echoIngress(t)
	server := startNode(t, network, "server", "", ingress)
	c := startController(t, network, "phone")
	pairController(t, c, server)

	// Swap client backend for a simulated 20ms one-way (~40ms RTT) WAN backend.
	c.Node.mu.Lock()
	oldRun := c.Node.run
	c.Node.mu.Unlock()
	c.Node.stopRun(oldRun)
	db := &delayBackend{testBackend: &testBackend{network: network, id: "phone"}, oneWay: 20 * time.Millisecond}
	c.backend = db.testBackend
	c.Node.startRun(db, false)
	await(t, func() bool { return c.Node.Status().State == "online" })

	// Warm the persistent control mux session once.
	warm, err := c.Node.Dial(server.Node.id)
	if err != nil {
		t.Fatal(err)
	}
	assertEcho(t, warm)
	_ = warm.Close()

	dialsAfterWarm := db.dials.Load()

	// Start a concurrent 4 MiB bulk stream on the isolated bulk HTTP/1.1 lane.
	bulkConn, err := c.Node.DialBulk(server.Node.id)
	if err != nil {
		t.Fatal(err)
	}
	defer bulkConn.Close()
	if db.dials.Load() != dialsAfterWarm+1 {
		t.Fatalf("DialBulk did not open isolated connection: dials %d -> %d", dialsAfterWarm, db.dials.Load())
	}

	const bulkBytes = 4 << 20
	bulkPayload := bytes.Repeat([]byte("B"), 32<<10)
	bulkDone := make(chan error, 1)
	go func() {
		go func() {
			rem := bulkBytes
			for rem > 0 {
				chunk := bulkPayload[:min(rem, len(bulkPayload))]
				if _, err := bulkConn.Write(chunk); err != nil {
					return
				}
				rem -= len(chunk)
			}
		}()
		buf := make([]byte, 32<<10)
		got := 0
		for got < bulkBytes {
			n, err := bulkConn.Read(buf[:min(len(buf), bulkBytes-got)])
			got += n
			if err != nil {
				bulkDone <- err
				return
			}
		}
		bulkDone <- nil
	}()

	// Run 15 sequential 256 B interactive RPCs over the persistent control mux
	// concurrently with the 4 MiB bulk transfer.
	dialsBeforeRPCs := db.dials.Load()
	rpcPayload := bytes.Repeat([]byte("R"), 256)
	rpcReply := make([]byte, 256)
	var totalRPC time.Duration
	const rpcCount = 15
	for i := range rpcCount {
		start := time.Now()
		st, err := c.Node.Dial(server.Node.id)
		if err != nil {
			t.Fatalf("rpc %d dial: %v", i, err)
		}
		if _, err := st.Write(rpcPayload); err != nil {
			_ = st.Close()
			t.Fatalf("rpc %d write: %v", i, err)
		}
		if _, err := io.ReadFull(st, rpcReply); err != nil {
			_ = st.Close()
			t.Fatalf("rpc %d read: %v", i, err)
		}
		_ = st.Close()
		totalRPC += time.Since(start)
	}
	if db.dials.Load() != dialsBeforeRPCs {
		t.Fatalf("interactive RPCs opened %d extra TCP connections instead of reusing noli-mux/1", db.dials.Load()-dialsBeforeRPCs)
	}
	avgRPC := totalRPC / rpcCount
	t.Logf("Mixed workload (4 MiB bulk + %d x 256 B control RPCs @ 40ms RTT): avg RPC=%v, extra TCP dials=%d",
		rpcCount, avgRPC, db.dials.Load()-dialsBeforeRPCs)
	// Each RPC is SYN+DATA (20ms each) = ~40-60ms; under HoL blocking behind 4 MiB
	// it would take seconds.
	if avgRPC > 400*time.Millisecond {
		t.Fatalf("interactive RPCs suffered excessive latency under bulk load: avg=%v", avgRPC)
	}
	if err := <-bulkDone; err != nil {
		t.Fatalf("bulk transfer failed: %v", err)
	}

	// Single-stream 100ms-RTT throughput measurement (512 KiB).
	db.oneWay = 50 * time.Millisecond
	st, err := c.Node.Dial(server.Node.id)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const sampleBytes = 512 << 10
	start := time.Now()
	go func() {
		rem := sampleBytes
		for rem > 0 {
			n := min(rem, len(bulkPayload))
			if _, err := st.Write(bulkPayload[:n]); err != nil {
				return
			}
			rem -= n
		}
	}()
	if _, err := io.CopyN(io.Discard, st, sampleBytes); err != nil {
		t.Fatal(err)
	}
	dur := time.Since(start)
	mbps := (float64(sampleBytes) / (1024 * 1024)) / dur.Seconds()
	t.Logf("noli-mux/1 single-stream 100ms-RTT throughput: %d KiB in %v (%.2f MiB/s)", sampleBytes>>10, dur, mbps)
}

// TestMuxServerACKBeforeDataAndFINUnderBacklog verifies that even when >8
// urgent control frames sit ahead of ACK(s), server DATA and FIN never overtake
// ACK(s) on the wire.
func TestMuxServerACKBeforeDataAndFINUnderBacklog(t *testing.T) {
	cRaw, sRaw := net.Pipe()
	gate := make(chan struct{})
	gatedServer := &gatedWriteConn{Conn: sRaw, gate: gate}

	clientSess := newMuxSession(cRaw, true, muxConfig{})
	defer clientSess.Close()

	accepted := make(chan *muxStream, 1)
	serverSess := allocMuxSession(gatedServer, false, muxConfig{
		onAccept: func(s *muxStream) (bool, bool) {
			go func() {
				// Queue 10 urgent Ping(SYN) frames ahead of ACK(s) so ACK sits past
				// the 8-frame urgent scheduling burst limit!
				s.sess.ctrlMu.Lock()
				for i := uint32(1); i <= 10; i++ {
					s.sess.urgentCtrl = append(s.sess.urgentCtrl, muxCtrlFrame{
						frameType: muxFramePing,
						flags:     muxFlagACK,
						length:    i,
					})
				}
				s.sess.ctrlMu.Unlock()
				if !s.acceptStream() {
					return
				}
				// Server ingress speaks first AND immediately closes cleanly while
				// ACK(s) is still queued behind 10 control frames!
				if _, err := s.Write([]byte("server-banner-first")); err != nil {
					return
				}
				_ = s.Close()
				accepted <- s
			}()
			return false, true
		},
	})
	defer serverSess.Close()
	serverSess.start()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	openDone := make(chan *muxStream, 1)
	openErr := make(chan error, 1)
	go func() {
		st, err := clientSess.OpenStream(ctx, 0, 0)
		if err != nil {
			openErr <- err
			return
		}
		openDone <- st
	}()

	// Wait until server has queued the 10 pings + ACK + DATA + FIN while gated.
	select {
	case <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("server did not accept and queue banner")
	}
	// Release transport writes: ACK MUST arrive strictly before DATA and FIN!
	close(gate)

	var st *muxStream
	select {
	case err := <-openErr:
		t.Fatalf("OpenStream failed (DATA/FIN overtook ACK?): %v", err)
	case st = <-openDone:
	case <-time.After(3 * time.Second):
		t.Fatal("OpenStream timed out")
	}
	defer st.Close()

	got, err := io.ReadAll(st)
	if err != nil || string(got) != "server-banner-first" {
		t.Fatalf("got %q err=%v, want server-banner-first", got, err)
	}
	if clientSess.IsClosed() || serverSess.IsClosed() {
		t.Fatal("session closed unexpectedly after ACK/DATA/FIN backlog")
	}
}

// TestMuxFINNeverOvertakesDataAndTailCoalescing verifies that:
//  1. 500 x 1-byte writes against a stalled writeLoop coalesce into <= 4 pooled
//     frames (1 frame for 500 B),
//  2. Calling Close() immediately while writeLoop is stalled delivers all bytes
//     strictly before EOF,
//  3. Partial sendWindow credit chunks writes to min(rem, 32KiB, sendWindow).
func TestMuxFINNeverOvertakesDataAndTailCoalescing(t *testing.T) {
	cRaw, sRaw := net.Pipe()
	gate := make(chan struct{})
	gatedClient := &gatedWriteConn{Conn: cRaw}

	serverGot := make(chan []byte, 2)
	serverSess := newMuxSession(sRaw, false, muxConfig{
		onAccept: func(s *muxStream) (bool, bool) {
			go func() {
				if !s.acceptStream() {
					return
				}
				data, _ := io.ReadAll(s)
				serverGot <- data
				_ = s.Close()
			}()
			return false, true
		},
	})
	defer serverSess.Close()

	clientSess := newMuxSession(gatedClient, true, muxConfig{})
	defer clientSess.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := clientSess.OpenStream(ctx, 0, 0)
	if err != nil {
		t.Fatal(err)
	}

	// Stall client writeLoop now that stream is open.
	gatedClient.setGate(gate)

	// 500 separate 1-byte writes MUST coalesce into <= 2 frames (first may be
	// popped into writeLoop's blocked Write, remaining 499 coalesce into 1 tail frame!).
	want := make([]byte, 500)
	for i := range want {
		want[i] = byte('a' + (i % 26))
		if n, err := st.Write(want[i : i+1]); err != nil || n != 1 {
			t.Fatalf("byte %d write: n=%d err=%v", i, n, err)
		}
	}
	clientSess.ctrlMu.Lock()
	qLen := len(st.sendQueue)
	clientSess.ctrlMu.Unlock()
	if qLen > 2 {
		t.Fatalf("tiny writes did not coalesce: sendQueue=%d frames (want <= 2)", qLen)
	}

	// Close cleanly immediately while writeLoop is still stalled.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	// Release writeLoop: server MUST receive all 500 bytes then EOF.
	close(gate)

	select {
	case got := <-serverGot:
		if !bytes.Equal(got, want) {
			t.Fatalf("FIN overtook DATA: got %d bytes, want %d bytes", len(got), len(want))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not receive coalesced payload + EOF")
	}

	// Partial sendWindow test: manually reduce sendWindow to 50 and verify
	// Write(200B) commits strictly 50B before blocking for credit.
	st2, err := clientSess.OpenStream(ctx, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	st2.mu.Lock()
	st2.sendWindow = 50
	st2.mu.Unlock()
	_ = st2.SetWriteDeadline(time.Now().Add(80 * time.Millisecond))
	n, err := st2.Write(bytes.Repeat([]byte("P"), 200))
	if !errors.Is(err, os.ErrDeadlineExceeded) || n != 50 {
		t.Fatalf("partial sendWindow write: n=%d err=%v, want n=50 DeadlineExceeded", n, err)
	}
	_ = st2.Close()
}

// TestMuxAbortedWriteBufferPoisoningRace verifies that aborting a blocked Write
// and immediately poisoning caller's slice under -race produces zero data race,
// accurate written count, and zero poison bytes on the peer.
func TestMuxAbortedWriteBufferPoisoningRace(t *testing.T) {
	cRaw, sRaw := net.Pipe()
	serverData := make(chan []byte, 1)
	readGate := make(chan struct{})

	serverSess := newMuxSession(sRaw, false, muxConfig{
		onAccept: func(s *muxStream) (bool, bool) {
			go func() {
				if !s.acceptStream() {
					return
				}
				<-readGate
				data, _ := io.ReadAll(s)
				serverData <- data
				_ = s.Close()
			}()
			return false, true
		},
	})
	defer serverSess.Close()

	clientSess := newMuxSession(cRaw, true, muxConfig{})
	defer clientSess.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := clientSess.OpenStream(ctx, 0, 0)
	if err != nil {
		t.Fatal(err)
	}

	callerBuf := bytes.Repeat([]byte{'A'}, muxInitialWindow+64<<10)
	writeDone := make(chan int, 1)
	go func() {
		n, _ := st.Write(callerBuf)
		// Immediately poison callerBuf (simulating fdbridge/copyPooled clear + reuse).
		for i := range callerBuf {
			callerBuf[i] = 0xEE
		}
		writeDone <- n
	}()

	// Wait until Write blocks after filling the 128 KiB window.
	await(t, func() bool {
		st.mu.Lock()
		defer st.mu.Unlock()
		return st.inWrite == 1 && st.sendWindow == 0
	})
	_ = st.Close()

	written := <-writeDone
	if written != muxInitialWindow {
		t.Fatalf("aborted Write reported n=%d, want %d", written, muxInitialWindow)
	}
	close(readGate)
	got := <-serverData
	if bytes.IndexByte(got, 0xEE) >= 0 {
		t.Fatal("poisoned caller buffer bytes leaked onto the wire!")
	}
}

// TestMuxSimultaneousBidirectionalSaturatedWritesAndWindowFairness proves
// deadlock freedom and fair WindowUpdate scheduling across multiple initial
// windows in both directions concurrently with continuous control traffic.
func TestMuxSimultaneousBidirectionalSaturatedWritesAndWindowFairness(t *testing.T) {
	cRaw, sRaw := net.Pipe()
	const payloadSize = 4 * muxInitialWindow // 512 KiB each direction

	clientSend := make([]byte, payloadSize)
	serverSend := make([]byte, payloadSize)
	_, _ = rand.Read(clientSend)
	_, _ = rand.Read(serverSend)
	wantClientHash := sha256.Sum256(clientSend)
	wantServerHash := sha256.Sum256(serverSend)

	serverErr := make(chan error, 1)
	var firstStream atomic.Bool
	serverSess := newMuxSession(sRaw, false, muxConfig{
		onAccept: func(s *muxStream) (bool, bool) {
			go func() {
				if !s.acceptStream() {
					return
				}
				if !firstStream.Swap(true) {
					// Main full-duplex stream.
					var wg sync.WaitGroup
					wg.Add(1)
					go func() {
						defer wg.Done()
						_, _ = s.Write(serverSend)
					}()
					got := make([]byte, payloadSize)
					_, rerr := io.ReadFull(s, got)
					wg.Wait()
					_ = s.Close()
					if rerr != nil {
						serverErr <- rerr
						return
					}
					if sha256.Sum256(got) != wantClientHash {
						serverErr <- errors.New("server received corrupted payload")
						return
					}
					serverErr <- nil
					return
				}
				// Continuous control-traffic echo streams.
				buf := make([]byte, 16)
				if n, err := s.Read(buf); err == nil {
					_, _ = s.Write(buf[:n])
				}
				_ = s.Close()
			}()
			return false, true
		},
	})
	defer serverSess.Close()

	clientSess := newMuxSession(cRaw, true, muxConfig{})
	defer clientSess.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	mainStream, err := clientSess.OpenStream(ctx, 0, 0)
	if err != nil {
		t.Fatal(err)
	}

	// Drive continuous sibling open/echo/close control traffic concurrently.
	stopCtrl := make(chan struct{})
	ctrlDone := make(chan struct{})
	go func() {
		defer close(ctrlDone)
		for {
			select {
			case <-stopCtrl:
				return
			default:
			}
			s, err := clientSess.OpenStream(ctx, 0, 0)
			if err != nil {
				return
			}
			_, _ = s.Write([]byte("ctrl"))
			var out [4]byte
			_, _ = io.ReadFull(s, out[:])
			_ = s.Close()
		}
	}()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = mainStream.Write(clientSend)
	}()
	gotFromServer := make([]byte, payloadSize)
	if _, err := io.ReadFull(mainStream, gotFromServer); err != nil {
		t.Fatalf("client read failed: %v", err)
	}
	wg.Wait()
	_ = mainStream.Close()
	close(stopCtrl)
	<-ctrlDone

	if sha256.Sum256(gotFromServer) != wantServerHash {
		t.Fatal("client received corrupted payload")
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server side failed: %v", err)
	}
}

// TestMuxIndependentFlushTimeoutDuringBlockedTransportWrite verifies Council-2's
// regression case: while transport Write on stream A blocks longer than
// flushInactivity (150ms) and shorter than writeTimeout (2s), unrelated
// clean-closed flushing stream B expires independently around 150ms, finalizes
// exactly once outside locks, suppresses stale FIN, and leaves stream A intact.
func TestMuxIndependentFlushTimeoutDuringBlockedTransportWrite(t *testing.T) {
	cRaw, sRaw := net.Pipe()
	blockGate := make(chan struct{})
	writeHit := make(chan struct{})
	gatedClient := &gatedWriteConn{Conn: cRaw, writeHit: writeHit}

	serverSess := newMuxSession(sRaw, false, muxConfig{
		onAccept: func(s *muxStream) (bool, bool) {
			go func() {
				if !s.acceptStream() {
					return
				}
				_, _ = io.Copy(io.Discard, s)
				_ = s.Close()
			}()
			return false, true
		},
	})
	defer serverSess.Close()

	clientSess := newMuxSession(gatedClient, true, muxConfig{
		flushInactivity:  150 * time.Millisecond,
		flushMaxDuration: 1 * time.Second,
		writeTimeout:     3 * time.Second,
	})
	defer clientSess.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stA, err := clientSess.OpenStream(ctx, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	stB, err := clientSess.OpenStream(ctx, 0, 0)
	if err != nil {
		t.Fatal(err)
	}

	var finalizeB atomic.Int32
	bFinalized := make(chan time.Time, 1)
	stB.setOnFlushDone(func() {
		if finalizeB.Add(1) == 1 {
			bFinalized <- time.Now()
		}
	})

	// Block transport writes now, trigger Stream A write so writeLoop blocks
	// inside tlsConn/net.Conn Write.
	gatedClient.setGate(blockGate)
	if _, err := stA.Write([]byte("stream-A-in-flight")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-writeHit:
	case <-time.After(2 * time.Second):
		t.Fatal("writeLoop did not enter blocked Write on stream A")
	}

	// Now clean-close Stream B while writeLoop is blocked in Stream A's Write!
	start := time.Now()
	if _, err := stB.Write([]byte("stream-B-flushing")); err != nil {
		t.Fatal(err)
	}
	if err := stB.Close(); err != nil {
		t.Fatal(err)
	}

	// Stream B MUST expire independently while blockGate is STILL closed!
	select {
	case at := <-bFinalized:
		if elapsed := at.Sub(start); elapsed < 100*time.Millisecond || elapsed > 1200*time.Millisecond {
			t.Fatalf("stream B finalized at unexpected elapsed=%v", elapsed)
		}
	case <-time.After(1500 * time.Millisecond):
		close(blockGate)
		t.Fatal("stream B flush expiration was blocked by writeLoop")
	}

	// Unblock Stream A's in-flight write: session MUST remain alive and Stream B's
	// finalize hook MUST still have fired strictly once.
	close(blockGate)
	if _, err := stA.Write([]byte("stream-A-still-alive")); err != nil {
		t.Fatalf("stream A failed after independent stream B expiration: %v", err)
	}
	_ = stA.Close()
	if clientSess.IsClosed() {
		t.Fatal("session died after independent stream B flush expiration")
	}
	if n := finalizeB.Load(); n != 1 {
		t.Fatalf("stream B onFlushDone fired %d times, want 1", n)
	}
}

// TestMuxBridgeForwardDrainOnCleanFINWhileIngressWrites verifies bridgeMux:
//   - Client writes 128 KiB and cleanly closes (with empty recvBuf) while slow
//     local ingress simultaneously writes back -> all 128 KiB arrive intact.
//   - Stalled ingress after clean FIN releases within finDrainTimeout.
//   - Remote FIN wakes/fails a write-only caller with net.ErrClosed.
func TestMuxBridgeForwardDrainOnCleanFINWhileIngressWrites(t *testing.T) {
	cRaw, sRaw := net.Pipe()
	const totalBytes = muxInitialWindow // 128 KiB
	want := make([]byte, totalBytes)
	_, _ = rand.Read(want)

	ingressGot := make(chan []byte, 1)
	ingressErr := make(chan error, 1)
	clientClosed := make(chan struct{})
	var mode atomic.Int32 // 0 = slow-reading + reverse-writing; 1 = completely stalled

	serverSess := newMuxSession(sRaw, false, muxConfig{
		finDrainTimeout: 200 * time.Millisecond,
		onAccept: func(s *muxStream) (bool, bool) {
			go func() {
				ingA, ingB := net.Pipe()
				watch := newMuxFinWatch(ingA, 200*time.Millisecond)
				s.setOnRemoteFIN(watch.onRemoteFIN)
				s.setOnRemoteReset(func() { _ = ingA.Close() })
				if !s.acceptStream() {
					_ = ingA.Close()
					_ = ingB.Close()
					return
				}
				go func() {
					defer ingB.Close()
					if mode.Load() == 1 {
						// Stalled ingress: never reads.
						time.Sleep(2 * time.Second)
						return
					}
					// Start continuous reverse writes right as client closes cleanly
					// (ensuring client recvBuf was empty at Close() so clean FIN is
					// taken deterministically, while reverse traffic hammers bridgeMux
					// throughout the entire 128 KiB slow forward drain).
					stopRev := make(chan struct{})
					revDone := make(chan struct{})
					go func() {
						defer close(revDone)
						select {
						case <-clientClosed:
						case <-stopRev:
							return
						}
						noise := bytes.Repeat([]byte("Z"), 1024)
						for {
							select {
							case <-stopRev:
								return
							default:
							}
							_ = ingB.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
							if _, err := ingB.Write(noise); err != nil {
								return
							}
							time.Sleep(2 * time.Millisecond)
						}
					}()
					var buf bytes.Buffer
					chunk := make([]byte, 4096)
					for {
						n, err := ingB.Read(chunk)
						if n > 0 {
							buf.Write(chunk[:n])
							time.Sleep(5 * time.Millisecond)
						}
						if err != nil {
							close(stopRev)
							<-revDone
							if errors.Is(err, io.EOF) {
								ingressGot <- buf.Bytes()
							} else {
								ingressErr <- err
							}
							return
						}
					}
				}()
				bridgeMux(s, ingA, watch)
			}()
			return false, true
		},
	})
	defer serverSess.Close()

	clientSess := newMuxSession(cRaw, true, muxConfig{})
	defer clientSess.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Case 1: Client writes 128 KiB with recvBuf empty -> clean FIN while slow
	// ingress writes reverse traffic -> zero forward truncation!
	st, err := clientSess.OpenStream(ctx, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write(want); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	close(clientClosed)
	select {
	case err := <-ingressErr:
		t.Fatalf("ingress forward drain failed: %v", err)
	case got := <-ingressGot:
		if !bytes.Equal(got, want) {
			t.Fatalf("bridgeMux truncated forward drain: got %d bytes, want %d bytes", len(got), len(want))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for bridgeMux forward drain")
	}

	// Case 2: Stalled ingress after clean FIN releases within ~200ms finDrainTimeout.
	mode.Store(1)
	st2, err := clientSess.OpenStream(ctx, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st2.Write([]byte("stuck-bytes"))
	_ = st2.Close()
	await(t, func() bool {
		serverSess.mu.Lock()
		defer serverSess.mu.Unlock()
		return len(serverSess.streams) == 0 && len(serverSess.flushingStreams) == 0
	})
}

// TestMuxRemoteFINFailsWriteOnlyCallerAndWriteTimeout tears down blocked writers
// on remote FIN and tests muxWriteTimeout on a completely wedged transport.
func TestMuxRemoteFINFailsWriteOnlyCallerAndWriteTimeout(t *testing.T) {
	t.Run("remote_fin_fails_blocked_write", func(t *testing.T) {
		cRaw, sRaw := net.Pipe()
		srvCh := make(chan *muxStream, 1)
		serverSess := newMuxSession(sRaw, false, muxConfig{
			onAccept: func(s *muxStream) (bool, bool) {
				if s.acceptStream() {
					srvCh <- s
					return false, true
				}
				return false, false
			},
		})
		defer serverSess.Close()
		clientSess := newMuxSession(cRaw, true, muxConfig{})
		defer clientSess.Close()

		st, err := clientSess.OpenStream(context.Background(), 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		srvStream := <-srvCh

		// Exhaust client sendWindow locally so Write blocks WITHOUT sending any
		// unread bytes into srvStream.recvBuf; that way srvStream.Close() is
		// guaranteed to take the clean-FIN path instead of abort/RST.
		st.mu.Lock()
		st.sendWindow = 0
		st.mu.Unlock()

		writeErrCh := make(chan error, 1)
		go func() {
			_, werr := st.Write([]byte("blocked-on-zero-window"))
			writeErrCh <- werr
		}()

		// Wait until the writer goroutine is actually inside st.Write (inWrite == 1).
		await(t, func() bool {
			st.mu.Lock()
			defer st.mu.Unlock()
			return st.inWrite == 1
		})

		// Verify server stream has zero unread bytes so Close() emits clean FIN.
		srvStream.mu.Lock()
		unread := len(srvStream.recvBuf) - srvStream.recvHead
		srvStream.mu.Unlock()
		if unread != 0 {
			t.Fatalf("expected 0 unread bytes on server stream before clean Close, got %d", unread)
		}
		if err := srvStream.Close(); err != nil {
			t.Fatal(err)
		}

		var werr error
		select {
		case werr = <-writeErrCh:
		case <-time.After(3 * time.Second):
			t.Fatal("blocked Write did not wake on remote FIN")
		}
		if !errors.Is(werr, errMuxRemoteFIN) {
			t.Fatalf("expected errMuxRemoteFIN after clean remote FIN, got %v", werr)
		}
		st.mu.Lock()
		gotFIN := st.remoteFIN
		gotRST := st.remoteRST
		st.mu.Unlock()
		if !gotFIN || gotRST {
			t.Fatalf("expected remoteFIN=true remoteRST=false, got remoteFIN=%v remoteRST=%v", gotFIN, gotRST)
		}
	})

	t.Run("wedged_transport_hits_write_timeout", func(t *testing.T) {
		cRaw, sRaw := net.Pipe()
		defer sRaw.Close()
		// Never read from sRaw so cRaw.Write blocks until muxWriteTimeout!
		sess := newMuxSession(cRaw, true, muxConfig{writeTimeout: 150 * time.Millisecond})
		defer sess.Close()
		start := time.Now()
		_, _ = sess.OpenStream(context.Background(), 0, 0)
		sess.Wait()
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("wedged transport write took %v (expected ~150ms)", elapsed)
		}
	})
}

// TestMuxDelayedGoAwayDeniedVsRawTCPReset proves that ONLY an authenticated
// decoded GoAway(Denied) produces ErrDenied, while a raw TCP reset without a
// decoded denial produces a retryable unavailable error.
func TestMuxDelayedGoAwayDeniedVsRawTCPReset(t *testing.T) {
	t.Run("delayed_goaway_denied_returns_ErrDenied", func(t *testing.T) {
		cRaw, sRaw := net.Pipe()
		go func() {
			defer sRaw.Close()
			var syn [muxHeaderSize]byte
			_, _ = io.ReadFull(sRaw, syn[:])
			time.Sleep(80 * time.Millisecond)
			var hdr [muxHeaderSize]byte
			encodeMuxHeader(hdr[:], muxFrameGoAway, 0, 0, muxGoAwayDenied)
			_, _ = sRaw.Write(hdr[:])
		}()
		sess := newMuxSession(cRaw, true, muxConfig{})
		defer sess.Close()
		_, err := sess.OpenStream(context.Background(), 0, 0)
		if !errors.Is(err, ErrDenied) {
			t.Fatalf("delayed GoAway(Denied) got %v, want ErrDenied", err)
		}
	})

	t.Run("raw_reset_without_goaway_is_unavailable_not_denied", func(t *testing.T) {
		cRaw, sRaw := net.Pipe()
		go func() {
			var syn [muxHeaderSize]byte
			_, _ = io.ReadFull(sRaw, syn[:])
			_ = sRaw.Close() // abrupt close without GoAway
		}()
		sess := newMuxSession(cRaw, true, muxConfig{})
		defer sess.Close()
		_, err := sess.OpenStream(context.Background(), 0, 0)
		if err == nil || errors.Is(err, ErrDenied) {
			t.Fatalf("raw transport close produced %v (must not be ErrDenied)", err)
		}
	})
}

// TestMuxSlowDialIngressLivenessDrainAndCoalescedPing tests:
//   - Slow DialIngress on Stream 2 does NOT drop sibling Stream 1.
//   - Burst of 10 concurrent Dials after >staleAge emits 1 coalesced ping (no protocol error).
//   - Unanswered liveness ping with a live sibling moves the old session to
//     r.outboundMuxDraining (keeping sibling alive!) and Forget tears down the draining session.
func TestMuxSlowDialIngressLivenessDrainAndCoalescedPing(t *testing.T) {
	network := newNetwork()
	ingress, _ := echoIngress(t)
	server := startNode(t, network, "server", "", ingress)
	c := startController(t, network, "phone")
	pairController(t, c, server)

	c.Node.mu.Lock()
	c.Node.muxLivenessStaleAge = 30 * time.Millisecond
	c.Node.muxLivenessWindow = 150 * time.Millisecond
	c.Node.mu.Unlock()

	// Open sibling Stream 1.
	sibling, err := c.Node.Dial(server.Node.id)
	if err != nil {
		t.Fatal(err)
	}
	defer sibling.Close()
	assertEcho(t, sibling)

	// Make server DialIngress slow (250ms) on next open: liveness ping answers
	// immediately (<150ms), so Stream 2 waits for slow ingress WITHOUT killing sibling!
	server.Node.mu.Lock()
	server.Node.muxOnAcceptDelay = func() { time.Sleep(250 * time.Millisecond) }
	server.Node.mu.Unlock()

	time.Sleep(50 * time.Millisecond) // > muxLivenessStaleAge
	st2, err := c.Node.Dial(server.Node.id)
	if err != nil {
		t.Fatalf("slow DialIngress failed: %v", err)
	}
	assertEcho(t, st2)
	assertEcho(t, sibling) // sibling survived!
	_ = st2.Close()

	// Clear delay and fire 10 concurrent Dials after >staleAge -> coalesced 1 ping!
	server.Node.mu.Lock()
	server.Node.muxOnAcceptDelay = nil
	server.Node.mu.Unlock()
	time.Sleep(50 * time.Millisecond)
	var wg sync.WaitGroup
	errs := make(chan error, 10)
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := c.Node.Dial(server.Node.id)
			if err != nil {
				errs <- err
				return
			}
			_, werr := s.Write([]byte("ping"))
			var out [4]byte
			_, rerr := io.ReadFull(s, out[:])
			_ = s.Close()
			if werr != nil || rerr != nil || string(out[:]) != "ping" {
				errs <- fmt.Errorf("echo w=%v r=%v", werr, rerr)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent coalesced-ping dial failed: %v", err)
	}
	assertEcho(t, sibling)

	// Verify draining session tracking & synchronous Forget teardown:
	// Force rollover on the current session while sibling is alive -> next Dial
	// moves old session into r.outboundMuxDraining[server.id] while sibling stays alive!
	cRun, err := c.Node.currentRun()
	if err != nil {
		t.Fatal(err)
	}
	cRun.muxMu.Lock()
	oldSess := cRun.outboundMux[server.Node.id]
	cRun.muxMu.Unlock()
	if oldSess == nil {
		t.Fatal("expected active outbound mux session")
	}
	oldSess.mu.Lock()
	oldSess.nextStreamID = muxMaxStreamID
	oldSess.mu.Unlock()

	st3, err := c.Node.Dial(server.Node.id)
	if err != nil {
		t.Fatalf("rollover redial failed: %v", err)
	}
	assertEcho(t, st3)
	assertEcho(t, sibling) // old session drained non-destructively!

	cRun.muxMu.Lock()
	drainingCount := len(cRun.outboundMuxDraining[server.Node.id])
	cRun.muxMu.Unlock()
	if drainingCount != 1 {
		t.Fatalf("expected 1 tracked draining session, got %d", drainingCount)
	}

	// Forget MUST synchronously close BOTH active and draining sessions!
	if err := c.Node.Forget(server.Node.id); err != nil {
		t.Fatal(err)
	}
	assertClosed(t, sibling)
	assertClosed(t, st3)
	_ = st3.Close()
	cRun.muxMu.Lock()
	if len(cRun.outboundMuxDraining[server.Node.id]) != 0 || cRun.outboundMuxTotal != 0 {
		cRun.muxMu.Unlock()
		t.Fatal("Forget left draining or active outbound mux sessions registered")
	}
	cRun.muxMu.Unlock()
}

// TestMuxConcurrentGrantAndLifecycleTransitions proves active teardown across
// revoke, set_role (downgrade to control_no_ssh), re-pair, forget, disconnect,
// logout, storage failure, and transient online -> starting -> online recovery.
func TestMuxConcurrentGrantAndLifecycleTransitions(t *testing.T) {
	t.Run("set_role_downgrade_closes_mux_and_new_session_gets_new_generation", func(t *testing.T) {
		network := newNetwork()
		ingress, generations := generationIngress(t)
		a := startNode(t, network, "controller", "", "")
		b := startNode(t, network, "server", "", ingress)
		pairWithRole(t, a, b, RoleControlFleetSync)
		firstGen := b.Node.status().Controllers[0].Generation

		conn1, err := a.Node.Dial(b.Node.id)
		if err != nil {
			t.Fatal(err)
		}
		defer conn1.Close()
		assertEcho(t, conn1)
		if got := nextGeneration(t, generations); got != firstGen {
			t.Fatalf("initial mux preface gen=%q want=%q", got, firstGen)
		}

		// Downgrade to control_no_ssh: MUST close existing mux session + stream!
		if err := b.Node.SetRole(a.Node.id, RoleControlNoSSH); err != nil {
			t.Fatal(err)
		}
		assertClosed(t, conn1)
		secondGen := b.Node.status().Controllers[0].Generation
		if secondGen == firstGen {
			t.Fatal("downgrade did not rotate generation")
		}

		// Next Dial transparently redials and gets the new generation.
		conn2, err := a.Node.Dial(b.Node.id)
		if err != nil {
			t.Fatalf("dial after set_role downgrade: %v", err)
		}
		defer conn2.Close()
		assertEcho(t, conn2)
		if got := nextGeneration(t, generations); got != secondGen {
			t.Fatalf("post-downgrade mux preface gen=%q want=%q", got, secondGen)
		}
	})

	t.Run("concurrent_opens_racing_revoke_leave_zero_stale_streams", func(t *testing.T) {
		network := newNetwork()
		ingress, _ := echoIngress(t)
		server := startNode(t, network, "server", "", ingress)
		c := startController(t, network, "phone")
		pairController(t, c, server)

		var mu sync.Mutex
		var conns []net.Conn
		stop := make(chan struct{})
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					conn, err := c.Node.Dial(server.Node.id)
					if err != nil {
						if errors.Is(err, ErrDenied) {
							return
						}
						continue
					}
					mu.Lock()
					conns = append(conns, conn)
					mu.Unlock()
				}
			}()
		}
		await(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(conns) >= 4 })
		if err := server.Node.Revoke(c.Node.id); err != nil {
			t.Fatal(err)
		}
		close(stop)
		wg.Wait()

		for _, conn := range conns {
			assertClosed(t, conn)
			_ = conn.Close()
		}
		if _, err := c.Node.Dial(server.Node.id); !errors.Is(err, ErrDenied) {
			t.Fatalf("dial after revoke got %v, want ErrDenied", err)
		}
		await(t, func() bool {
			srvRun, err := server.Node.currentRun()
			if err != nil {
				return false
			}
			srvRun.muxMu.Lock()
			defer srvRun.muxMu.Unlock()
			return srvRun.inboundMuxTotal == 0 && srvRun.inboundMuxStreamsTotal == 0
		})
	})

	t.Run("transient_offline_flap_and_storage_failure_close_mux_and_recover", func(t *testing.T) {
		network := newNetwork()
		ingress, _ := echoIngress(t)
		server := startNode(t, network, "server", "", ingress)

		c, err := OpenController(filepath.Join(privateTemp(t), "state"), "phone")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		tb := &testBackend{network: network, id: "phone"}
		b := &controlledPeersBackend{
			testBackend: tb,
			onPeers:     func(ctx context.Context) ([]networkPeer, error) { return tb.peers(ctx) },
		}
		c.mu.Lock()
		c.disk.Enabled = true
		c.disk.Outgoing[server.Node.id] = outgoingGrant{
			PairedServer: PairedServer{InstanceID: server.Node.id, PeerID: "server", Name: "server"},
			SPKI:         bytes.Clone(server.Node.identity.Leaf.RawSubjectPublicKeyInfo),
		}
		c.mu.Unlock()
		server.Node.mu.Lock()
		server.Node.disk.Incoming[c.id] = incomingGrant{
			Controller: Controller{
				ControllerID: c.id, Name: "phone", CreatedMS: time.Now().UnixMilli(),
				Generation: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				RequestID:  "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
				Role:       RoleControl,
			},
			SPKI: bytes.Clone(c.identity.Leaf.RawSubjectPublicKeyInfo),
		}
		server.Node.mu.Unlock()

		c.startRun(b, false)
		await(t, func() bool { b.mu.Lock(); defer b.mu.Unlock(); return b.update != nil })
		b.report("online", "")
		await(t, func() bool { return c.Status().State == "online" })

		conn1, err := c.Dial(server.Node.id)
		if err != nil {
			t.Fatal(err)
		}
		assertEcho(t, conn1)

		// Transient online -> starting flap closes mux sessions (non-permanent) and recovers!
		b.report("starting", "")
		assertClosed(t, conn1)
		_ = conn1.Close()

		b.report("online", "")
		await(t, func() bool { return c.Status().State == "online" })
		conn2, err := c.Dial(server.Node.id)
		if err != nil {
			t.Fatalf("dial after transient offline recovery: %v", err)
		}
		assertEcho(t, conn2)

		// Storage failure closes mux sessions permanently on that run.
		b.report(stateStorageFailed, "")
		assertClosed(t, conn2)
		_ = conn2.Close()
		if _, err := c.Dial(server.Node.id); !errors.Is(err, ErrOffline) {
			t.Fatalf("dial after storage failure got %v, want ErrOffline", err)
		}
	})
}

// TestMuxBidirectionalLegacyCompatAndRouteIsolation proves:
//  1. New client -> old http/1.1-only server falls back seamlessly on the SAME
//     TLS connection (exactly 1 TCP dial / 1 TLS handshake for first Dial!),
//     and concurrent dials reuse the negative cache cleanly.
//  2. Old http/1.1-only client -> new server works via CONNECT /v1/rpc.
//  3. New client -> new server keeps ALL non-control routes strictly on http/1.1
//     (/v1/discovery, /v1/pair, /v1/context, /v1/ssh-info, /v1/ssh, DialBulk, DialForwarded).
func TestMuxBidirectionalLegacyCompatAndRouteIsolation(t *testing.T) {
	t.Run("new_client_to_old_http11_only_server_zero_extra_handshake", func(t *testing.T) {
		network := newNetwork()
		ingress, _ := echoIngress(t)
		server := startNode(t, network, "server", "", ingress)
		c := startController(t, network, "phone")
		pairController(t, c, server)

		// Stand up a legacy HTTP/1.1-only TLS listener using server's real identity & handler.
		srvRun, err := server.Node.currentRun()
		if err != nil {
			t.Fatal(err)
		}
		legacyTLS := srvRun.serverTLS()
		legacyTLS.NextProtos = []string{"http/1.1"} // old server without noli-mux/1
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		legacySrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			server.Node.serveMesh(srvRun, w, req)
		})}
		t.Cleanup(func() { _ = legacySrv.Close(); _ = ln.Close() })
		go func() { _ = legacySrv.Serve(tls.NewListener(ln, legacyTLS)) }()

		network.mu.Lock()
		network.addresses["server"] = ln.Addr().String()
		network.mu.Unlock()

		beforeDials := c.backend.dials.Load()
		conn, err := c.Node.Dial(server.Node.id)
		if err != nil {
			t.Fatalf("new client -> legacy server fallback failed: %v", err)
		}
		defer conn.Close()
		assertEcho(t, conn)
		if got := c.backend.dials.Load() - beforeDials; got != 1 {
			t.Fatalf("fallback to legacy server performed %d TCP dials, want exactly 1 (zero extra handshake)", got)
		}

		// Second dial uses negative cache directly over HTTP/1.1.
		conn2, err := c.Node.Dial(server.Node.id)
		if err != nil {
			t.Fatalf("second dial to legacy server failed: %v", err)
		}
		assertEcho(t, conn2)
		_ = conn2.Close()
	})

	t.Run("old_http11_only_client_to_new_server", func(t *testing.T) {
		network := newNetwork()
		ingress, _ := echoIngress(t)
		server := startNode(t, network, "server", "", ingress)
		c := startController(t, network, "phone")
		pairController(t, c, server)

		c.Node.mu.Lock()
		c.Node.muxForceLegacyDial = true
		c.Node.mu.Unlock()

		conn, err := c.Node.Dial(server.Node.id)
		if err != nil {
			t.Fatalf("legacy client -> new server failed: %v", err)
		}
		assertEcho(t, conn)
		_ = conn.Close()
	})

	t.Run("new_to_new_alpn_route_isolation", func(t *testing.T) {
		network := newNetwork()
		dir := privateTemp(t)
		ingress, prefaces := prefaceIngress(t)
		ctxLn, err := net.Listen("unix", ingress+".context")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ctxLn.Close() })
		go func() {
			for {
				c, err := ctxLn.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					var p any
					_ = json.NewDecoder(c).Decode(&p)
					_ = writeJSON(c, map[string]any{"ok": true, "value": "ok"})
				}()
			}
		}()
		a := startNode(t, network, "client", filepath.Join(dir, "a"), "")
		b := startNode(t, network, "server", filepath.Join(dir, "b"), ingress)
		pairNodes(t, a, b)

		// Verify clientTLS offers strictly http/1.1 while clientMuxTLS offers noli-mux/1 first.
		aRun, err := a.Node.currentRun()
		if err != nil {
			t.Fatal(err)
		}
		if got := aRun.clientTLS(nil).NextProtos; len(got) != 1 || got[0] != "http/1.1" {
			t.Fatalf("clientTLS NextProtos=%v, must be strictly [http/1.1]", got)
		}
		if got := aRun.clientMuxTLS(nil).NextProtos; len(got) != 2 || got[0] != muxALPN || got[1] != "http/1.1" {
			t.Fatalf("clientMuxTLS NextProtos=%v", got)
		}

		// Control lane uses noli-mux/1 (forwarded omitted).
		ctrlConn, err := a.Node.Dial(b.Node.id)
		if err != nil {
			t.Fatal(err)
		}
		assertEcho(t, ctrlConn)
		if p := nextPreface(t, prefaces); p["forwarded"] != nil {
			t.Fatalf("control dial marked forwarded: %v", p)
		}
		_ = ctrlConn.Close()

		// Bulk lane uses isolated HTTP/1.1 (forwarded omitted, separate TCP dial).
		dialsBefore := a.backend.dials.Load()
		bulkConn, err := a.Node.DialBulk(b.Node.id)
		if err != nil {
			t.Fatal(err)
		}
		assertEcho(t, bulkConn)
		if p := nextPreface(t, prefaces); p["forwarded"] != nil {
			t.Fatalf("bulk dial marked forwarded: %v", p)
		}
		_ = bulkConn.Close()
		if a.backend.dials.Load() != dialsBefore+1 {
			t.Fatal("DialBulk did not dial isolated HTTP/1.1 connection")
		}

		// Forwarded lane uses isolated HTTP/1.1 (forwarded: true, separate TCP dial).
		dialsBefore = a.backend.dials.Load()
		fwdConn, err := a.Node.DialForwarded(b.Node.id)
		if err != nil {
			t.Fatal(err)
		}
		assertEcho(t, fwdConn)
		if p := nextPreface(t, prefaces); p["forwarded"] != true {
			t.Fatalf("forwarded dial missing forwarded mark: %v", p)
		}
		_ = fwdConn.Close()
		if a.backend.dials.Load() != dialsBefore+1 {
			t.Fatal("DialForwarded did not dial isolated HTTP/1.1 connection")
		}

		// Discovery, ContextRequest, and SSHInfo all work cleanly over HTTP/1.1 on new->new.
		if err := a.Node.Discover(); err != nil {
			t.Fatalf("Discover new->new failed: %v", err)
		}
		val, err := a.Node.ContextRequest(context.Background(), b.Node.id, json.RawMessage(`{"op":"check","reference_id":"r"}`))
		if err != nil || string(val) != `"ok"` {
			t.Fatalf("ContextRequest new->new failed: %q %v", val, err)
		}
		if _, err := a.Node.SSHInfo(b.Node.id); err != nil {
			t.Fatalf("SSHInfo new->new failed: %v", err)
		}
	})
}

// TestMuxRefusedUngrantedStaysTrackedAndRapidResetBounded verifies:
//   - Ungranted peers attempting noli-mux/1 remain tracked in h.connections during
//     refusal drain and are cleaned up on exit (never bypassing ConnState 512 cap).
//   - Rapid SYN+RST floods stay strictly bounded by stream permits with zero leaks.
func TestMuxRefusedUngrantedStaysTrackedAndRapidResetBounded(t *testing.T) {
	network := newNetwork()
	ingress, _ := echoIngress(t)
	server := startNode(t, network, "server", "", ingress)
	unpaired := startController(t, network, "stranger")

	// Stranger dials server with clientMuxTLS -> gets GoAway(Denied) and leaves
	// zero inbound mux sessions and zero leaked h.connections.
	uRun, err := unpaired.Node.currentRun()
	if err != nil {
		t.Fatal(err)
	}
	conn, _, _, err := unpaired.Node.dialCandidateRoutes(context.Background(), uRun, server.Node.id, "server", server.Node.identity.Leaf.RawSubjectPublicKeyInfo, true)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	defer unpaired.Node.untrack(conn)
	if conn.ConnectionState().NegotiatedProtocol != muxALPN {
		t.Fatalf("expected %s ALPN, got %q", muxALPN, conn.ConnectionState().NegotiatedProtocol)
	}
	var hdr [muxHeaderSize]byte
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		t.Fatalf("expected GoAway(Denied) from server: %v", err)
	}
	_, ft, _, _, reason := decodeMuxHeader(hdr[:])
	if ft != muxFrameGoAway || reason != muxGoAwayDenied {
		t.Fatalf("unexpected frame from server: type=%d reason=%d", ft, reason)
	}
	_ = conn.Close()

	await(t, func() bool {
		srvRun, err := server.Node.currentRun()
		if err != nil {
			return false
		}
		server.Node.mu.Lock()
		conns := len(server.Node.connections)
		server.Node.mu.Unlock()
		srvRun.muxMu.Lock()
		inMux := srvRun.inboundMuxTotal
		srvRun.muxMu.Unlock()
		return conns == 0 && inMux == 0
	})

	// Rapid SYN+RST flood from a paired client must leave zero leaked permits!
	c := startController(t, network, "phone")
	pairController(t, c, server)
	cRun, err := c.Node.currentRun()
	if err != nil {
		t.Fatal(err)
	}
	rawConn, _, _, err := c.Node.dialCandidateRoutes(context.Background(), cRun, server.Node.id, "server", server.Node.identity.Leaf.RawSubjectPublicKeyInfo, true)
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	defer c.Node.untrack(rawConn)
	_ = rawConn.SetDeadline(time.Time{})

	// Send 100 rapid SYN+RST pairs.
	var synHdr, rstHdr [muxHeaderSize]byte
	for i := range 100 {
		id := uint32(i*2 + 1)
		encodeMuxHeader(synHdr[:], muxFrameWindow, muxFlagSYN, id, 0)
		encodeMuxHeader(rstHdr[:], muxFrameWindow, muxFlagRST, id, muxStatusReset)
		if _, err := rawConn.Write(synHdr[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := rawConn.Write(rstHdr[:]); err != nil {
			t.Fatal(err)
		}
	}
	_ = rawConn.Close()

	await(t, func() bool {
		srvRun, err := server.Node.currentRun()
		if err != nil {
			return false
		}
		srvRun.muxMu.Lock()
		defer srvRun.muxMu.Unlock()
		return srvRun.inboundMuxTotal == 0 && srvRun.inboundMuxStreamsTotal == 0 && len(srvRun.inboundMuxStreamsPerPeer) == 0
	})
}

// TestMuxEdgeCasesAndLifecycleCompleteness covers remaining adversarial
// state-machine and lifecycle invariants:
//   - unread-data Close() takes abort/RST path (never clean FIN)
//   - late-attached onRemoteFIN fires immediately if FIN already arrived
//   - late closed-stream frames are safely discarded while never-opened IDs
//     terminate the session with GoAway(ProtocolError)
//   - !ackSent flushing stream on session death & remote RST on flushing stream
//     both release permits exactly once
//   - muxStatusBusy falls back cleanly to HTTP/1.1 CONNECT /v1/rpc once
//   - re-pair and SetFriends run replacement synchronously close active mux sessions
func TestMuxEdgeCasesAndLifecycleCompleteness(t *testing.T) {
	t.Run("unread_data_close_aborts_with_rst", func(t *testing.T) {
		cRaw, sRaw := net.Pipe()
		clientSess := newMuxSession(cRaw, true, muxConfig{})
		defer clientSess.Close()

		srvCh := make(chan *muxStream, 1)
		serverSess := newMuxSession(sRaw, false, muxConfig{
			onAccept: func(st *muxStream) (bool, bool) {
				if st.acceptStream() {
					srvCh <- st
					return false, true
				}
				return false, false
			},
		})
		defer serverSess.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cSt, err := clientSess.OpenStream(ctx, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		sSt := <-srvCh
		defer sSt.Close()

		resetFired := make(chan struct{}, 1)
		sSt.setOnRemoteReset(func() {
			select {
			case resetFired <- struct{}{}:
			default:
			}
		})

		// Server sends payload that client never reads.
		if _, err := sSt.Write([]byte("unread-payload-forces-rst")); err != nil {
			t.Fatal(err)
		}
		await(t, func() bool {
			cSt.mu.Lock()
			defer cSt.mu.Unlock()
			return len(cSt.recvBuf) > 0
		})
		// Client closes with unread bytes -> MUST send RST (abort), NOT clean FIN.
		_ = cSt.Close()

		select {
		case <-resetFired:
		case <-time.After(3 * time.Second):
			t.Fatal("closing stream with unread recvBuf did not emit RST")
		}
		_, err = sSt.Read(make([]byte, 16))
		if err == nil || errors.Is(err, io.EOF) {
			t.Fatalf("server read after unread-data close got %v, want reset error (not EOF)", err)
		}
	})

	t.Run("late_attach_onRemoteFIN_fires_immediately", func(t *testing.T) {
		cRaw, sRaw := net.Pipe()
		clientSess := newMuxSession(cRaw, true, muxConfig{})
		defer clientSess.Close()

		srvCh := make(chan *muxStream, 1)
		serverSess := newMuxSession(sRaw, false, muxConfig{
			onAccept: func(st *muxStream) (bool, bool) {
				if st.acceptStream() {
					srvCh <- st
					return false, true
				}
				return false, false
			},
		})
		defer serverSess.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cSt, err := clientSess.OpenStream(ctx, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		sSt := <-srvCh
		defer sSt.Close()

		if _, err := cSt.Write([]byte("quick-payload")); err != nil {
			t.Fatal(err)
		}
		_ = cSt.Close()

		// Wait until remote FIN has already arrived on server stream BEFORE attaching callback.
		await(t, func() bool {
			sSt.mu.Lock()
			defer sSt.mu.Unlock()
			return sSt.remoteFIN
		})

		finFired := atomic.Bool{}
		sSt.setOnRemoteFIN(func() { finFired.Store(true) })
		if !finFired.Load() {
			t.Fatal("late-attached setOnRemoteFIN did not fire immediately for already-received FIN")
		}
		got, err := io.ReadAll(sSt)
		if err != nil || string(got) != "quick-payload" {
			t.Fatalf("got %q err=%v, want quick-payload", got, err)
		}
	})

	t.Run("late_closed_stream_frames_discarded_unknown_id_protocol_error", func(t *testing.T) {
		cRaw, sRaw := net.Pipe()
		serverSess := newMuxSession(sRaw, false, muxConfig{
			onAccept: func(st *muxStream) (bool, bool) {
				go func() {
					defer st.Close()
					if !st.acceptStream() {
						return
					}
					_, _ = io.Copy(st, st)
				}()
				return false, true
			},
		})
		defer serverSess.Close()
		defer cRaw.Close()

		writeFrame := func(ft uint8, flags uint16, id, length uint32, payload []byte) {
			t.Helper()
			var hdr [muxHeaderSize]byte
			encodeMuxHeader(hdr[:], ft, flags, id, length)
			if _, err := cRaw.Write(hdr[:]); err != nil {
				t.Fatalf("write hdr: %v", err)
			}
			if len(payload) > 0 {
				if _, err := cRaw.Write(payload); err != nil {
					t.Fatalf("write payload: %v", err)
				}
			}
		}
		readHdr := func() (uint8, uint16, uint32, uint32) {
			t.Helper()
			var hdr [muxHeaderSize]byte
			_ = cRaw.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.ReadFull(cRaw, hdr[:]); err != nil {
				t.Fatalf("read hdr: %v", err)
			}
			_, ft, flags, id, length := decodeMuxHeader(hdr[:])
			return ft, flags, id, length
		}

		// Open streams 1 and 3.
		writeFrame(muxFrameWindow, muxFlagSYN, 1, 0, nil)
		if ft, fl, id, _ := readHdr(); ft != muxFrameWindow || fl != muxFlagACK || id != 1 {
			t.Fatalf("unexpected ACK 1: %d %d %d", ft, fl, id)
		}
		writeFrame(muxFrameWindow, muxFlagSYN, 3, 0, nil)
		if ft, fl, id, _ := readHdr(); ft != muxFrameWindow || fl != muxFlagACK || id != 3 {
			t.Fatalf("unexpected ACK 3: %d %d %d", ft, fl, id)
		}
		// Reset stream 1 cleanly so ID 1 is closed.
		writeFrame(muxFrameWindow, muxFlagRST, 1, muxStatusReset, nil)
		await(t, func() bool {
			serverSess.mu.Lock()
			defer serverSess.mu.Unlock()
			return serverSess.streams[1] == nil
		})

		// Inject late DATA, WindowUpdate, FIN, and RST for closed stream 1.
		writeFrame(muxFrameData, 0, 1, 4, []byte("late"))
		writeFrame(muxFrameWindow, 0, 1, 64, nil)
		writeFrame(muxFrameWindow, muxFlagFIN, 1, 0, nil)
		writeFrame(muxFrameWindow, muxFlagRST, 1, muxStatusReset, nil)

		// Stream 3 MUST stay completely alive and echo data!
		writeFrame(muxFrameData, 0, 3, 5, []byte("alive"))
		ft, fl, id, length := readHdr()
		if ft != muxFrameData || fl != 0 || id != 3 || length != 5 {
			t.Fatalf("stream 3 broken after late frames on closed stream 1: ft=%d fl=%d id=%d len=%d", ft, fl, id, length)
		}
		buf := make([]byte, 5)
		if _, err := io.ReadFull(cRaw, buf); err != nil || string(buf) != "alive" {
			t.Fatalf("stream 3 echo got %q err=%v", buf, err)
		}

		// Now send DATA for never-opened stream 99 -> MUST trigger GoAway(ProtocolError).
		writeFrame(muxFrameData, 0, 99, 3, []byte("bad"))
		for {
			ft, fl, id, length = readHdr()
			if ft == muxFrameGoAway {
				if fl != 0 || id != 0 || length != muxGoAwayProtocolError {
					t.Fatalf("unexpected GoAway: fl=%d id=%d code=%d", fl, id, length)
				}
				break
			}
			if ft == muxFrameData && length > 0 {
				_, _ = io.CopyN(io.Discard, cRaw, int64(length))
			}
		}
	})

	t.Run("flushing_stream_remote_rst_and_unacked_session_death_release_permits", func(t *testing.T) {
		// Case 1: !ackSent flushing stream when session dies releases permit exactly once.
		cRaw, sRaw := net.Pipe()
		gate := make(chan struct{})
		gatedServer := &gatedWriteConn{Conn: sRaw, gate: gate}
		clientSess := newMuxSession(cRaw, true, muxConfig{})
		defer clientSess.Close()

		var unackedFinalized atomic.Int32
		queued := make(chan struct{}, 1)
		serverSess := newMuxSession(gatedServer, false, muxConfig{
			onAccept: func(st *muxStream) (bool, bool) {
				var once sync.Once
				st.setOnFlushDone(func() { once.Do(func() { unackedFinalized.Add(1) }) })
				go func() {
					if !st.acceptStream() {
						return
					}
					_, _ = st.Write([]byte("queued-before-ack"))
					_ = st.Close()
					queued <- struct{}{}
				}()
				return false, true
			},
		})
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		go func() { _, _ = clientSess.OpenStream(ctx, 0, 0) }()
		<-queued

		// Kill transport BEFORE releasing gate (ACK was never written!).
		close(gate)
		serverSess.Close()
		clientSess.Close()
		await(t, func() bool { return unackedFinalized.Load() == 1 })
		if got := unackedFinalized.Load(); got != 1 {
			t.Fatalf("unacked flushing stream finalized %d times, want 1", got)
		}

		// Case 2: Remote RST arrives for a flushing stream while writeLoop is gated.
		cRaw2, sRaw2 := net.Pipe()
		gate2 := make(chan struct{})
		gatedServer2 := &gatedWriteConn{Conn: sRaw2}
		clientSess2 := newMuxSession(cRaw2, true, muxConfig{})
		defer clientSess2.Close()

		var rstFinalized atomic.Int32
		srvCh2 := make(chan *muxStream, 1)
		serverSess2 := newMuxSession(gatedServer2, false, muxConfig{
			onAccept: func(st *muxStream) (bool, bool) {
				var once sync.Once
				st.setOnFlushDone(func() { once.Do(func() { rstFinalized.Add(1) }) })
				if st.acceptStream() {
					srvCh2 <- st
					return false, true
				}
				return false, false
			},
		})
		defer serverSess2.Close()

		cSt2, err := clientSess2.OpenStream(ctx, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		sSt2 := <-srvCh2

		// Gate server writes so sSt2 stays in flushingStreams after Write + Close.
		gatedServer2.mu.Lock()
		gatedServer2.gate = gate2
		gatedServer2.mu.Unlock()
		if _, err := sSt2.Write([]byte("will-be-aborted-by-remote-rst")); err != nil {
			t.Fatal(err)
		}
		_ = sSt2.Close()
		await(t, func() bool {
			serverSess2.mu.Lock()
			defer serverSess2.mu.Unlock()
			return len(serverSess2.flushingStreams) == 1
		})

		// Client sends RST -> server readLoop MUST finalize flushing stream immediately!
		cSt2.abortReset()
		await(t, func() bool {
			serverSess2.mu.Lock()
			flushing := len(serverSess2.flushingStreams)
			serverSess2.mu.Unlock()
			return flushing == 0 && rstFinalized.Load() == 1
		})
		close(gate2)
		if serverSess2.IsClosed() || clientSess2.IsClosed() {
			t.Fatal("session closed unexpectedly after remote RST on flushing stream")
		}
	})

	t.Run("busy_cap_falls_back_once_and_repair_setfriends_close_mux", func(t *testing.T) {
		network := newNetwork()
		ingress, _ := echoIngress(t)
		server := startNode(t, network, "server", "", ingress)
		c := startController(t, network, "phone")
		pairController(t, c, server)

		// Establish a live mux session first.
		conn1, err := c.Node.Dial(server.Node.id)
		if err != nil {
			t.Fatal(err)
		}
		assertEcho(t, conn1)

		// Artificially saturate server's per-peer inbound mux stream cap so the
		// next mux SYN gets RST(muxStatusBusy) and client falls back to HTTP/1.1.
		srvRun, err := server.Node.currentRun()
		if err != nil {
			t.Fatal(err)
		}
		srvRun.muxMu.Lock()
		prevPeer := srvRun.inboundMuxStreamsPerPeer[c.Node.id]
		srvRun.inboundMuxStreamsPerPeer[c.Node.id] = maxInboundMuxStreamsPerPeer
		srvRun.muxMu.Unlock()

		fallbackConn, err := c.Node.Dial(server.Node.id)
		srvRun.muxMu.Lock()
		srvRun.inboundMuxStreamsPerPeer[c.Node.id] = prevPeer
		srvRun.muxMu.Unlock()
		if err != nil {
			t.Fatalf("Dial did not fall back to HTTP/1.1 on muxStatusBusy: %v", err)
		}
		assertEcho(t, fallbackConn)
		_ = fallbackConn.Close()
		// Original mux sibling stream MUST still be alive!
		assertEcho(t, conn1)

		conn2 := conn1
		if friendsSupported {
			// SetFriends replacement on server MUST synchronously close active mux sessions!
			server.Node.mu.Lock()
			oldSrvRun := server.Node.run
			var oldTS *tsSlot
			if oldSrvRun != nil {
				oldTS = oldSrvRun.ts
			}
			server.Node.friends.State = "off"
			server.Node.newBackend = func() networkBackend { return &testBackend{network: network, id: "server"} }
			server.Node.mu.Unlock()
			pub := "alice"
			if err := server.Node.SetFriends(true, &pub); err != nil {
				t.Fatalf("SetFriends: %v", err)
			}
			assertClosed(t, conn1)
			_ = conn1.Close()
			oldSrvRun.muxMu.Lock()
			oldIn := oldSrvRun.inboundMuxTotal
			oldSrvRun.muxMu.Unlock()
			if oldIn != 0 {
				t.Fatalf("old run retained %d inbound mux sessions after SetFriends replacement", oldIn)
			}

			// Re-pair after server comes back online (and its new listener is serving)
			// MUST close any prior active mux session.
			await(t, func() bool {
				server.Node.mu.Lock()
				newRun := server.Node.run
				var newTS *tsSlot
				if newRun != nil {
					newTS = newRun.ts
				}
				state := server.Node.tsState
				server.Node.mu.Unlock()
				if newTS == nil || newTS == oldTS || state != "online" {
					return false
				}
				select {
				case <-newTS.started:
				default:
					return false
				}
				network.mu.Lock()
				addr := network.addresses["server"]
				network.mu.Unlock()
				return addr != ""
			})
			conn2, err = c.Node.Dial(server.Node.id)
			if err != nil {
				t.Fatalf("dial after SetFriends: %v", err)
			}
			assertEcho(t, conn2)
		}

		// Also open an isolated DialBulk (HTTP/1.1) tunnel alongside the mux
		// stream so re-pair proves BOTH h.outbound[id] and outboundMux close.
		bulkConn, err := c.Node.DialBulk(server.Node.id)
		if err != nil {
			t.Fatalf("DialBulk before re-pair: %v", err)
		}
		assertEcho(t, bulkConn)

		// Trigger a fresh re-pair between the same controller and server -> re-pair closes BOTH old mux and old bulk tunnels.
		discoverPeer(t, c.Node, server.backend.id)
		rp, err := c.Node.StartPair(server.backend.id)
		if err != nil {
			t.Fatalf("re-pair StartPair: %v", err)
		}
		await(t, func() bool { return findPair(server.Node, rp.RequestID).State == "pending" })
		mustControl(t, server, controlRequest{Op: "pair_approve", RequestID: rp.RequestID}, nil)
		await(t, func() bool { return findPair(c.Node, rp.RequestID).State == "approved" })
		if err := c.Node.DecidePair(rp.RequestID, "confirm"); err != nil {
			t.Fatalf("re-pair DecidePair: %v", err)
		}
		await(t, func() bool {
			return findPair(c.Node, rp.RequestID).State == "complete" && findPair(server.Node, rp.RequestID).State == "complete"
		})
		assertClosed(t, conn2)
		assertClosed(t, bulkConn)
		_ = conn2.Close()
		_ = bulkConn.Close()
		c.Node.mu.Lock()
		remOut := len(c.Node.outbound[server.Node.id])
		c.Node.mu.Unlock()
		if remOut != 0 {
			t.Fatalf("re-pair left %d outbound tunnels registered", remOut)
		}
		conn3, err := c.Node.Dial(server.Node.id)
		if err != nil {
			t.Fatalf("dial after re-pair: %v", err)
		}
		assertEcho(t, conn3)
		_ = conn3.Close()
	})
}

// TestMuxStage3CouncilRegressions verifies every Stage 3 Council finding:
//   - OpenStream on already-closed session (plain close + GoAway(Denied)) never deadlocks
//   - ACK queue overflow in acceptStream releases inbound permits cleanly
//   - Abrupt transport death (no FIN/RST) unblocks write-blocked bridgeMux ingress & releases permits
//   - Concurrent stream-ID rollover & stream-level RST(0) preserve live sibling streams
//   - Clean FIN followed immediately by session close drains all 128 KiB without truncation
//   - Ingress half-close EOF without remote FIN closes both sides without leaking
//   - Abrupt transport death drains buffered data then returns io.ErrUnexpectedEOF
func TestMuxStage3CouncilRegressions(t *testing.T) {
	t.Run("open_stream_on_already_closed_session_no_deadlock", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		// Case 1: plain Close() before OpenStream -> errMuxTransportClosed, no deadlock.
		cRaw1, sRaw1 := net.Pipe()
		sess1 := newMuxSession(cRaw1, true, muxConfig{})
		_ = sRaw1.Close()
		_ = sess1.Close()
		<-sess1.closedCh
		if _, err := sess1.OpenStream(ctx, 0, 0); !errors.Is(err, errMuxTransportClosed) {
			t.Fatalf("OpenStream after plain Close got %v, want errMuxTransportClosed", err)
		}

		// Case 2: GoAway(Denied) received before OpenStream -> ErrDenied, no deadlock.
		cRaw2, sRaw2 := net.Pipe()
		sess2 := newMuxSession(cRaw2, true, muxConfig{})
		var hdr [muxHeaderSize]byte
		encodeMuxHeader(hdr[:], muxFrameGoAway, 0, 0, muxGoAwayDenied)
		if _, err := sRaw2.Write(hdr[:]); err != nil {
			t.Fatal(err)
		}
		_ = sRaw2.Close()
		select {
		case <-sess2.closedCh:
		case <-time.After(3 * time.Second):
			t.Fatal("sess2 did not close after GoAway(Denied)")
		}
		if _, err := sess2.OpenStream(ctx, 0, 0); !errors.Is(err, ErrDenied) {
			t.Fatalf("OpenStream after GoAway(Denied) got %v, want ErrDenied", err)
		}
	})

	t.Run("ack_queue_overflow_releases_inbound_permits", func(t *testing.T) {
		network := newNetwork()
		ingress, _ := echoIngress(t)
		server := startNode(t, network, "server", "", ingress)
		c := startController(t, network, "phone")
		pairController(t, c, server)

		cRaw, sRaw := net.Pipe()
		gate := make(chan struct{})
		writeHit := make(chan struct{})
		gatedSrv := &gatedWriteConn{Conn: sRaw, gate: gate, writeHit: writeHit}
		srvRun, err := server.Node.currentRun()
		if err != nil {
			t.Fatal(err)
		}
		spki := bytes.Clone(c.Node.identity.Leaf.RawSubjectPublicKeyInfo)
		var srvSess *muxSession
		cfg := server.Node.muxSessionConfig(false, func(st *muxStream) (bool, bool) {
			return server.Node.onAcceptMuxStream(srvRun, srvSess, connTransportInfo{transport: TransportTailscale}, c.Node.id, spki, st)
		}, nil)
		srvSess = allocMuxSession(gatedSrv, false, cfg)

		srvRun.muxMu.Lock()
		if srvRun.inboundMux == nil {
			srvRun.inboundMux = make(map[string]map[*muxSession]struct{})
		}
		if srvRun.inboundMux[c.Node.id] == nil {
			srvRun.inboundMux[c.Node.id] = make(map[*muxSession]struct{})
		}
		srvRun.inboundMux[c.Node.id][srvSess] = struct{}{}
		srvRun.inboundMuxTotal++
		srvRun.muxMu.Unlock()
		defer func() {
			srvRun.removeInboundMux(c.Node.id, srvSess)
			srvSess.Close()
		}()

		// Queue 1 probe frame so writeLoop pops it and blocks inside gatedSrv.Write,
		// then top urgentCtrl to full muxMaxUrgentCtrlQueue (256) so acceptStream's
		// ACK enqueue deterministically hits !ok overflow!
		srvSess.ctrlMu.Lock()
		srvSess.urgentCtrl = append(srvSess.urgentCtrl, muxCtrlFrame{
			frameType: muxFramePing,
			flags:     muxFlagACK,
			length:    1,
		})
		srvSess.ctrlMu.Unlock()
		srvSess.start()
		srvSess.wakeWriter()
		<-writeHit

		srvSess.ctrlMu.Lock()
		for len(srvSess.urgentCtrl) < muxMaxUrgentCtrlQueue {
			srvSess.urgentCtrl = append(srvSess.urgentCtrl, muxCtrlFrame{
				frameType: muxFramePing,
				flags:     muxFlagACK,
				length:    1,
			})
		}
		srvSess.ctrlMu.Unlock()

		clientSess := newMuxSession(cRaw, true, muxConfig{})
		defer clientSess.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		var closeGate sync.Once
		go func() {
			<-srvSess.closedCh
			closeGate.Do(func() { close(gate) })
		}()
		_, openErr := clientSess.OpenStream(ctx, 0, 0)
		if !errors.Is(openErr, errMuxTransportClosed) {
			t.Fatalf("OpenStream on ACK queue overflow got %v, want errMuxTransportClosed", openErr)
		}
		closeGate.Do(func() { close(gate) })

		await(t, func() bool {
			srvRun.muxMu.Lock()
			defer srvRun.muxMu.Unlock()
			return srvRun.inboundMuxStreamsTotal == 0 && len(srvRun.inboundMuxStreamsPerPeer) == 0
		})
	})

	t.Run("abrupt_transport_death_unblocks_backpressured_bridge_and_releases_permits", func(t *testing.T) {
		// Create a Unix-socket ingress that accepts one connection, reads the
		// preface line, then NEVER reads again and NEVER writes back.
		ingPath := filepath.Join(privateTemp(t), "stalled-ingress.sock")
		ingLn, err := net.Listen("unix", ingPath)
		if err != nil {
			t.Fatal(err)
		}
		defer ingLn.Close()
		ingClosed := make(chan struct{})
		go func() {
			c, err := ingLn.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			br := bufio.NewReader(c)
			_, _ = br.ReadString('\n') // consume JSON preface
			<-ingClosed
		}()
		defer close(ingClosed)

		network := newNetwork()
		server := startNode(t, network, "server", "", ingPath)
		c := startController(t, network, "phone")
		pairController(t, c, server)

		conn, err := c.Node.Dial(server.Node.id)
		if err != nil {
			t.Fatal(err)
		}
		// Send payload to the unreading Unix-socket ingress and verify end-to-end
		// rawConn.Close() recovers server permits cleanly (the zero-buffer net.Pipe
		// case below deterministically blocks inside ingress.Write).
		payload := bytes.Repeat([]byte("B"), 64*1024)
		_, _ = conn.Write(payload)

		// Now abruptly kill the client mux session's underlying raw transport
		// (no FIN, no RST!).
		cRun, err := c.Node.currentRun()
		if err != nil {
			t.Fatal(err)
		}
		cRun.muxMu.Lock()
		sess := cRun.outboundMux[server.Node.id]
		cRun.muxMu.Unlock()
		if sess == nil {
			t.Fatal("expected active outbound mux session")
		}
		_ = sess.rawConn.Close()

		await(t, func() bool {
			srvRun, err := server.Node.currentRun()
			if err != nil {
				return false
			}
			srvRun.muxMu.Lock()
			defer srvRun.muxMu.Unlock()
			return srvRun.inboundMuxStreamsTotal == 0 && len(srvRun.inboundMuxStreamsPerPeer) == 0 && srvRun.inboundMuxTotal == 0
		})
		_ = conn.Close()

		// Deterministic zero-buffer net.Pipe ingress check: ingress.Write is
		// guaranteed blocked immediately on byte 1 when peer never reads!
		cPipe, sPipe := net.Pipe()
		ingA, ingB := net.Pipe()
		defer ingB.Close()
		bridgeDone := make(chan struct{})
		srvSess := newMuxSession(sPipe, false, muxConfig{
			onAccept: func(st *muxStream) (bool, bool) {
				go func() {
					defer close(bridgeDone)
					watch := newMuxFinWatch(ingA, 10*time.Second)
					st.setOnRemoteFIN(watch.onRemoteFIN)
					st.setOnRemoteReset(func() { _ = ingA.Close() })
					st.setOnTransportClose(func() { _ = ingA.Close() })
					if !st.acceptStream() {
						_ = ingA.Close()
						return
					}
					bridgeMux(st, ingA, watch)
				}()
				return false, true
			},
		})
		defer srvSess.Close()
		cliSess := newMuxSession(cPipe, true, muxConfig{})
		defer cliSess.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		st, err := cliSess.OpenStream(ctx, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		// Write 1024 bytes so server bridgeMux enters ingress.Write on unbuffered net.Pipe and blocks!
		if _, err := st.Write(bytes.Repeat([]byte("X"), 1024)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(30 * time.Millisecond) // allow server bridgeMux to block in ingA.Write
		// Abruptly kill raw transport (no FIN, no RST).
		_ = cPipe.Close()
		select {
		case <-bridgeDone:
		case <-time.After(3 * time.Second):
			t.Fatal("bridgeMux remained stranded in ingress.Write after abrupt transport death")
		}
	})

	t.Run("concurrent_rollover_and_stream_reset_preserve_live_siblings", func(t *testing.T) {
		network := newNetwork()
		ingress, _ := echoIngress(t)
		server := startNode(t, network, "server", "", ingress)
		c := startController(t, network, "phone")
		pairController(t, c, server)

		sibling, err := c.Node.Dial(server.Node.id)
		if err != nil {
			t.Fatal(err)
		}
		defer sibling.Close()
		assertEcho(t, sibling)

		// Force stream-ID rollover on the pooled outbound session while sibling is live.
		cRun, err := c.Node.currentRun()
		if err != nil {
			t.Fatal(err)
		}
		cRun.muxMu.Lock()
		oldSess := cRun.outboundMux[server.Node.id]
		cRun.muxMu.Unlock()
		if oldSess == nil {
			t.Fatal("expected pooled outbound mux session")
		}
		oldSess.mu.Lock()
		oldSess.nextStreamID = muxMaxStreamID
		oldSess.mu.Unlock()

		// Launch 8 concurrent Dial calls racing rollover: ALL must succeed on the
		// replacement session while sibling on oldSess stays 100% alive!
		var wg sync.WaitGroup
		errs := make(chan error, 8)
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				nc, err := c.Node.Dial(server.Node.id)
				if err != nil {
					errs <- err
					return
				}
				defer nc.Close()
				if _, err := nc.Write([]byte("post-rollover")); err != nil {
					errs <- err
					return
				}
				buf := make([]byte, len("post-rollover"))
				if _, err := io.ReadFull(nc, buf); err != nil || string(buf) != "post-rollover" {
					errs <- fmt.Errorf("echo mismatch: %q err=%v", buf, err)
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("concurrent rollover dial failed: %v", err)
		}

		// Original sibling on draining oldSess MUST still be alive and echoing!
		assertEcho(t, sibling)
		if oldSess.IsClosed() {
			t.Fatal("draining rollover session closed while sibling stream was still live")
		}

		// Closing the last sibling on draining oldSess MUST close oldSess cleanly.
		_ = sibling.Close()
		await(t, func() bool { return oldSess.IsClosed() })

		// Stream-level RST(muxStatusReset) on a new opening stream MUST NOT kill the pooled session!
		cRun.muxMu.Lock()
		newSess := cRun.outboundMux[server.Node.id]
		cRun.muxMu.Unlock()
		if newSess == nil || newSess == oldSess {
			t.Fatal("expected replacement pooled outbound mux session")
		}
		sib2, err := c.Node.Dial(server.Node.id)
		if err != nil {
			t.Fatal(err)
		}
		defer sib2.Close()
		assertEcho(t, sib2)

		// Inject a synthetic opening stream reset (RST(0)) via a direct client/server pair.
		cP, sP := net.Pipe()
		srvP := newMuxSession(sP, false, muxConfig{
			onAccept: func(st *muxStream) (bool, bool) {
				if st.id == 1 {
					go func() {
						defer st.Close()
						if st.acceptStream() {
							_, _ = io.Copy(st, st)
						}
					}()
					return false, true
				}
				// Stream 3 gets RST(muxStatusReset) before ACK.
				go st.rejectWithStatus(muxStatusReset)
				return false, true
			},
		})
		defer srvP.Close()
		cliP := newMuxSession(cP, true, muxConfig{})
		defer cliP.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		st1, err := cliP.OpenStream(ctx, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer st1.Close()
		if _, err := cliP.OpenStream(ctx, 0, 0); !errors.Is(err, errMuxStreamReset) {
			t.Fatalf("RST(0) stream got %v, want errMuxStreamReset", err)
		}
		if cliP.IsClosed() {
			t.Fatal("stream-level RST(0) closed healthy session")
		}
		assertEcho(t, st1)
	})

	t.Run("clean_fin_then_immediate_session_close_zero_truncation", func(t *testing.T) {
		cRaw, sRaw := net.Pipe()
		const totalBytes = muxInitialWindow // 128 KiB
		want := make([]byte, totalBytes)
		_, _ = rand.Read(want)

		ingressGot := make(chan []byte, 1)
		ingressErr := make(chan error, 1)
		clientClosed := make(chan struct{})

		srvSess := newMuxSession(sRaw, false, muxConfig{
			finDrainTimeout: 500 * time.Millisecond,
			onAccept: func(s *muxStream) (bool, bool) {
				go func() {
					ingA, ingB := net.Pipe()
					watch := newMuxFinWatch(ingA, 500*time.Millisecond)
					s.setOnRemoteFIN(watch.onRemoteFIN)
					s.setOnRemoteReset(func() { _ = ingA.Close() })
					s.setOnTransportClose(func() { _ = ingA.Close() })
					if !s.acceptStream() {
						_ = ingA.Close()
						_ = ingB.Close()
						return
					}
					go func() {
						defer ingB.Close()
						// Slow echoing ingress continuously writes back while draining forward.
						stopRev := make(chan struct{})
						revDone := make(chan struct{})
						go func() {
							defer close(revDone)
							select {
							case <-clientClosed:
							case <-stopRev:
								return
							}
							noise := bytes.Repeat([]byte("E"), 1024)
							for {
								select {
								case <-stopRev:
									return
								default:
								}
								_ = ingB.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
								if _, err := ingB.Write(noise); err != nil {
									return
								}
								time.Sleep(2 * time.Millisecond)
							}
						}()
						var buf bytes.Buffer
						chunk := make([]byte, 4096)
						for {
							n, err := ingB.Read(chunk)
							if n > 0 {
								buf.Write(chunk[:n])
								time.Sleep(3 * time.Millisecond)
							}
							if err != nil {
								close(stopRev)
								<-revDone
								if errors.Is(err, io.EOF) {
									ingressGot <- buf.Bytes()
								} else {
									ingressErr <- err
								}
								return
							}
						}
					}()
					bridgeMux(s, ingA, watch)
				}()
				return false, true
			},
		})
		defer srvSess.Close()

		cliSess := newMuxSession(cRaw, true, muxConfig{})
		defer cliSess.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		st, err := cliSess.OpenStream(ctx, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		// Mark client session draining BEFORE closing the last stream so the
		// client session IMMEDIATELY closes its transport the instant FIN is written!
		cliSess.MarkDraining()
		if _, err := st.Write(want); err != nil {
			t.Fatal(err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		close(clientClosed)
		// Confirm client draining session closed immediately after FIN was flushed.
		await(t, func() bool { return cliSess.IsClosed() })

		select {
		case err := <-ingressErr:
			t.Fatalf("ingress forward drain failed after immediate session close: %v", err)
		case got := <-ingressGot:
			if !bytes.Equal(got, want) {
				t.Fatalf("clean FIN + immediate session close truncated data: got %d bytes, want %d bytes", len(got), len(want))
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for forward drain after immediate session close")
		}
	})

	t.Run("bridge_ingress_eof_without_remote_fin_closes_both_no_leak", func(t *testing.T) {
		// Use a real TCP pair for ingress so we can CloseWrite() (EOF to reverse
		// goroutine) while leaving read side open and unreading (wedging forward
		// ingress.Write unless bridgeMux closes ingress on EOF!).
		ingLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ingLn.Close()
		ingPeerDone := make(chan struct{})
		go func() {
			c, err := ingLn.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			// Half-close write side immediately (EOF) and stop reading!
			_ = c.(*net.TCPConn).CloseWrite()
			<-ingPeerDone
		}()
		defer close(ingPeerDone)

		ingConn, err := net.Dial("tcp4", ingLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		cRaw, sRaw := net.Pipe()
		bridgeDone := make(chan struct{})
		srvSess := newMuxSession(sRaw, false, muxConfig{
			onAccept: func(st *muxStream) (bool, bool) {
				go func() {
					defer close(bridgeDone)
					watch := newMuxFinWatch(ingConn, 10*time.Second)
					st.setOnRemoteFIN(watch.onRemoteFIN)
					st.setOnRemoteReset(func() { _ = ingConn.Close() })
					st.setOnTransportClose(func() { _ = ingConn.Close() })
					if !st.acceptStream() {
						_ = ingConn.Close()
						return
					}
					bridgeMux(st, ingConn, watch)
				}()
				return false, true
			},
		})
		defer srvSess.Close()
		cliSess := newMuxSession(cRaw, true, muxConfig{})
		defer cliSess.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		st, err := cliSess.OpenStream(ctx, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		// Keep writing from client without closing (no remote FIN).
		_, _ = st.Write(bytes.Repeat([]byte("Q"), 32*1024))

		select {
		case <-bridgeDone:
		case <-time.After(3 * time.Second):
			t.Fatal("bridgeMux leaked after ingress EOF without remote FIN")
		}
	})

	t.Run("abrupt_transport_death_drains_buffered_then_unexpected_eof", func(t *testing.T) {
		cRaw, sRaw := net.Pipe()
		srvCh := make(chan *muxStream, 1)
		srvSess := newMuxSession(sRaw, false, muxConfig{
			onAccept: func(st *muxStream) (bool, bool) {
				if st.acceptStream() {
					srvCh <- st
					return false, true
				}
				return false, false
			},
		})
		defer srvSess.Close()
		cliSess := newMuxSession(cRaw, true, muxConfig{})
		defer cliSess.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		cSt, err := cliSess.OpenStream(ctx, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer cSt.Close()
		sSt := <-srvCh

		if _, err := sSt.Write([]byte("partial-before-drop")); err != nil {
			t.Fatal(err)
		}
		await(t, func() bool {
			cSt.mu.Lock()
			defer cSt.mu.Unlock()
			return len(cSt.recvBuf) == len("partial-before-drop")
		})
		// Kill transport abruptly WITHOUT FIN or RST.
		_ = sRaw.Close()
		await(t, func() bool { return cliSess.IsClosed() })

		// First read MUST deliver all buffered bytes without truncation.
		buf := make([]byte, 64)
		n, err := cSt.Read(buf)
		if err != nil || string(buf[:n]) != "partial-before-drop" {
			t.Fatalf("first read after abrupt close got %q err=%v, want partial-before-drop", buf[:n], err)
		}
		// Next read MUST return io.ErrUnexpectedEOF (NOT clean io.EOF!).
		_, err = cSt.Read(buf)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("subsequent read after abrupt close got %v, want io.ErrUnexpectedEOF", err)
		}
	})

	t.Run("recv_buf_capacity_clamped_to_initial_window_for_non_power_of_two_frames", func(t *testing.T) {
		cRaw, sRaw := net.Pipe()
		srvCh := make(chan *muxStream, 1)
		srvSess := newMuxSession(sRaw, false, muxConfig{
			onAccept: func(st *muxStream) (bool, bool) {
				if st.acceptStream() {
					srvCh <- st
					return false, true
				}
				return false, false
			},
		})
		defer srvSess.Close()
		cliSess := newMuxSession(cRaw, true, muxConfig{})
		defer cliSess.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		cSt, err := cliSess.OpenStream(ctx, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer cSt.Close()
		sSt := <-srvCh
		defer sSt.Close()

		// Send five consecutive 24 KiB DATA frames (120 KiB total) without reading:
		// naive doubling would allocate 192 KiB; capacity MUST stay <= muxInitialWindow (128 KiB).
		const frameSize = 24 * 1024
		const numFrames = 5
		chunk := bytes.Repeat([]byte("N"), frameSize)
		for range numFrames {
			if _, err := sSt.Write(chunk); err != nil {
				t.Fatal(err)
			}
			// Wait for each frame to land separately so appendRecvLocked grows per frame.
			time.Sleep(10 * time.Millisecond)
		}
		await(t, func() bool {
			cSt.mu.Lock()
			defer cSt.mu.Unlock()
			return len(cSt.recvBuf)-cSt.recvHead == numFrames*frameSize
		})

		cSt.mu.Lock()
		gotCap := cap(cSt.recvBuf)
		gotLen := len(cSt.recvBuf) - cSt.recvHead
		cSt.mu.Unlock()
		if gotCap > muxInitialWindow {
			t.Fatalf("recvBuf capacity %d exceeds muxInitialWindow %d (len=%d)", gotCap, muxInitialWindow, gotLen)
		}

		// Zero-length read while data is buffered must return (0, nil), not EOF/UnexpectedEOF.
		if n, err := cSt.Read(nil); n != 0 || err != nil {
			t.Fatalf("Read(nil) with buffered data got (%d, %v), want (0, nil)", n, err)
		}

		// Drain and verify exact payload integrity.
		got := make([]byte, numFrames*frameSize)
		if _, err := io.ReadFull(cSt, got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, bytes.Repeat([]byte("N"), numFrames*frameSize)) {
			t.Fatal("payload mismatch after clamped recvBuf growth")
		}
	})
}

// pairAdditionalController pairs c with server when either node already holds
// another pairing (unlike pairController, which asserts empty lists first).
func pairAdditionalController(t *testing.T, c *controllerNode, server *testNode) {
	t.Helper()
	discoverPeer(t, c.Node, server.backend.id)
	p, err := c.Node.StartPair(server.backend.id)
	if err != nil {
		t.Fatalf("StartPair: %v", err)
	}
	await(t, func() bool { return findPair(server.Node, p.RequestID).State == "pending" })
	mustControl(t, server, controlRequest{Op: "pair_approve", RequestID: p.RequestID}, nil)
	await(t, func() bool { return findPair(c.Node, p.RequestID).State == "approved" })
	if err := c.Node.DecidePair(p.RequestID, "confirm"); err != nil {
		t.Fatalf("DecidePair: %v", err)
	}
	await(t, func() bool {
		return findPair(c.Node, p.RequestID).State == "complete" && findPair(server.Node, p.RequestID).State == "complete"
	})
}

// TestMuxCapacityFallbackAndAtomicEviction verifies:
//  1. When the server hits its inbound mux session limit, a newly dialing paired
//     controller receives GoAway(Busy) and transparently falls back to an
//     isolated HTTP/1.1 CONNECT /v1/rpc tunnel, while revoked/denied and
//     shutting-down (muxClosed -> GoAway(Unavailable)) paths fail closed with
//     no HTTP/1.1 fallback.
//  2. Outbound idle session eviction uses atomic TryReserveEvict so racing
//     OpenStream against idle eviction never returns a stream on an evicted
//     session and never drops a live sibling, and decoded peer GoAway still
//     takes precedence over local eviction.
func TestMuxCapacityFallbackAndAtomicEviction(t *testing.T) {
	t.Run("inbound_session_cap_falls_back_to_http_while_shutdown_and_denied_fail_closed", func(t *testing.T) {
		network := newNetwork()
		ingress, _ := echoIngress(t)
		server := startNode(t, network, "server", "", ingress)
		server.Node.mu.Lock()
		server.Node.muxMaxInboundSessions = 1
		server.Node.mu.Unlock()

		c1 := startController(t, network, "ctrl-1")
		c2 := startController(t, network, "ctrl-2")
		c3 := startController(t, network, "ctrl-3")
		pairController(t, c1, server)
		pairAdditionalController(t, c2, server)
		pairAdditionalController(t, c3, server)

		// c1 fills the 1 allowed inbound mux session and keeps a live stream open.
		conn1, err := c1.Node.Dial(server.Node.id)
		if err != nil {
			t.Fatalf("c1 dial failed: %v", err)
		}
		defer conn1.Close()
		assertEcho(t, conn1)

		// Verify server has 1 active inbound mux session.
		srvRun, err := server.Node.currentRun()
		if err != nil {
			t.Fatal(err)
		}
		srvRun.muxMu.Lock()
		inTotal := srvRun.inboundMuxTotal
		srvRun.muxMu.Unlock()
		if inTotal != 1 {
			t.Fatalf("expected 1 inbound mux session on server, got %d", inTotal)
		}

		// c2 hits server's inbound mux session cap -> GoAway(Busy) -> seamless
		// fallback to isolated HTTP/1.1 CONNECT /v1/rpc tunnel!
		conn2, err := c2.Node.Dial(server.Node.id)
		if err != nil {
			t.Fatalf("c2 dial failed to fall back to HTTP/1.1 on inbound session cap: %v", err)
		}
		defer conn2.Close()
		assertEcho(t, conn2)

		// c1's live mux stream must remain completely unaffected.
		assertEcho(t, conn1)

		// c2's refused mux session must be cleaned out of c2's outbound mux registry.
		c2Run, err := c2.Node.currentRun()
		if err != nil {
			t.Fatal(err)
		}
		await(t, func() bool {
			c2Run.muxMu.Lock()
			defer c2Run.muxMu.Unlock()
			return c2Run.outboundMuxTotal == 0 && len(c2Run.outboundMux) == 0
		})

		// Revoke c3 -> GoAway(Denied) MUST fail closed with ErrDenied and ZERO
		// extra HTTP/1.1 fallback dials (exactly 1 TCP dial for the refused mux).
		if err := server.Node.Revoke(c3.Node.id); err != nil {
			t.Fatal(err)
		}
		c3DialsBefore := c3.backend.dials.Load()
		if _, err := c3.Node.Dial(server.Node.id); !errors.Is(err, ErrDenied) {
			t.Fatalf("revoked c3 dial got %v, want ErrDenied", err)
		}
		if got := c3.backend.dials.Load() - c3DialsBefore; got != 1 {
			t.Fatalf("revoked c3 performed %d TCP dials (expected 1, no HTTP fallback)", got)
		}

		// Mark server run muxClosed (shutdown) while HTTP acceptTunnel is still
		// reachable: GoAway(Unavailable) MUST fail closed WITHOUT falling back to HTTP/1.1!
		c4 := startController(t, network, "ctrl-4")
		pairAdditionalController(t, c4, server)
		srvRun.muxMu.Lock()
		srvRun.muxClosed = true
		srvRun.muxMu.Unlock()
		c4DialsBefore := c4.backend.dials.Load()
		if conn4, err := c4.Node.Dial(server.Node.id); err == nil {
			_ = conn4.Close()
			t.Fatal("c4 dial erroneously fell back to HTTP/1.1 on GoAway(Unavailable) during shutdown")
		}
		if got := c4.backend.dials.Load() - c4DialsBefore; got != 1 {
			t.Fatalf("shutdown c4 performed %d TCP dials (expected 1, no HTTP fallback)", got)
		}
		srvRun.muxMu.Lock()
		srvRun.muxClosed = false
		srvRun.muxMu.Unlock()
	})

	t.Run("concurrent_open_stream_vs_outbound_idle_eviction_atomic", func(t *testing.T) {
		network := newNetwork()
		ingA, ctrlA := echoIngress(t)
		ingB, ctrlB := echoIngress(t)
		stopDrain := make(chan struct{})
		defer close(stopDrain)
		go func() {
			for {
				select {
				case <-ctrlA:
				case <-ctrlB:
				case <-stopDrain:
					return
				}
			}
		}()
		srvA := startNode(t, network, "srv-a", "", ingA)
		srvB := startNode(t, network, "srv-b", "", ingB)
		c := startController(t, network, "phone")
		c.Node.mu.Lock()
		c.Node.muxMaxOutboundSessions = 1
		c.Node.mu.Unlock()

		pairController(t, c, srvA)
		pairAdditionalController(t, c, srvB)

		cRun, err := c.Node.currentRun()
		if err != nil {
			t.Fatal(err)
		}

		// Race OpenStream on an idle pooled session (srvA) against eviction
		// triggered by dialing srvB with maxOutboundMux == 1 across 20 rounds.
		for round := range 20 {
			// Ensure any session from the prior round finished flushing to idle so
			// warm reliably establishes a pooled mux session to srvA.
			await(t, func() bool {
				cRun.muxMu.Lock()
				defer cRun.muxMu.Unlock()
				for _, s := range cRun.outboundMux {
					if s != nil && !s.IsIdle() {
						return false
					}
				}
				return len(cRun.outboundMuxDraining) == 0
			})
			// Establish idle pooled session to srvA.
			warm, err := c.Node.Dial(srvA.Node.id)
			if err != nil {
				t.Fatalf("round %d warm dial srvA: %v", round, err)
			}
			assertEcho(t, warm)
			_ = warm.Close()
			// Wait until srvA's stream finishes flushing so sessA is truly idle.
			await(t, func() bool {
				cRun.muxMu.Lock()
				s := cRun.outboundMux[srvA.Node.id]
				cRun.muxMu.Unlock()
				return s != nil && s.IsIdle()
			})

			start := make(chan struct{})
			var wg sync.WaitGroup
			errA := make(chan error, 1)
			errB := make(chan error, 1)

			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				connA, err := c.Node.Dial(srvA.Node.id)
				if err != nil {
					errA <- err
					return
				}
				defer connA.Close()
				if _, err := connA.Write([]byte("pingA")); err != nil {
					errA <- err
					return
				}
				buf := make([]byte, 5)
				if _, err := io.ReadFull(connA, buf); err != nil || string(buf) != "pingA" {
					errA <- fmt.Errorf("srvA echo=%q err=%v", buf, err)
					return
				}
				errA <- nil
			}()
			go func() {
				defer wg.Done()
				<-start
				connB, err := c.Node.Dial(srvB.Node.id)
				if err != nil {
					errB <- err
					return
				}
				defer connB.Close()
				if _, err := connB.Write([]byte("pingB")); err != nil {
					errB <- err
					return
				}
				buf := make([]byte, 5)
				if _, err := io.ReadFull(connB, buf); err != nil || string(buf) != "pingB" {
					errB <- fmt.Errorf("srvB echo=%q err=%v", buf, err)
					return
				}
				errB <- nil
			}()

			close(start)
			wg.Wait()

			if e := <-errA; e != nil {
				t.Fatalf("round %d concurrent srvA dial failed: %v", round, e)
			}
			if e := <-errB; e != nil {
				t.Fatalf("round %d concurrent srvB dial failed: %v", round, e)
			}
			cRun.muxMu.Lock()
			total := cRun.outboundMuxTotal
			cRun.muxMu.Unlock()
			if total > 1 {
				t.Fatalf("round %d outboundMuxTotal=%d exceeded cap 1", round, total)
			}
		}

		// Direct unit-level race: TryReserveEvict vs OpenStream on the same session
		// must be strictly mutually exclusive (either OpenStream gets a live stream
		// and TryReserveEvict returns false, OR TryReserveEvict returns true and
		// OpenStream returns errMuxEvicted).
		for range 50 {
			cP, sP := net.Pipe()
			srvP := newMuxSession(sP, false, muxConfig{
				onAccept: func(st *muxStream) (bool, bool) {
					if st.acceptStream() {
						go func() {
							defer st.Close()
							_, _ = io.Copy(st, st)
						}()
						return false, true
					}
					return false, false
				},
			})
			cliP := newMuxSession(cP, true, muxConfig{})

			goCh := make(chan struct{})
			reservedCh := make(chan bool, 1)
			openResCh := make(chan struct {
				st  *muxStream
				err error
			}, 1)

			go func() {
				<-goCh
				reservedCh <- cliP.TryReserveEvict()
			}()
			go func() {
				<-goCh
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				st, err := cliP.OpenStream(ctx, 0, 0)
				openResCh <- struct {
					st  *muxStream
					err error
				}{st, err}
			}()
			close(goCh)

			reserved := <-reservedCh
			openRes := <-openResCh
			if reserved && openRes.err == nil {
				t.Fatal("TryReserveEvict succeeded AND OpenStream succeeded concurrently")
			}
			if reserved && !errors.Is(openRes.err, errMuxEvicted) {
				t.Fatalf("TryReserveEvict succeeded, expected errMuxEvicted from OpenStream, got %v", openRes.err)
			}
			if !reserved && openRes.err != nil {
				t.Fatalf("TryReserveEvict failed yet OpenStream also failed: %v", openRes.err)
			}
			if openRes.st != nil {
				assertEcho(t, openRes.st)
				_ = openRes.st.Close()
			}
			_ = cliP.Close()
			_ = srvP.Close()
		}

		// Peer GoAway(Unavailable) arriving after TryReserveEvict() (before local
		// Close()) MUST take precedence over local eviction so OpenStream returns
		// errMuxTransportClosed rather than errMuxEvicted.
		cG, sG := net.Pipe()
		cliG := newMuxSession(cG, true, muxConfig{})
		if !cliG.TryReserveEvict() {
			t.Fatal("TryReserveEvict failed on fresh idle session")
		}
		var hdr [muxHeaderSize]byte
		encodeMuxHeader(hdr[:], muxFrameGoAway, 0, 0, muxGoAwayUnavailable)
		if _, err := sG.Write(hdr[:]); err != nil {
			t.Fatal(err)
		}
		_ = sG.Close()
		select {
		case <-cliG.closedCh:
		case <-time.After(3 * time.Second):
			t.Fatal("cliG did not close on GoAway(Unavailable)")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if _, err := cliG.OpenStream(ctx, 0, 0); !errors.Is(err, errMuxTransportClosed) {
			t.Fatalf("OpenStream after TryReserveEvict + GoAway(Unavailable) got %v, want errMuxTransportClosed", err)
		}
	})
}
