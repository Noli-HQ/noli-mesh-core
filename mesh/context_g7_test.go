//go:build unix

package mesh

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Aligned encoding/json.Decoder reference oracle for differential testing of
// validateContextPayload and decodeContextResponse (including the deliberate
// null-tightening on op, reference_id, and ok).
func oracleDecodeContextObject(data []byte) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return nil, errors.New("invalid context object")
	}
	fields := make(map[string]json.RawMessage)
	for decoder.More() {
		token, err := decoder.Token()
		key, valid := token.(string)
		if err != nil || !valid {
			return nil, errors.New("invalid context object")
		}
		if _, duplicate := fields[key]; duplicate {
			return nil, errors.New("duplicate context field")
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return nil, errors.New("invalid context object")
		}
		fields[key] = value
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') || decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("invalid context object")
	}
	return fields, nil
}

func isJSONStringRaw(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) >= 2 && trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"'
}

func isJSONBoolRaw(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return bytes.Equal(trimmed, []byte("true")) || bytes.Equal(trimmed, []byte("false"))
}

func oracleValidateContextPayload(payload []byte) error {
	if len(payload) == 0 || len(payload) > maxContextRequest {
		return errors.New("invalid context request")
	}
	fields, err := oracleDecodeContextObject(payload)
	if err != nil {
		return errors.New("invalid context request")
	}
	if !isJSONStringRaw(fields["op"]) || !isJSONStringRaw(fields["reference_id"]) {
		return errors.New("invalid context request")
	}
	var op, reference string
	if json.Unmarshal(fields["op"], &op) != nil || json.Unmarshal(fields["reference_id"], &reference) != nil || reference == "" || len(reference) > 256 {
		return errors.New("invalid context request")
	}
	if op != "inspect" && op != "check" && op != "read" && op != "confirm" {
		return errors.New("unsupported context operation")
	}
	for key, value := range fields {
		switch key {
		case "op", "reference_id":
		case "before":
			var before *string
			if op != "read" || json.Unmarshal(value, &before) != nil || (before != nil && len(*before) > 4096) {
				return errors.New("invalid context request")
			}
		case "limit":
			var limit *uint32
			if op != "read" || json.Unmarshal(value, &limit) != nil {
				return errors.New("invalid context request")
			}
		default:
			return errors.New("invalid context request")
		}
	}
	return nil
}

func oracleDecodeContextResponse(data []byte) (json.RawMessage, error) {
	if len(data) > maxContextResponse {
		return nil, errors.New("context response exceeds size limit")
	}
	envelope, err := oracleDecodeContextObject(data)
	if err != nil {
		return nil, errors.New("invalid context response")
	}
	if !isJSONBoolRaw(envelope["ok"]) || len(envelope) != 2 {
		return nil, errors.New("invalid context response")
	}
	var ok bool
	if json.Unmarshal(envelope["ok"], &ok) != nil {
		return nil, errors.New("invalid context response")
	}
	if ok {
		if value, exists := envelope["value"]; exists {
			return value, nil
		}
	} else if _, exists := envelope["error"]; exists {
		var category string
		if isJSONStringRaw(envelope["error"]) && json.Unmarshal(envelope["error"], &category) == nil && category == "context request unavailable" {
			return nil, errors.New("context request unavailable")
		}
		return nil, errors.New("context request denied")
	}
	return nil, errors.New("invalid context response")
}

func sameErrStr(a, b error) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Error() == b.Error()
}

func TestContextDecodeDifferentialParity(t *testing.T) {
	payloadCorpus := [][]byte{
		[]byte(`{"op":"inspect","reference_id":"ref"}`),
		[]byte(`{"op":"check","reference_id":"ref"}`),
		[]byte(`{"op":"confirm","reference_id":"ref"}`),
		[]byte(`{"op":"read","reference_id":"ref","before":null,"limit":null}`),
		[]byte(`{"limit":4294967295,"before":"` + strings.Repeat("a", 4096) + `","reference_id":"` + strings.Repeat("r", 256) + `","op":"read"}`),
		[]byte(`{"op":"read","reference_id":"ref","limit":4294967296}`),
		[]byte(`{"op":"read","reference_id":"ref","limit":0}`),
		[]byte(`{"op":"read","reference_id":"ref","limit":01}`),
		[]byte(`{"op":"read","reference_id":"ref","limit":1.0}`),
		[]byte(`{"op":"read","reference_id":"ref","limit":-1}`),
		[]byte(`{"op":null,"reference_id":"ref"}`),
		[]byte(`{"op":"check","reference_id":null}`),
		[]byte(`{"op":"check","\u006fp":"read","reference_id":"ref"}`),
		[]byte(`{"\u006fp":"\u0072ead","reference_id":"ref","before":"\u0061\\\""}`),
		[]byte("{\"op\":\"check\",\"reference_id\":\"ref\",\"\xff\":1,\"\xfe\":2}"),    // invalid UTF-8 keys collide as U+FFFD!
		[]byte("{\"op\":\"bogus\",\"reference_id\":\"ref\",\"\xff\":1,\"\xfe\":2}"),    // duplicate invalid-UTF-8 unknown keys -> invalid
		[]byte(`{"op":"bogus","reference_id":"ref","u":1}`),                            // single unknown key + bogus op -> unsupported
		[]byte(`{"op":"bogus","reference_id":"ref","u":1,"u":2}`),                      // duplicate unknown key + bogus op -> invalid
		[]byte(`{"op":"read","reference_id":"` + strings.Repeat(`\u0061`, 256) + `"}`), // escaped 256-byte ref -> valid!
		[]byte(`{"op":"read","reference_id":"` + strings.Repeat(`\u0061`, 257) + `"}`), // escaped 257-byte ref -> invalid!
		[]byte(`{"op":"read","reference_id":"ref","before":"\ud800"}`),                 // lone surrogate
		[]byte(`{"op":"read","reference_id":"ref"} trailing`),
		[]byte(`[]`),
		[]byte(`{}`),
		[]byte(``),
		[]byte(`   { "op" : "read" , "reference_id" : "ref" , "limit" : 5 }   `),
	}
	for i, p := range payloadCorpus {
		got := validateContextPayload(p)
		want := oracleValidateContextPayload(p)
		if !sameErrStr(got, want) {
			t.Fatalf("payload[%d] %q: got=%v want=%v", i, p, got, want)
		}
	}

	responseCorpus := [][]byte{
		[]byte(`{"ok":true,"value":1}`),
		[]byte(`{"ok":true,"value":null}`),
		[]byte(`{"ok":true,"value":{"a":[1,"x\\\"y",{"k":"v"}]}}`),
		[]byte(`{"ok":false,"error":"context request unavailable"}`),
		[]byte(`{"ok":false,"error":"\u0063ontext request unavailable"}`),
		[]byte(`{"ok":false,"error":"context request denied"}`),
		[]byte(`{"ok":false,"error":"secret"}`),
		[]byte(`{"ok":false,"error":null}`),
		[]byte(`{"ok":false,"error":123}`),
		[]byte(`{"ok":null,"error":"context request unavailable"}`),
		[]byte(`{"ok":null,"value":1}`),
		[]byte(`{"ok":true,"value":1,"ok":true}`),
		[]byte(`{"ok":true,"\u006fk":false,"value":1}`),
		[]byte("{\"ok\":true,\"value\":1,\"\xff\":2}"),
		[]byte(`{"ok":true,"error":"x"}`),
		[]byte(`{"ok":false,"value":1}`),
		[]byte(`{"ok":true}`),
		[]byte(`{"ok":true,"value":{bad}}`),
		[]byte(`  { "value" : [ 1 , 2 ] , "ok" : true }  `),
		[]byte(`{"ok":true,"value":"` + strings.Repeat("x", maxContextResponse) + `"}`),
	}
	for i, r := range responseCorpus {
		gotVal, gotErr := decodeContextResponse(r)
		wantVal, wantErr := oracleDecodeContextResponse(r)
		if !sameErrStr(gotErr, wantErr) {
			t.Fatalf("response[%d] %q: gotErr=%v wantErr=%v", i, r[:min(len(r), 80)], gotErr, wantErr)
		}
		if gotErr == nil && !bytes.Equal(bytes.TrimSpace(gotVal), bytes.TrimSpace(wantVal)) {
			t.Fatalf("response[%d]: gotVal=%q wantVal=%q", i, gotVal, wantVal)
		}
	}
}

func FuzzContextDecodeParity(f *testing.F) {
	f.Add([]byte(`{"op":"read","reference_id":"ref","before":null,"limit":10}`))
	f.Add([]byte(`{"op":"bogus","reference_id":"ref","u":1}`))
	f.Add([]byte(`{"op":"bogus","reference_id":"ref","u":1,"u":2}`))
	f.Add([]byte("{\"op\":\"check\",\"reference_id\":\"ref\",\"\xff\":1,\"\xfe\":2}"))
	f.Add([]byte(`{"ok":true,"value":{"nested":["a\"b",123,null]}}`))
	f.Add([]byte(`{"ok":false,"error":"context request unavailable"}`))
	f.Add([]byte(`{"ok":null,"error":"context request unavailable"}`))
	f.Add([]byte(`{"ok":false,"error":null}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		gotP := validateContextPayload(data)
		wantP := oracleValidateContextPayload(data)
		if !sameErrStr(gotP, wantP) {
			t.Fatalf("validateContextPayload mismatch for %q: got=%v want=%v", data, gotP, wantP)
		}
		gotV, gotE := decodeContextResponse(data)
		wantV, wantE := oracleDecodeContextResponse(data)
		if !sameErrStr(gotE, wantE) {
			t.Fatalf("decodeContextResponse error mismatch for %q: got=%v want=%v", data, gotE, wantE)
		}
		if gotE == nil && !bytes.Equal(bytes.TrimSpace(gotV), bytes.TrimSpace(wantV)) {
			t.Fatalf("decodeContextResponse value mismatch for %q: got=%q want=%q", data, gotV, wantV)
		}
	})
}

func TestContextGzipRoundtripSavingsAndLegacyFallback(t *testing.T) {
	// Repetitive 32 KiB JSON payload should compress well (>3x savings).
	largeJSON := `{"messages":[` + strings.Repeat(`{"role":"assistant","text":"hello world repeated context payload entry"},`, 400) + `{"role":"assistant","text":"end"}]}`

	var seq atomic.Int32
	a, b := scopedFixture(t, func(conn net.Conn) {
		var preface struct {
			PeerID  string          `json:"peer_id"`
			Payload json.RawMessage `json:"payload"`
		}
		if json.NewDecoder(conn).Decode(&preface) != nil {
			return
		}
		n := seq.Add(1)
		if strings.Contains(string(preface.Payload), "small") {
			writeJSON(conn, map[string]any{"ok": true, "value": true})
			return
		}
		if strings.Contains(string(preface.Payload), "peer-b") {
			writeJSON(conn, map[string]any{"ok": true, "value": json.RawMessage(`{"secret":"peer-b-only-` + strings.Repeat("B", 512) + `"}`)})
			return
		}
		if n == 1 || strings.Contains(string(preface.Payload), "large") {
			writeJSON(conn, map[string]any{"ok": true, "value": json.RawMessage(largeJSON)})
			return
		}
		writeJSON(conn, map[string]any{"ok": true, "value": json.RawMessage(`{"secret":"peer-a-only-` + strings.Repeat("A", 512) + `"}`)})
	})

	// 1. Standard ContextRequest (advertises Accept-Encoding: gzip) roundtrips exact JSON.
	val, err := a.Node.ContextRequest(context.Background(), b.Node.id, json.RawMessage(`{"op":"read","reference_id":"large"}`))
	if err != nil {
		t.Fatalf("compressed ContextRequest failed: %v", err)
	}
	if string(val) != largeJSON {
		t.Fatalf("roundtrip mismatch: got len %d, want len %d", len(val), len(largeJSON))
	}

	// 2. Verify raw wire compression ratio (>= 3x smaller) + Vary header + small/legacy uncompressed.
	r, err := a.Node.currentRun()
	if err != nil {
		t.Fatal(err)
	}
	rawContextCall := func(payload, extraHdr string) (*http.Response, []byte) {
		t.Helper()
		conn, err := a.Node.dialPeer(context.Background(), r, "destination", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		defer a.Node.untrack(conn)
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		resp, _, err := requestWith(conn, "POST", "/v1/context", []byte(payload), extraHdr)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		return resp, body
	}

	// With Accept-Encoding: gzip on large payload -> compressed >= 3x smaller.
	respGzip, wireGzip := rawContextCall(`{"op":"read","reference_id":"large"}`, "Accept-Encoding: gzip\r\n")
	if respGzip.Header.Get("Content-Encoding") != "gzip" || respGzip.Header.Get("Vary") != "Accept-Encoding" {
		t.Fatalf("expected gzip + Vary headers, got CE=%q Vary=%q", respGzip.Header.Get("Content-Encoding"), respGzip.Header.Get("Vary"))
	}
	if len(wireGzip)*3 >= len(largeJSON) {
		t.Fatalf("expected >=3x compression savings: wire=%d plain=%d", len(wireGzip), len(largeJSON))
	}
	t.Logf("/v1/context gzip wire=%d B vs plain=%d B (%.1fx reduction)", len(wireGzip), len(largeJSON), float64(len(largeJSON))/float64(len(wireGzip)))

	// Legacy client omitting Accept-Encoding -> uncompressed.
	respLegacy, wireLegacy := rawContextCall(`{"op":"read","reference_id":"large"}`, "")
	if respLegacy.Header.Get("Content-Encoding") != "" || len(wireLegacy) < len(largeJSON) {
		t.Fatalf("legacy client unexpectedly got CE=%q len=%d", respLegacy.Header.Get("Content-Encoding"), len(wireLegacy))
	}

	// Accept-Encoding: gzip;q=0 -> uncompressed.
	respQ0, _ := rawContextCall(`{"op":"read","reference_id":"large"}`, "Accept-Encoding: gzip;q=0\r\n")
	if respQ0.Header.Get("Content-Encoding") != "" {
		t.Fatalf("gzip;q=0 was still compressed: CE=%q", respQ0.Header.Get("Content-Encoding"))
	}

	// Small response (< 256 B) stays uncompressed even with Accept-Encoding: gzip.
	respSmall, _ := rawContextCall(`{"op":"check","reference_id":"small"}`, "Accept-Encoding: gzip\r\n")
	if respSmall.Header.Get("Content-Encoding") != "" {
		t.Fatalf("small response was unnecessarily compressed: CE=%q", respSmall.Header.Get("Content-Encoding"))
	}

	// Consecutive compressed responses have zero cross-request plaintext contamination.
	valA, err := a.Node.ContextRequest(context.Background(), b.Node.id, json.RawMessage(`{"op":"read","reference_id":"peer-a"}`))
	if err != nil || !strings.Contains(string(valA), "peer-a-only") || strings.Contains(string(valA), "peer-b-only") {
		t.Fatalf("peer-a response contaminated: %q %v", valA, err)
	}
	valB, err := a.Node.ContextRequest(context.Background(), b.Node.id, json.RawMessage(`{"op":"read","reference_id":"peer-b"}`))
	if err != nil || !strings.Contains(string(valB), "peer-b-only") || strings.Contains(string(valB), "peer-a-only") {
		t.Fatalf("peer-b response contaminated: %q %v", valB, err)
	}
}

func gzipBytes(t *testing.T, plain []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestContextGzipZipBombAndEarlyTransportClose verifies every zip-bomb, corrupt
// CRC, multistream-on-reused-reader, duplicate/stacked encoding, and early
// transport-close guard (including oversized identity & invalid encoding against
// a peer that keeps streaming past the cap).
func TestContextGzipZipBombAndEarlyTransportClose(t *testing.T) {
	network := newNetwork()
	a := startNode(t, network, "source", "", "")
	b := startNode(t, network, "destination", "", "")

	// Warm the pooled *gzip.Reader with a valid gzip member first so multistream
	// test exercises a REUSED pooled reader!
	validGz := gzipBytes(t, []byte(`{"ok":true,"value":"ok"}`))
	if out, err := decompressContextGzip(validGz, nil); err != nil || string(out) != `{"ok":true,"value":"ok"}` {
		t.Fatalf("warmup gzip failed: %q %v", out, err)
	}

	// Prepare custom raw TLS responder impersonating b (using b's real identity).
	bRun, err := b.Node.currentRun()
	if err != nil {
		t.Fatal(err)
	}

	// Seed discovery on a for b.
	a.Node.mu.Lock()
	a.Node.disk.Peers["destination"] = Peer{PeerID: "destination", InstanceID: b.Node.id, Name: "dest", Online: true}
	a.Node.mu.Unlock()

	runFakeServer := func(t *testing.T, handler func(conn net.Conn)) {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		tlsLn := tls.NewListener(ln, bRun.serverTLS())
		go func() {
			for {
				c, err := tlsLn.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(5 * time.Second))
					// Consume the HTTP request headers + small body.
					buf := make([]byte, 4096)
					_, _ = c.Read(buf)
					handler(c)
				}()
			}
		}()
		network.mu.Lock()
		network.addresses["destination"] = ln.Addr().String()
		network.mu.Unlock()
	}

	t.Run("legacy_uncompressed_server_accepted", func(t *testing.T) {
		body := `{"ok":true,"value":"legacy-plain"}`
		runFakeServer(t, func(c net.Conn) {
			fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
		})
		val, err := a.Node.ContextRequest(context.Background(), b.Node.id, json.RawMessage(`{"op":"check","reference_id":"r"}`))
		if err != nil || string(val) != `"legacy-plain"` {
			t.Fatalf("legacy plain response failed: %q %v", val, err)
		}
	})

	t.Run("decompressed_zip_bomb_over_128KiB_rejected", func(t *testing.T) {
		// Compresses 256 KiB of JSON to < 1 KiB on the wire.
		bomb := gzipBytes(t, []byte(`{"ok":true,"value":"`+strings.Repeat("A", maxContextResponse*2)+`"}`))
		if len(bomb) > 4096 {
			t.Fatalf("unexpected bomb size %d", len(bomb))
		}
		runFakeServer(t, func(c net.Conn) {
			fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(bomb))
			_, _ = c.Write(bomb)
		})
		if _, err := a.Node.ContextRequest(context.Background(), b.Node.id, json.RawMessage(`{"op":"check","reference_id":"r"}`)); err == nil || err.Error() != "context response exceeds size limit" {
			t.Fatalf("zip bomb not rejected with size limit: %v", err)
		}
	})

	t.Run("multistream_gzip_on_reused_reader_rejected", func(t *testing.T) {
		// Use an empty second gzip member so total decompressed output stays tiny
		// (21 B << maxContextResponse), proving rejection comes specifically from
		// gz.Multistream(false) + trailing-byte check rather than the size limit.
		m1 := gzipBytes(t, []byte(`{"ok":true,"value":1}`))
		m2 := gzipBytes(t, nil)
		multi := append(append([]byte{}, m1...), m2...)
		runFakeServer(t, func(c net.Conn) {
			fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(multi))
			_, _ = c.Write(multi)
		})
		if _, err := a.Node.ContextRequest(context.Background(), b.Node.id, json.RawMessage(`{"op":"check","reference_id":"r"}`)); err == nil || err.Error() != "invalid context response" {
			t.Fatalf("multistream gzip got %v, want %q", err, "invalid context response")
		}
	})

	t.Run("corrupt_crc_gzip_rejected_with_static_error", func(t *testing.T) {
		corrupt := append([]byte(nil), validGz...)
		corrupt[len(corrupt)-6] ^= 0xff // corrupt CRC32
		runFakeServer(t, func(c net.Conn) {
			fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(corrupt))
			_, _ = c.Write(corrupt)
		})
		if _, err := a.Node.ContextRequest(context.Background(), b.Node.id, json.RawMessage(`{"op":"check","reference_id":"r"}`)); err == nil || err.Error() != "invalid context response" {
			t.Fatalf("corrupt crc error: %v", err)
		}
	})

	// Streaming attacker cases: peer keeps writing 8 MiB; client MUST close the
	// transport immediately without draining anywhere near 8 MiB!
	streamingCases := []struct {
		name    string
		headers string
		wantErr string
	}{
		{"oversized_identity_closes_early", "Content-Type: application/json\r\n", "context response exceeds size limit"},
		{"oversized_compressed_wire_closes_early", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "context response exceeds size limit"},
		{"unsupported_encoding_closes_early", "Content-Type: application/json\r\nContent-Encoding: br\r\n", "invalid context response"},
		{"stacked_encoding_closes_early", "Content-Type: application/json\r\nContent-Encoding: gzip, gzip\r\n", "invalid context response"},
		{"duplicate_encoding_header_closes_early", "Content-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Encoding: gzip\r\n", "invalid context response"},
	}
	for _, tc := range streamingCases {
		t.Run(tc.name, func(t *testing.T) {
			var serverWritten atomic.Int64
			serverDone := make(chan struct{})
			runFakeServer(t, func(c net.Conn) {
				defer close(serverDone)
				fmt.Fprintf(c, "HTTP/1.1 200 OK\r\n%sContent-Length: %d\r\nConnection: close\r\n\r\n", tc.headers, 8<<20)
				chunk := bytes.Repeat([]byte("X"), 16<<10)
				for range 512 {
					n, err := c.Write(chunk)
					serverWritten.Add(int64(n))
					if err != nil {
						return
					}
					time.Sleep(5 * time.Millisecond)
				}
			})
			start := time.Now()
			_, err := a.Node.ContextRequest(context.Background(), b.Node.id, json.RawMessage(`{"op":"check","reference_id":"r"}`))
			elapsed := time.Since(start)
			if err == nil || err.Error() != tc.wantErr {
				t.Fatalf("got err=%v, want %q", err, tc.wantErr)
			}
			if elapsed > 2*time.Second {
				t.Fatalf("early close took too long (%v), likely drained body", elapsed)
			}
			select {
			case <-serverDone:
			case <-time.After(2 * time.Second):
				t.Fatal("server streaming loop did not see closed connection")
			}
			if w := serverWritten.Load(); w >= 4<<20 {
				t.Fatalf("client allowed server to write %d bytes instead of closing early", w)
			}
		})
	}
}

func BenchmarkContextDecodeNew(b *testing.B) {
	resp := []byte(`{"ok":true,"value":{"messages":[` + strings.Repeat(`{"role":"assistant","text":"benchmark context payload line"},`, 100) + `{"role":"assistant","text":"end"}]}}`)
	req := []byte(`{"op":"read","reference_id":"ref-12345","before":"cursor-abc","limit":50}`)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if err := validateContextPayload(req); err != nil {
			b.Fatal(err)
		}
		if _, err := decodeContextResponse(resp); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkContextDecodeOracle(b *testing.B) {
	resp := []byte(`{"ok":true,"value":{"messages":[` + strings.Repeat(`{"role":"assistant","text":"benchmark context payload line"},`, 100) + `{"role":"assistant","text":"end"}]}}`)
	req := []byte(`{"op":"read","reference_id":"ref-12345","before":"cursor-abc","limit":50}`)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if err := oracleValidateContextPayload(req); err != nil {
			b.Fatal(err)
		}
		if _, err := oracleDecodeContextResponse(resp); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkContextGzipPool(b *testing.B) {
	payload := []byte(`{"ok":true,"value":{"messages":[` + strings.Repeat(`{"role":"assistant","text":"benchmark context gzip payload line"},`, 400) + `{"role":"assistant","text":"end"}]}}`)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		gzBuf := contextGzipBufPool.Get().(*bytes.Buffer)
		gzBuf.Reset()
		gzw := contextGzipWriterPool.Get().(*gzip.Writer)
		gzw.Reset(gzBuf)
		if _, err := gzw.Write(payload); err != nil {
			b.Fatal(err)
		}
		if err := gzw.Close(); err != nil {
			b.Fatal(err)
		}
		gzw.Reset(io.Discard)
		contextGzipWriterPool.Put(gzw)
		outBufP := getContextBuf()
		out, err := decompressContextGzip(gzBuf.Bytes(), *outBufP)
		if err != nil || len(out) != len(payload) {
			b.Fatalf("decompress failed: len=%d err=%v", len(out), err)
		}
		*outBufP = out
		putContextBuf(outBufP)
		putContextGzipBuf(gzBuf)
	}
}
