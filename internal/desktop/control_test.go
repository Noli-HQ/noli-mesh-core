package desktop

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Noli-HQ/noli-mesh-core/mesh"
)

// forwarded belongs to dial alone: ssh_dial and every other op refuse it, so an SSH stream or a
// management call can never be marked.
func TestForwardedIsDialsAlone(t *testing.T) {
	yes, no := true, false
	for _, req := range []controlRequest{
		{Op: "dial", InstanceID: "server", Forwarded: &yes},
		{Op: "dial", InstanceID: "server", Forwarded: &no},
		{Op: "dial", InstanceID: "server"},
	} {
		if !validControlRequest(req) {
			t.Fatalf("refused %+v", req)
		}
	}
	for _, op := range []string{"ssh_dial", "status", "status_wait", "pair_approve", "revoke"} {
		if validControlRequest(controlRequest{Op: op, InstanceID: "server", Forwarded: &yes}) {
			t.Fatalf("%s accepted forwarded", op)
		}
	}
}

type recordConn struct {
	net.Conn
	buf bytes.Buffer
}

func (c *recordConn) Write(p []byte) (int, error)      { return c.buf.Write(p) }
func (c *recordConn) SetWriteDeadline(time.Time) error { return nil }
func (c *recordConn) SetReadDeadline(time.Time) error  { return nil }
func (c *recordConn) SetDeadline(time.Time) error      { return nil }
func (c *recordConn) Close() error                     { return nil }

func legacyControlReplyBytes(value any, err error) []byte {
	var response any
	if err == nil {
		response = struct {
			OK    bool `json:"ok"`
			Value any  `json:"value"`
		}{true, value}
	} else {
		response = struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}{false, err.Error()}
	}
	data, marshalErr := json.Marshal(response)
	if marshalErr != nil || len(data)+1 > maxControlLine {
		data = []byte(`{"ok":false,"error":"control response exceeds size limit"}`)
	}
	return append(data, '\n')
}

func TestControlReplyParityAndLimits(t *testing.T) {
	authURL := "https://login.tailscale.com/a/abc?x=1&y=2"
	status := mesh.Status{
		Enabled:     true,
		State:       "online",
		AuthURL:     &authURL,
		InstanceID:  strings.Repeat("a", 64),
		Name:        "Desktop",
		Peers:       []mesh.Peer{{PeerID: "n1", InstanceID: strings.Repeat("b", 64), Name: "Peer", Online: true, Paired: true}},
		Servers:     []mesh.PairedServer{{InstanceID: strings.Repeat("b", 64), PeerID: "n1", Name: "Peer"}},
		Controllers: []mesh.Controller{},
		Pairings:    []mesh.Pairing{},
	}

	// Exact boundary calculation: `{"ok":true,"value":"` (20) + payload + `"}` (2) + `\n` (1) = 23 + len(payload).
	const envelopeOverhead = len(`{"ok":true,"value":""}`) + 1
	exactMaxPayload := strings.Repeat("x", maxControlLine-envelopeOverhead)
	overMaxPayload := strings.Repeat("x", maxControlLine-envelopeOverhead+1)

	cases := []struct {
		name  string
		value any
		err   error
	}{
		{"ok_status", status, nil},
		{"ok_nil", nil, nil},
		{"err_static", nil, errors.New("invalid control request")},
		{"unmarshalable_value", func() {}, nil},
		{"exact_maxControlLine", exactMaxPayload, nil},
		{"over_maxControlLine", overMaxPayload, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var conn recordConn
			if err := controlReply(&conn, tc.value, tc.err); err != nil {
				t.Fatalf("controlReply: %v", err)
			}
			want := legacyControlReplyBytes(tc.value, tc.err)
			if !bytes.Equal(conn.buf.Bytes(), want) {
				t.Fatalf("wire output mismatch (got len %d, want len %d)", conn.buf.Len(), len(want))
			}
			if tc.name == "exact_maxControlLine" && conn.buf.Len() != maxControlLine {
				t.Fatalf("exact boundary got len %d, want %d", conn.buf.Len(), maxControlLine)
			}
			if tc.name == "over_maxControlLine" && !bytes.Equal(conn.buf.Bytes(), controlReplySizeExceeded) {
				t.Fatalf("oversized reply did not return static error: %q", conn.buf.String())
			}
		})
	}
}

func TestReadLineIntoBoundariesClearsAndNoAliasing(t *testing.T) {
	t.Run("exact_limit_succeeds", func(t *testing.T) {
		input := strings.Repeat("a", 15) + "\n"
		dst := make([]byte, 0, 32)
		line, err := readLineInto(bufio.NewReaderSize(strings.NewReader(input), 16), dst, 16)
		if err != nil || string(line) != input {
			t.Fatalf("got %q %v, want %q", line, err, input)
		}
	})
	t.Run("limit_plus_one_fails_too_large", func(t *testing.T) {
		input := strings.Repeat("a", 16) + "\n"
		_, err := readLineInto(bufio.NewReaderSize(strings.NewReader(input), 16), make([]byte, 0, 32), 16)
		if err == nil || err.Error() != "message too large" {
			t.Fatalf("got %v, want message too large", err)
		}
	})
	t.Run("eof_oversize_beats_incomplete", func(t *testing.T) {
		input := strings.Repeat("a", 17) // no newline
		_, err := readLineInto(bufio.NewReaderSize(strings.NewReader(input), 32), make([]byte, 0, 32), 16)
		if err == nil || err.Error() != "message too large" {
			t.Fatalf("got %v, want message too large", err)
		}
	})
	t.Run("eof_short_returns_incomplete", func(t *testing.T) {
		input := strings.Repeat("a", 10)
		_, err := readLineInto(bufio.NewReaderSize(strings.NewReader(input), 32), make([]byte, 0, 32), 16)
		if err == nil || err.Error() != "incomplete message" {
			t.Fatalf("got %v, want incomplete message", err)
		}
	})
	t.Run("multi_chunk_clears_old_backing_on_growth_and_error", func(t *testing.T) {
		// Force >1 chunk growth past initial 64-byte scratch, then EOF without newline.
		initial := make([]byte, 0, 64)
		backing := initial[:cap(initial)]
		input := strings.Repeat("S", 200) // >64 bytes, no newline, bufio size 32
		_, err := readLineInto(bufio.NewReaderSize(strings.NewReader(input), 32), initial, 512)
		if err == nil || err.Error() != "incomplete message" {
			t.Fatalf("got %v, want incomplete message", err)
		}
		for i, b := range backing {
			if b != 0 {
				t.Fatalf("initial pooled backing byte %d was not cleared after growth/error: %#x", i, b)
			}
		}
	})
	t.Run("multi_chunk_success_clears_old_backing", func(t *testing.T) {
		initial := make([]byte, 0, 64)
		backing := initial[:cap(initial)]
		input := strings.Repeat("K", 5000) + "\n"
		line, err := readLineInto(bufio.NewReaderSize(strings.NewReader(input), 4096), initial, maxControlLine)
		if err != nil || string(line) != input {
			t.Fatalf("got len=%d err=%v, want len=%d", len(line), err, len(input))
		}
		for i, b := range backing {
			if b != 0 {
				t.Fatalf("old scratch byte %d left non-zero after growth: %#x", i, b)
			}
		}
	})
	t.Run("decoded_payload_does_not_alias_pooled_line", func(t *testing.T) {
		raw := `{"op":"context_request","instance_id":"srv-1","payload":{"op":"inspect","reference_id":"secret-ref"}}` + "\n"
		scratch := make([]byte, 0, 4096)
		line, err := readLineInto(bufio.NewReaderSize(strings.NewReader(raw), 4096), scratch, maxControlLine)
		if err != nil {
			t.Fatal(err)
		}
		var req controlRequest
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil || dec.Decode(new(any)) != io.EOF {
			t.Fatalf("decode failed: %v", err)
		}
		// Simulate pool clear + reuse overwrite.
		clear(line)
		for i := range line {
			line[i] = 'X'
		}
		if req.Op != "context_request" || req.InstanceID != "srv-1" || string(req.Payload) != `{"op":"inspect","reference_id":"secret-ref"}` {
			t.Fatalf("decoded request aliased pooled buffer: %+v payload=%s", req, req.Payload)
		}
	})
}

func BenchmarkControlReply(b *testing.B) {
	status := mesh.Status{
		Enabled:     true,
		State:       "online",
		InstanceID:  strings.Repeat("a", 64),
		Name:        "Desktop",
		Peers:       []mesh.Peer{{PeerID: "n1", InstanceID: strings.Repeat("b", 64), Name: "Peer", Online: true, Paired: true}},
		Servers:     []mesh.PairedServer{{InstanceID: strings.Repeat("b", 64), PeerID: "n1", Name: "Peer"}},
		Controllers: []mesh.Controller{},
		Pairings:    []mesh.Pairing{},
	}
	var conn recordConn
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		conn.buf.Reset()
		if err := controlReply(&conn, status, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkControlReplyBaseline(b *testing.B) {
	status := mesh.Status{
		Enabled:     true,
		State:       "online",
		InstanceID:  strings.Repeat("a", 64),
		Name:        "Desktop",
		Peers:       []mesh.Peer{{PeerID: "n1", InstanceID: strings.Repeat("b", 64), Name: "Peer", Online: true, Paired: true}},
		Servers:     []mesh.PairedServer{{InstanceID: strings.Repeat("b", 64), PeerID: "n1", Name: "Peer"}},
		Controllers: []mesh.Controller{},
		Pairings:    []mesh.Pairing{},
	}
	var conn recordConn
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		conn.buf.Reset()
		if _, err := conn.Write(legacyControlReplyBytes(status, nil)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkReadLineIntoPooled(b *testing.B) {
	payload := []byte(`{"op":"status_wait","after_seq":42,"timeout_ms":25000}` + "\n")
	var sr bytes.Reader
	reader := bufio.NewReaderSize(&sr, 4096)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		sr.Reset(payload)
		reader.Reset(&sr)
		bufp := controlLinePool.Get().(*[]byte)
		line, err := readLineInto(reader, *bufp, maxControlLine)
		if err != nil {
			b.Fatal(err)
		}
		clear(line)
		*bufp = line[:0]
		controlLinePool.Put(bufp)
	}
}

func BenchmarkReadLineUnpooled(b *testing.B) {
	payload := []byte(`{"op":"status_wait","after_seq":42,"timeout_ms":25000}` + "\n")
	var sr bytes.Reader
	reader := bufio.NewReaderSize(&sr, 4096)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		sr.Reset(payload)
		reader.Reset(&sr)
		if _, err := readLine(reader, maxControlLine); err != nil {
			b.Fatal(err)
		}
	}
}
