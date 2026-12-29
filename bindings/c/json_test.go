package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Noli-HQ/noli-mesh-core/mesh"
)

func sampleStatusForJSON() mesh.Status {
	authURL := "https://login.tailscale.com/a/abc123?foo=1&bar=<tag>&baz=2"
	errMsg := "embedded Tailscale is unavailable"
	pairErr := "pairing closed before completion"
	return mesh.Status{
		ShareAPI: 1,
		Tailnet:  "example.ts.net",
		Friends: &mesh.FriendsStatus{
			State:       "on",
			PublicName:  "alice-home",
			Address:     "alice-home.example.ts.net",
			ApprovalURL: "https://login.tailscale.com/f/funnel?x=1&y=2",
			Check:       "reachable",
		},
		Enabled:    true,
		State:      "online",
		AuthURL:    &authURL,
		Error:      &errMsg,
		InstanceID: strings.Repeat("a", 64),
		Name:       "Phone <test> & Co",
		Peers: []mesh.Peer{
			{PeerID: "n1", InstanceID: strings.Repeat("b", 64), Name: "Server 1", Online: true, Paired: true},
			{PeerID: "n2", InstanceID: strings.Repeat("c", 64), Name: "Stranger", Online: true, Paired: false},
		},
		Servers: []mesh.PairedServer{
			{InstanceID: strings.Repeat("b", 64), PeerID: "n1", Name: "Server 1"},
		},
		Controllers: []mesh.Controller{
			{
				ControllerID: strings.Repeat("d", 64),
				Name:         "Tablet",
				CreatedMS:    1700000000000,
				Generation:   strings.Repeat("e", 64),
				RequestID:    strings.Repeat("f", 64),
				Role:         mesh.RoleControl,
			},
		},
		Pairings: []mesh.Pairing{
			{
				RequestID:  strings.Repeat("1", 64),
				PeerID:     "n2",
				InstanceID: strings.Repeat("c", 64),
				Name:       "Stranger",
				Direction:  "outgoing",
				Code:       "1234-5678-9abc-def0",
				State:      "pending",
				ExpiresMS:  1700000120000,
				Error:      &pairErr,
			},
		},
		ContextAPI: 1,
		StateReset: mesh.StateResetKeyMissing,
	}
}

func TestEncodeJSONPooledParityAndHygiene(t *testing.T) {
	status := sampleStatusForJSON()
	cases := []struct {
		name  string
		value any
	}{
		{"complex_status", status},
		{"pairing", status.Pairings[0]},
		{"empty_status", mesh.Status{}},
		{"oversized_payload", map[string]string{"big": strings.Repeat("z", jsonOutMaxPoolCap+1024)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want, err := json.Marshal(tc.value)
			if err != nil {
				t.Fatal(err)
			}
			buf, got, err := encodeJSONPooled(tc.value)
			if err != nil {
				t.Fatalf("encodeJSONPooled: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("encoded bytes differ from json.Marshal:\ngot:  %q\nwant: %q", got, want)
			}
			if len(got) > 0 && got[len(got)-1] == '\n' {
				t.Fatal("trailing newline was not stripped")
			}
			// Hold a view of the written bytes before returning the buffer and
			// verify best-effort zeroing ran.
			written := got[:len(got)]
			if tc.name == "oversized_payload" && shouldPoolJSONBuffer(buf) {
				t.Fatalf("oversized buffer (cap=%d) should not be retained past %d", buf.Cap(), jsonOutMaxPoolCap)
			}
			putJSONBuffer(buf)
			for i, b := range written {
				if b != 0 {
					t.Fatalf("pooled buffer byte %d was not cleared: %#x", i, b)
				}
			}
		})
	}

	// Verify exact pool-cap retention boundary deterministically.
	if shouldPoolJSONBuffer(nil) {
		t.Fatal("nil buffer should not be pooled")
	}
	if !shouldPoolJSONBuffer(bytes.NewBuffer(make([]byte, 0, jsonOutMaxPoolCap))) {
		t.Fatalf("buffer at exact cap %d should be pooled", jsonOutMaxPoolCap)
	}
	if shouldPoolJSONBuffer(bytes.NewBuffer(make([]byte, 0, jsonOutMaxPoolCap+1))) {
		t.Fatalf("buffer above cap %d should not be pooled", jsonOutMaxPoolCap)
	}

	// Unmarshalable values must return an error and release their buffer cleanly.
	buf, data, err := encodeJSONPooled(func() {})
	if err == nil || buf != nil || data != nil {
		t.Fatalf("expected encode error for func, got buf=%v data=%v err=%v", buf, data, err)
	}
	// putJSONBuffer(nil) must be a safe no-op.
	putJSONBuffer(nil)
}

func BenchmarkEncodeJSONPooled(b *testing.B) {
	status := sampleStatusForJSON()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		buf, data, err := encodeJSONPooled(status)
		if err != nil || len(data) == 0 {
			b.Fatal(err)
		}
		putJSONBuffer(buf)
	}
}

func BenchmarkJSONMarshalBaseline(b *testing.B) {
	status := sampleStatusForJSON()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		data, err := json.Marshal(status)
		if err != nil || len(data) == 0 {
			b.Fatal(err)
		}
		_ = string(data)
	}
}
