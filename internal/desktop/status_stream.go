package desktop

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"slices"
	"sort"
	"time"

	"github.com/Noli-HQ/noli-mesh-core/mesh"
)

const maxControlStatusStreams = 8

// validStatusStreamRequestJSON enforces the exact JSON object {"op":"status_stream"}
// with no duplicate keys, case variants, or extra/null fields.
func validStatusStreamRequestJSON(line []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(line))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return false
	}
	seenOp := false
	for decoder.More() {
		tok, err := decoder.Token()
		key, ok := tok.(string)
		if err != nil || !ok || key != "op" || seenOp {
			return false
		}
		seenOp = true
		var raw json.RawMessage
		if decoder.Decode(&raw) != nil {
			return false
		}
		var got string
		if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &got) != nil || got != "status_stream" {
			return false
		}
	}
	end, err := decoder.Token()
	return err == nil && end == json.Delim('}') && decoder.Decode(new(any)) == io.EOF && seenOp
}

// validDialRequestJSON enforces exact lowercase JSON keys, zero duplicates
// (including escaped equivalents), strict types (no null for forwarded/lane/
// instance_id), and D09 isolation (rejects forwarded:true with lane:"control").
func validDialRequestJSON(line []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(line))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return false
	}
	seen := make(map[string]bool, 4)
	forwarded := false
	lane := ""
	for decoder.More() {
		tok, err := decoder.Token()
		key, ok := tok.(string)
		if err != nil || !ok || seen[key] {
			return false
		}
		seen[key] = true
		var raw json.RawMessage
		if decoder.Decode(&raw) != nil {
			return false
		}
		trimmed := bytes.TrimSpace(raw)
		switch key {
		case "op":
			var got string
			if len(trimmed) == 0 || trimmed[0] != '"' || json.Unmarshal(trimmed, &got) != nil || got != "dial" {
				return false
			}
		case "instance_id":
			var id string
			if len(trimmed) == 0 || trimmed[0] != '"' || json.Unmarshal(trimmed, &id) != nil {
				return false
			}
		case "forwarded":
			if bytes.Equal(trimmed, []byte("true")) {
				forwarded = true
			} else if bytes.Equal(trimmed, []byte("false")) {
				forwarded = false
			} else {
				return false
			}
		case "lane":
			var got string
			if len(trimmed) == 0 || trimmed[0] != '"' || json.Unmarshal(trimmed, &got) != nil || (got != "control" && got != "bulk") {
				return false
			}
			lane = got
		default:
			return false
		}
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') || decoder.Decode(new(any)) != io.EOF {
		return false
	}
	if !seen["op"] {
		return false
	}
	if forwarded && lane == "control" {
		return false
	}
	return true
}

// nullablePatch distinguishes an unchanged field (nil *nullablePatch, omitted)
// from a field explicitly cleared to null (&nullablePatch{Value: nil}) or set
// to a value (&nullablePatch{Value: &v}).
type nullablePatch[T any] struct {
	Value *T
}

func (p nullablePatch[T]) MarshalJSON() ([]byte, error) {
	if p.Value == nil {
		return []byte("null"), nil
	}
	return json.Marshal(*p.Value)
}

func (p *nullablePatch[T]) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		p.Value = nil
		return nil
	}
	var v T
	if err := json.Unmarshal(trimmed, &v); err != nil {
		return err
	}
	p.Value = &v
	return nil
}

// listPatch carries sorted incremental collection mutations keyed by each
// item's primary key. Clients delete keys in Remove, replace/insert items in
// Upsert by primary key, and keep the resulting slice sorted by primary key.
type listPatch[T any] struct {
	Upsert []T      `json:"upsert,omitempty"`
	Remove []string `json:"remove,omitempty"`
}

// statusChanges maps every exported field of mesh.Status for lossless delta
// encoding. A reflection test enforces 1:1 coverage with mesh.Status.
type statusChanges struct {
	ShareAPI    *uint32                            `json:"share_api,omitempty"`
	Tailnet     *string                            `json:"tailnet,omitempty"`
	Friends     *nullablePatch[mesh.FriendsStatus] `json:"friends,omitempty"`
	Enabled     *bool                              `json:"enabled,omitempty"`
	State       *string                            `json:"state,omitempty"`
	AuthURL     *nullablePatch[string]             `json:"auth_url,omitempty"`
	Error       *nullablePatch[string]             `json:"error,omitempty"`
	InstanceID  *string                            `json:"instance_id,omitempty"`
	Name        *string                            `json:"name,omitempty"`
	Peers       *listPatch[mesh.Peer]              `json:"peers,omitempty"`
	Servers     *listPatch[mesh.PairedServer]      `json:"servers,omitempty"`
	Controllers *listPatch[mesh.Controller]        `json:"controllers,omitempty"`
	Pairings    *listPatch[mesh.Pairing]           `json:"pairings,omitempty"`
	ContextAPI  *uint32                            `json:"context_api,omitempty"`
	StateReset  *string                            `json:"state_reset,omitempty"`
	Tailscale   *mesh.TailscaleStatus              `json:"tailscale,omitempty"`
	LAN         *mesh.LANStatus                    `json:"lan,omitempty"`
}

func (c *statusChanges) UnmarshalJSON(data []byte) error {
	type alias statusChanges
	var decoded alias
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if v, ok := raw["friends"]; ok && bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
		decoded.Friends = &nullablePatch[mesh.FriendsStatus]{Value: nil}
	}
	if v, ok := raw["auth_url"]; ok && bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
		decoded.AuthURL = &nullablePatch[string]{Value: nil}
	}
	if v, ok := raw["error"]; ok && bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
		decoded.Error = &nullablePatch[string]{Value: nil}
	}
	*c = statusChanges(decoded)
	return nil
}

type statusStreamFrame struct {
	Type    string         `json:"type"`
	Seq     uint64         `json:"seq"`
	BaseSeq uint64         `json:"base_seq,omitempty"`
	Status  *mesh.Status   `json:"status,omitempty"`
	Changes *statusChanges `json:"changes,omitempty"`
}

func sameOptString(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func sameFriends(a, b *mesh.FriendsStatus) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func samePeer(a, b mesh.Peer) bool {
	return a.PeerID == b.PeerID &&
		a.InstanceID == b.InstanceID &&
		a.Name == b.Name &&
		a.Online == b.Online &&
		a.Paired == b.Paired &&
		slices.Equal(a.Transports, b.Transports)
}

func sameTailscaleStatus(a, b mesh.TailscaleStatus) bool {
	return a.Enabled == b.Enabled &&
		a.State == b.State &&
		a.ControlURL == b.ControlURL &&
		a.Tailnet == b.Tailnet &&
		sameOptString(a.AuthURL, b.AuthURL) &&
		sameOptString(a.Error, b.Error)
}

func cloneTailscaleStatus(t mesh.TailscaleStatus) *mesh.TailscaleStatus {
	v := t
	v.AuthURL = cloneOptString(t.AuthURL)
	v.Error = cloneOptString(t.Error)
	return &v
}

func sameLANStatus(a, b mesh.LANStatus) bool {
	return a.Enabled == b.Enabled &&
		a.State == b.State &&
		a.Port == b.Port &&
		a.PairingWindowUntil == b.PairingWindowUntil &&
		slices.Equal(a.CurrentNetworks, b.CurrentNetworks) &&
		slices.Equal(a.TrustedNetworks, b.TrustedNetworks) &&
		sameOptString(a.Error, b.Error)
}

func cloneLANStatus(l mesh.LANStatus) *mesh.LANStatus {
	v := l
	v.CurrentNetworks = slices.Clone(l.CurrentNetworks)
	v.TrustedNetworks = slices.Clone(l.TrustedNetworks)
	v.Error = cloneOptString(l.Error)
	return &v
}

func samePairing(a, b mesh.Pairing) bool {
	return a.RequestID == b.RequestID &&
		a.PeerID == b.PeerID &&
		a.InstanceID == b.InstanceID &&
		a.Name == b.Name &&
		a.Direction == b.Direction &&
		a.Code == b.Code &&
		a.State == b.State &&
		a.ExpiresMS == b.ExpiresMS &&
		sameOptString(a.Error, b.Error)
}

func cloneOptString(s *string) *string {
	if s == nil {
		return nil
	}
	v := *s
	return &v
}

func cloneFriends(f *mesh.FriendsStatus) *mesh.FriendsStatus {
	if f == nil {
		return nil
	}
	v := *f
	return &v
}

func diffKeyedList[T any](prev, next []T, keyOf func(T) string, equal func(a, b T) bool) *listPatch[T] {
	prevByKey := make(map[string]T, len(prev))
	for _, item := range prev {
		prevByKey[keyOf(item)] = item
	}
	nextKeys := make(map[string]struct{}, len(next))
	var upserts []T
	for _, item := range next {
		k := keyOf(item)
		nextKeys[k] = struct{}{}
		old, existed := prevByKey[k]
		if !existed || !equal(old, item) {
			upserts = append(upserts, item)
		}
	}
	var removes []string
	for k := range prevByKey {
		if _, ok := nextKeys[k]; !ok {
			removes = append(removes, k)
		}
	}
	if len(upserts) == 0 && len(removes) == 0 {
		return nil
	}
	sort.Slice(upserts, func(i, j int) bool { return keyOf(upserts[i]) < keyOf(upserts[j]) })
	sort.Strings(removes)
	return &listPatch[T]{Upsert: upserts, Remove: removes}
}

func diffStatus(prev, next mesh.Status) (statusChanges, bool) {
	var c statusChanges
	changed := false

	if prev.ShareAPI != next.ShareAPI {
		v := next.ShareAPI
		c.ShareAPI = &v
		changed = true
	}
	if prev.Tailnet != next.Tailnet {
		v := next.Tailnet
		c.Tailnet = &v
		changed = true
	}
	if !sameFriends(prev.Friends, next.Friends) {
		c.Friends = &nullablePatch[mesh.FriendsStatus]{Value: cloneFriends(next.Friends)}
		changed = true
	}
	if prev.Enabled != next.Enabled {
		v := next.Enabled
		c.Enabled = &v
		changed = true
	}
	if prev.State != next.State {
		v := next.State
		c.State = &v
		changed = true
	}
	if !sameOptString(prev.AuthURL, next.AuthURL) {
		c.AuthURL = &nullablePatch[string]{Value: cloneOptString(next.AuthURL)}
		changed = true
	}
	if !sameOptString(prev.Error, next.Error) {
		c.Error = &nullablePatch[string]{Value: cloneOptString(next.Error)}
		changed = true
	}
	if prev.InstanceID != next.InstanceID {
		v := next.InstanceID
		c.InstanceID = &v
		changed = true
	}
	if prev.Name != next.Name {
		v := next.Name
		c.Name = &v
		changed = true
	}
	if p := diffKeyedList(prev.Peers, next.Peers, func(x mesh.Peer) string { return x.InstanceID }, samePeer); p != nil {
		c.Peers = p
		changed = true
	}
	if p := diffKeyedList(prev.Servers, next.Servers, func(x mesh.PairedServer) string { return x.InstanceID }, func(a, b mesh.PairedServer) bool { return a == b }); p != nil {
		c.Servers = p
		changed = true
	}
	if p := diffKeyedList(prev.Controllers, next.Controllers, func(x mesh.Controller) string { return x.ControllerID }, func(a, b mesh.Controller) bool { return a == b }); p != nil {
		c.Controllers = p
		changed = true
	}
	if p := diffKeyedList(prev.Pairings, next.Pairings, func(x mesh.Pairing) string { return x.RequestID }, samePairing); p != nil {
		c.Pairings = p
		changed = true
	}
	if prev.ContextAPI != next.ContextAPI {
		v := next.ContextAPI
		c.ContextAPI = &v
		changed = true
	}
	if prev.StateReset != next.StateReset {
		v := next.StateReset
		c.StateReset = &v
		changed = true
	}
	if !sameTailscaleStatus(prev.Tailscale, next.Tailscale) {
		c.Tailscale = cloneTailscaleStatus(next.Tailscale)
		changed = true
	}
	if !sameLANStatus(prev.LAN, next.LAN) {
		c.LAN = cloneLANStatus(next.LAN)
		changed = true
	}
	return c, changed
}

// statusStream emits an initial full snapshot frame followed by sequence-numbered
// incremental deltas (or a full resync snapshot on sequence gap or delta overflow).
// On snapshot overflow it writes the static size-limit error frame and closes.
func statusStream(h controlNode, conn net.Conn, reader *bufio.Reader) {
	ctx, cancel := context.WithCancel(context.Background())
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		_, _ = reader.ReadByte()
		cancel()
	}()
	defer func() {
		cancel()
		_ = conn.Close()
		<-readDone
	}()

	buf := controlReplyPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer func() {
		buf.Reset()
		raw := buf.Bytes()
		clear(raw[:cap(raw)])
		if buf.Cap() <= controlReplyMaxPoolCap {
			controlReplyPool.Put(buf)
		}
	}()

	writeFrame := func(value any, replyErr error) (overflow bool, writeErr error) {
		overflow = encodeControlFrame(buf, value, replyErr)
		if overflow {
			return true, nil
		}
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, writeErr = conn.Write(buf.Bytes())
		return false, writeErr
	}

	writeOverflowAndExit := func() {
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, _ = conn.Write(controlReplySizeExceeded)
	}

	var (
		hasBase    bool
		lastSeq    uint64
		lastStatus mesh.Status
	)

	for {
		nextStatus, nextSeq, err := h.WaitStatus(ctx, lastSeq)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return
			}
			_, _ = writeFrame(nil, err)
			return
		}

		// Emit a delta only when we have an emitted baseline AND the sequence is
		// contiguous (nextSeq == lastSeq + 1). On initial frame or any sequence
		// gap / coalesced jump, emit a full snapshot resync frame.
		if hasBase && nextSeq == lastSeq+1 {
			changes, changed := diffStatus(lastStatus, nextStatus)
			if !changed {
				lastSeq = nextSeq
				continue
			}
			deltaFrame := statusStreamFrame{
				Type:    "delta",
				Seq:     nextSeq,
				BaseSeq: lastSeq,
				Changes: &changes,
			}
			overflow, writeErr := writeFrame(deltaFrame, nil)
			if writeErr != nil {
				return
			}
			if !overflow {
				lastStatus = nextStatus
				lastSeq = nextSeq
				continue
			}
			// Delta overflowed maxControlLine without writing anything to conn;
			// fall back to full snapshot.
		}

		snap := nextStatus
		snapFrame := statusStreamFrame{
			Type:   "snapshot",
			Seq:    nextSeq,
			Status: &snap,
		}
		overflow, writeErr := writeFrame(snapFrame, nil)
		if overflow {
			writeOverflowAndExit()
			return
		}
		if writeErr != nil {
			return
		}
		hasBase = true
		lastStatus = nextStatus
		lastSeq = nextSeq
	}
}
