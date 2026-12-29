package mesh

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxContextRequest            = 8192
	maxContextResponse           = 128 << 10
	maxContextCompressedResponse = maxContextResponse + 1024
	minContextCompressBytes      = 256
	maxContextActive             = 64
	contextTimeout               = 10 * time.Second
)

var (
	contextBufPool = sync.Pool{
		New: func() any {
			buf := make([]byte, 0, 4096)
			return &buf
		},
	}
	contextGzipBufPool = sync.Pool{
		New: func() any {
			return bytes.NewBuffer(make([]byte, 0, 4096))
		},
	}
	contextGzipWriterPool = sync.Pool{
		New: func() any {
			w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
			return w
		},
	}
	contextGzipReaderPool sync.Pool
)

func getContextBuf() *[]byte {
	bp := contextBufPool.Get().(*[]byte)
	*bp = (*bp)[:0]
	return bp
}

func putContextBuf(bp *[]byte) {
	if bp == nil {
		return
	}
	b := (*bp)[:cap(*bp)]
	clear(b)
	*bp = b[:0]
	if cap(b) <= maxContextCompressedResponse+2 {
		contextBufPool.Put(bp)
	}
}

func putContextGzipBuf(buf *bytes.Buffer) {
	if buf == nil {
		return
	}
	buf.Reset()
	raw := buf.Bytes()
	clear(raw[:cap(raw)])
	if buf.Cap() <= maxContextCompressedResponse+2 {
		contextGzipBufPool.Put(buf)
	}
}

// resettableByteReader wraps *bytes.Reader so a pooled *gzip.Reader never
// retains a reference to a pooled wire buffer and never calls gz.Reset(nil).
type resettableByteReader struct {
	r *bytes.Reader
}

func (r *resettableByteReader) Read(p []byte) (int, error) {
	if r.r == nil {
		return 0, io.EOF
	}
	return r.r.Read(p)
}

func (r *resettableByteReader) ReadByte() (byte, error) {
	if r.r == nil {
		return 0, io.EOF
	}
	return r.r.ReadByte()
}

// readAllBounded reads from r into dst up to limit bytes (where callers pass
// maxAllowed+1 to detect overflow while reaching io.EOF on valid payloads).
func readAllBounded(r io.Reader, dst []byte, limit int) ([]byte, error) {
	buf := dst[:0]
	if cap(buf) < 4096 {
		buf = make([]byte, 0, min(limit, 4096))
	}
	for {
		if len(buf) >= limit {
			return buf, nil
		}
		if len(buf) == cap(buf) {
			newCap := min(cap(buf)*2, limit)
			if newCap <= cap(buf) {
				newCap = limit
			}
			grown := make([]byte, len(buf), newCap)
			copy(grown, buf)
			clear(buf[:cap(buf)])
			buf = grown
		}
		end := min(cap(buf), limit)
		n, err := r.Read(buf[len(buf):end])
		buf = buf[:len(buf)+n]
		if err != nil {
			if errors.Is(err, io.EOF) {
				return buf, nil
			}
			return buf, err
		}
	}
}

func skipJSONWS(data []byte, i int) int {
	for i < len(data) {
		switch data[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return i
		}
	}
	return i
}

// scanJSONString scans a JSON string literal starting at data[i] == '"' inside
// json.Valid-verified bytes. Returns (endIndex, hasEscape, ok).
func scanJSONString(data []byte, i int) (int, bool, bool) {
	if i >= len(data) || data[i] != '"' {
		return 0, false, false
	}
	i++
	hasEscape := false
	for i < len(data) {
		c := data[i]
		if c == '"' {
			return i + 1, hasEscape, true
		}
		if c == '\\' {
			hasEscape = true
			i += 2
			continue
		}
		i++
	}
	return 0, false, false
}

// scanJSONValue scans any JSON value starting at data[i] inside json.Valid-
// verified bytes. Returns (endIndex, ok).
func scanJSONValue(data []byte, i int) (int, bool) {
	if i >= len(data) {
		return 0, false
	}
	switch data[i] {
	case '"':
		end, _, ok := scanJSONString(data, i)
		return end, ok
	case '{', '[':
		depth := 0
		for i < len(data) {
			switch data[i] {
			case '"':
				end, _, ok := scanJSONString(data, i)
				if !ok {
					return 0, false
				}
				i = end
				continue
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 0 {
					return i + 1, true
				}
			}
			i++
		}
		return 0, false
	default:
		for i < len(data) {
			switch data[i] {
			case ' ', '\t', '\r', '\n', ',', '}', ']':
				return i, true
			}
			i++
		}
		return i, true
	}
}

func decodeJSONStringLiteral(raw []byte, hasEscape bool) (string, bool) {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return "", false
	}
	inner := raw[1 : len(raw)-1]
	if !hasEscape && utf8.Valid(inner) {
		return string(inner), true
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

func parseJSONUint32(raw []byte) bool {
	if len(raw) == 0 || raw[0] < '0' || raw[0] > '9' {
		return false
	}
	if len(raw) > 1 && raw[0] == '0' {
		return false
	}
	var v uint64
	for _, c := range raw {
		if c < '0' || c > '9' {
			return false
		}
		v = v*10 + uint64(c-'0')
		if v > math.MaxUint32 {
			return false
		}
	}
	return true
}

// This transport has no address parameter, pairing side effects or RPC fallback.
// The Rust endpoint authorizes each reference and its owning controller.
// Decodes top-level fields without map allocation on the valid path while
// rejecting duplicate keys (including escaped/invalid-UTF-8 equivalents),
// unknown fields, and non-string op/reference_id (including null).
func validateContextPayload(payload []byte) error {
	if len(payload) == 0 || len(payload) > maxContextRequest || !json.Valid(payload) {
		return errors.New("invalid context request")
	}
	i := skipJSONWS(payload, 0)
	if i >= len(payload) || payload[i] != '{' {
		return errors.New("invalid context request")
	}
	i = skipJSONWS(payload, i+1)

	const (
		seenOp uint8 = 1 << iota
		seenRef
		seenBefore
		seenLimit
	)
	var (
		seen         uint8
		opRaw        []byte
		opEsc        bool
		refRaw       []byte
		refEsc       bool
		beforeRaw    []byte
		beforeEsc    bool
		limitRaw     []byte
		hasUnknown   bool
		firstUnknown string
		unknownMore  []string
	)

	if i < len(payload) && payload[i] != '}' {
		for {
			keyEnd, keyEsc, ok := scanJSONString(payload, i)
			if !ok {
				return errors.New("invalid context request")
			}
			keyRaw := payload[i:keyEnd]
			i = skipJSONWS(payload, keyEnd)
			if i >= len(payload) || payload[i] != ':' {
				return errors.New("invalid context request")
			}
			i = skipJSONWS(payload, i+1)
			valStart := i
			var valEnd int
			var valEsc bool
			if i < len(payload) && payload[i] == '"' {
				valEnd, valEsc, ok = scanJSONString(payload, i)
			} else {
				valEnd, ok = scanJSONValue(payload, i)
			}
			if !ok {
				return errors.New("invalid context request")
			}
			val := payload[valStart:valEnd]

			// Match key without allocating on the unescaped UTF-8 fast path.
			var keyStr string
			var keyDecoded bool
			inner := keyRaw[1 : len(keyRaw)-1]
			if keyEsc || !utf8.Valid(inner) {
				if json.Unmarshal(keyRaw, &keyStr) != nil {
					return errors.New("invalid context request")
				}
				keyDecoded = true
			}

			var matchedKnown bool
			switch {
			case (!keyDecoded && string(inner) == "op") || (keyDecoded && keyStr == "op"):
				if seen&seenOp != 0 {
					return errors.New("invalid context request")
				}
				seen |= seenOp
				opRaw, opEsc = val, valEsc
				matchedKnown = true
			case (!keyDecoded && string(inner) == "reference_id") || (keyDecoded && keyStr == "reference_id"):
				if seen&seenRef != 0 {
					return errors.New("invalid context request")
				}
				seen |= seenRef
				refRaw, refEsc = val, valEsc
				matchedKnown = true
			case (!keyDecoded && string(inner) == "before") || (keyDecoded && keyStr == "before"):
				if seen&seenBefore != 0 {
					return errors.New("invalid context request")
				}
				seen |= seenBefore
				beforeRaw, beforeEsc = val, valEsc
				matchedKnown = true
			case (!keyDecoded && string(inner) == "limit") || (keyDecoded && keyStr == "limit"):
				if seen&seenLimit != 0 {
					return errors.New("invalid context request")
				}
				seen |= seenLimit
				limitRaw = val
				matchedKnown = true
			}

			if !matchedKnown {
				if !keyDecoded {
					keyStr = string(inner)
				}
				if !hasUnknown {
					hasUnknown = true
					firstUnknown = keyStr
				} else {
					if keyStr == firstUnknown {
						return errors.New("invalid context request")
					}
					for _, prev := range unknownMore {
						if prev == keyStr {
							return errors.New("invalid context request")
						}
					}
					unknownMore = append(unknownMore, keyStr)
				}
			}

			i = skipJSONWS(payload, valEnd)
			if i >= len(payload) {
				return errors.New("invalid context request")
			}
			if payload[i] == ',' {
				i = skipJSONWS(payload, i+1)
				continue
			}
			if payload[i] == '}' {
				break
			}
			return errors.New("invalid context request")
		}
	}
	if i >= len(payload) || payload[i] != '}' || skipJSONWS(payload, i+1) != len(payload) {
		return errors.New("invalid context request")
	}

	if seen&(seenOp|seenRef) != (seenOp | seenRef) {
		return errors.New("invalid context request")
	}
	op, ok := decodeJSONStringLiteral(opRaw, opEsc)
	if !ok {
		return errors.New("invalid context request")
	}
	reference, ok := decodeJSONStringLiteral(refRaw, refEsc)
	if !ok || reference == "" || len(reference) > 256 {
		return errors.New("invalid context request")
	}
	if op != "inspect" && op != "check" && op != "read" && op != "confirm" {
		return errors.New("unsupported context operation")
	}
	if hasUnknown {
		return errors.New("invalid context request")
	}
	if seen&seenBefore != 0 {
		if op != "read" {
			return errors.New("invalid context request")
		}
		if !bytes.Equal(beforeRaw, []byte("null")) {
			before, ok := decodeJSONStringLiteral(beforeRaw, beforeEsc)
			if !ok || len(before) > 4096 {
				return errors.New("invalid context request")
			}
		}
	}
	if seen&seenLimit != 0 {
		if op != "read" {
			return errors.New("invalid context request")
		}
		if !bytes.Equal(limitRaw, []byte("null")) && !parseJSONUint32(limitRaw) {
			return errors.New("invalid context request")
		}
	}
	return nil
}

// Relay only static allowlisted categories, never arbitrary endpoint text.
// Both local and remote callers get nonsecret application failures.
func decodeContextResponse(data []byte) (json.RawMessage, error) {
	val, err := decodeContextResponseSlice(data)
	if err != nil {
		return nil, err
	}
	return bytes.Clone(val), nil
}

// decodeContextResponseSlice validates the canonical two-field envelope without
// copying value bytes (callers reading from pooled buffers must copy before
// releasing the pool buffer).
func decodeContextResponseSlice(data []byte) ([]byte, error) {
	if len(data) > maxContextResponse {
		return nil, errors.New("context response exceeds size limit")
	}
	if !json.Valid(data) {
		return nil, errors.New("invalid context response")
	}
	i := skipJSONWS(data, 0)
	if i >= len(data) || data[i] != '{' {
		return nil, errors.New("invalid context response")
	}
	i = skipJSONWS(data, i+1)

	const (
		seenOK uint8 = 1 << iota
		seenValue
		seenError
	)
	var (
		seen       uint8
		fieldCount int
		okVal      bool
		valueRaw   []byte
		errRaw     []byte
		errEsc     bool
	)

	if i < len(data) && data[i] != '}' {
		for {
			keyEnd, keyEsc, ok := scanJSONString(data, i)
			if !ok {
				return nil, errors.New("invalid context response")
			}
			keyRaw := data[i:keyEnd]
			i = skipJSONWS(data, keyEnd)
			if i >= len(data) || data[i] != ':' {
				return nil, errors.New("invalid context response")
			}
			i = skipJSONWS(data, i+1)
			valStart := i
			var valEnd int
			var valEsc bool
			if i < len(data) && data[i] == '"' {
				valEnd, valEsc, ok = scanJSONString(data, i)
			} else {
				valEnd, ok = scanJSONValue(data, i)
			}
			if !ok {
				return nil, errors.New("invalid context response")
			}
			val := data[valStart:valEnd]
			fieldCount++
			if fieldCount > 2 {
				return nil, errors.New("invalid context response")
			}

			var keyStr string
			var keyDecoded bool
			inner := keyRaw[1 : len(keyRaw)-1]
			if keyEsc || !utf8.Valid(inner) {
				if json.Unmarshal(keyRaw, &keyStr) != nil {
					return nil, errors.New("invalid context response")
				}
				keyDecoded = true
			}

			switch {
			case (!keyDecoded && string(inner) == "ok") || (keyDecoded && keyStr == "ok"):
				if seen&seenOK != 0 {
					return nil, errors.New("invalid context response")
				}
				if bytes.Equal(val, []byte("true")) {
					okVal = true
				} else if bytes.Equal(val, []byte("false")) {
					okVal = false
				} else {
					return nil, errors.New("invalid context response")
				}
				seen |= seenOK
			case (!keyDecoded && string(inner) == "value") || (keyDecoded && keyStr == "value"):
				if seen&seenValue != 0 {
					return nil, errors.New("invalid context response")
				}
				seen |= seenValue
				valueRaw = val
			case (!keyDecoded && string(inner) == "error") || (keyDecoded && keyStr == "error"):
				if seen&seenError != 0 {
					return nil, errors.New("invalid context response")
				}
				seen |= seenError
				errRaw, errEsc = val, valEsc
			default:
				return nil, errors.New("invalid context response")
			}

			i = skipJSONWS(data, valEnd)
			if i >= len(data) {
				return nil, errors.New("invalid context response")
			}
			if data[i] == ',' {
				i = skipJSONWS(data, i+1)
				continue
			}
			if data[i] == '}' {
				break
			}
			return nil, errors.New("invalid context response")
		}
	}
	if i >= len(data) || data[i] != '}' || skipJSONWS(data, i+1) != len(data) {
		return nil, errors.New("invalid context response")
	}
	if seen&seenOK == 0 || fieldCount != 2 {
		return nil, errors.New("invalid context response")
	}
	if okVal {
		if seen&seenValue != 0 {
			return valueRaw, nil
		}
		return nil, errors.New("invalid context response")
	}
	if seen&seenError != 0 {
		if category, ok := decodeJSONStringLiteral(errRaw, errEsc); ok && category == "context request unavailable" {
			return nil, errors.New("context request unavailable")
		}
		return nil, errors.New("context request denied")
	}
	return nil, errors.New("invalid context response")
}

// parseQValue parses an RFC 9110 qvalue: ("0" [ "." 0*3DIGIT ]) / ("1" [ "." 0*3("0") ]).
func parseQValue(s string) (float64, bool) {
	if len(s) == 0 || len(s) > 5 {
		return 0, false
	}
	if s[0] != '0' && s[0] != '1' {
		return 0, false
	}
	if len(s) > 1 {
		if s[1] != '.' {
			return 0, false
		}
		for i := 2; i < len(s); i++ {
			if s[i] < '0' || s[i] > '9' {
				return 0, false
			}
			if s[0] == '1' && s[i] != '0' {
				return 0, false
			}
		}
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v < 0 || v > 1 {
		return 0, false
	}
	return v, true
}

// acceptsGzip parses all Accept-Encoding header lines and reports whether the
// caller explicitly accepts gzip with q > 0 (ignoring wildcard * and rejecting
// malformed q parameters).
func acceptsGzip(values []string) bool {
	seen := false
	accepted := false
	for _, header := range values {
		for part := range strings.SplitSeq(header, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			name, rest, hasParams := strings.Cut(part, ";")
			name = strings.TrimSpace(name)
			if !strings.EqualFold(name, "gzip") {
				continue
			}
			q := 1.0
			valid := true
			if hasParams {
				seenQ := false
				for param := range strings.SplitSeq(rest, ";") {
					param = strings.TrimSpace(param)
					if param == "" {
						valid = false
						break
					}
					k, v, eq := strings.Cut(param, "=")
					if !eq || !strings.EqualFold(strings.TrimSpace(k), "q") || seenQ {
						valid = false
						break
					}
					seenQ = true
					qv, ok := parseQValue(strings.TrimSpace(v))
					if !ok {
						valid = false
						break
					}
					q = qv
				}
			}
			if !valid {
				continue
			}
			seen = true
			accepted = q > 0
		}
	}
	return seen && accepted
}

func decompressContextGzip(wire []byte, dst []byte) ([]byte, error) {
	rbr := resettableByteReader{r: bytes.NewReader(wire)}
	defer func() { rbr.r = nil }()

	var gz *gzip.Reader
	if pooled := contextGzipReaderPool.Get(); pooled != nil {
		gz = pooled.(*gzip.Reader)
		if gz.Reset(&rbr) != nil {
			return nil, errors.New("invalid context response")
		}
	} else {
		var err error
		gz, err = gzip.NewReader(&rbr)
		if err != nil {
			return nil, errors.New("invalid context response")
		}
	}
	// Reset re-enables multistream in Go's compress/gzip; disable it after every Reset.
	gz.Multistream(false)

	out, err := readAllBounded(gz, dst, maxContextResponse+1)
	if err != nil {
		_ = gz.Close()
		return out, errors.New("invalid context response")
	}
	if len(out) > maxContextResponse {
		_ = gz.Close()
		return out, errors.New("context response exceeds size limit")
	}
	// Reaching io.EOF inside readAllBounded verified CRC32 and ISIZE; Close and
	// verify zero trailing wire bytes after the single gzip member.
	if gz.Close() != nil || rbr.r.Len() != 0 {
		return out, errors.New("invalid context response")
	}
	// Detach wire slice before returning reader to pool.
	rbr.r = nil
	contextGzipReaderPool.Put(gz)
	return out, nil
}

func (h *Node) ContextRequest(parent context.Context, instanceID string, payload json.RawMessage) (json.RawMessage, error) {
	if h.controller {
		return nil, ErrControllerOnly
	}
	if err := validateContextPayload(payload); err != nil {
		return nil, err
	}
	decoded, err := hex.DecodeString(instanceID)
	if err != nil || len(decoded) != 32 {
		return nil, errors.New("invalid context peer identity")
	}
	r, err := h.currentRun()
	if err != nil {
		return nil, errors.New("context peer unavailable")
	}
	h.mu.Lock()
	peerID := ""
	for _, peer := range h.disk.Peers {
		if peer.InstanceID == instanceID && peer.Online {
			peerID = peer.PeerID
			break
		}
	}
	h.mu.unlockQuiet()
	if peerID == "" {
		return nil, errors.New("context peer not discovered or offline")
	}
	ctx, cancel := context.WithTimeout(parent, contextTimeout)
	stopRun := context.AfterFunc(r.ctx, cancel)
	defer stopRun()
	defer cancel()
	peer, found, err := lookupBackendPeer(ctx, r.backend, peerID)
	if err != nil {
		return nil, errors.New("context peer unavailable")
	}
	var conn *tls.Conn
	if found {
		for _, address := range peer.Addresses {
			raw, dialErr := r.backend.dial(ctx, address)
			if dialErr != nil {
				continue
			}
			config := r.clientTLS(nil)
			config.VerifyConnection = func(state tls.ConnectionState) error {
				if err := verifyConnectionState(state, nil); err != nil {
					return err
				}
				if fingerprint(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != instanceID {
					return errors.New("context peer identity mismatch")
				}
				return nil
			}
			candidate := tls.Client(raw, config)
			if h.track(r, candidate) != nil {
				return nil, errors.New("context peer unavailable")
			}
			stop := context.AfterFunc(ctx, func() { _ = forceCloseConn(candidate) })
			if candidate.HandshakeContext(ctx) != nil {
				stop()
				_ = forceCloseConn(candidate)
				h.untrack(candidate)
				continue
			}
			defer stop()
			conn = candidate
			break
		}
	}
	if conn == nil {
		return nil, errors.New("context peer unavailable or identity changed")
	}
	defer h.untrack(conn)
	defer forceCloseConn(conn)
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	response, _, err := requestWith(conn, "POST", "/v1/context", payload, "Accept-Encoding: gzip\r\n")
	if err != nil || response.StatusCode != http.StatusOK {
		_ = forceCloseConn(conn)
		return nil, errors.New("context request denied or peer unavailable")
	}
	// Close conn BEFORE response.Body.Close() on every early/error/overflow exit
	// so deferred Body.Close can never drain an attacker-controlled remainder.
	defer func() {
		_ = forceCloseConn(conn)
		_ = response.Body.Close()
	}()

	ceVals := response.Header.Values("Content-Encoding")
	if len(ceVals) > 1 {
		_ = forceCloseConn(conn)
		return nil, errors.New("invalid context response")
	}
	encoding := ""
	if len(ceVals) == 1 {
		encoding = strings.TrimSpace(ceVals[0])
	}

	outBufP := getContextBuf()
	defer func() { putContextBuf(outBufP) }()

	var data []byte
	switch {
	case encoding == "" || strings.EqualFold(encoding, "identity"):
		var readErr error
		data, readErr = readAllBounded(response.Body, *outBufP, maxContextResponse+1)
		*outBufP = data
		if readErr != nil || ctx.Err() != nil {
			_ = forceCloseConn(conn)
			return nil, errors.New("context request cancelled or peer unavailable")
		}
		if len(data) > maxContextResponse {
			_ = forceCloseConn(conn)
			return nil, errors.New("context response exceeds size limit")
		}
	case strings.EqualFold(encoding, "gzip"):
		wireBufP := getContextBuf()
		wire, readErr := readAllBounded(response.Body, *wireBufP, maxContextCompressedResponse+1)
		*wireBufP = wire
		if readErr != nil || ctx.Err() != nil {
			putContextBuf(wireBufP)
			_ = forceCloseConn(conn)
			return nil, errors.New("context request cancelled or peer unavailable")
		}
		if len(wire) > maxContextCompressedResponse {
			putContextBuf(wireBufP)
			_ = forceCloseConn(conn)
			return nil, errors.New("context response exceeds size limit")
		}
		var decErr error
		data, decErr = decompressContextGzip(wire, *outBufP)
		if data != nil {
			*outBufP = data
		}
		putContextBuf(wireBufP)
		if decErr != nil {
			_ = forceCloseConn(conn)
			return nil, decErr
		}
	default:
		_ = forceCloseConn(conn)
		return nil, errors.New("invalid context response")
	}

	h.mu.Lock()
	current := h.disk.Peers[peerID]
	online := h.run == r && h.disk.Enabled && h.state == "online" && current.Online && current.InstanceID == instanceID
	h.mu.unlockQuiet()
	if !online {
		return nil, errors.New("context peer unavailable")
	}
	return decodeContextResponse(data)
}

func (h *Node) acceptContext(r *networkRun, w http.ResponseWriter, req *http.Request) {
	h.mu.Lock()
	if h.contextActive >= maxContextActive {
		h.mu.unlockQuiet()
		http.Error(w, "active context limit reached", http.StatusServiceUnavailable)
		return
	}
	h.contextActive++
	h.mu.unlockQuiet()
	defer func() { h.mu.Lock(); h.contextActive--; h.mu.unlockQuiet() }()
	ctx, cancel := context.WithTimeout(req.Context(), contextTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	controller := http.NewResponseController(w)
	if controller.SetReadDeadline(deadline) != nil || controller.SetWriteDeadline(deadline) != nil {
		http.Error(w, "context transport unavailable", http.StatusServiceUnavailable)
		return
	}
	wantGzip := acceptsGzip(req.Header.Values("Accept-Encoding"))
	payload, err := io.ReadAll(io.LimitReader(req.Body, maxContextRequest+1))
	if err != nil || validateContextPayload(payload) != nil {
		http.Error(w, "invalid context request", http.StatusBadRequest)
		return
	}
	host, supported := h.host.(ContextHost)
	if !supported {
		http.Error(w, "context endpoint unavailable", http.StatusServiceUnavailable)
		return
	}
	ingress, err := host.DialContextIngress(ctx)
	if err != nil {
		http.Error(w, "context endpoint unavailable", http.StatusServiceUnavailable)
		return
	}
	defer ingress.Close()
	conn, rw, err := controller.Hijack()
	if err != nil {
		return
	}
	defer forceCloseConn(conn)
	defer h.untrack(conn)
	id := fingerprint(req.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	h.mu.Lock()
	if h.run != r || !h.disk.Enabled || h.state != "online" {
		h.mu.unlockQuiet()
		return
	}
	// Index by the certificate identity, not any payload/controller claim.
	// Controller/reference revocation is independently enforced by Rust.
	if h.inbound[id] == nil {
		h.inbound[id] = map[net.Conn]struct{}{}
	}
	h.inbound[id][conn] = struct{}{}
	h.inbound[id][ingress] = struct{}{}
	h.connections[ingress] = struct{}{}
	h.mu.unlockQuiet()
	defer func() {
		h.mu.Lock()
		delete(h.inbound[id], conn)
		delete(h.inbound[id], ingress)
		delete(h.connections, ingress)
		h.mu.unlockQuiet()
	}()
	conn.SetDeadline(deadline)
	ingress.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = forceCloseConn(ingress); _ = forceCloseConn(conn) })
	defer stop()
	go func() { rw.Reader.ReadByte(); cancel() }()
	preface := struct {
		PeerID  string          `json:"peer_id"`
		Payload json.RawMessage `json:"payload"`
	}{id, payload}

	inBufP := getContextBuf()
	defer func() { putContextBuf(inBufP) }()
	outBufP := getContextBuf()
	defer func() { putContextBuf(outBufP) }()

	var rawLine []byte
	if writeJSON(ingress, preface) == nil {
		// Unpooled bufio.Reader avoids retaining private context plaintext in a pool.
		rawLine, err = readLineInto(bufio.NewReaderSize(ingress, 4096), *inBufP, maxContextResponse)
		if rawLine != nil {
			*inBufP = rawLine
		}
	} else {
		err = errors.New("context endpoint unavailable")
	}
	var value []byte
	if err == nil {
		value, err = decodeContextResponseSlice(rawLine)
	}
	var data []byte
	if err != nil {
		if err.Error() == "context request unavailable" {
			data = []byte(`{"ok":false,"error":"context request unavailable"}`)
		} else {
			data = []byte(`{"ok":false,"error":"context request denied"}`)
		}
	} else {
		// Re-encode: only the validated envelope can leave the private endpoint.
		trimmed := bytes.TrimSpace(value)
		out := (*outBufP)[:0]
		out = append(out, `{"ok":true,"value":`...)
		out = append(out, trimmed...)
		out = append(out, '}')
		*outBufP = out
		if len(out) > maxContextResponse {
			data = []byte(`{"ok":false,"error":"context request denied"}`)
		} else {
			data = out
		}
	}
	if ctx.Err() != nil {
		return
	}

	if wantGzip && len(data) >= minContextCompressBytes {
		gzBuf := contextGzipBufPool.Get().(*bytes.Buffer)
		gzBuf.Reset()
		defer putContextGzipBuf(gzBuf)

		gzw := contextGzipWriterPool.Get().(*gzip.Writer)
		gzw.Reset(gzBuf)
		_, wErr := gzw.Write(data)
		cErr := gzw.Close()
		if wErr == nil && cErr == nil {
			gzw.Reset(io.Discard)
			contextGzipWriterPool.Put(gzw)
			if gzBuf.Len() < len(data) {
				fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nVary: Accept-Encoding\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", gzBuf.Len())
				rw.Write(gzBuf.Bytes())
				rw.Flush()
				return
			}
		}
	}

	fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(data))
	rw.Write(data)
	rw.Flush()
}
