//go:build !ios && !android

package mesh

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	headerNoliC2C          = "Noli-C2C"
	headerNoliContainerSSH = "Noli-Container-SSH"
)

var c2cFrameBufPool = newBufPool(func() any {
	buf := make([]byte, 5+MaxC2CDataPayload)
	return &buf
})

// setContainerDiscoveryHeaders independently advertises Noli-C2C and
// Noli-Container-SSH on GET /v1/discovery only when the caller is paired with a
// non-chat-only role, the transport slot is online, the host is an unprivileged
// supported desktop, and an active policy session reports a ready broker.
func (h *Node) setContainerDiscoveryHeaders(r *networkRun, info connTransportInfo, spki []byte, w http.ResponseWriter) {
	h.mu.Lock()
	defer h.mu.unlockQuiet()
	if h.closed || h.controller || h.localOnly || privilegedProcess() || !h.containerPlatformSupportedLocked() {
		return
	}
	if !h.transportOnlineLocked(r, info.transport, info.gen) {
		return
	}
	grant, ok := h.disk.Incoming[fingerprint(spki)]
	if !ok || !bytes.Equal(grant.SPKI, spki) {
		return
	}
	if grant.Role != RoleControl && grant.Role != RoleControlFleetSync {
		return
	}
	reg := h.containers
	if reg == nil || reg.policy == nil || !reg.brokerReady || reg.brokerAPI < MinMeshBrokerAPI {
		return
	}
	if _, configured := h.containerHost(); !configured {
		return
	}
	if reg.brokerC2C {
		w.Header().Set(headerNoliC2C, "1")
	}
	if reg.brokerContainerSSH {
		w.Header().Set(headerNoliContainerSSH, "1")
	}
}

// readBoundedHTTPHeader reads an HTTP/1.1 response header block up to
// maxMeshResponseHeader bytes from reader without consuming any body or
// post-upgrade stream bytes.
func readBoundedHTTPHeader(reader *bufio.Reader) ([]byte, error) {
	bufp := meshLinePool.Get().(*[]byte)
	scratch := (*bufp)[:0]
	defer func() {
		clear(scratch)
		if cap(scratch) <= maxPooledMeshLine {
			*bufp = scratch[:0]
			meshLinePool.Put(bufp)
		}
	}()
	headerBuf := make([]byte, 0, 1024)
	for len(headerBuf) < maxMeshResponseHeader {
		line, err := readLineInto(reader, scratch, maxMeshResponseHeader-len(headerBuf))
		if err != nil {
			clear(headerBuf)
			return nil, errors.New("invalid mesh response")
		}
		if len(line) < 2 || line[len(line)-2] != '\r' {
			clear(line)
			scratch = line[:0]
			clear(headerBuf)
			return nil, errors.New("invalid mesh response")
		}
		headerBuf = append(headerBuf, line...)
		last := len(line) == 2
		clear(line)
		scratch = line[:0]
		if last {
			return headerBuf, nil
		}
	}
	clear(headerBuf)
	return nil, errors.New("mesh response header too large")
}

func parseStrictContentLength(vals []string) (int, bool) {
	if len(vals) != 1 {
		return 0, false
	}
	raw := vals[0]
	if len(raw) == 0 || len(raw) > 10 {
		return 0, false
	}
	for i := range len(raw) {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > maxWireLine {
		return 0, false
	}
	return n, true
}

func headerContainsToken(vals []string, token string) bool {
	for _, v := range vals {
		for part := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

// persistentDiscoveryAndConnect runs connection-bound GET /v1/discovery
// followed immediately by CONNECT <connectPath> on the same authenticated
// mutual-TLS HTTP/1.1 connection. It returns the buffered reader holding any
// bytes prefetched after the CONNECT 200 header.
func persistentDiscoveryAndConnect(conn *tls.Conn, expectedInstanceID, requiredHeader, connectPath string) (*bufio.Reader, error) {
	state := conn.ConnectionState()
	if len(state.PeerCertificates) != 1 || state.PeerCertificates[0] == nil {
		return nil, ErrContainerUnavailable
	}
	if fingerprint(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != expectedInstanceID {
		return nil, ErrContainerUnavailable
	}

	const discoveryReq = "GET /v1/discovery HTTP/1.1\r\nHost: noli.mesh\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
	if _, err := io.WriteString(conn, discoveryReq); err != nil {
		return nil, ErrContainerUnavailable
	}

	reader := bufio.NewReaderSize(conn, 4096)
	hdrBytes, err := readBoundedHTTPHeader(reader)
	if err != nil {
		return nil, err
	}
	hr := bytes.NewReader(hdrBytes)
	hdrReader := bufio.NewReader(hr)
	resp, err := http.ReadResponse(hdrReader, &http.Request{Method: "GET"})
	clear(hdrBytes)
	if err != nil || hr.Len() != 0 || hdrReader.Buffered() != 0 {
		return nil, errors.New("invalid mesh discovery response")
	}
	if resp.ProtoMajor != 1 || resp.ProtoMinor != 1 || resp.StatusCode != http.StatusOK {
		return nil, ErrContainerUnavailable
	}
	if len(resp.TransferEncoding) > 0 || len(resp.Header.Values("Transfer-Encoding")) > 0 {
		return nil, errors.New("invalid mesh discovery response")
	}
	if resp.Close || headerContainsToken(resp.Header.Values("Connection"), "close") {
		return nil, errors.New("mesh peer closed persistent discovery connection")
	}
	if ceVals := resp.Header.Values("Content-Encoding"); len(ceVals) > 1 || (len(ceVals) == 1 && ceVals[0] != "" && !strings.EqualFold(strings.TrimSpace(ceVals[0]), "identity")) {
		return nil, errors.New("invalid mesh discovery response")
	}
	bodyLen, ok := parseStrictContentLength(resp.Header.Values("Content-Length"))
	if !ok {
		return nil, errors.New("invalid mesh discovery response")
	}
	capVals := resp.Header.Values(requiredHeader)
	if len(capVals) != 1 || capVals[0] != "1" {
		return nil, ErrContainerUnsupported
	}

	body := make([]byte, bodyLen)
	if _, err := io.ReadFull(reader, body); err != nil {
		clear(body)
		return nil, errors.New("incomplete mesh discovery response")
	}
	var info discoveryInfo
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	decErr := dec.Decode(&info)
	var eofErr error
	if decErr == nil {
		eofErr = dec.Decode(new(any))
	}
	clear(body)
	if decErr != nil || eofErr != io.EOF || info.Version != 1 || info.InstanceID != expectedInstanceID {
		return nil, errors.New("invalid mesh discovery identity")
	}

	connectReq := "CONNECT " + connectPath + " HTTP/1.1\r\nHost: noli.mesh\r\nContent-Length: 0\r\n\r\n"
	if _, err := io.WriteString(conn, connectReq); err != nil {
		return nil, ErrContainerUnavailable
	}

	cHdrBytes, err := readBoundedHTTPHeader(reader)
	if err != nil {
		return nil, err
	}
	chr := bytes.NewReader(cHdrBytes)
	cHdrReader := bufio.NewReader(chr)
	cResp, err := http.ReadResponse(cHdrReader, &http.Request{Method: "CONNECT"})
	clear(cHdrBytes)
	if err != nil || chr.Len() != 0 || cHdrReader.Buffered() != 0 {
		return nil, errors.New("invalid mesh connect response")
	}
	if cResp.ProtoMajor != 1 || cResp.ProtoMinor != 1 {
		return nil, errors.New("invalid mesh connect response")
	}
	switch cResp.StatusCode {
	case http.StatusOK:
		clVals := cResp.Header.Values("Content-Length")
		badCL := len(clVals) > 1 || (len(clVals) == 1 && strings.TrimSpace(clVals[0]) != "0")
		if len(cResp.TransferEncoding) > 0 || len(cResp.Header.Values("Transfer-Encoding")) > 0 || cResp.ContentLength > 0 || badCL {
			return nil, errors.New("invalid mesh connect response")
		}
		return reader, nil
	case http.StatusForbidden:
		return nil, ErrDenied
	case sshRoleRefusal:
		return nil, ErrSSHNotGranted
	case http.StatusNotImplemented:
		return nil, ErrContainerUnsupported
	case http.StatusServiceUnavailable:
		return nil, ErrContainerUnavailable
	default:
		return nil, ErrContainerUnavailable
	}
}

// Wire bind payloads (bounded to maxWireLine = 4096 bytes including newline).

type c2cBindRequest struct {
	Protocol       string `json:"protocol"`
	GrantID        string `json:"grant_id"`
	SourceThreadID string `json:"source_thread_id"`
	TargetThreadID string `json:"target_thread_id"`
	TargetPort     uint16 `json:"target_port"`
}

type sshContainerBindRequest struct {
	Version    int    `json:"version"`
	TargetSlug string `json:"target_slug"`
}

type containerBindAck struct {
	Version    int    `json:"version"`
	OK         bool   `json:"ok"`
	Code       string `json:"code,omitempty"`
	TargetSlug string `json:"target_slug,omitempty"`
}

func parseHex4(b []byte) (uint16, bool) {
	if len(b) < 4 {
		return 0, false
	}
	var v uint16
	for i := range 4 {
		c := b[i]
		var d uint16
		switch {
		case '0' <= c && c <= '9':
			d = uint16(c - '0')
		case 'a' <= c && c <= 'f':
			d = uint16(c-'a') + 10
		case 'A' <= c && c <= 'F':
			d = uint16(c-'A') + 10
		default:
			return 0, false
		}
		v = (v << 4) | d
	}
	return v, true
}

// ValidStrictJSONUTF8 rejects raw invalid UTF-8 bytes and unpaired UTF-16
// surrogate \uXXXX escapes inside JSON string literals so Go's json decoder
// never silently normalizes malformed input into U+FFFD replacement runes.
func ValidStrictJSONUTF8(raw []byte) bool {
	if !utf8.Valid(raw) {
		return false
	}
	inString := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		if c == '"' {
			inString = false
			continue
		}
		if c != '\\' {
			continue
		}
		i++
		if i >= len(raw) {
			return false
		}
		if raw[i] != 'u' {
			continue
		}
		code, ok := parseHex4(raw[i+1:])
		if !ok {
			return false
		}
		i += 4
		if code >= 0xDC00 && code <= 0xDFFF {
			// Unpaired low surrogate.
			return false
		}
		if code >= 0xD800 && code <= 0xDBFF {
			// High surrogate MUST be immediately followed by \u<low-surrogate>.
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return false
			}
			low, ok := parseHex4(raw[i+3:])
			if !ok || low < 0xDC00 || low > 0xDFFF {
				return false
			}
			i += 6
		}
	}
	return !inString
}

func readStrictWireJSON(reader *bufio.Reader, dst any) error {
	bufp := meshLinePool.Get().(*[]byte)
	defer func() {
		clear(*bufp)
		if cap(*bufp) <= maxPooledMeshLine {
			*bufp = (*bufp)[:0]
			meshLinePool.Put(bufp)
		}
	}()
	line, err := readLineInto(reader, (*bufp)[:0], maxWireLine)
	if err != nil {
		return err
	}
	*bufp = line
	if !ValidStrictJSONUTF8(line) {
		return errors.New("invalid UTF-8 in wire message")
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("trailing wire data")
	}
	return nil
}

func clampSetupDeadline(ctx context.Context, phaseTimeout time.Duration) time.Time {
	dl := time.Now().Add(phaseTimeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		return ctxDL
	}
	return dl
}

func writeBoundedWireJSON(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil || len(data)+1 > maxWireLine {
		clear(data)
		return errors.New("wire message exceeds size limit")
	}
	data = append(data, '\n')
	_, writeErr := w.Write(data)
	clear(data)
	return writeErr
}

func writeContainerBindAck(w io.Writer, ok bool, code string) error {
	ack := containerBindAck{Version: 1, OK: ok}
	if !ok {
		ack.Code = code
	}
	return writeBoundedWireJSON(w, ack)
}

func writeSSHContainerBindAck(w io.Writer, ok bool, targetSlug, code string) error {
	ack := containerBindAck{Version: 1, OK: ok}
	if ok {
		ack.TargetSlug = targetSlug
	} else {
		ack.Code = code
	}
	return writeBoundedWireJSON(w, ack)
}

func readContainerBindAck(reader *bufio.Reader) (containerBindAck, error) {
	var ack containerBindAck
	if err := readStrictWireJSON(reader, &ack); err != nil {
		return containerBindAck{}, ErrContainerUnavailable
	}
	if ack.Version != 1 {
		return containerBindAck{}, ErrContainerUnsupported
	}
	return ack, nil
}

func mapBindAckError(code string) error {
	switch code {
	case "revoked":
		return ErrContainerGrantRevoked
	case "expired":
		return ErrContainerGrantExpired
	case "busy":
		return ErrContainerBusy
	case "unavailable":
		return ErrContainerUnavailable
	case "unsupported":
		return ErrContainerUnsupported
	default:
		return ErrContainerGrantDenied
	}
}

// BridgeC2C relays framed Data(1)/EOF(6) C2C records bidirectionally between
// left and right with no idle cutoff while both directions are open and a
// bounded timeout once half-closed.
func BridgeC2C(left, right net.Conn) {
	bridgeFramedC2C(left, right, defaultC2CHalfCloseTimeout)
}

func closeC2CEndpoint(c net.Conn, abort bool) {
	if c == nil {
		return
	}
	if abort {
		if st, ok := c.(*muxStream); ok {
			st.abortReset()
			return
		}
		if cs, ok := c.(*c2cClientStream); ok {
			cs.abortReset()
			return
		}
		_ = forceCloseConn(c)
		return
	}
	_ = c.Close()
}

// bridgeFramedC2C validates and relays Data(1) (1..32768 bytes) and EOF(6) (0 bytes)
// records in both directions.
//   - Fully open streams have NO idle inactivity timeout.
//   - Once one direction cleanly sends EOF(6), a bounded half-close timeout guards
//     the opposite direction (refreshed on each valid frame received).
//   - Duplicate EOF, data following EOF, malformed frame kinds, oversized payloads,
//     or unexpected EOF before EOF(6) immediately abort both ends (mux RST).
func bridgeFramedC2C(left, right net.Conn, halfCloseTimeout time.Duration) {
	if halfCloseTimeout <= 0 {
		halfCloseTimeout = defaultC2CHalfCloseTimeout
	}
	var (
		mu           sync.Mutex
		leftEOF      bool
		rightEOF     bool
		aborted      bool
		cleanDone    bool
		halfTimer    *time.Timer
		halfTimerGen uint64
	)

	stopTimerLocked := func() {
		if halfTimer != nil {
			halfTimer.Stop()
			halfTimer = nil
		}
		halfTimerGen++
	}

	abortBoth := func() {
		mu.Lock()
		if aborted || cleanDone {
			mu.Unlock()
			return
		}
		aborted = true
		stopTimerLocked()
		mu.Unlock()
		closeC2CEndpoint(left, true)
		closeC2CEndpoint(right, true)
	}

	armHalfCloseLocked := func() {
		if aborted || cleanDone || (leftEOF && rightEOF) {
			return
		}
		if halfTimer != nil {
			halfTimer.Stop()
		}
		halfTimerGen++
		gen := halfTimerGen
		halfTimer = time.AfterFunc(halfCloseTimeout, func() {
			mu.Lock()
			if aborted || cleanDone || (leftEOF && rightEOF) || halfTimerGen != gen {
				mu.Unlock()
				return
			}
			aborted = true
			halfTimer = nil
			mu.Unlock()
			closeC2CEndpoint(left, true)
			closeC2CEndpoint(right, true)
		})
	}

	pump := func(src, dst net.Conn, isLeft bool) {
		bufp := c2cFrameBufPool.Get().(*[]byte)
		buf := *bufp
		defer func() {
			clear(buf)
			c2cFrameBufPool.Put(bufp)
		}()

		for {
			if _, err := io.ReadFull(src, buf[:5]); err != nil {
				abortBoth()
				return
			}
			kind := buf[0]
			length := binary.BigEndian.Uint32(buf[1:5])

			switch kind {
			case ContainerFrameData:
				if length == 0 || length > MaxC2CDataPayload {
					abortBoth()
					return
				}
				if _, err := io.ReadFull(src, buf[5:5+length]); err != nil {
					abortBoth()
					return
				}
				// Refresh half-close watchdog if the opposite direction already sent EOF.
				mu.Lock()
				if (isLeft && rightEOF && !leftEOF) || (!isLeft && leftEOF && !rightEOF) {
					armHalfCloseLocked()
				}
				mu.Unlock()
				if _, err := dst.Write(buf[:5+length]); err != nil {
					abortBoth()
					return
				}

			case ContainerFrameEOF:
				if length != 0 {
					abortBoth()
					return
				}
				if _, err := dst.Write(buf[:5]); err != nil {
					abortBoth()
					return
				}
				mu.Lock()
				if isLeft {
					leftEOF = true
				} else {
					rightEOF = true
				}
				both := leftEOF && rightEOF
				if both {
					cleanDone = true
					stopTimerLocked()
				} else {
					armHalfCloseLocked()
				}
				mu.Unlock()
				if both {
					closeC2CEndpoint(left, false)
					closeC2CEndpoint(right, false)
					return
				}
				// Reject duplicate EOF or data following EOF on this direction while
				// waiting for the peer direction (or clean transport EOF).
				var extra [1]byte
				n, err := src.Read(extra[:])
				if n > 0 {
					abortBoth()
					return
				}
				if err != nil && !errors.Is(err, io.EOF) {
					mu.Lock()
					done := cleanDone || aborted
					mu.Unlock()
					if !done {
						abortBoth()
					}
				}
				return

			default:
				abortBoth()
				return
			}
		}
	}

	// Independent abort watcher: if either endpoint exposes Done() (for example
	// *c2cClientStream signaling grant revocation, transport loss, or remote RST),
	// immediately force-close both sides even if one side is blocked writing to
	// a stalled local broker socket while the other waits for broker reads.
	bridgeDone := make(chan struct{})
	var watchWg sync.WaitGroup
	watchAbort := func(c net.Conn) {
		if aw, ok := c.(interface{ Done() <-chan struct{} }); ok {
			if ch := aw.Done(); ch != nil {
				watchWg.Add(1)
				go func() {
					defer watchWg.Done()
					select {
					case <-ch:
						abortBoth()
					case <-bridgeDone:
					}
				}()
			}
		}
	}
	watchAbort(left)
	watchAbort(right)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		pump(left, right, true)
	}()
	go func() {
		defer wg.Done()
		pump(right, left, false)
	}()
	wg.Wait()
	close(bridgeDone)
	watchWg.Wait()

	mu.Lock()
	stopTimerLocked()
	mu.Unlock()
}
