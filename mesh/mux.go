package mesh

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	muxALPN = "noli-mux/1"

	muxVersion    = 1
	muxHeaderSize = 12

	muxFrameData   uint8 = 0x00
	muxFrameWindow uint8 = 0x01
	muxFramePing   uint8 = 0x02
	muxFrameGoAway uint8 = 0x03

	muxFlagSYN uint16 = 0x0001
	muxFlagACK uint16 = 0x0002
	muxFlagFIN uint16 = 0x0004
	muxFlagRST uint16 = 0x0008

	muxStatusReset       uint32 = 0
	muxStatusDenied      uint32 = 1
	muxStatusUnavailable uint32 = 2
	muxStatusBusy        uint32 = 3

	muxGoAwayNormal        uint32 = 0
	muxGoAwayProtocolError uint32 = 1
	muxGoAwayDenied        uint32 = 2
	muxGoAwayUnavailable   uint32 = 3
	muxGoAwayBusy          uint32 = 4

	muxInitialWindow        = 128 << 10
	muxWindowUpdateMin      = muxInitialWindow / 2
	muxMaxFramePayload      = 32 << 10
	muxMaxSendQueueFrames   = 4
	muxMaxStreamsPerSession = 72
	muxMaxPendingPingAcks   = 4
	muxMaxPendingRejectRSTs = 128
	muxMaxUrgentCtrlQueue   = 256
	muxMaxStreamID          = 0xFFFFFFFD

	defaultMuxKeepaliveInterval = 20 * time.Second
	defaultMuxKeepaliveTimeout  = 15 * time.Second
	defaultMuxClientIdleTimeout = 60 * time.Second
	defaultMuxServerIdleTimeout = 90 * time.Second
	defaultMuxWriteTimeout      = 15 * time.Second
	defaultMuxFlushInactivity   = 5 * time.Second
	defaultMuxFlushMaxDuration  = 30 * time.Second
	defaultMuxFinDrainTimeout   = 5 * time.Second
)

const (
	muxStreamOpening uint8 = iota
	muxStreamOpen
	muxStreamFlushing
	muxStreamClosed
)

var (
	errMuxRemoteFIN       = &muxRemoteFINError{}
	errMuxStreamBusy      = errors.New("mux stream capacity reached")
	errMuxSessionBusy     = errors.New("mux session capacity reached")
	errMuxStreamUnavail   = errors.New("mux stream unavailable")
	errMuxStreamRollover  = errors.New("mux stream id rollover")
	errMuxDraining        = errors.New("mux session draining")
	errMuxEvicted         = errors.New("mux session evicted")
	errMuxStreamReset     = errors.New("mux stream reset")
	errMuxTransportClosed = errors.New("mux transport closed")
	errMuxLivenessTimeout = errors.New("mux liveness ping timed out")
)

type muxRemoteFINError struct{}

func (*muxRemoteFINError) Error() string { return net.ErrClosed.Error() }
func (*muxRemoteFINError) Unwrap() error { return net.ErrClosed }

var muxFrameBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 0, muxHeaderSize+muxMaxFramePayload)
		return &buf
	},
}

func getMuxFrameBuf() *[]byte {
	bp := muxFrameBufPool.Get().(*[]byte)
	*bp = (*bp)[:muxHeaderSize]
	return bp
}

func putMuxFrameBuf(bp *[]byte) {
	if bp == nil {
		return
	}
	b := (*bp)[:cap(*bp)]
	clear(b)
	*bp = b[:0]
	if cap(b) == muxHeaderSize+muxMaxFramePayload {
		muxFrameBufPool.Put(bp)
	}
}

type muxConfig struct {
	keepaliveInterval time.Duration
	keepaliveTimeout  time.Duration
	idleTimeout       time.Duration
	writeTimeout      time.Duration
	flushInactivity   time.Duration
	flushMaxDuration  time.Duration
	finDrainTimeout   time.Duration
	maxStreams        int
	onAccept          func(s *muxStream) (releaseOnReject bool, accepted bool)
	onSessionClose    func(sess *muxSession)
}

func (c muxConfig) withDefaults(isClient bool) muxConfig {
	if c.keepaliveInterval <= 0 {
		c.keepaliveInterval = defaultMuxKeepaliveInterval
	}
	if c.keepaliveTimeout <= 0 {
		c.keepaliveTimeout = defaultMuxKeepaliveTimeout
	}
	if c.idleTimeout <= 0 {
		if isClient {
			c.idleTimeout = defaultMuxClientIdleTimeout
		} else {
			c.idleTimeout = defaultMuxServerIdleTimeout
		}
	}
	if c.writeTimeout <= 0 {
		c.writeTimeout = defaultMuxWriteTimeout
	}
	if c.flushInactivity <= 0 {
		c.flushInactivity = defaultMuxFlushInactivity
	}
	if c.flushMaxDuration <= 0 {
		c.flushMaxDuration = defaultMuxFlushMaxDuration
	}
	if c.finDrainTimeout <= 0 {
		c.finDrainTimeout = defaultMuxFinDrainTimeout
	}
	if c.maxStreams <= 0 {
		c.maxStreams = muxMaxStreamsPerSession
	}
	return c
}

// pipeDeadline implements net.Conn deadlines identically to net/pipe.go.
type pipeDeadline struct {
	mu     sync.Mutex
	timer  *time.Timer
	cancel chan struct{}
}

func makePipeDeadline() pipeDeadline {
	return pipeDeadline{cancel: make(chan struct{})}
}

func (d *pipeDeadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil && !d.timer.Stop() {
		<-d.cancel
	}
	d.timer = nil
	closed := isClosedChan(d.cancel)
	if t.IsZero() {
		if closed {
			d.cancel = make(chan struct{})
		}
		return
	}
	if dur := time.Until(t); dur > 0 {
		if closed {
			d.cancel = make(chan struct{})
		}
		d.timer = time.AfterFunc(dur, func() { close(d.cancel) })
		return
	}
	if !closed {
		close(d.cancel)
	}
}

func (d *pipeDeadline) wait() chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cancel
}

func isClosedChan(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

func encodeMuxHeader(dst []byte, frameType uint8, flags uint16, streamID, length uint32) {
	dst[0] = muxVersion
	dst[1] = frameType
	binary.BigEndian.PutUint16(dst[2:4], flags)
	binary.BigEndian.PutUint32(dst[4:8], streamID)
	binary.BigEndian.PutUint32(dst[8:12], length)
}

func decodeMuxHeader(src []byte) (version, frameType uint8, flags uint16, streamID, length uint32) {
	version = src[0]
	frameType = src[1]
	flags = binary.BigEndian.Uint16(src[2:4])
	streamID = binary.BigEndian.Uint32(src[4:8])
	length = binary.BigEndian.Uint32(src[8:12])
	return
}

type muxCtrlFrame struct {
	frameType  uint8
	flags      uint16
	streamID   uint32
	length     uint32
	ackStream  *muxStream // non-nil for server ACK frames
	isPingAck  bool
	isReject   bool
	isPingSync bool
}

// muxSession multiplexes flow-controlled streams over a single authenticated
// connection. Lock order is strictly:
//
//	Node.mu -> networkRun.muxMu -> sess.mu -> stream.mu -> sess.ctrlMu
type muxSession struct {
	conn     net.Conn // *tls.Conn in production; arbitrary net.Conn in unit tests
	rawConn  net.Conn // underlying net.Conn for non-blocking forced teardown
	isClient bool
	cfg      muxConfig

	// Grant metadata for outbound client sessions (immutable after construction).
	peerID string
	spki   []byte

	closedCh  chan struct{}
	closeOnce sync.Once
	readDone  chan struct{}
	writeDone chan struct{}
	ctrlWake  chan struct{}

	lastRecvNano           atomic.Int64
	lastStreamActivityNano atomic.Int64
	createdNano            int64

	// mu guards session lifecycle, stream registries, IDs, GoAway state, and flushTimer.
	mu              sync.Mutex
	closed          bool
	readExited      bool
	draining        bool
	evicted         bool
	streams         map[uint32]*muxStream
	flushingStreams map[uint32]*muxStream
	nextStreamID    uint32
	hasOpened       bool
	lastKnownID     uint32
	pendingOpens    int
	goAwayReceived  bool
	goAwayReason    uint32
	flushTimer      *time.Timer
	flushTimerAt    time.Time
	flushTimerGen   uint64

	// ctrlMu is the leaf lock guarding writeLoop queues and ping coordination.
	ctrlMu            sync.Mutex
	writerExited      bool
	urgentCtrl        []muxCtrlFrame
	pendingPingAcks   int
	pendingRejectRSTs int
	windowReady       []*muxStream
	readyStreams      []*muxStream
	pendingFinalize   []func()
	pingOutstanding   bool
	pingOutstandingID uint32
	nextPingID        uint32
	pingSentAt        time.Time
	pingDone          chan struct{}
}

type muxStream struct {
	sess *muxSession
	id   uint32

	openDone    chan struct{}
	openOnce    sync.Once
	closeCh     chan struct{}
	closeChOnce sync.Once
	remoteFINCh chan struct{}
	finChOnce   sync.Once
	recvWake    chan struct{}
	sendWake    chan struct{}

	readDeadline  pipeDeadline
	writeDeadline pipeDeadline

	// mu guards stream state, recv buffer, windows, and callbacks.
	mu                sync.Mutex
	state             uint8
	localClosed       bool
	aborted           bool
	remoteFIN         bool
	remoteRST         bool
	rstCode           uint32
	inWrite           int
	recvBuf           []byte
	recvHead          int
	recvWindow        uint32
	recvConsumed      uint32
	sendWindow        uint32
	onRemoteReset     func()
	onRemoteFIN       func()
	onTransportClose  func()
	onFlushDone       func()
	flushStartedAt    time.Time
	flushLastProgress time.Time

	// Guarded exclusively by sess.ctrlMu.
	ackSent            bool
	inReadyQueue       bool
	inWindowQueue      bool
	pendingWindowDelta uint32
	sendQueue          []*[]byte
	finPending         bool
	writeCancelled     bool
}

func rawUnderlyingConn(c net.Conn) net.Conn {
	if tc, ok := c.(*tls.Conn); ok {
		if raw := tc.NetConn(); raw != nil {
			return raw
		}
	}
	return c
}

func newMuxSession(conn net.Conn, isClient bool, cfg muxConfig) *muxSession {
	s := allocMuxSession(conn, isClient, cfg)
	s.start()
	return s
}

func allocMuxSession(conn net.Conn, isClient bool, cfg muxConfig) *muxSession {
	cfg = cfg.withDefaults(isClient)
	now := time.Now().UnixNano()
	s := &muxSession{
		conn:            conn,
		rawConn:         rawUnderlyingConn(conn),
		isClient:        isClient,
		cfg:             cfg,
		closedCh:        make(chan struct{}),
		readDone:        make(chan struct{}),
		writeDone:       make(chan struct{}),
		ctrlWake:        make(chan struct{}, 1),
		createdNano:     now,
		streams:         make(map[uint32]*muxStream),
		flushingStreams: make(map[uint32]*muxStream),
		nextStreamID:    1,
	}
	s.lastRecvNano.Store(now)
	s.lastStreamActivityNano.Store(now)
	return s
}

func (sess *muxSession) start() {
	go sess.readLoop()
	go sess.writeLoop()
}

func (sess *muxSession) newStream(id uint32, ackSent bool) *muxStream {
	return &muxStream{
		sess:          sess,
		id:            id,
		openDone:      make(chan struct{}),
		closeCh:       make(chan struct{}),
		remoteFINCh:   make(chan struct{}),
		recvWake:      make(chan struct{}, 1),
		sendWake:      make(chan struct{}, 1),
		readDeadline:  makePipeDeadline(),
		writeDeadline: makePipeDeadline(),
		state:         muxStreamOpening,
		recvWindow:    muxInitialWindow,
		sendWindow:    muxInitialWindow,
		ackSent:       ackSent,
	}
}

func (s *muxStream) signalCloseChLocked() {
	s.closeChOnce.Do(func() { close(s.closeCh) })
}

func (s *muxStream) signalRemoteFINChLocked() {
	s.finChOnce.Do(func() { close(s.remoteFINCh) })
}

func (s *muxStream) signalOpenDone() {
	s.openOnce.Do(func() { close(s.openDone) })
}

func (s *muxStream) wakeRecv() {
	select {
	case s.recvWake <- struct{}{}:
	default:
	}
}

func (s *muxStream) wakeSend() {
	select {
	case s.sendWake <- struct{}{}:
	default:
	}
}

func (sess *muxSession) wakeWriter() {
	select {
	case sess.ctrlWake <- struct{}{}:
	default:
	}
}

func (sess *muxSession) IsClosed() bool {
	return isClosedChan(sess.closedCh)
}

func (sess *muxSession) IsDraining() bool {
	sess.mu.Lock()
	d := sess.draining || sess.closed
	sess.mu.Unlock()
	return d
}

func (sess *muxSession) IsIdle() bool {
	sess.mu.Lock()
	idle := !sess.closed && len(sess.streams) == 0 && sess.pendingOpens == 0 && len(sess.flushingStreams) == 0
	sess.mu.Unlock()
	return idle
}

// TryReserveEvict atomically checks whether the session is idle (not closed,
// not already draining, and zero active/opening/flushing streams) and marks it
// draining inside the same sess.mu critical section so no concurrent OpenStream
// can attach a new stream before the evictor closes it. Safe to call while
// holding networkRun.muxMu (preserves r.muxMu -> sess.mu lock order).
func (sess *muxSession) TryReserveEvict() bool {
	sess.mu.Lock()
	if sess.closed || sess.draining || len(sess.streams) != 0 || sess.pendingOpens != 0 || len(sess.flushingStreams) != 0 {
		sess.mu.Unlock()
		return false
	}
	sess.draining = true
	sess.evicted = true
	sess.mu.Unlock()
	return true
}

// MarkDraining prevents new streams from attaching. If the session is already
// empty (no active, opening, or flushing streams), it closes immediately.
func (sess *muxSession) MarkDraining() {
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return
	}
	sess.draining = true
	empty := len(sess.streams) == 0 && sess.pendingOpens == 0 && len(sess.flushingStreams) == 0
	sess.mu.Unlock()
	if empty {
		sess.Close()
	}
}

func (sess *muxSession) Wait() {
	<-sess.readDone
	<-sess.writeDone
}

// Close performs non-blocking forced teardown of the session and all streams.
// Safe to call while holding Node.mu or networkRun.muxMu: it closes rawConn
// directly (never blocking on tls.Conn.Close's close_notify) and never invokes
// onSessionClose or onFlushDone inline.
func (sess *muxSession) Close() error {
	sess.closeWithReason(0, false)
	return nil
}

func (sess *muxSession) closeWithReason(reason uint32, hasGoAway bool) {
	sess.closeOnce.Do(func() {
		sess.mu.Lock()
		sess.closed = true
		if hasGoAway && !sess.goAwayReceived {
			sess.goAwayReceived = true
			sess.goAwayReason = reason
		}
		if sess.flushTimer != nil {
			sess.flushTimer.Stop()
			sess.flushTimer = nil
			sess.flushTimerAt = time.Time{}
		}
		sess.flushTimerGen++
		streams := make([]*muxStream, 0, len(sess.streams)+len(sess.flushingStreams))
		for _, st := range sess.streams {
			streams = append(streams, st)
		}
		for _, st := range sess.flushingStreams {
			streams = append(streams, st)
		}
		sess.mu.Unlock()

		close(sess.closedCh)
		_ = sess.rawConn.Close()
		sess.wakeWriter()

		for _, st := range streams {
			st.signalOpenDone()
			st.wakeRecv()
			st.wakeSend()
		}
	})
}

// sendGoAwayAndClose schedules a best-effort GoAway frame at the front of the
// urgent queue, waits briefly for writeLoop to emit it, and closes the session.
// Used from protocol-error or graceful shutdown outside Node.mu/muxMu.
func (sess *muxSession) sendGoAwayAndClose(reason uint32) {
	sess.mu.Lock()
	sess.draining = true
	sess.mu.Unlock()

	sess.ctrlMu.Lock()
	if !sess.writerExited {
		frame := muxCtrlFrame{
			frameType: muxFrameGoAway,
			length:    reason,
		}
		if len(sess.urgentCtrl) >= muxMaxUrgentCtrlQueue {
			sess.urgentCtrl[0] = frame
		} else {
			sess.urgentCtrl = append(sess.urgentCtrl, muxCtrlFrame{})
			copy(sess.urgentCtrl[1:], sess.urgentCtrl)
			sess.urgentCtrl[0] = frame
		}
	}
	sess.ctrlMu.Unlock()
	sess.wakeWriter()

	select {
	case <-sess.writeDone:
	case <-time.After(100 * time.Millisecond):
	}
	sess.closeWithReason(reason, false)
}

func (sess *muxSession) goAwayErrorLocked() error {
	if sess.goAwayReceived {
		switch sess.goAwayReason {
		case muxGoAwayDenied:
			return ErrDenied
		case muxGoAwayBusy:
			return errMuxSessionBusy
		default:
			return errMuxTransportClosed
		}
	}
	if sess.evicted {
		return errMuxEvicted
	}
	return errMuxTransportClosed
}

func (sess *muxSession) goAwayError() error {
	sess.mu.Lock()
	err := sess.goAwayErrorLocked()
	sess.mu.Unlock()
	return err
}

// enqueueCtrlLocked appends a control frame under sess.ctrlMu. Returns false on
// overflow (caller should trigger protocol-error close outside locks).
func (sess *muxSession) enqueueCtrlLocked(frame muxCtrlFrame) bool {
	if sess.writerExited {
		return true
	}
	if frame.isPingAck {
		if sess.pendingPingAcks >= muxMaxPendingPingAcks {
			return false
		}
	}
	if frame.isReject {
		if sess.pendingRejectRSTs >= muxMaxPendingRejectRSTs {
			return false
		}
	}
	if len(sess.urgentCtrl) >= muxMaxUrgentCtrlQueue {
		return false
	}
	if frame.isPingAck {
		sess.pendingPingAcks++
	}
	if frame.isReject {
		sess.pendingRejectRSTs++
	}
	sess.urgentCtrl = append(sess.urgentCtrl, frame)
	return true
}

func (sess *muxSession) enqueueFinalizeLocked(fn func()) {
	if fn == nil {
		return
	}
	sess.pendingFinalize = append(sess.pendingFinalize, fn)
}

// startOrJoinPing triggers (or joins) the single coalesced in-flight Ping(SYN)
// for liveness verification. Returns a channel closed when ANY frame arrives
// from the peer (or nil if already closed).
func (sess *muxSession) startOrJoinPing() <-chan struct{} {
	sess.ctrlMu.Lock()
	if sess.writerExited {
		sess.ctrlMu.Unlock()
		return nil
	}
	if !sess.pingOutstanding {
		sess.nextPingID++
		if sess.nextPingID == 0 {
			sess.nextPingID = 1
		}
		id := sess.nextPingID
		sess.pingOutstanding = true
		sess.pingOutstandingID = id
		sess.pingSentAt = time.Time{}
		sess.pingDone = make(chan struct{})
		if !sess.enqueueCtrlLocked(muxCtrlFrame{
			frameType:  muxFramePing,
			flags:      muxFlagSYN,
			length:     id,
			isPingSync: true,
		}) {
			sess.ctrlMu.Unlock()
			sess.Close()
			return nil
		}
		ch := sess.pingDone
		sess.ctrlMu.Unlock()
		sess.wakeWriter()
		return ch
	}
	ch := sess.pingDone
	sess.ctrlMu.Unlock()
	return ch
}

func (sess *muxSession) noteFrameReceived() {
	sess.lastRecvNano.Store(time.Now().UnixNano())
	sess.ctrlMu.Lock()
	if sess.pingOutstanding {
		sess.pingOutstanding = false
		sess.pingSentAt = time.Time{}
		if sess.pingDone != nil {
			close(sess.pingDone)
			sess.pingDone = nil
		}
	}
	sess.ctrlMu.Unlock()
}

// rescheduleFlushTimerLocked updates the independent time.AfterFunc timer to
// fire at the earliest expiration across all entries in sess.flushingStreams.
// Caller must hold sess.mu.
func (sess *muxSession) rescheduleFlushTimerLocked() {
	if sess.closed || len(sess.flushingStreams) == 0 {
		if sess.flushTimer != nil {
			sess.flushTimer.Stop()
			sess.flushTimer = nil
			sess.flushTimerAt = time.Time{}
		}
		sess.flushTimerGen++
		return
	}
	var earliest time.Time
	for _, st := range sess.flushingStreams {
		st.mu.Lock()
		d1 := st.flushLastProgress.Add(sess.cfg.flushInactivity)
		d2 := st.flushStartedAt.Add(sess.cfg.flushMaxDuration)
		st.mu.Unlock()
		dl := d1
		if d2.Before(dl) {
			dl = d2
		}
		if earliest.IsZero() || dl.Before(earliest) {
			earliest = dl
		}
	}
	if earliest.IsZero() {
		return
	}
	if sess.flushTimer != nil && !sess.flushTimerAt.IsZero() && !earliest.Before(sess.flushTimerAt) {
		return
	}
	if sess.flushTimer != nil {
		sess.flushTimer.Stop()
	}
	sess.flushTimerGen++
	gen := sess.flushTimerGen
	delay := time.Until(earliest)
	if delay < 0 {
		delay = 0
	}
	sess.flushTimerAt = earliest
	sess.flushTimer = time.AfterFunc(delay, func() { sess.expireFlushingStreams(gen) })
}

func (sess *muxSession) expireFlushingStreams(gen uint64) {
	now := time.Now()
	var toFinalize []func()
	var wake, shouldCloseDrained, ctrlOverflow bool

	sess.mu.Lock()
	if sess.closed || gen != sess.flushTimerGen {
		sess.mu.Unlock()
		return
	}
	sess.flushTimer = nil
	sess.flushTimerAt = time.Time{}

	for id, st := range sess.flushingStreams {
		st.mu.Lock()
		d1 := st.flushLastProgress.Add(sess.cfg.flushInactivity)
		d2 := st.flushStartedAt.Add(sess.cfg.flushMaxDuration)
		expired := !now.Before(d1) || !now.Before(d2)
		if !expired {
			st.mu.Unlock()
			continue
		}
		st.aborted = true
		st.state = muxStreamClosed
		st.signalCloseChLocked()
		fn := st.onFlushDone
		st.onFlushDone = nil

		sess.ctrlMu.Lock()
		st.writeCancelled = true
		st.finPending = false
		drainSendQueueLocked(st)
		if !sess.enqueueCtrlLocked(muxCtrlFrame{
			frameType: muxFrameWindow,
			flags:     muxFlagRST,
			streamID:  id,
			length:    muxStatusReset,
		}) {
			ctrlOverflow = true
		}
		sess.ctrlMu.Unlock()

		st.mu.Unlock()
		delete(sess.flushingStreams, id)
		if fn != nil {
			toFinalize = append(toFinalize, fn)
		}
		wake = true
	}

	sess.rescheduleFlushTimerLocked()
	if sess.draining && len(sess.streams) == 0 && sess.pendingOpens == 0 && len(sess.flushingStreams) == 0 {
		shouldCloseDrained = true
	}
	sess.mu.Unlock()

	if wake {
		sess.wakeWriter()
	}
	for _, fn := range toFinalize {
		fn()
	}
	if ctrlOverflow || shouldCloseDrained {
		sess.Close()
	}
}

func drainSendQueueLocked(st *muxStream) {
	for i, bp := range st.sendQueue {
		putMuxFrameBuf(bp)
		st.sendQueue[i] = nil
	}
	st.sendQueue = st.sendQueue[:0]
}

// OpenStream opens a new client stream, waiting for server ACK (or RST/GoAway/ctx).
// If livenessWindow > 0 and lastRecv is older than livenessStaleAge, triggers/joins
// the single coalesced liveness ping and returns errMuxLivenessTimeout if no peer
// frame arrives within livenessWindow (leaving any live sibling streams untouched).
func (sess *muxSession) OpenStream(ctx context.Context, livenessWindow, livenessStaleAge time.Duration) (*muxStream, error) {
	if !sess.isClient {
		return nil, errors.New("server session cannot open streams")
	}
	if livenessStaleAge <= 0 {
		livenessStaleAge = time.Second
	}
	sess.mu.Lock()
	if sess.closed {
		err := sess.goAwayErrorLocked()
		sess.mu.Unlock()
		return nil, err
	}
	if sess.draining {
		evicted := sess.evicted
		sess.mu.Unlock()
		if evicted {
			return nil, errMuxEvicted
		}
		return nil, errMuxDraining
	}
	if len(sess.streams)+len(sess.flushingStreams) >= sess.cfg.maxStreams {
		sess.mu.Unlock()
		return nil, errMuxStreamBusy
	}
	if sess.nextStreamID >= muxMaxStreamID {
		sess.draining = true
		empty := len(sess.streams) == 0 && sess.pendingOpens == 0 && len(sess.flushingStreams) == 0
		sess.mu.Unlock()
		if empty {
			sess.Close()
		}
		return nil, errMuxStreamRollover
	}
	id := sess.nextStreamID
	sess.nextStreamID += 2
	sess.hasOpened = true
	sess.lastKnownID = id

	st := sess.newStream(id, true /* client streams need no server ACK before send */)
	sess.streams[id] = st
	sess.pendingOpens++
	sess.lastStreamActivityNano.Store(time.Now().UnixNano())

	sess.ctrlMu.Lock()
	ok := sess.enqueueCtrlLocked(muxCtrlFrame{
		frameType: muxFrameWindow,
		flags:     muxFlagSYN,
		streamID:  id,
		length:    0,
	})
	sess.ctrlMu.Unlock()
	if !ok {
		delete(sess.streams, id)
		sess.pendingOpens--
		sess.mu.Unlock()
		sess.Close()
		return nil, errMuxTransportClosed
	}
	sess.mu.Unlock()
	sess.wakeWriter()

	var livenessCh <-chan struct{}
	var livenessTimer *time.Timer
	var livenessTimeoutCh <-chan time.Time
	if livenessWindow > 0 && time.Since(time.Unix(0, sess.lastRecvNano.Load())) >= livenessStaleAge {
		livenessCh = sess.startOrJoinPing()
		if livenessCh != nil {
			livenessTimer = time.NewTimer(livenessWindow)
			livenessTimeoutCh = livenessTimer.C
		}
	}
	defer func() {
		if livenessTimer != nil {
			livenessTimer.Stop()
		}
	}()

	for {
		select {
		case <-st.openDone:
			st.mu.Lock()
			state := st.state
			remoteRST := st.remoteRST
			rstCode := st.rstCode
			st.mu.Unlock()
			if state == muxStreamOpen && !remoteRST {
				return st, nil
			}
			if remoteRST {
				switch rstCode {
				case muxStatusDenied:
					return nil, ErrDenied
				case muxStatusBusy:
					return nil, errMuxStreamBusy
				case muxStatusUnavailable:
					return nil, errMuxStreamUnavail
				default:
					return nil, errMuxStreamReset
				}
			}
			return nil, sess.goAwayError()
		case <-livenessCh:
			// Peer answered a frame: transport is alive! Disarm liveness timer
			// and wait remaining ctx budget for server ACK.
			if livenessTimer != nil {
				livenessTimer.Stop()
				livenessTimer = nil
			}
			livenessCh = nil
			livenessTimeoutCh = nil
		case <-livenessTimeoutCh:
			// Peer sent no frame within livenessWindow: reset this opening stream
			// and report liveness timeout so caller can drain/evict & redial.
			st.abortReset()
			return nil, errMuxLivenessTimeout
		case <-sess.closedCh:
			// Give readLoop/openDone preference if an explicit RST/GoAway arrived.
			select {
			case <-st.openDone:
				st.mu.Lock()
				remoteRST := st.remoteRST
				rstCode := st.rstCode
				st.mu.Unlock()
				if remoteRST {
					switch rstCode {
					case muxStatusDenied:
						return nil, ErrDenied
					case muxStatusBusy:
						return nil, errMuxStreamBusy
					case muxStatusUnavailable:
						return nil, errMuxStreamUnavail
					}
				}
			default:
			}
			return nil, sess.goAwayError()
		case <-ctx.Done():
			st.abortReset()
			return nil, ctx.Err()
		}
	}
}

func (sess *muxSession) readLoop() {
	defer func() {
		sess.Close()
		var transportCloseCbs []func()
		sess.mu.Lock()
		sess.readExited = true
		for _, st := range sess.streams {
			st.mu.Lock()
			if !st.remoteFIN && st.onTransportClose != nil {
				transportCloseCbs = append(transportCloseCbs, st.onTransportClose)
				st.onTransportClose = nil
			}
			st.mu.Unlock()
		}
		sess.mu.Unlock()
		for _, cb := range transportCloseCbs {
			cb()
		}
		close(sess.readDone)
		if sess.cfg.onSessionClose != nil {
			<-sess.writeDone
			sess.cfg.onSessionClose(sess)
		}
	}()

	var hdr [muxHeaderSize]byte
	scratch := make([]byte, 4096)
	defer clear(scratch)

	protocolError := func() {
		sess.sendGoAwayAndClose(muxGoAwayProtocolError)
	}

	for {
		if _, err := io.ReadFull(sess.conn, hdr[:]); err != nil {
			sess.Close()
			return
		}
		version, frameType, flags, streamID, length := decodeMuxHeader(hdr[:])
		if version != muxVersion {
			protocolError()
			return
		}

		// Record any valid-version frame header arrival for liveness.
		sess.noteFrameReceived()

		switch frameType {
		case muxFrameGoAway:
			if streamID != 0 || flags != 0 || length > muxGoAwayBusy {
				protocolError()
				return
			}
			sess.closeWithReason(length, true)
			return

		case muxFramePing:
			if streamID != 0 {
				protocolError()
				return
			}
			switch flags {
			case muxFlagSYN:
				sess.ctrlMu.Lock()
				ok := sess.enqueueCtrlLocked(muxCtrlFrame{
					frameType: muxFramePing,
					flags:     muxFlagACK,
					length:    length,
					isPingAck: true,
				})
				sess.ctrlMu.Unlock()
				if !ok {
					protocolError()
					return
				}
				sess.wakeWriter()
			case muxFlagACK:
				// noteFrameReceived already cleared pingOutstanding & pingDone.
			default:
				protocolError()
				return
			}

		case muxFrameWindow:
			if streamID == 0 || streamID%2 == 0 {
				protocolError()
				return
			}
			switch flags {
			case muxFlagSYN:
				// Direction check FIRST: SYN is client -> server only.
				if sess.isClient || length != 0 {
					protocolError()
					return
				}
				sess.mu.Lock()
				if sess.hasOpened && streamID <= sess.lastKnownID {
					sess.mu.Unlock()
					protocolError()
					return
				}
				sess.hasOpened = true
				sess.lastKnownID = streamID
				if sess.closed || sess.draining {
					sess.mu.Unlock()
					sess.ctrlMu.Lock()
					ok := sess.enqueueCtrlLocked(muxCtrlFrame{
						frameType: muxFrameWindow,
						flags:     muxFlagRST,
						streamID:  streamID,
						length:    muxStatusUnavailable,
						isReject:  true,
					})
					sess.ctrlMu.Unlock()
					if !ok {
						protocolError()
						return
					}
					sess.wakeWriter()
					continue
				}
				if len(sess.streams)+len(sess.flushingStreams) >= sess.cfg.maxStreams {
					sess.mu.Unlock()
					sess.ctrlMu.Lock()
					ok := sess.enqueueCtrlLocked(muxCtrlFrame{
						frameType: muxFrameWindow,
						flags:     muxFlagRST,
						streamID:  streamID,
						length:    muxStatusBusy,
						isReject:  true,
					})
					sess.ctrlMu.Unlock()
					if !ok {
						protocolError()
						return
					}
					sess.wakeWriter()
					continue
				}
				st := sess.newStream(streamID, false /* server must emit ACK before DATA/FIN */)
				sess.streams[streamID] = st
				sess.lastStreamActivityNano.Store(time.Now().UnixNano())
				sess.mu.Unlock()

				// Reserve node-wide/per-peer permits strictly OUTSIDE sess.mu
				// (preserving r.muxMu -> sess.mu lock order).
				if sess.cfg.onAccept != nil {
					_, accepted := sess.cfg.onAccept(st)
					if !accepted {
						sess.mu.Lock()
						delete(sess.streams, streamID)
						sess.mu.Unlock()
						sess.ctrlMu.Lock()
						ok := sess.enqueueCtrlLocked(muxCtrlFrame{
							frameType: muxFrameWindow,
							flags:     muxFlagRST,
							streamID:  streamID,
							length:    muxStatusBusy,
							isReject:  true,
						})
						sess.ctrlMu.Unlock()
						if !ok {
							protocolError()
							return
						}
						sess.wakeWriter()
					}
				} else {
					st.rejectWithStatus(muxStatusUnavailable)
				}

			case muxFlagACK:
				// Direction check FIRST: ACK is server -> client only.
				if !sess.isClient || length != 0 {
					protocolError()
					return
				}
				sess.mu.Lock()
				st := sess.streams[streamID]
				if st == nil {
					validClosed := sess.hasOpened && streamID <= sess.lastKnownID
					sess.mu.Unlock()
					if !validClosed {
						protocolError()
						return
					}
					continue
				}
				st.mu.Lock()
				if st.state != muxStreamOpening {
					st.mu.Unlock()
					sess.mu.Unlock()
					protocolError()
					return
				}
				st.state = muxStreamOpen
				st.mu.Unlock()
				if sess.pendingOpens > 0 {
					sess.pendingOpens--
				}
				sess.lastStreamActivityNano.Store(time.Now().UnixNano())
				sess.mu.Unlock()
				st.signalOpenDone()

			case 0:
				// Window credit update.
				if length == 0 {
					protocolError()
					return
				}
				sess.mu.Lock()
				st := sess.streams[streamID]
				isFlushing := false
				if st == nil {
					st = sess.flushingStreams[streamID]
					isFlushing = st != nil
				}
				if st == nil {
					validClosed := sess.hasOpened && streamID <= sess.lastKnownID
					sess.mu.Unlock()
					if !validClosed {
						protocolError()
						return
					}
					continue
				}
				st.mu.Lock()
				if st.state == muxStreamOpening {
					st.mu.Unlock()
					sess.mu.Unlock()
					protocolError()
					return
				}
				if int64(st.sendWindow)+int64(length) > muxInitialWindow {
					st.mu.Unlock()
					sess.mu.Unlock()
					protocolError()
					return
				}
				st.sendWindow += length
				st.mu.Unlock()
				if !isFlushing {
					sess.lastStreamActivityNano.Store(time.Now().UnixNano())
				}
				sess.mu.Unlock()
				st.wakeSend()

			case muxFlagFIN:
				if length != 0 {
					protocolError()
					return
				}
				sess.mu.Lock()
				st := sess.streams[streamID]
				if st == nil {
					if sess.flushingStreams[streamID] != nil {
						sess.mu.Unlock()
						continue
					}
					validClosed := sess.hasOpened && streamID <= sess.lastKnownID
					sess.mu.Unlock()
					if !validClosed {
						protocolError()
						return
					}
					continue
				}
				st.mu.Lock()
				if st.state != muxStreamOpen || st.remoteFIN {
					st.mu.Unlock()
					sess.mu.Unlock()
					protocolError()
					return
				}
				st.remoteFIN = true
				st.signalRemoteFINChLocked()
				onFIN := st.onRemoteFIN
				st.mu.Unlock()
				sess.lastStreamActivityNano.Store(time.Now().UnixNano())
				sess.mu.Unlock()

				st.wakeRecv()
				st.wakeSend()
				if onFIN != nil {
					onFIN()
				}

			case muxFlagRST:
				if length > muxStatusBusy {
					protocolError()
					return
				}
				var onReset, onFlush func()
				var shouldCloseDrained bool
				sess.mu.Lock()
				st := sess.streams[streamID]
				inFlushing := false
				if st == nil {
					st = sess.flushingStreams[streamID]
					inFlushing = st != nil
				}
				if st == nil {
					validClosed := sess.hasOpened && streamID <= sess.lastKnownID
					sess.mu.Unlock()
					if !validClosed {
						protocolError()
						return
					}
					continue
				}
				st.mu.Lock()
				wasOpening := st.state == muxStreamOpening
				st.remoteRST = true
				st.rstCode = length
				st.state = muxStreamClosed
				st.signalCloseChLocked()
				onReset = st.onRemoteReset
				st.onRemoteReset = nil
				onFlush = st.onFlushDone
				st.onFlushDone = nil

				sess.ctrlMu.Lock()
				st.writeCancelled = true
				st.finPending = false
				drainSendQueueLocked(st)
				sess.ctrlMu.Unlock()
				st.mu.Unlock()

				if inFlushing {
					delete(sess.flushingStreams, streamID)
					sess.rescheduleFlushTimerLocked()
				} else {
					delete(sess.streams, streamID)
					if sess.isClient && wasOpening && sess.pendingOpens > 0 {
						sess.pendingOpens--
					}
					sess.lastStreamActivityNano.Store(time.Now().UnixNano())
				}
				if sess.draining && len(sess.streams) == 0 && sess.pendingOpens == 0 && len(sess.flushingStreams) == 0 {
					shouldCloseDrained = true
				}
				sess.mu.Unlock()

				st.signalOpenDone()
				st.wakeRecv()
				st.wakeSend()
				if onReset != nil {
					onReset()
				}
				if onFlush != nil {
					onFlush()
				}
				if shouldCloseDrained {
					sess.Close()
				}

			default:
				protocolError()
				return
			}

		case muxFrameData:
			if flags != 0 || streamID == 0 || streamID%2 == 0 || length == 0 || length > muxMaxFramePayload {
				protocolError()
				return
			}
			if cap(scratch) < int(length) {
				clear(scratch)
				scratch = make([]byte, int(length))
			}
			payload := scratch[:int(length)]
			if _, err := io.ReadFull(sess.conn, payload); err != nil {
				clear(payload)
				sess.Close()
				return
			}
			sess.mu.Lock()
			st := sess.streams[streamID]
			if st == nil {
				if sess.flushingStreams[streamID] != nil {
					sess.mu.Unlock()
					clear(payload)
					continue
				}
				validClosed := sess.hasOpened && streamID <= sess.lastKnownID
				sess.mu.Unlock()
				clear(payload)
				if !validClosed {
					protocolError()
					return
				}
				continue
			}
			st.mu.Lock()
			if st.state != muxStreamOpen || st.remoteFIN || length > st.recvWindow {
				st.mu.Unlock()
				sess.mu.Unlock()
				clear(payload)
				protocolError()
				return
			}
			st.recvWindow -= length
			if !st.localClosed && !st.aborted {
				st.appendRecvLocked(payload)
			}
			st.mu.Unlock()
			sess.lastStreamActivityNano.Store(time.Now().UnixNano())
			sess.mu.Unlock()
			clear(payload)
			st.wakeRecv()

		default:
			protocolError()
			return
		}
	}
}

func (s *muxStream) appendRecvLocked(p []byte) {
	avail := len(s.recvBuf) - s.recvHead
	if avail == 0 {
		clear(s.recvBuf[:cap(s.recvBuf)])
		s.recvBuf = s.recvBuf[:0]
		s.recvHead = 0
	} else if s.recvHead > 0 && len(s.recvBuf)+len(p) > cap(s.recvBuf) {
		copy(s.recvBuf, s.recvBuf[s.recvHead:])
		clear(s.recvBuf[avail:])
		s.recvBuf = s.recvBuf[:avail]
		s.recvHead = 0
	}
	if len(s.recvBuf)+len(p) > cap(s.recvBuf) {
		need := len(s.recvBuf) + len(p)
		newCap := max(cap(s.recvBuf)*2, need)
		if newCap > muxInitialWindow {
			newCap = max(muxInitialWindow, need)
		}
		grown := make([]byte, len(s.recvBuf), newCap)
		copy(grown, s.recvBuf)
		clear(s.recvBuf[:cap(s.recvBuf)])
		s.recvBuf = grown
	}
	s.recvBuf = append(s.recvBuf, p...)
}

func (sess *muxSession) writeLoop() {
	var inFlightFrame *[]byte
	defer func() {
		if inFlightFrame != nil {
			putMuxFrameBuf(inFlightFrame)
			inFlightFrame = nil
		}
		// Exhaustive cleanup across sess.streams, sess.flushingStreams, readyStreams,
		// and pendingFinalize.
		var toFinalize []func()
		sess.mu.Lock()
		if sess.flushTimer != nil {
			sess.flushTimer.Stop()
			sess.flushTimer = nil
			sess.flushTimerAt = time.Time{}
		}
		sess.flushTimerGen++
		sess.ctrlMu.Lock()
		sess.writerExited = true
		if sess.pingDone != nil {
			close(sess.pingDone)
			sess.pingDone = nil
		}
		sess.pingOutstanding = false
		toFinalize = append(toFinalize, sess.pendingFinalize...)
		sess.pendingFinalize = nil
		for _, st := range sess.readyStreams {
			drainSendQueueLocked(st)
			st.inReadyQueue = false
			st.finPending = false
		}
		sess.readyStreams = nil
		sess.windowReady = nil
		sess.urgentCtrl = nil
		sess.ctrlMu.Unlock()

		for _, st := range sess.streams {
			st.mu.Lock()
			sess.ctrlMu.Lock()
			drainSendQueueLocked(st)
			st.writeCancelled = true
			st.finPending = false
			sess.ctrlMu.Unlock()
			if st.onFlushDone != nil {
				toFinalize = append(toFinalize, st.onFlushDone)
				st.onFlushDone = nil
			}
			st.mu.Unlock()
		}
		for id, st := range sess.flushingStreams {
			st.mu.Lock()
			sess.ctrlMu.Lock()
			drainSendQueueLocked(st)
			st.writeCancelled = true
			st.finPending = false
			sess.ctrlMu.Unlock()
			if st.onFlushDone != nil {
				toFinalize = append(toFinalize, st.onFlushDone)
				st.onFlushDone = nil
			}
			st.mu.Unlock()
			delete(sess.flushingStreams, id)
		}
		sess.mu.Unlock()

		for _, fn := range toFinalize {
			fn()
		}
		close(sess.writeDone)
	}()

	writeRaw := func(data []byte) error {
		_ = sess.conn.SetWriteDeadline(time.Now().Add(sess.cfg.writeTimeout))
		_, err := sess.conn.Write(data)
		return err
	}

	handleWriteErr := func() {
		// On transport write error (not local Close), allow readLoop a short
		// bounded grace (250ms) to drain any buffered GoAway(Denied) frame
		// before closing sess.closedCh.
		if !sess.IsClosed() {
			_ = sess.conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
			select {
			case <-sess.readDone:
			case <-sess.closedCh:
			case <-time.After(300 * time.Millisecond):
			}
		}
		sess.Close()
	}

	tickInterval := min(sess.cfg.keepaliveInterval/2, sess.cfg.idleTimeout/2)
	if tickInterval <= 0 {
		tickInterval = 100 * time.Millisecond
	}
	if tickInterval > 5*time.Second {
		tickInterval = 5 * time.Second
	}
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()

	var hdr [muxHeaderSize]byte
	lastTickAt := time.Now()

	for {
		// Drain pending non-inline finalize callbacks first.
		sess.ctrlMu.Lock()
		var finalizeNow []func()
		if len(sess.pendingFinalize) > 0 {
			finalizeNow = sess.pendingFinalize
			sess.pendingFinalize = nil
		}
		sess.ctrlMu.Unlock()
		for _, fn := range finalizeNow {
			fn()
		}

		// Fair 3-class scheduling:
		// 1) Up to 8 urgent control frames (GoAway, Ping, SYN, ACK, RST)
		// 2) Up to 8 coalesced WindowUpdate frames
		// 3) 1 DATA or tail FIN frame from round-robin readyStreams
		didWork := false

		for range 8 {
			sess.ctrlMu.Lock()
			if len(sess.urgentCtrl) == 0 {
				sess.ctrlMu.Unlock()
				break
			}
			frame := sess.urgentCtrl[0]
			copy(sess.urgentCtrl, sess.urgentCtrl[1:])
			sess.urgentCtrl[len(sess.urgentCtrl)-1] = muxCtrlFrame{}
			sess.urgentCtrl = sess.urgentCtrl[:len(sess.urgentCtrl)-1]
			if frame.isPingAck && sess.pendingPingAcks > 0 {
				sess.pendingPingAcks--
			}
			if frame.isReject && sess.pendingRejectRSTs > 0 {
				sess.pendingRejectRSTs--
			}
			if frame.ackStream != nil && frame.ackStream.writeCancelled {
				sess.ctrlMu.Unlock()
				didWork = true
				continue
			}
			if frame.isPingSync && (!sess.pingOutstanding || sess.pingOutstandingID != frame.length) {
				// A received frame already proved liveness before this ping fired.
				sess.ctrlMu.Unlock()
				didWork = true
				continue
			}
			sess.ctrlMu.Unlock()

			encodeMuxHeader(hdr[:], frame.frameType, frame.flags, frame.streamID, frame.length)
			if err := writeRaw(hdr[:]); err != nil {
				handleWriteErr()
				return
			}
			didWork = true

			if frame.isPingSync {
				sess.ctrlMu.Lock()
				if sess.pingOutstanding && sess.pingOutstandingID == frame.length {
					sess.pingSentAt = time.Now()
				}
				sess.ctrlMu.Unlock()
			}
			if frame.ackStream != nil {
				st := frame.ackStream
				now := time.Now()
				sess.mu.Lock()
				st.mu.Lock()
				sess.ctrlMu.Lock()
				st.ackSent = true
				if !st.writeCancelled && (len(st.sendQueue) > 0 || st.finPending) && !st.inReadyQueue {
					st.inReadyQueue = true
					sess.readyStreams = append(sess.readyStreams, st)
				}
				sess.ctrlMu.Unlock()
				flushing := st.state == muxStreamFlushing
				if flushing {
					st.flushLastProgress = now
				}
				st.mu.Unlock()
				if flushing {
					sess.rescheduleFlushTimerLocked()
				}
				sess.mu.Unlock()
			}
			if frame.frameType == muxFrameGoAway {
				sess.Close()
				return
			}
		}

		for range 8 {
			sess.ctrlMu.Lock()
			if len(sess.windowReady) == 0 {
				sess.ctrlMu.Unlock()
				break
			}
			st := sess.windowReady[0]
			copy(sess.windowReady, sess.windowReady[1:])
			sess.windowReady[len(sess.windowReady)-1] = nil
			sess.windowReady = sess.windowReady[:len(sess.windowReady)-1]
			st.inWindowQueue = false
			delta := st.pendingWindowDelta
			st.pendingWindowDelta = 0
			cancelled := st.writeCancelled
			sess.ctrlMu.Unlock()

			if delta == 0 || cancelled {
				didWork = true
				continue
			}
			encodeMuxHeader(hdr[:], muxFrameWindow, 0, st.id, delta)
			if err := writeRaw(hdr[:]); err != nil {
				handleWriteErr()
				return
			}
			didWork = true
		}

		// Class 3: 1 DATA or tail FIN frame from round-robin readyStreams.
		sess.ctrlMu.Lock()
		var dataStream *muxStream
		var sendFIN bool
		if len(sess.readyStreams) > 0 {
			st := sess.readyStreams[0]
			copy(sess.readyStreams, sess.readyStreams[1:])
			sess.readyStreams[len(sess.readyStreams)-1] = nil
			sess.readyStreams = sess.readyStreams[:len(sess.readyStreams)-1]
			st.inReadyQueue = false

			if st.writeCancelled {
				drainSendQueueLocked(st)
				st.finPending = false
			} else if len(st.sendQueue) > 0 {
				dataStream = st
				inFlightFrame = st.sendQueue[0]
				copy(st.sendQueue, st.sendQueue[1:])
				st.sendQueue[len(st.sendQueue)-1] = nil
				st.sendQueue = st.sendQueue[:len(st.sendQueue)-1]
				if len(st.sendQueue) > 0 || st.finPending {
					st.inReadyQueue = true
					sess.readyStreams = append(sess.readyStreams, st)
				}
			} else if st.finPending {
				dataStream = st
				st.finPending = false
				sendFIN = true
			}
		}
		moreWork := len(sess.urgentCtrl) > 0 || len(sess.windowReady) > 0 || len(sess.readyStreams) > 0 || len(sess.pendingFinalize) > 0
		sess.ctrlMu.Unlock()

		if inFlightFrame != nil {
			dataStream.wakeSend()
			err := writeRaw(*inFlightFrame)
			putMuxFrameBuf(inFlightFrame)
			inFlightFrame = nil
			if err != nil {
				handleWriteErr()
				return
			}
			didWork = true
			now := time.Now()
			sess.lastStreamActivityNano.Store(now.UnixNano())
			sess.mu.Lock()
			dataStream.mu.Lock()
			flushing := dataStream.state == muxStreamFlushing
			if flushing {
				dataStream.flushLastProgress = now
			}
			dataStream.mu.Unlock()
			if flushing {
				sess.rescheduleFlushTimerLocked()
			}
			sess.mu.Unlock()
		} else if sendFIN {
			encodeMuxHeader(hdr[:], muxFrameWindow, muxFlagFIN, dataStream.id, 0)
			if err := writeRaw(hdr[:]); err != nil {
				handleWriteErr()
				return
			}
			didWork = true
			var fn func()
			var shouldCloseDrained bool
			sess.mu.Lock()
			dataStream.mu.Lock()
			if dataStream.state == muxStreamFlushing {
				dataStream.state = muxStreamClosed
			}
			fn = dataStream.onFlushDone
			dataStream.onFlushDone = nil
			dataStream.mu.Unlock()
			delete(sess.flushingStreams, dataStream.id)
			sess.rescheduleFlushTimerLocked()
			if sess.draining && len(sess.streams) == 0 && sess.pendingOpens == 0 && len(sess.flushingStreams) == 0 {
				shouldCloseDrained = true
			}
			sess.mu.Unlock()
			if fn != nil {
				fn()
			}
			if shouldCloseDrained {
				sess.Close()
				return
			}
		}

		if didWork || moreWork {
			if sess.IsClosed() {
				return
			}
			continue
		}

		select {
		case <-sess.ctrlWake:
		case <-sess.closedCh:
			return
		case now := <-ticker.C:
			tickJump := now.Sub(lastTickAt)
			lastTickAt = now

			// Atomic idle/draining close check under sess.mu.
			sess.mu.Lock()
			empty := len(sess.streams) == 0 && sess.pendingOpens == 0 && len(sess.flushingStreams) == 0
			idleExpired := empty && time.Since(time.Unix(0, sess.lastStreamActivityNano.Load())) >= sess.cfg.idleTimeout
			drainDone := sess.draining && empty
			if idleExpired || drainDone {
				sess.draining = true
				sess.mu.Unlock()
				encodeMuxHeader(hdr[:], muxFrameGoAway, 0, 0, muxGoAwayNormal)
				_ = writeRaw(hdr[:])
				sess.Close()
				return
			}
			sess.mu.Unlock()

			// Keepalive liveness check based strictly on lastRecvNano.
			lastRecv := time.Unix(0, sess.lastRecvNano.Load())
			sess.ctrlMu.Lock()
			outstanding := sess.pingOutstanding
			sentAt := sess.pingSentAt
			sess.ctrlMu.Unlock()

			if outstanding && !sentAt.IsZero() && now.Sub(sentAt) >= sess.cfg.keepaliveTimeout && now.Sub(lastRecv) >= sess.cfg.keepaliveTimeout {
				// After an OS sleep/thaw (tick overshot > 2x tickInterval), give
				// readLoop a brief chance to drain incoming frames before closing.
				if tickJump > 2*tickInterval+time.Second {
					sess.ctrlMu.Lock()
					if sess.pingOutstanding && !sess.pingSentAt.IsZero() {
						sess.pingSentAt = now.Add(-sess.cfg.keepaliveTimeout + 2*time.Second)
					}
					sess.ctrlMu.Unlock()
					continue
				}
				sess.Close()
				return
			}
			if !outstanding && now.Sub(lastRecv) >= sess.cfg.keepaliveInterval {
				_ = sess.startOrJoinPing()
			}
		}
	}
}

// Server stream helpers used by acceptMuxStream.

func (s *muxStream) setOnRemoteReset(fn func()) {
	s.mu.Lock()
	already := s.remoteRST
	if !already {
		s.onRemoteReset = fn
	}
	s.mu.Unlock()
	if already && fn != nil {
		fn()
	}
}

func (s *muxStream) setOnRemoteFIN(fn func()) {
	s.mu.Lock()
	already := s.remoteFIN
	if !already {
		s.onRemoteFIN = fn
	}
	s.mu.Unlock()
	if already && fn != nil {
		fn()
	}
}

// setOnTransportClose registers a callback invoked outside all locks if the
// underlying transport dies abruptly without the peer sending clean FIN.
// Streams that already received clean FIN keep draining buffered DATA under
// muxFinDrainTimeout instead of firing this callback.
func (s *muxStream) setOnTransportClose(fn func()) {
	s.sess.mu.Lock()
	s.mu.Lock()
	already := (s.sess.closed || s.sess.readExited) && !s.remoteFIN
	if !already && !s.remoteFIN {
		s.onTransportClose = fn
	}
	s.mu.Unlock()
	s.sess.mu.Unlock()
	if already && fn != nil {
		fn()
	}
}

func (s *muxStream) setOnFlushDone(fn func()) {
	var runNow bool
	s.sess.mu.Lock()
	s.mu.Lock()
	s.sess.ctrlMu.Lock()
	if s.state == muxStreamClosed || s.sess.writerExited {
		runNow = true
	} else {
		s.onFlushDone = fn
	}
	s.sess.ctrlMu.Unlock()
	s.mu.Unlock()
	s.sess.mu.Unlock()
	if runNow && fn != nil {
		fn()
	}
}

func (s *muxStream) isRemoteFIN() bool {
	s.mu.Lock()
	fin := s.remoteFIN
	s.mu.Unlock()
	return fin
}

// acceptStream transitions a server stream from streamOpening -> streamOpen and
// enqueues ACK(s) atomically under sess.mu -> s.mu -> ctrlMu. Returns false if
// the stream was already closed, aborted, reset, or the session closed.
func (s *muxStream) acceptStream() bool {
	sess := s.sess
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return false
	}
	s.mu.Lock()
	if s.state != muxStreamOpening || s.localClosed || s.aborted || s.remoteRST {
		s.mu.Unlock()
		sess.mu.Unlock()
		return false
	}
	s.state = muxStreamOpen
	sess.ctrlMu.Lock()
	ok := sess.enqueueCtrlLocked(muxCtrlFrame{
		frameType: muxFrameWindow,
		flags:     muxFlagACK,
		streamID:  s.id,
		ackStream: s,
	})
	sess.ctrlMu.Unlock()
	if !ok {
		s.state = muxStreamClosed
		s.aborted = true
		s.signalCloseChLocked()
		fn := s.onFlushDone
		s.onFlushDone = nil
		sess.ctrlMu.Lock()
		s.writeCancelled = true
		s.finPending = false
		drainSendQueueLocked(s)
		sess.ctrlMu.Unlock()
		s.mu.Unlock()
		delete(sess.streams, s.id)
		sess.mu.Unlock()
		sess.Close()
		s.wakeRecv()
		s.wakeSend()
		if fn != nil {
			fn()
		}
		return false
	}
	s.mu.Unlock()
	sess.mu.Unlock()
	sess.wakeWriter()
	return true
}

// rejectWithStatus rejects a server stream with RST(code) and finalizes it.
func (s *muxStream) rejectWithStatus(code uint32) {
	sess := s.sess
	var fn func()
	var ctrlOverflow bool
	sess.mu.Lock()
	s.mu.Lock()
	if s.state == muxStreamClosed {
		s.mu.Unlock()
		sess.mu.Unlock()
		return
	}
	s.aborted = true
	s.localClosed = true
	s.state = muxStreamClosed
	s.signalCloseChLocked()
	fn = s.onFlushDone
	s.onFlushDone = nil

	sess.ctrlMu.Lock()
	s.writeCancelled = true
	s.finPending = false
	drainSendQueueLocked(s)
	if !sess.closed && !s.remoteRST {
		if !sess.enqueueCtrlLocked(muxCtrlFrame{
			frameType: muxFrameWindow,
			flags:     muxFlagRST,
			streamID:  s.id,
			length:    code,
		}) {
			ctrlOverflow = true
		}
	}
	sess.ctrlMu.Unlock()
	s.mu.Unlock()
	delete(sess.streams, s.id)
	delete(sess.flushingStreams, s.id)
	sess.rescheduleFlushTimerLocked()
	sess.mu.Unlock()

	sess.wakeWriter()
	s.signalOpenDone()
	s.wakeRecv()
	s.wakeSend()
	if fn != nil {
		fn()
	}
	if ctrlOverflow {
		sess.Close()
	}
}

func (s *muxStream) abortReset() {
	sess := s.sess
	var ctrlOverflow bool
	sess.mu.Lock()
	s.mu.Lock()
	if s.aborted && s.state == muxStreamClosed {
		s.mu.Unlock()
		sess.mu.Unlock()
		return
	}
	wasOpening := s.state == muxStreamOpening
	s.aborted = true
	s.localClosed = true
	s.state = muxStreamClosed
	s.signalCloseChLocked()
	clear(s.recvBuf)
	s.recvBuf = nil
	s.recvHead = 0
	fn := s.onFlushDone
	s.onFlushDone = nil

	sess.ctrlMu.Lock()
	s.writeCancelled = true
	s.finPending = false
	drainSendQueueLocked(s)
	if !sess.closed && !s.remoteRST {
		if !sess.enqueueCtrlLocked(muxCtrlFrame{
			frameType: muxFrameWindow,
			flags:     muxFlagRST,
			streamID:  s.id,
			length:    muxStatusReset,
		}) {
			ctrlOverflow = true
		}
	}
	if fn != nil {
		sess.enqueueFinalizeLocked(fn)
	}
	sess.ctrlMu.Unlock()
	s.mu.Unlock()

	delete(sess.streams, s.id)
	delete(sess.flushingStreams, s.id)
	if sess.isClient && wasOpening && sess.pendingOpens > 0 {
		sess.pendingOpens--
	}
	sess.rescheduleFlushTimerLocked()
	shouldCloseDrained := sess.draining && len(sess.streams) == 0 && sess.pendingOpens == 0 && len(sess.flushingStreams) == 0
	sess.mu.Unlock()

	sess.wakeWriter()
	s.signalOpenDone()
	s.wakeRecv()
	s.wakeSend()
	if ctrlOverflow || shouldCloseDrained {
		sess.Close()
	}
}

// net.Conn implementation for muxStream.

func (s *muxStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		s.mu.Lock()
		closed := s.localClosed || s.aborted
		remoteRST := s.remoteRST
		hasData := len(s.recvBuf) > s.recvHead
		remoteFIN := s.remoteFIN
		s.mu.Unlock()
		if closed {
			return 0, net.ErrClosed
		}
		if remoteRST {
			return 0, io.ErrClosedPipe
		}
		if hasData {
			return 0, nil
		}
		if remoteFIN {
			return 0, io.EOF
		}
		if s.sess.IsClosed() {
			return 0, io.ErrUnexpectedEOF
		}
		return 0, nil
	}
	for {
		if isClosedChan(s.readDeadline.wait()) {
			return 0, os.ErrDeadlineExceeded
		}
		s.mu.Lock()
		if s.localClosed || s.aborted {
			s.mu.Unlock()
			return 0, net.ErrClosed
		}
		if s.remoteRST {
			s.mu.Unlock()
			return 0, io.ErrClosedPipe
		}
		if avail := len(s.recvBuf) - s.recvHead; avail > 0 {
			n := copy(p, s.recvBuf[s.recvHead:])
			clear(s.recvBuf[s.recvHead : s.recvHead+n])
			s.recvHead += n
			if s.recvHead == len(s.recvBuf) {
				if cap(s.recvBuf) > muxMaxFramePayload {
					s.recvBuf = nil
				} else {
					s.recvBuf = s.recvBuf[:0]
				}
				s.recvHead = 0
			}
			var wake bool
			if !s.remoteFIN && !s.remoteRST {
				s.recvConsumed += uint32(n)
				if s.recvConsumed >= muxWindowUpdateMin {
					delta := s.recvConsumed
					s.recvConsumed = 0
					s.recvWindow += delta
					s.sess.ctrlMu.Lock()
					s.pendingWindowDelta += delta
					if !s.inWindowQueue && !s.writeCancelled {
						s.inWindowQueue = true
						s.sess.windowReady = append(s.sess.windowReady, s)
					}
					s.sess.ctrlMu.Unlock()
					wake = true
				}
			}
			s.mu.Unlock()
			if wake {
				s.sess.wakeWriter()
			}
			return n, nil
		}
		if s.remoteFIN {
			s.mu.Unlock()
			return 0, io.EOF
		}
		s.mu.Unlock()

		select {
		case <-s.recvWake:
		case <-s.closeCh:
			return 0, net.ErrClosed
		case <-s.readDeadline.wait():
			return 0, os.ErrDeadlineExceeded
		case <-s.sess.closedCh:
			// Recheck once in case buffered data or FIN/RST arrived right before close.
			s.mu.Lock()
			localClosed := s.localClosed || s.aborted
			remoteRST := s.remoteRST
			hasData := len(s.recvBuf)-s.recvHead > 0
			remoteFIN := s.remoteFIN
			s.mu.Unlock()
			if localClosed {
				return 0, net.ErrClosed
			}
			if remoteRST {
				return 0, io.ErrClosedPipe
			}
			if hasData {
				continue
			}
			if remoteFIN {
				return 0, io.EOF
			}
			return 0, io.ErrUnexpectedEOF
		}
	}
}

func (s *muxStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		s.mu.Lock()
		err := s.writeStateErrorLocked()
		s.mu.Unlock()
		return 0, err
	}

	s.mu.Lock()
	s.inWrite++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.inWrite--
		s.mu.Unlock()
	}()

	written := 0
	for written < len(p) {
		if isClosedChan(s.writeDeadline.wait()) {
			return written, os.ErrDeadlineExceeded
		}

		s.mu.Lock()
		if err := s.writeStateErrorLocked(); err != nil {
			s.mu.Unlock()
			return written, err
		}
		if s.sendWindow > 0 {
			s.sess.ctrlMu.Lock()
			if s.writeCancelled || s.sess.writerExited {
				s.sess.ctrlMu.Unlock()
				err := s.writeStateErrorLocked()
				s.mu.Unlock()
				if err != nil {
					return written, err
				}
				return written, net.ErrClosed
			}
			rem := len(p) - written
			chunkLen := min(rem, muxMaxFramePayload, int(s.sendWindow))
			committed := 0

			// Coalesce into unsent tail frameBuf whenever room remains.
			if nq := len(s.sendQueue); nq > 0 {
				tail := s.sendQueue[nq-1]
				tailPayload := len(*tail) - muxHeaderSize
				if tailPayload < muxMaxFramePayload {
					room := muxMaxFramePayload - tailPayload
					add := min(chunkLen, room)
					*tail = append(*tail, p[written:written+add]...)
					encodeMuxHeader((*tail)[:muxHeaderSize], muxFrameData, 0, s.id, uint32(tailPayload+add))
					committed = add
				}
			}
			if committed == 0 && len(s.sendQueue) < muxMaxSendQueueFrames {
				bp := getMuxFrameBuf()
				*bp = append((*bp)[:muxHeaderSize], p[written:written+chunkLen]...)
				encodeMuxHeader((*bp)[:muxHeaderSize], muxFrameData, 0, s.id, uint32(chunkLen))
				s.sendQueue = append(s.sendQueue, bp)
				committed = chunkLen
			}
			if committed > 0 {
				s.sendWindow -= uint32(committed)
				written += committed
				if s.ackSent && !s.inReadyQueue {
					s.inReadyQueue = true
					s.sess.readyStreams = append(s.sess.readyStreams, s)
				}
				s.sess.ctrlMu.Unlock()
				s.mu.Unlock()
				s.sess.wakeWriter()
				continue
			}
			s.sess.ctrlMu.Unlock()
		}
		s.mu.Unlock()

		select {
		case <-s.sendWake:
		case <-s.closeCh:
			return written, net.ErrClosed
		case <-s.remoteFINCh:
			return written, errMuxRemoteFIN
		case <-s.writeDeadline.wait():
			return written, os.ErrDeadlineExceeded
		case <-s.sess.closedCh:
			s.mu.Lock()
			err := s.writeStateErrorLocked()
			s.mu.Unlock()
			if err != nil {
				return written, err
			}
			return written, net.ErrClosed
		}
	}
	return written, nil
}

func (s *muxStream) writeStateErrorLocked() error {
	if s.localClosed || s.aborted {
		return net.ErrClosed
	}
	if s.remoteRST {
		return io.ErrClosedPipe
	}
	if s.remoteFIN {
		return errMuxRemoteFIN
	}
	if s.sess.IsClosed() {
		return net.ErrClosed
	}
	return nil
}

func (s *muxStream) Close() error {
	sess := s.sess
	sess.mu.Lock()
	s.mu.Lock()
	if s.localClosed || s.aborted {
		s.mu.Unlock()
		sess.mu.Unlock()
		return nil
	}

	clean := s.state == muxStreamOpen && !sess.closed && s.inWrite == 0 && len(s.recvBuf) == s.recvHead && !s.remoteRST
	if clean {
		now := time.Now()
		s.localClosed = true
		s.state = muxStreamFlushing
		s.signalCloseChLocked()
		s.flushStartedAt = now
		s.flushLastProgress = now
		clear(s.recvBuf)
		s.recvBuf = nil
		s.recvHead = 0

		sess.ctrlMu.Lock()
		s.finPending = true
		if s.ackSent && !s.inReadyQueue {
			s.inReadyQueue = true
			sess.readyStreams = append(sess.readyStreams, s)
		}
		sess.ctrlMu.Unlock()

		s.mu.Unlock()
		delete(sess.streams, s.id)
		sess.flushingStreams[s.id] = s
		sess.rescheduleFlushTimerLocked()
		sess.mu.Unlock()

		sess.wakeWriter()
		s.wakeRecv()
		s.wakeSend()
		return nil
	}

	// Abort close (streamOpening, sess.closed, blocked Write, unread recvBuf, or remoteRST).
	wasOpening := s.state == muxStreamOpening
	s.aborted = true
	s.localClosed = true
	s.state = muxStreamClosed
	s.signalCloseChLocked()
	clear(s.recvBuf)
	s.recvBuf = nil
	s.recvHead = 0
	fn := s.onFlushDone
	s.onFlushDone = nil

	var ctrlOverflow bool
	sess.ctrlMu.Lock()
	s.writeCancelled = true
	s.finPending = false
	drainSendQueueLocked(s)
	if !sess.closed && !s.remoteRST {
		if !sess.enqueueCtrlLocked(muxCtrlFrame{
			frameType: muxFrameWindow,
			flags:     muxFlagRST,
			streamID:  s.id,
			length:    muxStatusReset,
		}) {
			ctrlOverflow = true
		}
	}
	if fn != nil {
		sess.enqueueFinalizeLocked(fn)
	}
	sess.ctrlMu.Unlock()
	s.mu.Unlock()

	delete(sess.streams, s.id)
	delete(sess.flushingStreams, s.id)
	if sess.isClient && wasOpening && sess.pendingOpens > 0 {
		sess.pendingOpens--
	}
	sess.rescheduleFlushTimerLocked()
	shouldCloseDrained := sess.draining && len(sess.streams) == 0 && sess.pendingOpens == 0 && len(sess.flushingStreams) == 0
	sess.mu.Unlock()

	sess.wakeWriter()
	s.signalOpenDone()
	s.wakeRecv()
	s.wakeSend()
	if ctrlOverflow || shouldCloseDrained {
		sess.Close()
	}
	return nil
}

func (s *muxStream) LocalAddr() net.Addr  { return s.sess.conn.LocalAddr() }
func (s *muxStream) RemoteAddr() net.Addr { return s.sess.conn.RemoteAddr() }
func (s *muxStream) SetDeadline(t time.Time) error {
	s.readDeadline.set(t)
	s.writeDeadline.set(t)
	return nil
}
func (s *muxStream) SetReadDeadline(t time.Time) error  { s.readDeadline.set(t); return nil }
func (s *muxStream) SetWriteDeadline(t time.Time) error { s.writeDeadline.set(t); return nil }

// muxFinWatch coordinates the progress-based FIN drain watchdog attached before
// ACK and driven by bridgeMux's forward stream -> ingress copy.
type muxFinWatch struct {
	ingress             net.Conn
	timeout             time.Duration
	lastForwardProgress atomic.Int64
	forwardDone         chan struct{}
	once                sync.Once
}

func newMuxFinWatch(ingress net.Conn, timeout time.Duration) *muxFinWatch {
	if timeout <= 0 {
		timeout = defaultMuxFinDrainTimeout
	}
	w := &muxFinWatch{
		ingress:     ingress,
		timeout:     timeout,
		forwardDone: make(chan struct{}),
	}
	w.lastForwardProgress.Store(time.Now().UnixNano())
	return w
}

func (w *muxFinWatch) onRemoteFIN() {
	w.once.Do(func() {
		go func() {
			w.lastForwardProgress.Store(time.Now().UnixNano())
			poll := min(w.timeout/4, 250*time.Millisecond)
			if poll < 10*time.Millisecond {
				poll = 10 * time.Millisecond
			}
			timer := time.NewTicker(poll)
			defer timer.Stop()
			for {
				select {
				case <-w.forwardDone:
					return
				case now := <-timer.C:
					last := time.Unix(0, w.lastForwardProgress.Load())
					if now.Sub(last) >= w.timeout {
						_ = w.ingress.Close()
						return
					}
				}
			}
		}()
	})
}

func (w *muxFinWatch) noteForwardProgress() {
	w.lastForwardProgress.Store(time.Now().UnixNano())
}

func (w *muxFinWatch) stop() {
	close(w.forwardDone)
}

// bridgeMux bridges a server-side muxStream to local ingress. Unlike plain
// bridge, when the client sends clean FIN (errMuxRemoteFIN), the reverse copy
// drains and discards remaining ingress output without prematurely closing
// ingress, so buffered client DATA drains completely through io.EOF bounded by
// the progress-based finDrainTimeout watchdog.
func bridgeMux(stream *muxStream, ingress net.Conn, watch *muxFinWatch) {
	if watch == nil {
		watch = newMuxFinWatch(ingress, defaultMuxFinDrainTimeout)
		stream.setOnRemoteFIN(watch.onRemoteFIN)
	}
	stream.setOnTransportClose(func() { _ = ingress.Close() })

	reverseDone := make(chan struct{})
	go func() {
		defer close(reverseDone)
		bufp := bridgeBufPool.Get().(*[]byte)
		buf := *bufp
		defer func() {
			clear(buf)
			bridgeBufPool.Put(bufp)
		}()
		for {
			n, rerr := ingress.Read(buf)
			if n > 0 {
				if _, werr := stream.Write(buf[:n]); werr != nil {
					if errors.Is(werr, errMuxRemoteFIN) || stream.isRemoteFIN() {
						// Client cleanly closed its side; drain/discard remaining
						// ingress output so a full-duplex ingress blocked on writes
						// never stalls forward drain, without closing ingress early.
						_, _ = io.CopyBuffer(io.Discard, onlyReader{ingress}, buf)
						return
					}
					_ = ingress.Close()
					_ = stream.Close()
					return
				}
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) && stream.isRemoteFIN() {
					// Forward direction is still draining client DATA into ingress;
					// do not close stream or ingress prematurely.
					return
				}
				// On ingress error or ingress EOF without remoteFIN, close BOTH
				// stream and ingress so forward ingress.Write cannot hang forever.
				_ = stream.Close()
				_ = ingress.Close()
				return
			}
		}
	}()

	// Forward direction: stream -> ingress (resets progress watchdog on writes).
	bufp := bridgeBufPool.Get().(*[]byte)
	buf := *bufp
	for {
		n, rerr := stream.Read(buf)
		if n > 0 {
			written := 0
			for written < n {
				m, werr := ingress.Write(buf[written:n])
				if m > 0 {
					written += m
					watch.noteForwardProgress()
				}
				if werr != nil {
					rerr = werr
					break
				}
			}
		}
		if rerr != nil {
			break
		}
	}
	clear(buf)
	bridgeBufPool.Put(bufp)

	watch.stop()
	_ = ingress.Close()
	_ = stream.Close()
	<-reverseDone
}
