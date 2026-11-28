package gateway

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/Mintpix/nasws/protocol"
	"github.com/coder/websocket"
)

// inflight 只承载取消函数：该请求的所有帧（HEAD/BODY/终态）由 bridge
// goroutine 独占生产，无第二生产者，因此不需要状态标志或定时器。
type inflight struct {
	cancel context.CancelFunc
	ctx    context.Context
}

type outboundFrame struct {
	data []byte
}

// session is the per-connection server state machine. Security invariants:
//   - nothing reaches the internal HTTP service before authentication (SEC-03);
//   - REQUEST order: duplicate-id check, in-flight limit, then whitelist;
//   - every request has exactly one terminal frame, produced by its bridge
//     goroutine; the request ID is released only after the terminal frame has
//     been queued, so a reused ID's frames can never precede it;
//   - teardown cancels upstream work and releases everything (CON-13).
type session struct {
	cfg        *Config
	conn       *websocket.Conn
	log        *slog.Logger
	httpClient *http.Client

	sendq           chan outboundFrame
	sendSlots       chan struct{} // queue-slot reservations acquired outside mu
	closeCh         chan closeRequest
	socketClosed    chan struct{} // transport has been closed
	done            chan struct{} // all session goroutines have exited
	workers         sync.WaitGroup
	graceful        bool // guarded by mu; writer owns graceful close
	closing         bool // guarded by mu across dispatch, timers, and producer enqueue
	idleGen         uint64
	transportCtx    context.Context
	transportCancel context.CancelFunc
	transport       net.Conn
	transportOnce   sync.Once
	workCtx         context.Context
	workCancel      context.CancelFunc
	writeFn         func(context.Context, []byte) error
	writeTimeout    time.Duration
	closeTimer      *time.Timer
	queueWaitHook   func() // deterministic test seam when all bounded slots are reserved

	mu            sync.Mutex
	authenticated bool
	inflight      map[uint32]*inflight

	authTimer *time.Timer
	idleTimer *time.Timer
}

func newSession(cfg *Config, conn *websocket.Conn, transport net.Conn, client *http.Client, log *slog.Logger, baseCtx context.Context) *session {
	workCtx, workCancel := context.WithCancel(baseCtx)
	transportCtx, transportCancel := context.WithCancel(baseCtx)
	return &session{
		cfg:             cfg,
		conn:            conn,
		log:             log,
		httpClient:      client,
		sendq:           make(chan outboundFrame, sendQueueCapacity),
		sendSlots:       make(chan struct{}, sendQueueCapacity),
		closeCh:         make(chan closeRequest, 1),
		socketClosed:    make(chan struct{}),
		done:            make(chan struct{}),
		transportCtx:    transportCtx,
		transportCancel: transportCancel,
		transport:       transport,
		workCtx:         workCtx,
		workCancel:      workCancel,
		writeFn: func(ctx context.Context, msg []byte) error {
			return conn.Write(ctx, websocket.MessageBinary, msg)
		},
		writeTimeout: 10 * time.Second,
		inflight:     make(map[uint32]*inflight),
	}
}

// run owns the connection until it dies. Single writer goroutine, timers,
// then the read loop. Timers are installed under mu so a concurrent abort
// cannot race their creation or leave one armed after teardown.
func (s *session) run() {
	s.workers.Add(1)
	go s.writeLoop()

	s.mu.Lock()
	if !s.closing {
		s.authTimer = time.AfterFunc(time.Duration(s.cfg.AuthTime)*time.Second, func() {
			s.mu.Lock()
			if s.authenticated || s.closing {
				s.mu.Unlock()
				return
			}
			_ = s.beginCloseLocked(closeRequest{code: protocol.CloseAuthFailed, reason: "auth timeout"})
			s.mu.Unlock()
		})
		s.armIdleLocked()
	}
	s.mu.Unlock()

	for {
		typ, data, err := s.conn.Read(s.transportCtx)
		if err != nil {
			break // closed by peer, timer, or shutdown
		}
		if typ != websocket.MessageBinary {
			s.protocolError(protocol.ReasonBadFrame)
			break
		}
		frame, derr := protocol.Decode(data)
		if derr != nil {
			s.protocolError(protocol.ReasonBadFrame)
			break
		}
		s.armIdle() // any valid frame resets the idle window
		if s.dispatch(frame) {
			break
		}
	}
	s.teardown()
	s.workers.Wait()
	s.markDone()
}

// dispatch handles one frame; true tells the read loop to stop.
func (s *session) dispatch(frame protocol.Frame) bool {
	s.mu.Lock()
	closing := s.closing
	s.mu.Unlock()
	if closing {
		return true
	}
	switch frame.Type {
	case protocol.TypeAuth:
		s.handleAuth(frame)
	case protocol.TypeRequest:
		s.handleRequest(frame)
	default:
		s.mu.Lock()
		authed := s.authenticated
		s.mu.Unlock()
		if authed {
			s.protocolError(protocol.ReasonUnexpectedType)
		} else {
			s.protocolError(protocol.ReasonNotAuthenticated)
		}
		return true
	}
	return false
}

func (s *session) handleAuth(frame protocol.Frame) {
	s.mu.Lock()
	if s.authenticated {
		s.mu.Unlock()
		s.protocolError(protocol.ReasonUnexpectedType)
		return
	}
	s.mu.Unlock()

	if VerifyPassword(frame.Password, s.cfg.Password) {
		data, err := protocol.Encode(protocol.Frame{Type: protocol.TypeAuthOK})
		if err != nil || s.reserveSendSlot(s.workCtx) != nil {
			return
		}
		s.mu.Lock()
		if s.closing || s.authenticated || s.workCtx.Err() != nil {
			s.mu.Unlock()
			s.releaseSendSlot()
			return
		}
		if err := s.enqueueReservedLocked(data); err != nil {
			s.mu.Unlock()
			s.releaseSendSlot()
			return
		}
		s.authenticated = true
		s.authTimer.Stop()
		s.mu.Unlock()
		s.log.Debug("client authenticated")
		return
	}
	s.closeWithFrame(protocol.CloseAuthFailed, "auth failed", protocol.Frame{Type: protocol.TypeAuthFail})
}

func (s *session) handleRequest(frame protocol.Frame) {
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return
	}
	if !s.authenticated {
		s.mu.Unlock()
		s.protocolError(protocol.ReasonNotAuthenticated)
		return
	}
	// Order per spec: duplicate id, then in-flight limit, then whitelist.
	// ID 在终态入队前一直占用：同 ID 复用请求在此被拒（PROTOCOL_ERROR 4）。
	if _, dup := s.inflight[frame.RequestID]; dup {
		s.mu.Unlock()
		s.protocolError(protocol.ReasonDuplicateRequestID)
		return
	}
	if len(s.inflight) >= s.cfg.InFlight {
		s.mu.Unlock()
		s.sendControl(protocol.Frame{Type: protocol.TypeRequestRejected, RequestID: frame.RequestID, Reason: protocol.ReasonOverInFlightLimit})
		return
	}
	target, ok := s.cfg.resourceURLs[frame.ResourceID]
	if !ok {
		s.mu.Unlock()
		// Rejected before touching the internal service (CON-10).
		s.sendControl(protocol.Frame{Type: protocol.TypeRequestRejected, RequestID: frame.RequestID, Reason: protocol.ReasonUnknownResource})
		return
	}
	// 每请求独立 deadline context：超时经 ctx 传达给上游与流式循环，
	// 不再使用定时器 goroutine 生产终态。
	ctx, cancel := context.WithDeadline(s.workCtx, time.Now().Add(time.Duration(s.cfg.ReqTime)*time.Second))
	entry := &inflight{cancel: cancel, ctx: ctx}
	s.inflight[frame.RequestID] = entry
	s.workers.Add(1)
	s.mu.Unlock()

	go s.bridge(frame.RequestID, target, entry, ctx)
}

// bridge 是该请求 ID 唯一的帧生产者：HEAD、BODY 与恰好一个终态帧依序入队；
// 终态入队后才释放 ID（FIFO 保证同 ID 复用的新帧排在本终态之后）。
// 每条退出路径都产生终态并取消 context。
func (s *session) bridge(rid uint32, target *url.URL, entry *inflight, ctx context.Context) {
	defer s.workers.Done()
	terminal := s.tunnelRequest(rid, ctx, target)
	_ = s.sendTerminal(ctx, rid, entry, terminal)
	entry.cancel()
}

// sendTerminal reserves bounded queue capacity before taking mu. Under the
// same lock it checks session state, retires the ID, and commits the frame to
// FIFO, so a reused ID can never overtake its terminal result.
func (s *session) sendTerminal(ctx context.Context, rid uint32, entry *inflight, frame protocol.Frame) error {
	data, err := protocol.Encode(frame)
	if err != nil {
		return err
	}
	if err := s.reserveSendSlot(s.workCtx); err != nil {
		return err
	}
	s.mu.Lock()
	if s.closing || s.inflight[rid] != entry {
		s.mu.Unlock()
		s.releaseSendSlot()
		return errors.New("session is closing or request retired")
	}
	if ctx.Err() != nil {
		frame = s.upstreamFailure(rid, ctx, ctx.Err())
		data, err = protocol.Encode(frame)
		if err != nil {
			s.mu.Unlock()
			s.releaseSendSlot()
			return err
		}
	}
	delete(s.inflight, rid)
	if err := s.enqueueReservedLocked(data); err != nil {
		s.inflight[rid] = entry
		s.mu.Unlock()
		s.releaseSendSlot()
		return err
	}
	s.mu.Unlock()
	return nil
}

func (s *session) reserveSendSlot(ctx context.Context) error {
	select {
	case s.sendSlots <- struct{}{}:
		return nil
	default:
		if s.queueWaitHook != nil {
			s.queueWaitHook()
		}
	}
	select {
	case s.sendSlots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-s.socketClosed:
		return errors.New("connection closed")
	}
}

func (s *session) releaseSendSlot() {
	<-s.sendSlots
}

// enqueueReservedLocked requires one reserved slot and mu held. Since all
// producers reserve before locking and the writer releases a slot only after
// dequeuing, the bounded channel has space; the nonblocking send asserts that
// accounting invariant without waiting under mu.
func (s *session) enqueueReservedLocked(data []byte) error {
	select {
	case s.sendq <- outboundFrame{data: data}:
		return nil
	default:
		return errors.New("reserved send slot has no queue capacity")
	}
}

func (s *session) enqueueFrame(ctx context.Context, data []byte) error {
	if err := s.reserveSendSlot(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		s.releaseSendSlot()
		return errors.New("session is closing")
	}
	if err := ctx.Err(); err != nil {
		s.mu.Unlock()
		s.releaseSendSlot()
		return err
	}
	if err := s.enqueueReservedLocked(data); err != nil {
		s.mu.Unlock()
		s.releaseSendSlot()
		return err
	}
	s.mu.Unlock()
	return nil
}

// tunnelRequest performs the single allowlisted loopback GET and streams the
// response back over the tunnel, returning the request's terminal frame.
func (s *session) tunnelRequest(rid uint32, ctx context.Context, target *url.URL) protocol.Frame {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return failedFrame(rid, protocol.ReasonUpstreamError)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return s.upstreamFailure(rid, ctx, err)
	}
	defer resp.Body.Close()

	head, err := protocol.Encode(protocol.Frame{
		Type:      protocol.TypeResponseHead,
		RequestID: rid,
		Status:    resp.StatusCode,
		Headers:   filterHeaders(resp.Header),
	})
	if err != nil {
		return failedFrame(rid, protocol.ReasonUpstreamError)
	}
	if err := s.sendBlockingRaw(ctx, head); err != nil {
		return s.upstreamFailure(rid, ctx, err)
	}

	buf := make([]byte, protocol.MaxBodyChunk)
	total := 0
	for {
		if err := ctx.Err(); err != nil {
			return s.upstreamFailure(rid, ctx, err)
		}
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if err := ctx.Err(); err != nil {
				return s.upstreamFailure(rid, ctx, err)
			}
			total += n
			if total > protocol.MaxResponseTotal {
				return failedFrame(rid, protocol.ReasonUpstreamError)
			}
			if err := s.sendBlocking(ctx, protocol.Frame{Type: protocol.TypeBodyChunk, RequestID: rid, Body: buf[:n]}); err != nil {
				return s.upstreamFailure(rid, ctx, err)
			}
		}
		if rerr == io.EOF {
			if err := ctx.Err(); err != nil {
				return s.upstreamFailure(rid, ctx, err)
			}
			return protocol.Frame{Type: protocol.TypeResponseEnd, RequestID: rid}
		}
		if rerr != nil {
			return s.upstreamFailure(rid, ctx, rerr)
		}
	}
}

// upstreamFailure 区分请求超时与其他上游失败（结果必须可区分）。
func (s *session) upstreamFailure(rid uint32, ctx context.Context, err error) protocol.Frame {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return failedFrame(rid, protocol.ReasonRequestTimeout)
	}
	return failedFrame(rid, protocol.ReasonUpstreamError)
}

func failedFrame(rid uint32, reason uint8) protocol.Frame {
	return protocol.Frame{Type: protocol.TypeRequestFailed, RequestID: rid, Reason: reason}
}

func (s *session) protocolError(reason uint8) {
	s.closeWithFrame(protocol.CloseProtocolError, "protocol error", protocol.Frame{Type: protocol.TypeProtocolError, Reason: reason})
}

// sendControl queues a frame without blocking the read loop; a full queue
// means the peer stopped reading (slow client) and the connection is dropped.
func (s *session) sendControl(frame protocol.Frame) {
	data, err := protocol.Encode(frame)
	if err != nil {
		s.log.Error("encode control frame", "err", err)
		return
	}
	if err := s.enqueueFrame(s.workCtx, data); err != nil {
		s.log.Debug("control frame not queued", "err", err)
	}
}

// sendBlocking encodes and queues a frame, applying backpressure to the
// upstream producer instead of unbounded buffering.
func (s *session) sendBlocking(ctx context.Context, frame protocol.Frame) error {
	data, err := protocol.Encode(frame)
	if err != nil {
		return err
	}
	return s.sendBlockingRaw(ctx, data)
}

func (s *session) sendBlockingRaw(ctx context.Context, data []byte) error {
	return s.enqueueFrame(ctx, data)
}

// writeLoop is the single writer for this connection. A per-frame write
// deadline bounds slow-client memory; close requests are honored only after
// the queue drains, guaranteeing terminal frames precede the close frame.
func (s *session) writeLoop() {
	defer s.workers.Done()
	write := func(msg outboundFrame, drainDeadline time.Time) bool {
		deadline := time.Now().Add(s.writeTimeout)
		if !drainDeadline.IsZero() && drainDeadline.Before(deadline) {
			deadline = drainDeadline
		}
		wctx, cancel := context.WithDeadline(s.transportCtx, deadline)
		defer cancel()
		if err := s.writeFn(wctx, msg.data); err != nil {
			s.closeSocket(false, 0, "")
			return false
		}
		return true
	}
	for {
		select {
		case msg := <-s.sendq:
			s.releaseSendSlot()
			if !write(msg, time.Time{}) {
				return
			}
		case cr := <-s.closeCh:
			for {
				select {
				case msg := <-s.sendq:
					s.releaseSendSlot()
					if time.Now().After(cr.deadline) || !write(msg, cr.deadline) {
						s.closeSocket(false, 0, "")
						return
					}
				default:
					if !cr.deadline.IsZero() && time.Now().After(cr.deadline) {
						s.closeSocket(false, 0, "")
						return
					}
					if len(cr.frame) > 0 && !write(outboundFrame{data: cr.frame}, cr.deadline) {
						s.closeSocket(false, 0, "")
						return
					}
					s.closeSocket(true, cr.code, cr.reason)
					return
				}
			}
		case <-s.socketClosed:
			return
		}
	}
}

// armIdle refreshes the idle window from the read loop.
func (s *session) armIdle() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.armIdleLocked()
}

// armIdleLocked refreshes the idle window; mu must be held.
func (s *session) armIdleLocked() {
	if s.closing {
		return
	}
	s.idleGen++
	generation := s.idleGen
	if s.idleTimer != nil {
		s.idleTimer.Stop()
	}
	var timer *time.Timer
	timer = time.AfterFunc(time.Duration(s.cfg.IdleTime)*time.Second, func() {
		s.mu.Lock()
		if s.closing || generation != s.idleGen || s.idleTimer != timer {
			s.mu.Unlock()
			return
		}
		_ = s.beginCloseLocked(closeRequest{code: protocol.CloseIdleTimeout, reason: "idle timeout"})
		s.mu.Unlock()
	})
	s.idleTimer = timer
}

// closeRequest asks the write goroutine to perform the close handshake after
// draining pending frames, so terminal frames always precede the close frame.
type closeRequest struct {
	code     uint16
	reason   string
	deadline time.Time
	frame    []byte
}

// beginCloseLocked is the single closing transition: it freezes producers,
// commits the final control frame/close request, cancels all upstream work,
// and arms one absolute force-close deadline — all under the same mutex used
// by request admission and timer refresh.
func (s *session) beginCloseLocked(cr closeRequest) closeRequest {
	if s.closing {
		return closeRequest{}
	}
	s.closing = true
	s.graceful = cr.code != 0
	cr.deadline = time.Now().Add(3 * time.Second)
	if s.authTimer != nil {
		s.authTimer.Stop()
	}
	if s.idleTimer != nil {
		s.idleTimer.Stop()
	}
	for rid, entry := range s.inflight {
		entry.cancel()
		delete(s.inflight, rid)
	}
	s.workCancel()
	if s.graceful {
		s.closeCh <- cr // buffered one-entry channel; transition happens once
		s.closeTimer = time.AfterFunc(time.Until(cr.deadline), s.forceTransportClose)
	}
	return cr
}

// closeConn requests a graceful close (non-zero code) or an immediate abort.
func (s *session) closeConn(code uint16, reason string) {
	if code == 0 {
		s.abort()
		return
	}
	s.mu.Lock()
	_ = s.beginCloseLocked(closeRequest{code: code, reason: reason})
	s.mu.Unlock()
}

// closeWithFrame atomically commits a final application control frame and
// freezes all producers in the same session-state transition.
func (s *session) closeWithFrame(code uint16, reason string, frame protocol.Frame) {
	data, err := protocol.Encode(frame)
	if err != nil {
		s.log.Error("encode final control frame", "err", err)
		s.closeConn(code, reason)
		return
	}
	s.mu.Lock()
	_ = s.beginCloseLocked(closeRequest{code: code, reason: reason, frame: data})
	s.mu.Unlock()
}

// forceTransportClose cancels transport I/O and hard-closes the captured raw
// connection exactly once, signalling socketClosed from the same operation.
// It bypasses websocket.Conn's closing CAS entirely, so it preempts a
// handshake that is already in progress.
func (s *session) forceTransportClose() {
	s.transportOnce.Do(func() {
		s.transportCancel()
		if s.transport != nil {
			_ = s.transport.Close()
		}
		close(s.socketClosed)
	})
}

// closeSocket performs the WebSocket close handshake when requested, then
// force-closes the captured raw transport exactly once. The hard path runs
// the single closing transition first so upstream work is cancelled even if
// no graceful close was ever requested.
func (s *session) closeSocket(graceful bool, code uint16, reason string) {
	s.mu.Lock()
	_ = s.beginCloseLocked(closeRequest{code: code, reason: reason})
	s.mu.Unlock()
	if graceful {
		_ = s.conn.Close(websocket.StatusCode(code), reason)
	}
	s.mu.Lock()
	if s.closeTimer != nil {
		s.closeTimer.Stop()
		s.closeTimer = nil
	}
	s.mu.Unlock()
	s.forceTransportClose()
}

func (s *session) markDone() {
	close(s.done)
}

// waitDone reports whether the session fully shut down within timeout.
func (s *session) waitDone(timeout time.Duration) bool {
	select {
	case <-s.done:
		return true
	case <-time.After(timeout):
		return false
	}
}

// abort is used by the server on shutdown: drop the socket only. The
// handler's read loop unwinds on its own goroutine and runs teardown there
// (timers and request cleanup belong to it); shutdown then waits on done.
func (s *session) abort() {
	s.closeSocket(false, 0, "")
}

// teardown releases everything on connection end (CON-13): upstreams of
// in-flight requests are cancelled; no terminal frames are sent anymore.
// 若优雅关闭已请求，socket 由 writer 在排空队列后关闭（保证终态帧先于关闭帧），
// 这里不再抢关。
func (s *session) teardown() {
	s.mu.Lock()
	graceful := s.graceful
	if !s.closing {
		_ = s.beginCloseLocked(closeRequest{})
	}
	s.mu.Unlock()
	if !graceful {
		s.closeSocket(false, 0, "")
	}
}

// filterHeaders forwards only explicitly allowlisted response headers
// (契约：只转发明确允许的响应头；黑名单永远追不完新的泄漏面)。
var allowedForwardHeaders = map[string]bool{
	"content-type":     true,
	"content-language": true,
	"cache-control":    true,
}

func filterHeaders(h http.Header) []protocol.Header {
	out := make([]protocol.Header, 0, len(h))
	for name, values := range h {
		if !allowedForwardHeaders[lower(name)] {
			continue
		}
		if len(out) >= protocol.MaxHeaders {
			break
		}
		value := values[0]
		if len(value) > protocol.MaxHeaderField {
			value = value[:protocol.MaxHeaderField]
		}
		out = append(out, protocol.Header{Name: name, Value: value})
	}
	return out
}

func lower(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}
