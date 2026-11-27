package gateway

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/Mintpix/nasws/protocol"
	"github.com/coder/websocket"
)

// inflight tracks one bridged request until it reaches its single terminal
// state (RESPONSE_END / REQUEST_REJECTED / REQUEST_FAILED) or the connection
// dies. finish() decides exactly one winner (bridge or request timer).
type inflight struct {
	mu      sync.Mutex
	settled bool
	cancel  context.CancelFunc
	timer   *time.Timer
}

// finish marks the request settled and reports whether the caller won the
// right to send the terminal frame. Exactly one of (bridge, request timer,
// teardown) ever wins; the winner is the sole producer of the terminal frame.
func (e *inflight) finish() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.settled {
		return false
	}
	e.settled = true
	return true
}

func (e *inflight) isSettled() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.settled
}

// session is the per-connection server state machine. Security invariants:
//   - nothing reaches the internal HTTP service before authentication (SEC-03);
//   - REQUEST order: duplicate-id check, in-flight limit, then whitelist;
//   - every request gets exactly one terminal frame;
//   - teardown cancels upstream work and releases everything (CON-13).
type session struct {
	cfg        *Config
	conn       *websocket.Conn
	log        *slog.Logger
	httpClient *http.Client

	sendq     chan []byte
	closeCh   chan closeRequest
	done      chan struct{}
	closeOnce sync.Once
	doneOnce  sync.Once
	// closeMu serializes all socket close operations (graceful handshake,
	// CloseNow) which may arrive from the writer, timers, or shutdown.
	closeMu sync.Mutex

	baseCtx context.Context

	mu            sync.Mutex
	authenticated bool
	inflight      map[uint32]*inflight

	authTimer *time.Timer
	idleTimer *time.Timer
}

func newSession(cfg *Config, conn *websocket.Conn, client *http.Client, log *slog.Logger, baseCtx context.Context) *session {
	return &session{
		cfg:        cfg,
		conn:       conn,
		log:        log,
		httpClient: client,
		sendq:      make(chan []byte, sendQueueCapacity),
		closeCh:    make(chan closeRequest, 1),
		done:       make(chan struct{}),
		baseCtx:    baseCtx,
		inflight:   make(map[uint32]*inflight),
	}
}

// run owns the connection until it dies. Single writer goroutine, timers,
// then the read loop.
func (s *session) run() {
	go s.writeLoop()

	s.authTimer = time.AfterFunc(time.Duration(s.cfg.AuthTime)*time.Second, func() {
		s.mu.Lock()
		authed := s.authenticated
		s.mu.Unlock()
		if !authed {
			s.log.Debug("auth timeout")
			s.closeConn(protocol.CloseAuthFailed, "auth timeout")
		}
	})
	s.armIdle()

	for {
		typ, data, err := s.conn.Read(s.baseCtx)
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
}

// dispatch handles one frame; true tells the read loop to stop.
func (s *session) dispatch(frame protocol.Frame) bool {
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
		s.mu.Lock()
		s.authenticated = true
		s.mu.Unlock()
		s.authTimer.Stop()
		s.sendControl(protocol.Frame{Type: protocol.TypeAuthOK})
		s.log.Debug("client authenticated")
		return
	}
	s.sendControl(protocol.Frame{Type: protocol.TypeAuthFail})
	s.closeConn(protocol.CloseAuthFailed, "auth failed")
}

func (s *session) handleRequest(frame protocol.Frame) {
	s.mu.Lock()
	if !s.authenticated {
		s.mu.Unlock()
		s.protocolError(protocol.ReasonNotAuthenticated)
		return
	}
	// Order per spec: duplicate id, then in-flight limit, then whitelist.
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
	ctx, cancel := context.WithCancel(s.baseCtx)
	entry := &inflight{cancel: cancel}
	s.inflight[frame.RequestID] = entry
	s.mu.Unlock()

	entry.timer = time.AfterFunc(time.Duration(s.cfg.ReqTime)*time.Second, func() {
		if entry.finish() {
			entry.cancel()
			s.sendBlocking(protocol.Frame{Type: protocol.TypeRequestFailed, RequestID: frame.RequestID, Reason: protocol.ReasonRequestTimeout})
			s.release(frame.RequestID, entry)
		}
	})
	go s.bridge(frame.RequestID, target, entry, ctx)
}

// bridge performs the single allowlisted loopback GET and streams the
// response back over the tunnel.
func (s *session) bridge(rid uint32, target *url.URL, entry *inflight, ctx context.Context) {
	defer s.release(rid, entry)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err == nil {
		var resp *http.Response
		resp, err = s.httpClient.Do(req)
		if err == nil {
			err = s.streamResponse(rid, entry, resp)
			resp.Body.Close()
		}
	}
	switch {
	case err == nil:
		if entry.finish() {
			s.sendBlocking(protocol.Frame{Type: protocol.TypeResponseEnd, RequestID: rid})
		}
	case entry.finish():
		// We own the terminal state: report the upstream failure.
		s.sendBlocking(protocol.Frame{Type: protocol.TypeRequestFailed, RequestID: rid, Reason: protocol.ReasonUpstreamError})
	}
}

// streamResponse sends RESPONSE_HEAD then BODY_CHUNK frames until EOF.
// The terminal state is decided by the caller on success, or by the request
// timer if it fires first; exactly one of them wins. Every body send is
// preceded by a settled check so no frame can follow the terminal frame.
func (s *session) streamResponse(rid uint32, entry *inflight, resp *http.Response) error {
	if entry.isSettled() {
		return errors.New("request settled before response head")
	}
	head, err := protocol.Encode(protocol.Frame{
		Type:      protocol.TypeResponseHead,
		RequestID: rid,
		Status:    resp.StatusCode,
		Headers:   filterHeaders(resp.Header),
	})
	if err != nil {
		return err
	}
	if err := s.sendBlockingRaw(head); err != nil {
		return err
	}
	buf := make([]byte, protocol.MaxBodyChunk)
	total := 0
	for {
		n, rerr := resp.Body.Read(buf)
		if entry.isSettled() {
			// Timer won while we were reading/sending; it already sent the
			// terminal frame, so no further frames may be queued for this rid.
			return errors.New("request settled while streaming")
		}
		if n > 0 {
			total += n
			if total > protocol.MaxResponseTotal {
				if entry.finish() {
					entry.cancel()
					s.sendBlocking(protocol.Frame{Type: protocol.TypeRequestFailed, RequestID: rid, Reason: protocol.ReasonUpstreamError})
				}
				return errors.New("response body over limit")
			}
			if err := s.sendBlocking(protocol.Frame{Type: protocol.TypeBodyChunk, RequestID: rid, Body: buf[:n]}); err != nil {
				return err
			}
		}
		if entry.isSettled() {
			// Timer won mid-stream; it already sent the terminal frame.
			return errors.New("request settled while streaming")
		}
		if rerr == io.EOF {
			return nil
		}
		if rerr != nil {
			return rerr
		}
	}
}

func (s *session) release(rid uint32, entry *inflight) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// 只清除自己这一条：防止旧请求的释放误删复用同一 ID 的新请求。
	if s.inflight[rid] == entry {
		delete(s.inflight, rid)
	}
}

func (s *session) protocolError(reason uint8) {
	s.sendControl(protocol.Frame{Type: protocol.TypeProtocolError, Reason: reason})
	s.closeConn(protocol.CloseProtocolError, "protocol error")
}

// sendControl queues a frame without blocking the read loop; a full queue
// means the peer stopped reading (slow client) and the connection is dropped.
func (s *session) sendControl(frame protocol.Frame) {
	data, err := protocol.Encode(frame)
	if err != nil {
		s.log.Error("encode control frame", "err", err)
		return
	}
	select {
	case s.sendq <- data:
	case <-s.done:
	default:
		s.closeConn(protocol.CloseSlowClient, "send queue full")
	}
}

// sendBlocking encodes and queues a frame, applying backpressure to the
// upstream producer instead of unbounded buffering.
func (s *session) sendBlocking(frame protocol.Frame) error {
	data, err := protocol.Encode(frame)
	if err != nil {
		return err
	}
	return s.sendBlockingRaw(data)
}

func (s *session) sendBlockingRaw(data []byte) error {
	select {
	case s.sendq <- data:
		return nil
	case <-s.done:
		return errors.New("connection closed")
	}
}

// writeLoop is the single writer for this connection. A per-frame write
// deadline bounds slow-client memory; close requests are honored only after
// the queue drains, guaranteeing terminal frames precede the close frame.
func (s *session) writeLoop() {
	write := func(msg []byte) bool {
		wctx, cancel := context.WithTimeout(s.baseCtx, writeTimeoutSeconds)
		err := s.conn.Write(wctx, websocket.MessageBinary, msg)
		cancel()
		if err != nil {
			s.hardClose()
			return false
		}
		return true
	}
	for {
		select {
		case msg := <-s.sendq:
			if !write(msg) {
				return
			}
		case cr := <-s.closeCh:
			for {
				select {
				case msg := <-s.sendq:
					if !write(msg) {
						return
					}
				default:
					s.closeMu.Lock()
					if cr.code != 0 {
						_ = s.conn.Close(websocket.StatusCode(cr.code), cr.reason)
					}
					_ = s.conn.CloseNow()
					s.closeMu.Unlock()
					s.markDone()
					return
				}
			}
		case <-s.done:
			// Teardown or shutdown closed the socket and marked done.
			return
		}
	}
}

func (s *session) armIdle() {
	if s.idleTimer == nil {
		s.idleTimer = time.AfterFunc(time.Duration(s.cfg.IdleTime)*time.Second, func() {
			s.closeConn(protocol.CloseIdleTimeout, "idle timeout")
		})
		return
	}
	s.idleTimer.Reset(time.Duration(s.cfg.IdleTime) * time.Second)
}

// closeRequest asks the write goroutine to perform the close handshake after
// draining pending frames, so terminal frames always precede the close frame.
type closeRequest struct {
	code   uint16
	reason string
}

// closeConn requests the WebSocket close handshake (when code is non-zero).
// The write goroutine owns socket shutdown ordering; idempotent.
func (s *session) closeConn(code uint16, reason string) {
	if code == 0 {
		s.hardClose()
		return
	}
	s.closeOnce.Do(func() {
		select {
		case s.closeCh <- closeRequest{code: code, reason: reason}:
		case <-s.done:
		}
	})
}

// hardClose drops the socket immediately (transport-level failure, teardown,
// shutdown). Unconditional: it must never be blocked by a queued graceful
// close request.
func (s *session) hardClose() {
	s.closeMu.Lock()
	_ = s.conn.CloseNow()
	s.closeMu.Unlock()
	s.markDone()
}

func (s *session) markDone() {
	s.doneOnce.Do(func() { close(s.done) })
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

// forceClose is used by the server on shutdown: drop the socket immediately
// and release resources; in-flight requests fail without success frames.
func (s *session) forceClose() {
	s.teardown()
}

// teardown releases everything on connection end (CON-13): in-flight
// requests are marked settled without success and upstreams cancelled.
// Always runs, regardless of which path closed the socket.
func (s *session) teardown() {
	s.closeOnce.Do(func() {
		s.closeMu.Lock()
		_ = s.conn.CloseNow()
		s.closeMu.Unlock()
		s.markDone()
	})
	if s.authTimer != nil {
		s.authTimer.Stop()
	}
	if s.idleTimer != nil {
		s.idleTimer.Stop()
	}
	s.mu.Lock()
	entries := make([]*inflight, 0, len(s.inflight))
	for rid, e := range s.inflight {
		entries = append(entries, e)
		delete(s.inflight, rid)
	}
	s.mu.Unlock()
	for _, e := range entries {
		if e.finish() {
			// No terminal frame can be delivered anymore; just record it.
			s.log.Debug("in-flight request dropped on disconnect")
		}
		e.timer.Stop()
		e.cancel()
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
