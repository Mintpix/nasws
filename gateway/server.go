package gateway

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/Mintpix/nasws/protocol"
	"github.com/coder/websocket"
)

// maxConnsPerIP is the v1 per-source-IP connection quota (spec: pre-public
// hardening list). Constant for now; make configurable when a need appears.
const maxConnsPerIP = 16

// maxSessions is the global live-session cap; beyond it upgrades are refused
// with 429 (resource bound for the whole process).
const maxSessions = 256

// maxInboundFrame bounds one inbound WebSocket message (control frames are
// far below the 512-byte wire control payload cap; generous headroom only).
const maxInboundFrame = 1024

// Server terminates TLS and upgrades /ws connections into sessions.
type Server struct {
	cfg        *Config
	log        *slog.Logger
	httpClient *http.Client
	// Test seams are configured before Serve starts.
	sessionWriter  func(*session)
	beforeRegister func()
	afterRegister  func()

	mu              sync.Mutex
	connsPerIP      map[string]int
	pending         map[net.Conn]struct{} // admitted raw transports not yet owned by a session
	admitted        int                   // all admitted handlers, including upgrades not yet registered
	admittedChanged chan struct{}
	shutting        bool
	shutdownStarted chan struct{}
	shutdownOnce    sync.Once
	drainBudget     time.Duration
	sessions        map[*session]struct{}
}

// NewServer builds a server for a validated config.
func NewServer(cfg *Config, log *slog.Logger) *Server {
	return &Server{
		cfg: cfg,
		log: log,
		httpClient: &http.Client{
			// 禁用环境代理：内部服务是显式配置的环回地址，绝不经过代理。
			Transport: &http.Transport{Proxy: nil},
			// 不跟随重定向：把上游的 3xx 响应原样返回给客户端。
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		connsPerIP:      make(map[string]int),
		pending:         make(map[net.Conn]struct{}),
		admittedChanged: make(chan struct{}),
		shutdownStarted: make(chan struct{}),
		drainBudget:     15 * time.Second, // queue drain (3s) + ws close handshake (<=10s) + margin
		sessions:        make(map[*session]struct{}),
	}
}

// Run binds the configured address and serves until ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	ln, err := s.Listen()
	if err != nil {
		return err
	}
	return s.Serve(ctx, ln)
}

// Listen binds the TCP4 listener. Exposed so tests can learn the resolved
// port when the config uses port 0.
func (s *Server) Listen() (net.Listener, error) {
	ln, err := net.Listen("tcp4", s.cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", s.cfg.Listen, err)
	}
	return ln, nil
}

// Serve serves TLS + WSS on an existing listener until ctx is cancelled.
// On cancellation every live session is torn down (hijacked connections are
// not tracked by http.Server.Shutdown) before the listener stops.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	hs := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         tlsConfig(s.cfg),
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	serveDone := make(chan struct{})
	drained := make(chan error, 1)
	go func() {
		select {
		case <-ctx.Done():
		case <-serveDone: // ServeTLS failed while the caller context was still live
		}
		drained <- s.shutdown(hs, ln)
	}()
	s.log.Info("nasws gateway listening", "addr", ln.Addr().String())
	err := hs.ServeTLS(ln, "", "")
	close(serveDone)
	drainErr := <-drained
	if ctx.Err() != nil && (errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed)) {
		return drainErr
	}
	if drainErr != nil {
		return errors.Join(err, drainErr)
	}
	return err
}

// shutdown closes admissions and the listener first, then aborts every
// registered session concurrently, force-closes transports admitted but not
// yet owned by a session, and waits for sessions plus all admitted handlers
// plus HTTP-server cleanup against one shared absolute deadline.
func (s *Server) shutdown(hs *http.Server, ln net.Listener) error {
	deadline := time.Now().Add(s.drainBudget)
	s.mu.Lock()
	s.shutting = true
	s.shutdownOnce.Do(func() { close(s.shutdownStarted) })
	sessions := make([]*session, 0, len(s.sessions))
	for sess := range s.sessions {
		sessions = append(sessions, sess)
	}
	pending := make([]net.Conn, 0, len(s.pending))
	for raw := range s.pending {
		pending = append(pending, raw)
	}
	s.mu.Unlock()

	_ = ln.Close() // stop accepting new connections immediately
	for _, raw := range pending {
		_ = raw.Close() // peers of hijack-but-unregistered handlers observe closure
	}
	hsDone := make(chan struct{})
	go func() {
		defer close(hsDone)
		_ = hs.Close() // close non-hijacked HTTP connections; awaited below
	}()

	var aborts sync.WaitGroup
	for _, sess := range sessions {
		aborts.Add(1)
		go func(sess *session) {
			defer aborts.Done()
			sess.abort()
		}(sess)
	}
	aborted := make(chan struct{})
	go func() { aborts.Wait(); close(aborted) }()
	if !waitUntil(deadline, aborted) {
		return errors.New("gateway shutdown timed out while aborting sessions")
	}
	for _, sess := range sessions {
		if !sess.waitDone(time.Until(deadline)) {
			return errors.New("gateway shutdown timed out waiting for session completion")
		}
	}
	for {
		s.mu.Lock()
		if s.admitted == 0 {
			s.mu.Unlock()
			break
		}
		changed := s.admittedChanged
		s.mu.Unlock()
		if !waitUntil(deadline, changed) {
			return errors.New("gateway shutdown timed out waiting for admitted handlers")
		}
	}
	if !waitUntil(deadline, hsDone) {
		return errors.New("gateway shutdown timed out waiting for the HTTP server")
	}
	return nil
}

func waitUntil(deadline time.Time, ch <-chan struct{}) bool {
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return false
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case <-ch:
		return true
	case <-timer.C:
		return false
	}
}

func tlsConfig(cfg *Config) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{*cfg.TLSCert},
		MinVersion:   tls.VersionTLS12,
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != protocol.WSPath {
		http.NotFound(w, r)
		return
	}
	// Exact-match Origin allowlist; missing or mismatched origins are
	// rejected before any upgrade (spec: ③ 发现与访问边界).
	if !s.originAllowed(r.Header.Get("Origin")) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	if !s.admit(ip) {
		http.Error(w, "too many connections", http.StatusTooManyRequests)
		return
	}
	tracked := &hijackCapture{ResponseWriter: w, adopt: s.adopt}
	defer func() { s.release(ip, tracked.conn) }()
	conn, err := websocket.Accept(tracked, r, &websocket.AcceptOptions{
		OriginPatterns:  []string{"*"}, // exact policy enforced above
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		return
	}
	if tracked.rejected {
		// Shutdown won the race inside Hijack; the raw handle is already closed.
		return
	}
	// 入站消息上限：客户端帧只有 AUTH/REQUEST（控制帧载荷上限以内）。
	conn.SetReadLimit(maxInboundFrame)
	if s.beforeRegister != nil {
		s.beforeRegister() // allows shutdown tests to pause after hijack, before registration
	}
	sess := newSession(s.cfg, conn, tracked.conn, s.httpClient, s.log, r.Context())
	if s.sessionWriter != nil {
		s.sessionWriter(sess)
	}
	if !s.register(sess, tracked.conn) {
		sess.abort()
		return
	}
	if s.afterRegister != nil {
		s.afterRegister() // allows shutdown tests to pause after registration, before run
	}
	sess.run()
	s.unregister(sess)
}

// hijackCapture preserves the real accepted connection so shutdown can
// force-close transport I/O independently of websocket.Conn.Close's handshake
// state machine. Under ServeTLS, Hijack returns a *tls.Conn whose Close
// writes close_notify; the raw TCP handle (tlsConn.NetConn()) is the actual
// abort primitive and is what we keep. The shutdown gate is evaluated inside
// Hijack, at the hijack boundary itself.
type hijackCapture struct {
	http.ResponseWriter
	adopt    func(net.Conn) bool // server shutdown gate, invoked inside Hijack
	conn     net.Conn            // raw TCP beneath the TLS wrapper, set by Hijack
	rejected bool                // shutdown had already won when Hijack ran
}

func (w *hijackCapture) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("response writer does not support hijacking")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return conn, rw, err
	}
	raw := conn
	if tlsConn, isTLS := conn.(*tls.Conn); isTLS {
		raw = tlsConn.NetConn()
	}
	w.conn = raw
	if w.adopt != nil && !w.adopt(raw) {
		_ = raw.Close() // shutdown won: abort the connection immediately
		w.rejected = true
	}
	return conn, rw, nil
}

func (w *hijackCapture) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (s *Server) originAllowed(origin string) bool {
	if origin == "" {
		return false
	}
	return slices.Contains(s.cfg.AllowedOrigins, origin)
}

func (s *Server) admit(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shutting || s.admitted >= maxSessions {
		return false
	}
	if s.connsPerIP[ip]+1 > maxConnsPerIP {
		return false
	}
	s.connsPerIP[ip]++
	s.admitted++
	return true
}

func (s *Server) release(ip string, raw net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if raw != nil {
		delete(s.pending, raw)
	}
	if s.admitted > 0 {
		s.admitted--
		close(s.admittedChanged)
		s.admittedChanged = make(chan struct{})
	}
	if s.connsPerIP[ip] <= 1 {
		delete(s.connsPerIP, ip)
		return
	}
	s.connsPerIP[ip]--
}

// adopt attaches an accepted raw transport to its admission reservation so
// shutdown can force-close it even if the handler never reaches registration.
func (s *Server) adopt(raw net.Conn) bool {
	if raw == nil {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shutting {
		return false
	}
	s.pending[raw] = struct{}{}
	return true
}

// register transfers raw-transport ownership from the pending reservation to
// the session in one locked operation, under the same shutdown gate.
func (s *Server) register(sess *session, raw net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shutting {
		return false
	}
	delete(s.pending, raw)
	s.sessions[sess] = struct{}{}
	return true
}

func (s *Server) unregister(sess *session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, sess)
}
