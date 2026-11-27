package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/Mintpix/nasws/protocol"
	"github.com/coder/websocket"
)

// maxConnsPerIP is the v1 per-source-IP connection quota (spec: pre-public
// hardening list). Constant for now; make configurable when a need appears.
const maxConnsPerIP = 16

// Server terminates TLS and upgrades /ws connections into sessions.
type Server struct {
	cfg        *Config
	log        *slog.Logger
	httpClient *http.Client

	mu         sync.Mutex
	connsPerIP map[string]int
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
		connsPerIP: make(map[string]int),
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
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	hs := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         tlsConfig(s.cfg),
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	s.log.Info("nasws gateway listening", "addr", ln.Addr().String())
	err := hs.ServeTLS(ln, "", "")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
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
	defer s.release(ip)

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		OriginPatterns:  []string{"*"}, // exact policy enforced above
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		return
	}
	sess := newSession(s.cfg, conn, s.httpClient, s.log, r.Context())
	sess.run()
	// The write goroutine may still be draining queued terminal frames and
	// performing the close handshake; wait for it before touching the socket.
	if !sess.waitDone(3 * time.Second) {
		s.log.Warn("session writer did not finish in time")
	}
	_ = conn.CloseNow()
}

func (s *Server) originAllowed(origin string) bool {
	if origin == "" {
		return false
	}
	for _, allowed := range s.cfg.AllowedOrigins {
		if origin == allowed {
			return true
		}
	}
	return false
}

func (s *Server) admit(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.connsPerIP[ip]+1 > maxConnsPerIP {
		return false
	}
	s.connsPerIP[ip]++
	return true
}

func (s *Server) release(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.connsPerIP[ip] <= 1 {
		delete(s.connsPerIP, ip)
		return
	}
	s.connsPerIP[ip]--
}
