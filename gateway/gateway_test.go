package gateway

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mintpix/nasws/protocol"
	"github.com/coder/websocket"
)

// ---------- test infrastructure ----------

type counters struct {
	welcome      atomic.Int64
	redirect     atomic.Int64
	never        atomic.Int64
	canceled     atomic.Int64
	hang         atomic.Int64
	slowCanceled chan struct{}
	welcomeHits  chan struct{}
	floodHits    chan struct{}
}

func internalService(t *testing.T) (*httptest.Server, *counters) {
	t.Helper()
	c := &counters{slowCanceled: make(chan struct{}, 1), welcomeHits: make(chan struct{}, 16), floodHits: make(chan struct{}, 32)}
	mux := http.NewServeMux()
	mux.HandleFunc("/welcome", func(w http.ResponseWriter, r *http.Request) {
		c.welcome.Add(1)
		select {
		case c.welcomeHits <- struct{}{}:
		default:
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("X-Nasws", "v1")
		fmt.Fprint(w, "hello from internal")
	})
	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, 300*1024)
		for i := range body {
			body[i] = byte(i % 251)
		}
		w.Write(body)
	})
	mux.HandleFunc("/flood", func(w http.ResponseWriter, r *http.Request) {
		select {
		case c.floodHits <- struct{}{}:
		default:
		}
		body := make([]byte, protocol.MaxResponseTotal)
		for i := range body {
			body[i] = byte(i % 251)
		}
		w.Write(body)
	})
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		c.redirect.Add(1)
		http.Redirect(w, r, "/never", http.StatusFound)
	})
	mux.HandleFunc("/never", func(w http.ResponseWriter, r *http.Request) {
		c.never.Add(1)
	})
	mux.HandleFunc("/trickle", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		chunk := make([]byte, 50*1024)
		for i := range chunk {
			chunk[i] = byte(i % 251)
		}
		// 供出 500 KiB，每块间隔 100ms：1s 的请求定时器必然中途触发。
		for range 10 {
			if r.Context().Err() != nil {
				c.canceled.Add(1)
				return
			}
			w.Write(chunk)
			w.(http.Flusher).Flush()
			time.Sleep(100 * time.Millisecond)
		}
	})
	mux.HandleFunc("/slowbody", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		chunk := make([]byte, 64*1024)
		for i := range chunk {
			chunk[i] = byte(i % 251)
		}
		for range 16 {
			if r.Context().Err() != nil {
				c.canceled.Add(1)
				select {
				case c.slowCanceled <- struct{}{}:
				default:
				}
				return
			}
			w.Write(chunk)
			w.(http.Flusher).Flush()
			time.Sleep(80 * time.Millisecond)
		}
	})
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		fmt.Fprint(w, "slow body")
	})
	mux.HandleFunc("/fast", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "fast body")
	})
	mux.HandleFunc("/partial", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "partial-")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		c.canceled.Add(1)
	})
	mux.HandleFunc("/hang", func(w http.ResponseWriter, r *http.Request) {
		c.hang.Add(1)
		<-r.Context().Done()
		c.canceled.Add(1)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, c
}

// testCA generates an in-process CA and leaf for 127.0.0.1. S11 requires
// real certificate validation; tests never disable it.
func testCA(t *testing.T) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	dir := t.TempDir()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "nasws test CA"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, &caTmpl, &caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, &leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...)
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(caCert)
	return certFile, keyFile, pool
}

func baseConfig(t *testing.T, internalURL string) (*Config, *x509.CertPool) {
	t.Helper()
	certFile, keyFile, pool := testCA(t)
	cfg := &Config{
		Listen:         "127.0.0.1:0",
		TLS:            &TLSFiles{CertFile: certFile, KeyFile: keyFile},
		PasswordFile:   passwordFile(t, "correct horse"),
		AllowedOrigins: []string{"https://example.test"},
		Resources: map[string]string{
			"welcome":  internalURL + "/welcome",
			"big":      internalURL + "/big",
			"flood":    internalURL + "/flood",
			"redir":    internalURL + "/redirect",
			"hang":     internalURL + "/hang",
			"slow":     internalURL + "/slow",
			"fast":     internalURL + "/fast",
			"partial":  internalURL + "/partial",
			"trickle":  internalURL + "/trickle",
			"slowbody": internalURL + "/slowbody",
		},
	}
	return cfg, pool
}

func passwordFile(t *testing.T, pw string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(path, []byte(pw+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

type env struct {
	gwAddr string
	pool   *x509.CertPool
	server *Server
	cancel context.CancelFunc
	served chan error
}

func startGateway(t *testing.T, cfg *Config, pool *x509.CertPool) *env {
	return startGatewaySetup(t, cfg, pool, nil)
}

func startGatewaySetup(t *testing.T, cfg *Config, pool *x509.CertPool, setup func(*Server)) *env {
	t.Helper()
	if err := cfg.validate(); err != nil {
		t.Fatalf("config invalid: %v", err)
	}
	srv := NewServer(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if setup != nil {
		setup(srv) // configure seams before Serve begins
	}
	ctx, cancel := context.WithCancel(context.Background())
	ln, err := srv.Listen()
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx, ln) }()
	t.Cleanup(cancel)
	return &env{gwAddr: ln.Addr().String(), pool: pool, server: srv, cancel: cancel, served: served}
}

func (e *env) dial(t *testing.T, opts ...func(*websocket.DialOptions)) *websocket.Conn {
	t.Helper()
	dialOpts := &websocket.DialOptions{
		HTTPClient: &http.Client{
			Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: e.pool}},
			Timeout:   5 * time.Second,
		},
	}
	for _, o := range opts {
		o(dialOpts)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, resp, err := websocket.Dial(ctx, "wss://"+e.gwAddr+protocol.WSPath, dialOpts)
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		t.Fatalf("dial: %v (http status %d)", err, status)
	}
	// Server→client body chunks are allowed up to the wire limit; lift the
	// library's 32 KiB default accordingly.
	conn.SetReadLimit(protocol.MaxBodyChunk + 1024)
	t.Cleanup(func() { _ = conn.CloseNow() })
	return conn
}

func withOrigin(origin string) func(*websocket.DialOptions) {
	return func(o *websocket.DialOptions) {
		if o.HTTPHeader == nil {
			o.HTTPHeader = http.Header{}
		}
		o.HTTPHeader.Set("Origin", origin)
	}
}

func writeFrame(t *testing.T, conn *websocket.Conn, f protocol.Frame) {
	t.Helper()
	data, err := protocol.Encode(f)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := conn.Write(ctx, websocket.MessageBinary, data); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func readFrame(t *testing.T, conn *websocket.Conn) protocol.Frame {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	typ, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if typ != websocket.MessageBinary {
		t.Fatalf("expected binary frame, got %v", typ)
	}
	f, derr := protocol.Decode(data)
	if derr != nil {
		t.Fatalf("decode: %v", derr)
	}
	return f
}

// awaitClose reads until the connection closes and returns the close code.
func awaitClose(t *testing.T, conn *websocket.Conn) int {
	t.Helper()
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _, err := conn.Read(ctx)
		cancel()
		if err != nil {
			return int(websocket.CloseStatus(err))
		}
	}
}

// ---------- tests ----------

// Shutdown waits for an admitted real upgrade paused after WebSocket hijack
// but before session registration. Late registration must be rejected.
func TestShutdownWaitsForUpgradeBeforeRegistration(t *testing.T) {
	svc, _ := internalService(t)
	cfg, pool := baseConfig(t, svc.URL)
	paused := make(chan struct{})
	release := make(chan struct{})
	e := startGatewaySetup(t, cfg, pool, func(srv *Server) {
		srv.beforeRegister = func() {
			close(paused)
			<-release
		}
	})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()

	conn := e.dial(t, withOrigin("https://example.test"))
	select {
	case <-paused:
	case <-time.After(5 * time.Second):
		t.Fatal("upgrade did not pause after hijack")
	}
	e.cancel()
	select {
	case <-e.server.shutdownStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown did not publish its start signal")
	}
	select {
	case err := <-e.served:
		t.Fatalf("Serve returned before admitted handler released: %v", err)
	default:
	}
	// While the handler is still paused, shutdown force-closes the admitted
	// raw transport: the peer must observe remote closure, not its own read
	// timeout.
	readCtx, rcancel := context.WithTimeout(context.Background(), 5*time.Second)
	_, _, rerr := conn.Read(readCtx)
	rcancel()
	if rerr == nil {
		t.Fatal("transport remained open while handler paused after shutdown")
	}
	if errors.Is(rerr, context.DeadlineExceeded) {
		t.Fatal("client read timed out instead of observing remote closure")
	}
	// Serve must still be blocked on the reservation even after the peer has
	// observed the remote closure.
	select {
	case err := <-e.served:
		t.Fatalf("Serve returned before admitted handler released: %v", err)
	default:
	}
	close(release)
	select {
	case err := <-e.served:
		if err != nil {
			t.Fatalf("Serve returned error after upgrade release: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not wait for the paused upgrade handler to exit")
	}
	e.server.mu.Lock()
	registered := len(e.server.sessions)
	pending := len(e.server.pending)
	admitted := e.server.admitted
	e.server.mu.Unlock()
	if registered != 0 || pending != 0 || admitted != 0 {
		t.Fatalf("shutdown left sessions=%d pending=%d admitted=%d", registered, pending, admitted)
	}
}

// A short drain budget with a handler still paused must surface a drain
// timeout error from Serve instead of returning clean success.
func TestShutdownShortBudgetSurfacesDrainError(t *testing.T) {
	svc, _ := internalService(t)
	cfg, pool := baseConfig(t, svc.URL)
	paused := make(chan struct{})
	release := make(chan struct{})
	e := startGatewaySetup(t, cfg, pool, func(srv *Server) {
		srv.drainBudget = 300 * time.Millisecond
		srv.beforeRegister = func() {
			close(paused)
			<-release
		}
	})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()

	conn := e.dial(t, withOrigin("https://example.test"))
	select {
	case <-paused:
	case <-time.After(5 * time.Second):
		t.Fatal("upgrade did not pause after hijack")
	}
	e.cancel()
	select {
	case err := <-e.served:
		if err == nil {
			t.Fatal("Serve returned success despite the drain budget expiring with a paused handler")
		}
		if !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("Serve error = %v, want a drain timeout", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return despite the short drain budget")
	}
	readCtx, rcancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, _, rerr := conn.Read(readCtx)
	rcancel()
	if rerr == nil {
		t.Fatal("peer observed no closure despite the short-budget pending close")
	}
	if errors.Is(rerr, context.DeadlineExceeded) {
		t.Fatal("client read timed out instead of observing remote closure")
	}
}

func TestServeWatcherExitsWhenServeTLSPrematurelyFails(t *testing.T) {
	svc, _ := internalService(t)
	cfg, _ := baseConfig(t, svc.URL)
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ln, err := srv.Listen()
	if err != nil {
		t.Fatal(err)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	err = srv.Serve(context.Background(), ln)
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Serve error = %v, want listener-closed error", err)
	}
	select {
	case <-srv.shutdownStarted:
	default:
		t.Fatal("shutdown watcher did not run after ServeTLS failed")
	}
}

// Fill the actual bounded WSS send queue behind a stalled writer, start a
// request only after capacity is exhausted, let its deadline expire, then
// release the writer. The target request must get exactly REQUEST_FAILED and
// must never emit late HEAD/BODY/RESPONSE_END frames.
func TestRequestDeadlineWhileWaitingForQueueCapacity(t *testing.T) {
	svc, c := internalService(t)
	cfg, pool := baseConfig(t, svc.URL)
	cfg.Limits = &Limits{InFlight: 20}
	cfg.Timeouts = &Timeouts{AuthSeconds: 10, IdleSeconds: 30, RequestSeconds: 2}
	stalled := make(chan struct{})
	release := make(chan struct{})
	queueFull := make(chan struct{})
	sessionReady := make(chan *session, 1)
	var queueOnce sync.Once
	var writes atomic.Int32
	e := startGatewaySetup(t, cfg, pool, func(srv *Server) {
		srv.sessionWriter = func(sess *session) {
			sessionReady <- sess
			sess.queueWaitHook = func() { queueOnce.Do(func() { close(queueFull) }) }
			sess.writeFn = func(ctx context.Context, msg []byte) error {
				if writes.Add(1) <= 2 { // AUTH_OK and first response HEAD
					return sess.conn.Write(ctx, websocket.MessageBinary, msg)
				}
				select {
				case <-stalled:
				default:
					close(stalled)
				}
				select {
				case <-release:
					return sess.conn.Write(ctx, websocket.MessageBinary, msg)
				case <-ctx.Done():
					return ctx.Err()
				}
			}
		}
	})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()

	conn := e.dial(t, withOrigin("https://example.test"))
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeAuth, Password: []byte("correct horse")})
	readFrame(t, conn)
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeRequest, RequestID: 2, ResourceID: "flood"})
	if f := readFrame(t, conn); f.Type != protocol.TypeResponseHead {
		t.Fatalf("first response head: %+v", f)
	}
	select {
	case <-stalled:
	case <-time.After(5 * time.Second):
		t.Fatal("writer did not stall before BODY queueing")
	}

	const fillerCount = 18
	for rid := uint32(3); rid < 3+fillerCount; rid++ {
		writeFrame(t, conn, protocol.Frame{Type: protocol.TypeRequest, RequestID: rid, ResourceID: "flood"})
	}
	select {
	case <-queueFull:
	case <-time.After(5 * time.Second):
		t.Fatal("bounded send queue never filled")
	}
	for i := range fillerCount + 1 { // includes initial request ID 2
		select {
		case <-c.floodHits:
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d filler requests reached the upstream fixture", i)
		}
	}

	const targetID = uint32(1)
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeRequest, RequestID: targetID, ResourceID: "flood"})
	select {
	case <-c.floodHits: // target upstream has started; request entry is installed
	case <-time.After(5 * time.Second):
		t.Fatal("target request did not reach upstream")
	}
	sess := <-sessionReady
	sess.mu.Lock()
	entry := sess.inflight[targetID]
	sess.mu.Unlock()
	if entry == nil {
		t.Fatal("target request was not admitted")
	}
	select {
	case <-entry.ctx.Done():
		if !errors.Is(entry.ctx.Err(), context.DeadlineExceeded) {
			t.Fatalf("target context error = %v", entry.ctx.Err())
		}
	case <-time.After(4 * time.Second):
		t.Fatal("target request deadline did not expire while queue was full")
	}
	close(release)

	terminal := make(map[uint32]protocol.Frame)
	for len(terminal) < fillerCount+2 { // IDs 2..19 plus target ID 1
		f := readFrame(t, conn)
		if prior, done := terminal[f.RequestID]; done {
			t.Fatalf("frame %+v arrived after terminal %+v", f, prior)
		}
		if f.RequestID == targetID && f.Type != protocol.TypeRequestFailed {
			t.Fatalf("expired target emitted non-failure frame: %+v", f)
		}
		switch f.Type {
		case protocol.TypeResponseHead, protocol.TypeBodyChunk:
		case protocol.TypeResponseEnd, protocol.TypeRequestFailed:
			terminal[f.RequestID] = f
		default:
			t.Fatalf("unexpected frame while draining: %+v", f)
		}
	}
	failed := terminal[targetID]
	if failed.Type != protocol.TypeRequestFailed || failed.Reason != protocol.ReasonRequestTimeout {
		t.Fatalf("target terminal = %+v, want REQUEST_FAILED/REQUEST_TIMEOUT", failed)
	}

	// A fresh successful request proves the queue still works after the
	// deadline drain; any late stale frame from the expired request would
	// break the strict sequence below.
	const followID = uint32(50)
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeRequest, RequestID: followID, ResourceID: "welcome"})
	followHead := readFrame(t, conn)
	if followHead.Type != protocol.TypeResponseHead || followHead.RequestID != followID || followHead.Status != 200 {
		t.Fatalf("follow-up head: %+v", followHead)
	}
	var followBody []byte
	for {
		f := readFrame(t, conn)
		if f.RequestID != followID {
			t.Fatalf("late frame for other request after drain: %+v", f)
		}
		if f.Type == protocol.TypeBodyChunk {
			followBody = append(followBody, f.Body...)
			continue
		}
		if f.Type == protocol.TypeResponseEnd {
			break
		}
		t.Fatalf("unexpected follow-up frame: %+v", f)
	}
	if string(followBody) != "hello from internal" {
		t.Fatalf("follow-up body = %q", followBody)
	}
}

func TestAdmissionReservationsAndShutdownGate(t *testing.T) {
	s := &Server{
		connsPerIP:      make(map[string]int),
		pending:         make(map[net.Conn]struct{}),
		admittedChanged: make(chan struct{}),
		sessions:        make(map[*session]struct{}),
	}
	for i := range maxSessions {
		if !s.admit(fmt.Sprintf("ip-%d", i)) {
			t.Fatalf("reservation %d unexpectedly rejected", i)
		}
	}
	if s.admit("ip-over-cap") {
		t.Fatal("reservation beyond global cap accepted")
	}
	s.release("ip-0", nil)
	if !s.admit("ip-after-release") {
		t.Fatal("reservation not admitted after capacity release")
	}
	for i := range maxSessions - 1 {
		s.release(fmt.Sprintf("ip-%d", i+1), nil)
	}
	s.release("ip-after-release", nil)
	s.mu.Lock()
	s.shutting = true
	s.mu.Unlock()
	if s.admit("ip-after-shutdown") {
		t.Fatal("admission accepted after shutdown began")
	}
	late := &session{}
	if s.register(late, nil) {
		t.Fatal("late session registration escaped shutdown gate")
	}
}

// Registering a session and starting its run loop are distinct steps; shutdown
// must abort cleanly when it wins the gap between them, and the session must
// not arm timers afterwards.
func TestAbortBetweenRegisterAndRun(t *testing.T) {
	svc, _ := internalService(t)
	cfg, pool := baseConfig(t, svc.URL)
	gap := make(chan struct{})
	release := make(chan struct{})
	captured := make(chan *session, 1)
	e := startGatewaySetup(t, cfg, pool, func(srv *Server) {
		srv.sessionWriter = func(sess *session) { captured <- sess }
		srv.afterRegister = func() {
			close(gap)
			<-release
		}
	})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()

	conn := e.dial(t, withOrigin("https://example.test"))
	select {
	case <-gap:
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not pause after registration")
	}
	e.cancel() // shutdown aborts the registered session before run() started
	sess := <-captured
	select {
	case <-e.server.shutdownStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown did not publish its start signal")
	}
	// Wait for the abort to actually close the transport while the handler is
	// still paused; shutdownStarted alone only proves the transition began.
	select {
	case <-sess.socketClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("abort did not close the transport before the handler resumed")
	}
	close(release)
	select {
	case err := <-e.served:
		if err != nil {
			t.Fatalf("Serve returned error after gap release: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after the registered session aborted")
	}
	sess.mu.Lock()
	authInstalled, idleInstalled := sess.authTimer != nil, sess.idleTimer != nil
	sess.mu.Unlock()
	if authInstalled || idleInstalled {
		t.Fatal("startup timers were armed after the session had already aborted")
	}
	readCtx, rcancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, _, rerr := conn.Read(readCtx)
	rcancel()
	if rerr == nil {
		t.Fatal("transport remained open after abort before run")
	}
	if errors.Is(rerr, context.DeadlineExceeded) {
		t.Fatal("client read timed out instead of observing remote closure")
	}
}

// Terminal enqueue and ID retirement are one locked FIFO commit. The real
// WebSocket regression below forces the writer/request interleaving.

func TestHappyPath(t *testing.T) {
	svc, c := internalService(t)
	cfg, pool := baseConfig(t, svc.URL)
	e := startGateway(t, cfg, pool)

	conn := e.dial(t, withOrigin("https://example.test"))
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeAuth, Password: []byte("correct horse")})
	if f := readFrame(t, conn); f.Type != protocol.TypeAuthOK {
		t.Fatalf("want AUTH_OK, got %v", f.Type)
	}

	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeRequest, RequestID: 7, ResourceID: "welcome"})
	head := readFrame(t, conn)
	if head.Type != protocol.TypeResponseHead || head.RequestID != 7 || head.Status != 200 {
		t.Fatalf("bad head: %+v", head)
	}
	var body []byte
	for {
		f := readFrame(t, conn)
		if f.Type == protocol.TypeBodyChunk {
			body = append(body, f.Body...)
			continue
		}
		if f.Type == protocol.TypeResponseEnd && f.RequestID == 7 {
			break
		}
		t.Fatalf("unexpected frame %+v", f)
	}
	if string(body) != "hello from internal" {
		t.Fatalf("body = %q", body)
	}
	if got := c.welcome.Load(); got != 1 {
		t.Fatalf("internal /welcome hits = %d", got)
	}

	// A 300 KiB body must arrive chunked under the 256 KiB wire limit.
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeRequest, RequestID: 8, ResourceID: "big"})
	head = readFrame(t, conn)
	if head.Status != 200 {
		t.Fatalf("big: status %d", head.Status)
	}
	chunks, total := 0, 0
	for {
		f := readFrame(t, conn)
		if f.Type == protocol.TypeBodyChunk {
			chunks++
			total += len(f.Body)
			continue
		}
		if f.Type == protocol.TypeResponseEnd {
			break
		}
	}
	if chunks < 2 || total != 300*1024 {
		t.Fatalf("big: chunks=%d total=%d", chunks, total)
	}
}

func TestWrongPassword(t *testing.T) {
	svc, _ := internalService(t)
	cfg, pool := baseConfig(t, svc.URL)
	e := startGateway(t, cfg, pool)

	conn := e.dial(t, withOrigin("https://example.test"))
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeAuth, Password: []byte("wrong")})
	if f := readFrame(t, conn); f.Type != protocol.TypeAuthFail {
		t.Fatalf("want AUTH_FAIL, got %v", f.Type)
	}
	if code := awaitClose(t, conn); code != int(protocol.CloseAuthFailed) {
		t.Fatalf("close code = %d, want %d", code, protocol.CloseAuthFailed)
	}
}

func TestRequestBeforeAuthRejected(t *testing.T) {
	svc, c := internalService(t)
	cfg, pool := baseConfig(t, svc.URL)
	e := startGateway(t, cfg, pool)

	conn := e.dial(t, withOrigin("https://example.test"))
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeRequest, RequestID: 1, ResourceID: "welcome"})
	f := readFrame(t, conn)
	if f.Type != protocol.TypeProtocolError || f.Reason != protocol.ReasonNotAuthenticated {
		t.Fatalf("want PROTOCOL_ERROR(3), got %+v", f)
	}
	if code := awaitClose(t, conn); code != int(protocol.CloseProtocolError) {
		t.Fatalf("close code = %d", code)
	}
	// SEC-03: the internal service must not have seen anything.
	if got := c.welcome.Load(); got != 0 {
		t.Fatalf("internal service received %d requests before auth", got)
	}
}

func TestUnknownResourceRejected(t *testing.T) {
	svc, c := internalService(t)
	cfg, pool := baseConfig(t, svc.URL)
	e := startGateway(t, cfg, pool)

	conn := e.dial(t, withOrigin("https://example.test"))
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeAuth, Password: []byte("correct horse")})
	readFrame(t, conn) // AUTH_OK
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeRequest, RequestID: 9, ResourceID: "nope"})
	f := readFrame(t, conn)
	if f.Type != protocol.TypeRequestRejected || f.Reason != protocol.ReasonUnknownResource {
		t.Fatalf("want REQUEST_REJECTED(1), got %+v", f)
	}
	if got := c.welcome.Load(); got != 0 {
		t.Fatalf("internal service received %d requests", got)
	}
}

func TestInFlightLimitAndTimeout(t *testing.T) {
	svc, _ := internalService(t)
	cfg, pool := baseConfig(t, svc.URL)
	cfg.Limits = &Limits{InFlight: 2}
	cfg.Timeouts = &Timeouts{RequestSeconds: 1}
	e := startGateway(t, cfg, pool)

	conn := e.dial(t, withOrigin("https://example.test"))
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeAuth, Password: []byte("correct horse")})
	readFrame(t, conn)

	// Two in-flight /hang requests occupy the slots.
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeRequest, RequestID: 1, ResourceID: "hang"})
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeRequest, RequestID: 2, ResourceID: "hang"})
	// Third must be rejected with the over-limit reason.
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeRequest, RequestID: 3, ResourceID: "welcome"})
	f := readFrame(t, conn)
	if f.Type != protocol.TypeRequestRejected || f.Reason != protocol.ReasonOverInFlightLimit {
		t.Fatalf("want REQUEST_REJECTED(2), got %+v", f)
	}
	// Both hanging requests end in REQUEST_FAILED(timeout) after 1s.
	for range 2 {
		f := readFrame(t, conn)
		if f.Type != protocol.TypeRequestFailed || f.Reason != protocol.ReasonRequestTimeout {
			t.Fatalf("want REQUEST_FAILED(2), got %+v", f)
		}
	}
}

func TestDisconnectCancelsUpstream(t *testing.T) {
	svc, c := internalService(t)
	cfg, pool := baseConfig(t, svc.URL)
	e := startGateway(t, cfg, pool)

	conn := e.dial(t, withOrigin("https://example.test"))
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeAuth, Password: []byte("correct horse")})
	readFrame(t, conn)
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeRequest, RequestID: 1, ResourceID: "hang"})

	// Wait until the upstream request is actually in flight, then drop the
	// connection; the upstream must be canceled and never reported success
	// (CON-11/CON-13).
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && c.hang.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if c.hang.Load() != 1 {
		t.Fatal("upstream request never reached the internal service")
	}
	_ = conn.CloseNow()
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && c.canceled.Load() == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if got := c.canceled.Load(); got != 1 {
		t.Fatalf("upstream cancellations = %d, want 1", got)
	}
}

func TestRedirectNotFollowed(t *testing.T) {
	svc, c := internalService(t)
	cfg, pool := baseConfig(t, svc.URL)
	e := startGateway(t, cfg, pool)

	conn := e.dial(t, withOrigin("https://example.test"))
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeAuth, Password: []byte("correct horse")})
	readFrame(t, conn)
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeRequest, RequestID: 5, ResourceID: "redir"})
	head := readFrame(t, conn)
	if head.Type != protocol.TypeResponseHead || head.Status != http.StatusFound {
		t.Fatalf("want 302 head, got %+v", head)
	}
	// The redirect response body (Go writes an HTML hint) streams normally.
	for {
		f := readFrame(t, conn)
		if f.Type == protocol.TypeResponseEnd {
			break
		}
		if f.Type != protocol.TypeBodyChunk {
			t.Fatalf("want BODY_CHUNK or RESPONSE_END, got %+v", f)
		}
	}
	// The redirect target must never have been contacted.
	if got := c.never.Load(); got != 0 {
		t.Fatalf("redirect target hit %d times", got)
	}
}

func TestOriginRejected(t *testing.T) {
	svc, _ := internalService(t)
	cfg, pool := baseConfig(t, svc.URL)
	e := startGateway(t, cfg, pool)

	for _, tc := range []struct {
		name   string
		origin string
	}{
		{"missing origin", ""},
		{"wrong origin", "https://evil.example"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dialOpts := &websocket.DialOptions{
				HTTPClient: &http.Client{
					Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: e.pool}},
					Timeout:   5 * time.Second,
				},
			}
			if tc.origin != "" {
				dialOpts.HTTPHeader = http.Header{"Origin": []string{tc.origin}}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, resp, err := websocket.Dial(ctx, "wss://"+e.gwAddr+protocol.WSPath, dialOpts)
			if err == nil {
				t.Fatal("expected upgrade rejection")
			}
			if resp == nil || resp.StatusCode != http.StatusForbidden {
				t.Fatalf("want 403, got %+v", resp)
			}
		})
	}
}

func TestAuthTimeout(t *testing.T) {
	svc, _ := internalService(t)
	cfg, pool := baseConfig(t, svc.URL)
	cfg.Timeouts = &Timeouts{AuthSeconds: 1}
	e := startGateway(t, cfg, pool)

	conn := e.dial(t, withOrigin("https://example.test"))
	// Send nothing; the auth deadline must close with 4001.
	if code := awaitClose(t, conn); code != int(protocol.CloseAuthFailed) {
		t.Fatalf("close code = %d, want %d", code, protocol.CloseAuthFailed)
	}
}

func TestIdleTimeout(t *testing.T) {
	svc, _ := internalService(t)
	cfg, pool := baseConfig(t, svc.URL)
	cfg.Timeouts = &Timeouts{IdleSeconds: 1}
	e := startGateway(t, cfg, pool)

	conn := e.dial(t, withOrigin("https://example.test"))
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeAuth, Password: []byte("correct horse")})
	readFrame(t, conn)
	if code := awaitClose(t, conn); code != int(protocol.CloseIdleTimeout) {
		t.Fatalf("close code = %d, want %d", code, protocol.CloseIdleTimeout)
	}
}

func TestTextFrameRejected(t *testing.T) {
	svc, _ := internalService(t)
	cfg, pool := baseConfig(t, svc.URL)
	e := startGateway(t, cfg, pool)

	conn := e.dial(t, withOrigin("https://example.test"))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := conn.Write(ctx, websocket.MessageText, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	f := readFrame(t, conn)
	if f.Type != protocol.TypeProtocolError {
		t.Fatalf("want PROTOCOL_ERROR, got %+v", f)
	}
	if code := awaitClose(t, conn); code != int(protocol.CloseProtocolError) {
		t.Fatalf("close code = %d", code)
	}
}

func TestConfigRejectsNonLoopbackResource(t *testing.T) {
	svc, _ := internalService(t)
	cfg, _ := baseConfig(t, svc.URL)
	cfg.Resources = map[string]string{"evil": "http://10.0.0.5/x"}
	if err := cfg.validate(); err == nil {
		t.Fatal("expected non-loopback resource to be rejected")
	}
	cfg.Resources = map[string]string{"evil": "https://127.0.0.1/x"}
	if err := cfg.validate(); err == nil {
		t.Fatal("expected https resource to be rejected")
	}
}

func TestConfigRejectsInFlightOverWireLimit(t *testing.T) {
	svc, _ := internalService(t)
	cfg, _ := baseConfig(t, svc.URL)
	cfg.Limits = &Limits{InFlight: protocol.MaxInFlight + 1}
	if err := cfg.validate(); err == nil {
		t.Fatal("expected inFlight above wire limit to be rejected")
	}
}

// TestRequestIDReuse: a finished request's ID must be reusable, and the old
// entry's release must not touch the new one.
func TestRequestIDReuse(t *testing.T) {
	svc, c := internalService(t)
	cfg, pool := baseConfig(t, svc.URL)
	e := startGateway(t, cfg, pool)

	conn := e.dial(t, withOrigin("https://example.test"))
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeAuth, Password: []byte("correct horse")})
	readFrame(t, conn) // AUTH_OK

	drain := func() {
		for {
			f := readFrame(t, conn)
			if f.Type == protocol.TypeResponseEnd {
				return
			}
		}
	}
	for range 3 {
		writeFrame(t, conn, protocol.Frame{Type: protocol.TypeRequest, RequestID: 5, ResourceID: "welcome"})
		drain()
	}
	if got := c.welcome.Load(); got != 3 {
		t.Fatalf("welcome hits = %d, want 3", got)
	}

	// Same ID while still in flight must be a protocol error.
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeRequest, RequestID: 6, ResourceID: "slow"})
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeRequest, RequestID: 6, ResourceID: "fast"})
	f := readFrame(t, conn)
	if f.Type != protocol.TypeProtocolError || f.Reason != protocol.ReasonDuplicateRequestID {
		t.Fatalf("want PROTOCOL_ERROR(4), got %+v", f)
	}
}

// TestInterleavedResponses: two in-flight requests complete out of order and
// responses stay correlated by request ID.
func TestInterleavedResponses(t *testing.T) {
	svc, _ := internalService(t)
	cfg, pool := baseConfig(t, svc.URL)
	e := startGateway(t, cfg, pool)

	conn := e.dial(t, withOrigin("https://example.test"))
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeAuth, Password: []byte("correct horse")})
	readFrame(t, conn)

	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeRequest, RequestID: 1, ResourceID: "slow"})
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeRequest, RequestID: 2, ResourceID: "fast"})

	ends := map[uint32]int{}
	bodies := map[uint32][]byte{}
	var endOrder []uint32
	for len(ends) < 2 {
		f := readFrame(t, conn)
		switch f.Type {
		case protocol.TypeBodyChunk:
			bodies[f.RequestID] = append(bodies[f.RequestID], f.Body...)
		case protocol.TypeResponseEnd:
			ends[f.RequestID]++
			endOrder = append(endOrder, f.RequestID)
		case protocol.TypeResponseHead:
		default:
			t.Fatalf("unexpected frame %+v", f)
		}
	}
	if ends[1] != 1 || ends[2] != 1 {
		t.Fatalf("terminal frames: %v", ends)
	}
	// 断言实际顺序：后发的 fast（rid 2）必须先完成。
	if len(endOrder) != 2 || endOrder[0] != 2 || endOrder[1] != 1 {
		t.Fatalf("completion order = %v, want [2 1]", endOrder)
	}
	if string(bodies[2]) != "fast body" || string(bodies[1]) != "slow body" {
		t.Fatalf("bodies misrouted: %q / %q", bodies[1], bodies[2])
	}
}

// TestNoFramesAfterTerminal：用确定阻塞的 fixture（部分响应后等待取消），
// 不依赖滴流恰好撞上定时器；收到超时终态后立即复用同一 ID，验证没有旧帧串入。
func TestNoFramesAfterTerminal(t *testing.T) {
	svc, _ := internalService(t)
	cfg, pool := baseConfig(t, svc.URL)
	cfg.Timeouts = &Timeouts{RequestSeconds: 1, IdleSeconds: 30}
	e := startGateway(t, cfg, pool)

	conn := e.dial(t, withOrigin("https://example.test"))
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeAuth, Password: []byte("correct horse")})
	readFrame(t, conn)

	// /partial：先发 HEAD + 一个 BODY_CHUNK，然后阻塞直至上游被取消。
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeRequest, RequestID: 7, ResourceID: "partial"})
	head := readFrame(t, conn)
	if head.Type != protocol.TypeResponseHead {
		t.Fatalf("want head, got %+v", head)
	}
	chunk := readFrame(t, conn)
	if chunk.Type != protocol.TypeBodyChunk {
		t.Fatalf("want chunk, got %+v", chunk)
	}
	// 1s 请求定时器触发：终态必须是 REQUEST_FAILED(2)。
	for {
		f := readFrame(t, conn)
		if f.Type == protocol.TypeRequestFailed && f.RequestID == 7 && f.Reason == protocol.ReasonRequestTimeout {
			break
		}
		if f.Type != protocol.TypeBodyChunk {
			t.Fatalf("unexpected frame %+v", f)
		}
	}

	// 终态后立刻复用同一 ID：新请求必须完整、干净地完成。
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeRequest, RequestID: 7, ResourceID: "welcome"})
	head2 := readFrame(t, conn)
	if head2.Type != protocol.TypeResponseHead || head2.Status != 200 {
		t.Fatalf("reused-ID request head: %+v", head2)
	}
	var body []byte
	for {
		f := readFrame(t, conn)
		if f.Type == protocol.TypeBodyChunk && f.RequestID == 7 {
			body = append(body, f.Body...)
			continue
		}
		if f.Type == protocol.TypeResponseEnd && f.RequestID == 7 {
			break
		}
		t.Fatalf("unexpected frame after reuse: %+v", f)
	}
	if string(body) != "hello from internal" {
		t.Fatalf("reused-ID body = %q", body)
	}
}

// The writer is deliberately stalled on request 1's terminal frame. A second
// request reuses the ID before the first frame is exposed; FIFO must still put
// the old terminal before every frame from the reused ID.
func TestImmediateRequestIDReuseWireOrder(t *testing.T) {
	svc, c := internalService(t)
	cfg, pool := baseConfig(t, svc.URL)
	stalled := make(chan struct{})
	release := make(chan struct{})
	e := startGatewaySetup(t, cfg, pool, func(srv *Server) {
		srv.sessionWriter = func(sess *session) {
			sess.writeFn = func(ctx context.Context, msg []byte) error {
				frame, err := protocol.Decode(msg)
				if err == nil && frame.Type == protocol.TypeResponseEnd && frame.RequestID == 7 {
					select {
					case <-stalled:
					default:
						close(stalled)
					}
					select {
					case <-release:
					case <-ctx.Done():
						return ctx.Err()
					}
				}
				return sess.conn.Write(ctx, websocket.MessageBinary, msg)
			}
		}
	})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()

	conn := e.dial(t, withOrigin("https://example.test"))
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeAuth, Password: []byte("correct horse")})
	readFrame(t, conn)
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeRequest, RequestID: 7, ResourceID: "welcome"})
	if f := readFrame(t, conn); f.Type != protocol.TypeResponseHead {
		t.Fatalf("first head: %+v", f)
	}
	if f := readFrame(t, conn); f.Type != protocol.TypeBodyChunk || string(f.Body) != "hello from internal" {
		t.Fatalf("first body: %+v", f)
	}
	select {
	case <-c.welcomeHits: // consume the first fixture arrival
	case <-time.After(2 * time.Second):
		t.Fatal("first request did not reach the fixture")
	}
	select {
	case <-stalled:
	case <-time.After(5 * time.Second):
		t.Fatal("writer did not stall on first terminal frame")
	}

	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeRequest, RequestID: 7, ResourceID: "welcome"})
	select {
	case <-c.welcomeHits:
	case <-time.After(5 * time.Second):
		t.Fatal("reused request ID was not admitted upstream")
	}
	close(release)
	if f := readFrame(t, conn); f.Type != protocol.TypeResponseEnd || f.RequestID != 7 {
		t.Fatalf("first terminal must be visible before reused frames: %+v", f)
	}
	if f := readFrame(t, conn); f.Type != protocol.TypeResponseHead || f.RequestID != 7 {
		t.Fatalf("reused request head: %+v", f)
	}
	if f := readFrame(t, conn); f.Type != protocol.TypeBodyChunk || string(f.Body) != "hello from internal" {
		t.Fatalf("reused request body: %+v", f)
	}
	if f := readFrame(t, conn); f.Type != protocol.TypeResponseEnd || f.RequestID != 7 {
		t.Fatalf("reused request terminal: %+v", f)
	}
}

// TestPartialBodyDisconnect: disconnect mid-body cancels the upstream and
// never reports success (CON-11/CON-13).
func TestPartialBodyDisconnect(t *testing.T) {
	svc, c := internalService(t)
	cfg, pool := baseConfig(t, svc.URL)
	e := startGateway(t, cfg, pool)

	conn := e.dial(t, withOrigin("https://example.test"))
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeAuth, Password: []byte("correct horse")})
	readFrame(t, conn)
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeRequest, RequestID: 1, ResourceID: "partial"})

	// Read the head and the partial chunk, then drop the connection.
	head := readFrame(t, conn)
	if head.Type != protocol.TypeResponseHead {
		t.Fatalf("want head, got %+v", head)
	}
	chunk := readFrame(t, conn)
	if chunk.Type != protocol.TypeBodyChunk {
		t.Fatalf("want body chunk, got %+v", chunk)
	}
	_ = conn.CloseNow()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && c.canceled.Load() == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if got := c.canceled.Load(); got != 1 {
		t.Fatalf("upstream cancellations = %d, want 1", got)
	}
}

// TestSlowClientDropped：确定性背压——测试接缝让第 N 次写阻塞直至释放，
// 断言服务端放弃该连接、取消上游（服务端清理实证），客户端读到异常关闭。
func TestSlowClientDropped(t *testing.T) {
	svc, c := internalService(t)
	cfg, pool := baseConfig(t, svc.URL)
	cfg.Timeouts = &Timeouts{IdleSeconds: 30} // 隔离空闲计时，只考察写阻塞路径

	stalled := make(chan struct{})
	writeErr := make(chan error, 1)
	sessionDone := make(chan *session, 1)
	var writes atomic.Int32
	e := startGatewaySetup(t, cfg, pool, func(srv *Server) {
		srv.sessionWriter = func(sess *session) {
			sessionDone <- sess
			sess.writeTimeout = 300 * time.Millisecond
			sess.writeFn = func(ctx context.Context, msg []byte) error {
				if writes.Add(1) <= 3 { // AUTH_OK、HEAD、第一块真实写入
					return sess.conn.Write(ctx, websocket.MessageBinary, msg)
				}
				close(stalled)
				<-ctx.Done()
				writeErr <- ctx.Err()
				return ctx.Err()
			}
		}
	})

	conn := e.dial(t, withOrigin("https://example.test"))
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeAuth, Password: []byte("correct horse")})
	readFrame(t, conn)
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeRequest, RequestID: 1, ResourceID: "slowbody"})

	head := readFrame(t, conn)
	if head.Type != protocol.TypeResponseHead {
		t.Fatalf("want head, got %+v", head)
	}
	first := readFrame(t, conn)
	if first.Type != protocol.TypeBodyChunk {
		t.Fatalf("want first chunk, got %+v", first)
	}

	// 下一次写必须在 production write deadline 到期；writer seam 仅等待
	// writeLoop 传入的 ctx，不使用 sleep 或手动释放信号。
	select {
	case <-stalled:
	case <-time.After(5 * time.Second):
		t.Fatal("writer did not reach the blocked write")
	}
	select {
	case err := <-writeErr:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("blocked writer error = %v, want DeadlineExceeded", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("production write deadline did not expire")
	}
	sess := <-sessionDone
	if !sess.waitDone(5 * time.Second) {
		t.Fatal("session did not finish after write deadline")
	}
	select {
	case <-c.slowCanceled:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream fixture did not observe cancellation")
	}
	if got := c.canceled.Load(); got != 1 {
		t.Fatalf("server-side upstream cancellations = %d, want 1", got)
	}
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _, err := conn.Read(ctx)
		cancel()
		if err != nil {
			if code := websocket.CloseStatus(err); code >= 4000 && code <= 4999 {
				t.Fatalf("slow client got clean close %d, want abnormal drop", code)
			}
			break
		}
	}
}

// A peer that never reads/acknowledges the WebSocket close frame must not hold
// the server past its single absolute close budget.
func TestCloseHandshakeWithoutPeerAckBounded(t *testing.T) {
	svc, _ := internalService(t)
	cfg, pool := baseConfig(t, svc.URL)
	ready := make(chan *session, 1)
	e := startGatewaySetup(t, cfg, pool, func(srv *Server) {
		srv.sessionWriter = func(sess *session) { ready <- sess }
	})
	conn := e.dial(t, withOrigin("https://example.test"))
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeAuth, Password: []byte("correct horse")})
	readFrame(t, conn)
	sess := <-ready
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	if err := conn.Write(ctx, websocket.MessageText, []byte("invalid")); err != nil {
		cancel()
		t.Fatalf("send close trigger: %v", err)
	}
	cancel()

	// Deliberately do not call conn.Read before checking done: the client must
	// not acknowledge the server's close frame to make this test pass.
	start := time.Now()
	if !sess.waitDone(5 * time.Second) {
		t.Fatal("server session did not finish within the bounded close budget")
	}
	if elapsed := time.Since(start); elapsed >= 5*time.Second {
		t.Fatalf("session completion took %s, exceeded shutdown budget", elapsed)
	}
}

// Graceful close starts while a transport write is stalled. The session's
// close deadline cancels that write, aborts the transport, cancels the fixture,
// and signals completion without the client closing first.
func TestGracefulCloseDeadlineAbortsStalledWrite(t *testing.T) {
	svc, c := internalService(t)
	cfg, pool := baseConfig(t, svc.URL)
	cfg.Timeouts = &Timeouts{IdleSeconds: 30}
	stalled := make(chan struct{})
	sessionReady := make(chan *session, 1)
	var writes atomic.Int32
	e := startGatewaySetup(t, cfg, pool, func(srv *Server) {
		srv.sessionWriter = func(sess *session) {
			sessionReady <- sess
			sess.writeTimeout = 10 * time.Second
			sess.writeFn = func(ctx context.Context, msg []byte) error {
				if writes.Add(1) <= 3 {
					return sess.conn.Write(ctx, websocket.MessageBinary, msg)
				}
				close(stalled)
				<-ctx.Done()
				return ctx.Err()
			}
		}
	})

	conn := e.dial(t, withOrigin("https://example.test"))
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeAuth, Password: []byte("correct horse")})
	readFrame(t, conn)
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeRequest, RequestID: 3, ResourceID: "slowbody"})
	if frame := readFrame(t, conn); frame.Type != protocol.TypeResponseHead {
		t.Fatalf("want response head, got %+v", frame)
	}
	if frame := readFrame(t, conn); frame.Type != protocol.TypeBodyChunk {
		t.Fatalf("want first body chunk, got %+v", frame)
	}
	select {
	case <-stalled:
	case <-time.After(5 * time.Second):
		t.Fatal("writer did not stall")
	}

	// Malformed text starts graceful protocol shutdown while the body write is
	// already blocked. Do not close the client to trigger server cleanup.
	writeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	if err := conn.Write(writeCtx, websocket.MessageText, []byte("invalid")); err != nil {
		cancel()
		t.Fatalf("send protocol error trigger: %v", err)
	}
	cancel()
	sess := <-sessionReady
	if !sess.waitDone(6 * time.Second) {
		t.Fatal("session did not complete after graceful-close drain deadline")
	}
	select {
	case <-c.slowCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream fixture did not observe graceful-close cancellation")
	}
	readCtx, readCancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, _, err := conn.Read(readCtx)
	readCancel()
	if err == nil {
		t.Fatal("transport remained open after graceful-close deadline")
	}
}

// TestServerShutdownCancelsUpstreams: cancelling the server context tears
// down live sessions and their upstream requests.
func TestServerShutdownCancelsUpstreams(t *testing.T) {
	svc, c := internalService(t)
	cfg, caPool := baseConfig(t, svc.URL)
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(cfg, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	ln, err := srv.Listen()
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx, ln) }()

	e := &env{gwAddr: ln.Addr().String(), pool: caPool}
	conn := e.dial(t, withOrigin("https://example.test"))
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeAuth, Password: []byte("correct horse")})
	readFrame(t, conn)
	writeFrame(t, conn, protocol.Frame{Type: protocol.TypeRequest, RequestID: 1, ResourceID: "hang"})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && c.hang.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if c.hang.Load() != 1 {
		t.Fatal("upstream never reached internal service")
	}

	cancel() // shutdown
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("Serve returned %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after shutdown")
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && c.canceled.Load() == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if got := c.canceled.Load(); got != 1 {
		t.Fatalf("upstream cancellations after shutdown = %d, want 1", got)
	}
	_ = conn.CloseNow()
}
