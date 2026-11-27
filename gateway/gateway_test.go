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
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mintpix/nasws/protocol"
	"github.com/coder/websocket"
)

// ---------- test infrastructure ----------

type counters struct {
	welcome  atomic.Int64
	redirect atomic.Int64
	never    atomic.Int64
	canceled atomic.Int64
	hang     atomic.Int64
}

func internalService(t *testing.T) (*httptest.Server, *counters) {
	t.Helper()
	c := &counters{}
	mux := http.NewServeMux()
	mux.HandleFunc("/welcome", func(w http.ResponseWriter, r *http.Request) {
		c.welcome.Add(1)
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
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		c.redirect.Add(1)
		http.Redirect(w, r, "/never", http.StatusFound)
	})
	mux.HandleFunc("/never", func(w http.ResponseWriter, r *http.Request) {
		c.never.Add(1)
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
			"welcome": internalURL + "/welcome",
			"big":     internalURL + "/big",
			"redir":   internalURL + "/redirect",
			"hang":    internalURL + "/hang",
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
}

func startGateway(t *testing.T, cfg *Config, pool *x509.CertPool) *env {
	t.Helper()
	if err := cfg.validate(); err != nil {
		t.Fatalf("config invalid: %v", err)
	}
	srv := NewServer(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	ln, err := srv.Listen()
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ctx, ln) }()
	t.Cleanup(cancel)
	return &env{gwAddr: ln.Addr().String(), pool: pool}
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
	for i := 0; i < 2; i++ {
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
		t.Fatalf("upstream cancelations = %d, want 1", got)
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
