// Package gateway implements the nasws TLS + WSS ingress: authentication and
// a restricted bridge between WebSocket clients and allowlisted loopback HTTP
// resources. Security boundaries: nasws/protocol/README.md and the project spec.
package gateway

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Mintpix/nasws/protocol"
)

// Fixed wire limits re-declared for config validation use.
const (
	protocolMaxCredential = protocol.MaxCredential
	protocolMaxInFlight   = protocol.MaxInFlight
)

// Runtime defaults (may be overridden by config within wire limits).
const (
	DefaultInFlight       = 8
	DefaultAuthSeconds    = 10
	DefaultIdleSeconds    = 60
	DefaultRequestSeconds = 30
	MaxAuthSeconds        = 60
	MaxIdleSeconds        = 600
	MaxRequestSeconds     = 600
	sendQueueCapacity     = 64
)

// writeTimeoutSeconds is a package variable so tests can shrink it when
// exercising slow-client teardown.
var writeTimeoutSeconds = 10 * time.Second

// TLSFiles points at the PEM cert chain and private key. Secrets stay out of
// the config file itself (passwordFile is read at runtime).
type TLSFiles struct {
	CertFile string `json:"certFile"`
	KeyFile  string `json:"keyFile"`
}

// Limits are runtime settings; each must stay within the fixed wire limits
// in the protocol package.
type Limits struct {
	InFlight int `json:"inFlight"`
}

// Timeouts are runtime settings in seconds.
type Timeouts struct {
	AuthSeconds    int `json:"authSeconds"`
	IdleSeconds    int `json:"idleSeconds"`
	RequestSeconds int `json:"requestSeconds"`
}

// Config mirrors config.example.json. Use Load to read and validate from
// disk, or construct directly in tests and call Validate.
type Config struct {
	Listen         string            `json:"listen"`
	TLS            *TLSFiles         `json:"tls"`
	PasswordFile   string            `json:"passwordFile"`
	AllowedOrigins []string          `json:"allowedOrigins"`
	Resources      map[string]string `json:"resources"`
	Limits         *Limits           `json:"limits"`
	Timeouts       *Timeouts         `json:"timeouts"`

	// Resolved by Load/validate (not part of the JSON shape).
	Password     []byte
	TLSCert      *tls.Certificate
	resourceURLs map[string]*url.URL // parsed loopback targets
	InFlight     int
	AuthTime     uint
	IdleTime     uint
	ReqTime      uint
}

// Load reads a JSON config file and validates it. Deployment rule: the listen
// port must be explicit (0 is rejected here; tests may use it via direct
// construction).
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	cfg := &Config{}
	if err := dec.Decode(cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	_, portStr, _ := net.SplitHostPort(cfg.Listen)
	if p, _ := strconv.Atoi(portStr); p == 0 {
		return nil, fmt.Errorf("listen port must be explicit, got %q", portStr)
	}
	return cfg, nil
}

// validate fills defaults and rejects missing or illegal settings.
func (c *Config) validate() error {
	host, portStr, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return fmt.Errorf("listen must be host:port, got %q", c.Listen)
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil {
		return fmt.Errorf("listen host must be an explicit IPv4 address, got %q", host)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("listen port invalid: %q", portStr)
	}
	if c.TLS == nil || c.TLS.CertFile == "" || c.TLS.KeyFile == "" {
		return fmt.Errorf("tls.certFile and tls.keyFile are required (no plaintext mode)")
	}
	cert, err := tls.LoadX509KeyPair(c.TLS.CertFile, c.TLS.KeyFile)
	if err != nil {
		return fmt.Errorf("load tls keypair: %w", err)
	}
	c.TLSCert = &cert

	if c.PasswordFile == "" {
		return fmt.Errorf("passwordFile is required")
	}
	raw, err := os.ReadFile(c.PasswordFile)
	if err != nil {
		return fmt.Errorf("read passwordFile: %w", err)
	}
	pw := []byte(strings.TrimRight(string(raw), "\r\n"))
	if len(pw) == 0 {
		return fmt.Errorf("passwordFile must contain a non-empty password")
	}
	if len(pw) > protocolMaxCredential {
		return fmt.Errorf("password longer than wire limit %d", protocolMaxCredential)
	}
	c.Password = pw

	c.resourceURLs = make(map[string]*url.URL, len(c.Resources))
	if len(c.Resources) == 0 {
		return fmt.Errorf("at least one resource mapping is required")
	}
	for id, rawURL := range c.Resources {
		u, err := url.Parse(rawURL)
		if err != nil {
			return fmt.Errorf("resource %s: not a valid URL: %w", id, err)
		}
		if u.Scheme != "http" {
			return fmt.Errorf("resource %s: internal services are loopback-only http, got %s", id, u.Scheme)
		}
		// Literal loopback IP only (127.0.0.0/8, ::1): a hostname — even
		// "localhost" — could resolve differently and must never be trusted
		// for internal traffic.
		ip := net.ParseIP(u.Hostname())
		if ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("resource %s: target must be a literal loopback IP, got %q", id, u.Hostname())
		}
		c.resourceURLs[id] = u
	}

	for _, o := range c.AllowedOrigins {
		u, err := url.Parse(o)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("allowedOrigins entry must be an absolute origin, got %q", o)
		}
	}

	c.InFlight = DefaultInFlight
	if c.Limits != nil && c.Limits.InFlight != 0 {
		if c.Limits.InFlight < 1 {
			return fmt.Errorf("limits.inFlight must be >= 1")
		}
		if c.Limits.InFlight > protocolMaxInFlight {
			return fmt.Errorf("limits.inFlight %d exceeds fixed wire limit %d", c.Limits.InFlight, protocolMaxInFlight)
		}
		c.InFlight = c.Limits.InFlight
	}

	c.AuthTime, c.IdleTime, c.ReqTime = DefaultAuthSeconds, DefaultIdleSeconds, DefaultRequestSeconds
	if c.Timeouts != nil {
		check := func(v, def, max int, name string) (int, error) {
			if v == 0 {
				return def, nil
			}
			if v < 1 || v > max {
				return 0, fmt.Errorf("timeouts.%s must be in 1..%d seconds, got %d", name, max, v)
			}
			return v, nil
		}
		var v int
		if v, err = check(c.Timeouts.AuthSeconds, DefaultAuthSeconds, MaxAuthSeconds, "authSeconds"); err != nil {
			return err
		}
		c.AuthTime = uint(v)
		if v, err = check(c.Timeouts.IdleSeconds, DefaultIdleSeconds, MaxIdleSeconds, "idleSeconds"); err != nil {
			return err
		}
		c.IdleTime = uint(v)
		if v, err = check(c.Timeouts.RequestSeconds, DefaultRequestSeconds, MaxRequestSeconds, "requestSeconds"); err != nil {
			return err
		}
		c.ReqTime = uint(v)
	}
	return nil
}
