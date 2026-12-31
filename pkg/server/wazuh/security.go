package wazuh

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const encPrefix = "enc:v1:"

// DeriveEncryptionKey derives a 32-byte AES-256 key from a passphrase.
func DeriveEncryptionKey(masterSecret string) [32]byte {
	return sha256.Sum256([]byte("alcazaba-wazuh-settings-v1|" + masterSecret))
}

// EncryptSecret encrypts plaintext with AES-256-GCM and encodes it with enc:v1: prefix.
func EncryptSecret(plaintext string, key [32]byte) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	if strings.HasPrefix(plaintext, encPrefix) {
		return plaintext, nil
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", fmt.Errorf("wazuh: init cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("wazuh: init gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("wazuh: generate nonce: %w", err)
	}
	ciphertext := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return encPrefix + base64.StdEncoding.EncodeToString(ciphertext), nil
}

// DecryptSecret decrypts an enc:v1:-prefixed secret encrypted by EncryptSecret.
// Unprefixed values are returned as-is for backward compatibility with env values.
func DecryptSecret(stored string, key [32]byte) (string, error) {
	if stored == "" {
		return "", nil
	}
	if !strings.HasPrefix(stored, encPrefix) {
		return stored, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, encPrefix))
	if err != nil {
		return "", fmt.Errorf("wazuh: decode secret: %w", err)
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", fmt.Errorf("wazuh: init cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("wazuh: init gcm: %w", err)
	}
	nonceSize := gcm.NonceSize()
	if len(raw) < nonceSize {
		return "", errors.New("wazuh: ciphertext too short")
	}
	nonce, ciphertext := raw[:nonceSize], raw[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", fmt.Errorf("wazuh: decrypt secret: %w", err)
	}
	return string(plaintext), nil
}

// MaskSecret returns a safe preview that never reveals the full secret.
func MaskSecret(secret string) string {
	if secret == "" {
		return ""
	}
	if len(secret) <= 8 {
		return "****"
	}
	return secret[:4] + "..." + secret[len(secret)-4:]
}

var secretLogPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(authorization\s*[:=]\s*(?:bearer|basic)\s+)[^\s"',]+`),
	regexp.MustCompile(`(?i)(x-wazuh-token\s*[:=]\s*)[^\s"',]+`),
	regexp.MustCompile(`(?i)(x-api-key\s*[:=]\s*)[^\s"',]+`),
	regexp.MustCompile(`(?i)(password\s*[:=]\s*["']?)[^\s"',]+`),
	regexp.MustCompile(`(?i)(secret\s*[:=]\s*["']?)[^\s"',]+`),
	regexp.MustCompile(`(?i)(token\s*[:=]\s*["']?)[^\s"',]+`),
}

// RedactSecrets strips tokens, passwords, and authorization headers from log/error strings.
func RedactSecrets(msg string, knownSecrets ...string) string {
	out := msg
	for _, s := range knownSecrets {
		if len(s) >= 6 {
			out = strings.ReplaceAll(out, s, "[REDACTED]")
		}
	}
	for _, re := range secretLogPatterns {
		out = re.ReplaceAllString(out, "${1}[REDACTED]")
	}
	return out
}

// ConstantTimeTokenEqual compares two tokens in constant time using SHA-256 digests.
func ConstantTimeTokenEqual(provided, expected string) bool {
	if provided == "" || expected == "" {
		return false
	}
	h1 := sha256.Sum256([]byte(provided))
	h2 := sha256.Sum256([]byte(expected))
	return subtle.ConstantTimeCompare(h1[:], h2[:]) == 1
}

// GenerateSecureToken creates a cryptographically random hex token of numBytes bytes.
func GenerateSecureToken(numBytes int) (string, error) {
	if numBytes < 16 {
		numBytes = 32
	}
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("wazuh: generate token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// cloudMetadataPrefixes are blocked unconditionally to prevent SSRF against instance metadata.
var cloudMetadataPrefixes = []netip.Prefix{
	netip.MustParsePrefix("169.254.169.254/32"),
	netip.MustParsePrefix("100.100.100.200/32"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
}

// IsBlockedSSRFAddr reports whether an IP address is disallowed for outbound Wazuh requests.
func IsBlockedSSRFAddr(addr netip.Addr, allowLoopback bool) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return true
	}
	for _, p := range cloudMetadataPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	if addr.IsLoopback() && !allowLoopback {
		return true
	}
	return false
}

// ValidateOutboundURL validates URL scheme, rejects embedded credentials, and checks SSRF IP rules.
func ValidateOutboundURL(rawURL string, allowLoopback bool) (*url.URL, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, errors.New("URL is empty")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("unsupported URL scheme %q (must be http or https)", u.Scheme)
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("URL must include a hostname")
	}
	if u.User != nil {
		return nil, errors.New("embedded credentials in URL are not allowed")
	}
	host := u.Hostname()
	if strings.EqualFold(host, "metadata.google.internal") || strings.EqualFold(host, "metadata.goog") {
		return nil, fmt.Errorf("host %q is blocked by SSRF policy", host)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if IsBlockedSSRFAddr(ip, allowLoopback) {
			return nil, fmt.Errorf("address %s is blocked by SSRF policy", ip.String())
		}
	} else if strings.EqualFold(host, "localhost") && !allowLoopback {
		return nil, errors.New("loopback hostname localhost is blocked by SSRF policy")
	}
	return u, nil
}

// TLSOptions configures TLS/mTLS for outbound Wazuh connections.
type TLSOptions struct {
	CACertPEM          string
	ClientCertPEM      string
	ClientKeyPEM       string
	InsecureSkipVerify bool
	AllowLoopback      bool
	Timeout            time.Duration
}

// BuildTLSConfig creates a hardened TLS 1.2+ config supporting custom CA and mTLS client certs.
func BuildTLSConfig(opts TLSOptions) (*tls.Config, error) {
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: opts.InsecureSkipVerify,
	}
	if ca := strings.TrimSpace(opts.CACertPEM); ca != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM([]byte(ca)) {
			return nil, errors.New("wazuh: failed to parse custom CA certificate PEM")
		}
		tlsCfg.RootCAs = pool
	}
	certPEM := strings.TrimSpace(opts.ClientCertPEM)
	keyPEM := strings.TrimSpace(opts.ClientKeyPEM)
	if certPEM != "" || keyPEM != "" {
		if certPEM == "" || keyPEM == "" {
			return nil, errors.New("wazuh: both client certificate and client key PEM are required for mTLS")
		}
		cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
		if err != nil {
			return nil, fmt.Errorf("wazuh: load mTLS client key pair: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	return tlsCfg, nil
}

// NewSafeHTTPClient builds an HTTP client with SSRF dial-time protection (anti DNS-rebinding)
// and optional custom CA / mTLS configuration.
func NewSafeHTTPClient(opts TLSOptions) (*http.Client, error) {
	tlsCfg, err := BuildTLSConfig(opts)
	if err != nil {
		return nil, err
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			host, _, splitErr := net.SplitHostPort(address)
			if splitErr != nil {
				return fmt.Errorf("ssrf guard: invalid address %q: %w", address, splitErr)
			}
			addr, parseErr := netip.ParseAddr(host)
			if parseErr != nil {
				return fmt.Errorf("ssrf guard: non-IP dial target %q", host)
			}
			if IsBlockedSSRFAddr(addr, opts.AllowLoopback) {
				return fmt.Errorf("ssrf guard: blocked outbound connection to %s", addr.String())
			}
			return nil
		},
	}
	transport := &http.Transport{
		Proxy:               nil, // never route through ambient proxy to bypass SSRF checks
		DialContext:         dialer.DialContext,
		TLSClientConfig:     tlsCfg,
		MaxIdleConns:        20,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			if _, err := ValidateOutboundURL(req.URL.String(), opts.AllowLoopback); err != nil {
				return fmt.Errorf("redirect blocked: %w", err)
			}
			return nil
		},
	}, nil
}

// ReplayGuard prevents replay attacks on HMAC-signed webhook requests using a
// bounded cache of seen signatures/nonces within a ±5 minute timestamp skew window.
type ReplayGuard struct {
	mu      sync.Mutex
	seen    map[string]time.Time
	maxSkew time.Duration
	maxSize int
}

func NewReplayGuard(maxSkew time.Duration, maxSize int) *ReplayGuard {
	if maxSkew <= 0 {
		maxSkew = 5 * time.Minute
	}
	if maxSize <= 0 {
		maxSize = 10_000
	}
	return &ReplayGuard{
		seen:    make(map[string]time.Time),
		maxSkew: maxSkew,
		maxSize: maxSize,
	}
}

// Check validates timestamp freshness and records nonce/signature to reject replays.
func (g *ReplayGuard) Check(tsRaw, key string, now time.Time) error {
	if tsRaw != "" {
		ts, err := parseUnixOrRFC3339(tsRaw)
		if err != nil {
			return fmt.Errorf("invalid X-Wazuh-Timestamp: %w", err)
		}
		diff := now.Sub(ts)
		if diff < 0 {
			diff = -diff
		}
		if diff > g.maxSkew {
			return errors.New("request timestamp outside allowed skew window")
		}
	}
	if key == "" {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if exp, exists := g.seen[key]; exists && now.Before(exp) {
		return errors.New("replayed request detected")
	}
	if len(g.seen) >= g.maxSize {
		for k, exp := range g.seen {
			if !now.Before(exp) {
				delete(g.seen, k)
			}
		}
		if len(g.seen) >= g.maxSize {
			g.seen = make(map[string]time.Time)
		}
	}
	g.seen[key] = now.Add(g.maxSkew)
	return nil
}

func parseUnixOrRFC3339(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if secs, err := strconv.ParseInt(raw, 10, 64); err == nil {
		if secs > 1_000_000_000_000 {
			return time.UnixMilli(secs), nil
		}
		return time.Unix(secs, 0), nil
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t, nil
	}
	return time.Parse(time.RFC3339, raw)
}

// ComputeHMACSignature computes sha256=<hex> over "<timestamp>.<body>" (or <body> if ts is empty).
func ComputeHMACSignature(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	if timestamp != "" {
		_, _ = mac.Write([]byte(timestamp))
		_, _ = mac.Write([]byte("."))
	}
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifyHMACSignature verifies X-Wazuh-Signature in constant time.
func VerifyHMACSignature(secret, timestamp, signature string, body []byte) bool {
	if secret == "" || signature == "" {
		return false
	}
	sig := strings.TrimSpace(signature)
	if !strings.HasPrefix(strings.ToLower(sig), "sha256=") {
		sig = "sha256=" + sig
	}
	expected := ComputeHMACSignature(secret, timestamp, body)
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(sig)), []byte(strings.ToLower(expected))) == 1 {
		return true
	}
	return false
}

// RateLimiter is a simple thread-safe token bucket limiter.
type RateLimiter struct {
	mu           sync.Mutex
	tokens       float64
	maxTokens    float64
	refillPerSec float64
	lastRefill   time.Time
}

func NewRateLimiter(perMinute int) *RateLimiter {
	if perMinute <= 0 {
		perMinute = 600
	}
	return &RateLimiter{
		tokens:       float64(perMinute),
		maxTokens:    float64(perMinute),
		refillPerSec: float64(perMinute) / 60.0,
		lastRefill:   time.Now(),
	}
}

func (rl *RateLimiter) UpdateLimit(perMinute int) {
	if perMinute <= 0 {
		perMinute = 600
	}
	rl.mu.Lock()
	rl.maxTokens = float64(perMinute)
	rl.refillPerSec = float64(perMinute) / 60.0
	if rl.tokens > rl.maxTokens {
		rl.tokens = rl.maxTokens
	}
	rl.mu.Unlock()
}

func (rl *RateLimiter) Allow() bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	elapsed := now.Sub(rl.lastRefill).Seconds()
	if elapsed > 0 {
		rl.tokens += elapsed * rl.refillPerSec
		if rl.tokens > rl.maxTokens {
			rl.tokens = rl.maxTokens
		}
		rl.lastRefill = now
	}
	if rl.tokens < 1.0 {
		return false
	}
	rl.tokens -= 1.0
	return true
}

// VerifyIngestRequest validates dedicated token auth, optional HMAC signature, and anti-replay.
func VerifyIngestRequest(cfg Config, replay *ReplayGuard, providedToken, signature, timestamp, nonce string, body []byte) (int, error) {
	if !cfg.Enabled || !cfg.IngestEnabled {
		return http.StatusServiceUnavailable, errors.New("wazuh ingestion is disabled")
	}
	if cfg.IngestToken == "" {
		return http.StatusUnauthorized, errors.New("wazuh ingest token is not configured or has been revoked")
	}
	if !ConstantTimeTokenEqual(providedToken, cfg.IngestToken) {
		return http.StatusUnauthorized, errors.New("invalid wazuh ingest token")
	}
	if cfg.RequireHMAC || (signature != "" && cfg.IngestHMACSecret != "") {
		if cfg.IngestHMACSecret == "" {
			return http.StatusUnauthorized, errors.New("wazuh HMAC secret is not configured")
		}
		if signature == "" {
			return http.StatusUnauthorized, errors.New("missing X-Wazuh-Signature header")
		}
		if !VerifyHMACSignature(cfg.IngestHMACSecret, timestamp, signature, body) {
			return http.StatusUnauthorized, errors.New("invalid X-Wazuh-Signature")
		}
		if replay != nil {
			replayKey := nonce
			if replayKey == "" {
				replayKey = signature
			}
			if err := replay.Check(timestamp, replayKey, time.Now()); err != nil {
				return http.StatusUnauthorized, err
			}
		}
	} else if timestamp != "" && replay != nil {
		if err := replay.Check(timestamp, nonce, time.Now()); err != nil {
			return http.StatusUnauthorized, err
		}
	}
	return http.StatusOK, nil
}
