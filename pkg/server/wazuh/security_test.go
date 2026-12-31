package wazuh

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestSecurity_EncryptDecryptAndRedact(t *testing.T) {
	key := DeriveEncryptionKey("test-master-secret-key")
	plain := "super-secret-wazuh-password-2026"
	enc, err := EncryptSecret(plain, key)
	if err != nil {
		t.Fatalf("EncryptSecret: %v", err)
	}
	if !strings.HasPrefix(enc, "enc:v1:") || strings.Contains(enc, plain) {
		t.Fatalf("secret not properly encrypted: %q", enc)
	}
	dec, err := DecryptSecret(enc, key)
	if err != nil || dec != plain {
		t.Fatalf("DecryptSecret got %q (err=%v), want %q", dec, err, plain)
	}

	raw := fmt.Sprintf("Authorization: Bearer %s password=%s", plain, plain)
	redacted := RedactSecrets(raw, plain)
	if strings.Contains(redacted, plain) {
		t.Fatalf("RedactSecrets leaked secret: %s", redacted)
	}
}

func TestSecurity_SSRFValidation(t *testing.T) {
	blocked := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://metadata.google.internal/computeMetadata/v1/",
		"https://user:pass@wazuh.corp.local:55000",
		"ftp://wazuh.corp.local:55000",
		"http://127.0.0.1:9200",
		"http://localhost:55000",
	}
	for _, u := range blocked {
		if _, err := ValidateOutboundURL(u, false); err == nil {
			t.Errorf("expected SSRF block for %q", u)
		}
	}
	if _, err := ValidateOutboundURL("https://wazuh.corp.local:55000", false); err != nil {
		t.Fatalf("expected valid HTTPS URL to pass: %v", err)
	}
	if _, err := ValidateOutboundURL("http://127.0.0.1:9200", true); err != nil {
		t.Fatalf("expected loopback allowed when allowLoopback=true: %v", err)
	}
}

func TestSecurity_IngestAuthHMACReplayAndRateLimit(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.IngestEnabled = true
	cfg.IngestToken = "tok-dedicated-123456"
	cfg.IngestHMACSecret = "hmac-secret-abcdef"
	cfg.RequireHMAC = true

	replay := NewReplayGuard(5*time.Minute, 100)
	body := []byte(`{"id":"1","rule":{"id":"550","level":7,"description":"FIM"}}`)
	ts := fmt.Sprintf("%d", time.Now().Unix())
	sig := ComputeHMACSignature(cfg.IngestHMACSecret, ts, body)

	if code, err := VerifyIngestRequest(cfg, replay, "wrong", sig, ts, "n1", body); code != http.StatusUnauthorized || err == nil {
		t.Fatalf("expected 401 for wrong token, got %d %v", code, err)
	}
	if code, err := VerifyIngestRequest(cfg, replay, cfg.IngestToken, "sha256=bad", ts, "n1", body); code != http.StatusUnauthorized || err == nil {
		t.Fatalf("expected 401 for bad HMAC, got %d %v", code, err)
	}
	if code, err := VerifyIngestRequest(cfg, replay, cfg.IngestToken, sig, ts, "n1", body); code != http.StatusOK || err != nil {
		t.Fatalf("expected 200 for valid signed request, got %d %v", code, err)
	}
	// Replay rejected
	if code, err := VerifyIngestRequest(cfg, replay, cfg.IngestToken, sig, ts, "n1", body); code != http.StatusUnauthorized || err == nil {
		t.Fatalf("expected 401 for replayed request, got %d %v", code, err)
	}
	// Expired timestamp rejected
	oldTS := fmt.Sprintf("%d", time.Now().Add(-10*time.Minute).Unix())
	oldSig := ComputeHMACSignature(cfg.IngestHMACSecret, oldTS, body)
	if code, err := VerifyIngestRequest(cfg, replay, cfg.IngestToken, oldSig, oldTS, "n2", body); code != http.StatusUnauthorized || err == nil {
		t.Fatalf("expected 401 for stale timestamp, got %d %v", code, err)
	}

	rl := NewRateLimiter(1)
	if !rl.Allow() {
		t.Fatal("first token should be allowed")
	}
	if rl.Allow() {
		t.Fatal("second immediate token should be denied")
	}
}
