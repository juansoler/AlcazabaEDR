package soar

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ActionExecutor executes concrete endpoint, network, identity, or notification actions.
type ActionExecutor interface {
	ExecuteAction(ctx context.Context, action string, params map[string]string, ev EventContext) (string, error)
}

// WebhookConnector sends SSRF-safe, optionally HMAC-signed JSON alerts to Slack/Teams/SOAR endpoints.
type WebhookConnector struct {
	AllowPrivate bool
	Secret       string
	Client       *http.Client
}

// NewWebhookConnector returns a hardened WebhookConnector that blocks loopback/RFC1918 SSRF targets by default.
func NewWebhookConnector(secret string) *WebhookConnector {
	return &WebhookConnector{
		Secret: secret,
		Client: &http.Client{Timeout: 10 * time.Second},
	}
}

// Send POSTs a structured JSON notification with optional X-Sentinel-Signature HMAC-SHA256.
func (w *WebhookConnector) Send(ctx context.Context, rawURL string, payload any) error {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return errors.New("invalid webhook URL")
	}
	if !w.AllowPrivate {
		host := parsed.Hostname()
		if ip := net.ParseIP(host); ip != nil && isPrivateOrLoopback(ip) {
			return fmt.Errorf("SSRF blocked private/loopback webhook target %s", host)
		}
		if strings.EqualFold(host, "localhost") || strings.EqualFold(host, "metadata.google.internal") {
			return fmt.Errorf("SSRF blocked disallowed webhook host %s", host)
		}
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, parsed.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "AlcazabaEDR-SOAR/2.0")
	if w.Secret != "" {
		mac := hmac.New(sha256.New, []byte(w.Secret))
		mac.Write(body)
		req.Header.Set("X-Sentinel-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}

	client := w.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func isPrivateOrLoopback(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}
