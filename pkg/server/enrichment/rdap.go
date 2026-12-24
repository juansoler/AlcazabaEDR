package enrichment

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	defaultRDAPBaseURL  = "https://rdap.org/ip/"
	defaultRDAPCacheTTL = 24 * time.Hour
	defaultRDAPTimeout  = 6 * time.Second
)

// RDAPInfo holds structured ownership/network information returned by RDAP
// (the modern JSON replacement for WHOIS) and optional reverse DNS (PTR).
type RDAPInfo struct {
	IP           string    `json:"ip"`
	NetworkName  string    `json:"network_name,omitempty"`
	Organization string    `json:"organization,omitempty"`
	Country      string    `json:"country,omitempty"`
	Handle       string    `json:"handle,omitempty"`
	CIDR         string    `json:"cidr,omitempty"`
	StartAddress string    `json:"start_address,omitempty"`
	EndAddress   string    `json:"end_address,omitempty"`
	ReverseDNS   []string  `json:"reverse_dns,omitempty"`
	CheckedAt    time.Time `json:"checked_at"`
	Error        string    `json:"error,omitempty"`
}

type cachedRDAPEntry struct {
	info   *RDAPInfo
	expiry time.Time
}

// RDAPClient resolves RDAP and reverse DNS (PTR) metadata for public IP
// addresses with an in-memory cache so repeated alerts do not hammer servers.
type RDAPClient struct {
	baseURL    string
	httpClient *http.Client
	resolver   *net.Resolver
	cacheTTL   time.Duration

	mu    sync.RWMutex
	cache map[string]cachedRDAPEntry
}

func NewRDAPClient(baseURL string, httpClient *http.Client) *RDAPClient {
	if baseURL == "" {
		baseURL = defaultRDAPBaseURL
	}
	if !strings.HasSuffix(baseURL, "/") {
		baseURL += "/"
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultRDAPTimeout}
	}
	return &RDAPClient{
		baseURL:    baseURL,
		httpClient: httpClient,
		resolver:   net.DefaultResolver,
		cacheTTL:   defaultRDAPCacheTTL,
		cache:      make(map[string]cachedRDAPEntry),
	}
}

// Lookup resolves RDAP and/or PTR records for a public IP address.
func (c *RDAPClient) Lookup(ctx context.Context, ip string, doRDAP, doRDNS bool) *RDAPInfo {
	if (!doRDAP && !doRDNS) || !IsPublicIP(ip) {
		return nil
	}

	cacheKey := fmt.Sprintf("%s|rdap=%v|rdns=%v", ip, doRDAP, doRDNS)
	c.mu.RLock()
	if entry, ok := c.cache[cacheKey]; ok && time.Now().Before(entry.expiry) {
		c.mu.RUnlock()
		return entry.info
	}
	c.mu.RUnlock()

	info := &RDAPInfo{
		IP:        ip,
		CheckedAt: time.Now(),
	}

	if doRDAP {
		if err := c.fetchRDAP(ctx, ip, info); err != nil {
			info.Error = err.Error()
		}
	}

	if doRDNS {
		dnsCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		names, err := c.resolver.LookupAddr(dnsCtx, ip)
		cancel()
		if err == nil && len(names) > 0 {
			for _, n := range names {
				trimmed := strings.TrimSuffix(strings.TrimSpace(n), ".")
				if trimmed != "" {
					info.ReverseDNS = append(info.ReverseDNS, trimmed)
				}
			}
		}
	}

	ttl := c.cacheTTL
	if info.Error != "" && len(info.ReverseDNS) == 0 {
		ttl = 5 * time.Minute
	}

	c.mu.Lock()
	if len(c.cache) >= maxCacheEntries {
		now := time.Now()
		for k, v := range c.cache {
			if now.After(v.expiry) {
				delete(c.cache, k)
			}
		}
	}
	c.cache[cacheKey] = cachedRDAPEntry{
		info:   info,
		expiry: time.Now().Add(ttl),
	}
	c.mu.Unlock()

	return info
}

type rdapResponse struct {
	Handle       string `json:"handle"`
	Name         string `json:"name"`
	Country      string `json:"country"`
	StartAddress string `json:"startAddress"`
	EndAddress   string `json:"endAddress"`
	CIDR0        []struct {
		V4Prefix string `json:"v4prefix"`
		V6Prefix string `json:"v6prefix"`
		Length   int    `json:"length"`
	} `json:"cidr0_cidrs"`
	Entities []struct {
		Roles      []string        `json:"roles"`
		VCardArray json.RawMessage `json:"vcardArray"`
	} `json:"entities"`
}

func (c *RDAPClient) fetchRDAP(ctx context.Context, ip string, out *RDAPInfo) error {
	reqCtx, cancel := context.WithTimeout(ctx, defaultRDAPTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, c.baseURL+ip, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "Sentinel-EDR/1.0")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("rdap request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("rdap HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return err
	}

	var parsed rdapResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return fmt.Errorf("rdap decode failed: %w", err)
	}

	out.Handle = parsed.Handle
	out.NetworkName = parsed.Name
	out.Country = parsed.Country
	out.StartAddress = parsed.StartAddress
	out.EndAddress = parsed.EndAddress
	if len(parsed.CIDR0) > 0 {
		prefix := parsed.CIDR0[0].V4Prefix
		if prefix == "" {
			prefix = parsed.CIDR0[0].V6Prefix
		}
		if prefix != "" && parsed.CIDR0[0].Length > 0 {
			out.CIDR = fmt.Sprintf("%s/%d", prefix, parsed.CIDR0[0].Length)
		}
	}

	// Best-effort organization extraction from vCard "fn" property.
	for _, ent := range parsed.Entities {
		if org := extractVCardFN(ent.VCardArray); org != "" {
			out.Organization = org
			break
		}
	}
	return nil
}

func extractVCardFN(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var top []json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil || len(top) < 2 {
		return ""
	}
	var props [][]json.RawMessage
	if err := json.Unmarshal(top[1], &props); err != nil {
		return ""
	}
	for _, prop := range props {
		if len(prop) < 4 {
			continue
		}
		var name string
		if err := json.Unmarshal(prop[0], &name); err != nil {
			continue
		}
		if strings.EqualFold(name, "fn") {
			var val string
			if err := json.Unmarshal(prop[3], &val); err == nil {
				return strings.TrimSpace(val)
			}
		}
	}
	return ""
}
