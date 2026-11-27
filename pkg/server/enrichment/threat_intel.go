package enrichment

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

type ThreatIntelConfig struct {
	AbuseIPDBAPIKey   string
	AbuseIPDBEnabled  bool
	AlienVaultEnabled bool
	GreyNoiseEnabled  bool
	AlienVaultAPIKey  string
	GreyNoiseAPIKey   string
	CacheDuration     time.Duration
	RateLimit         time.Duration
}

type IPReputation struct {
	IP            string    `json:"ip"`
	Score         int       `json:"score"`
	Country       string    `json:"country"`
	ASN           string    `json:"asn"`
	ASNName       string    `json:"asn_name"`
	ReportCount   int       `json:"report_count"`
	LastReported  time.Time `json:"last_reported"`
	Categories    []string  `json:"categories"`
	Sources       []string  `json:"sources"`
	TorExitNode   bool      `json:"tor_exit_node"`
	CloudIP       bool      `json:"cloud_ip"`
	IsWhitelisted bool      `json:"is_whitelisted"`
}

type ThreatIntelClient struct {
	config    *ThreatIntelConfig
	client    *http.Client
	cache     map[string]*CachedResult
	cacheMu   sync.RWMutex
	rateLimit chan struct{}
}

type CachedResult struct {
	Reputation *IPReputation
	Expiry     time.Time
}

func NewThreatIntelClient(config *ThreatIntelConfig) *ThreatIntelClient {
	return &ThreatIntelClient{
		config:    config,
		client:    &http.Client{Timeout: 10 * time.Second},
		cache:     make(map[string]*CachedResult),
		rateLimit: make(chan struct{}, 10),
	}
}

func (c *ThreatIntelClient) GetReputation(ctx context.Context, ip string) (*IPReputation, error) {
	c.cacheMu.RLock()
	if cached := c.getCached(ip); cached != nil {
		c.cacheMu.RUnlock()
		return cached, nil
	}
	c.cacheMu.RUnlock()

	c.rateLimit <- struct{}{}
	defer func() { <-c.rateLimit }()

	reputation := &IPReputation{
		IP:      ip,
		Score:   10,
		Sources: []string{},
	}

	var wg sync.WaitGroup
	var mu sync.Mutex

	if c.config.AbuseIPDBEnabled && c.config.AbuseIPDBAPIKey != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			abuseScore := c.queryAbuseIPDB(ctx, ip)
			mu.Lock()
			reputation.Score += abuseScore
			reputation.Sources = append(reputation.Sources, "AbuseIPDB")
			mu.Unlock()
		}()
	}

	if c.config.AlienVaultEnabled {
		wg.Add(1)
		go func() {
			defer wg.Done()
			otxScore := c.queryAlienVaultOTX(ctx, ip)
			mu.Lock()
			reputation.Score += otxScore
			reputation.Sources = append(reputation.Sources, "AlienVault")
			mu.Unlock()
		}()
	}

	if c.config.GreyNoiseEnabled && c.config.GreyNoiseAPIKey != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			gnInfo := c.queryGreyNoise(ctx, ip)
			mu.Lock()
			if gnInfo.IsTor {
				reputation.TorExitNode = true
				reputation.Score += 30
			}
			if gnInfo.IsCloud {
				reputation.CloudIP = true
				reputation.IsWhitelisted = true
				reputation.Score -= 20
			}
			reputation.Sources = append(reputation.Sources, "GreyNoise")
			mu.Unlock()
		}()
	}

	wg.Wait()

	if reputation.Score > 100 {
		reputation.Score = 100
	}
	if reputation.Score < 0 {
		reputation.Score = 0
	}

	c.setCached(ip, reputation)

	return reputation, nil
}

func (c *ThreatIntelClient) queryAbuseIPDB(ctx context.Context, ip string) int {
	url := fmt.Sprintf("https://api.abuseipdb.com/api/v2/check?ipAddress=%s", ip)
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return 0
	}

	req.Header.Set("Key", c.config.AbuseIPDBAPIKey)
	req.Header.Set("Accept", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	var result struct {
		Data struct {
			AbuseConfidenceScore int    `json:"abuseConfidenceScore"`
			CountryCode          string `json:"countryCode"`
			ASN                  string `json:"asn"`
			ISP                  string `json:"isp"`
			TotalReports         int    `json:"totalReports"`
		} `json:"data"`
	}

	json.Unmarshal(body, &result)

	return result.Data.AbuseConfidenceScore
}

func (c *ThreatIntelClient) queryAlienVaultOTX(ctx context.Context, ip string) int {
	url := fmt.Sprintf("https://otx.alienvault.com/api/v1/indicators/IPv4/%s/reputation", ip)
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return 0
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	var result struct {
		Reputation struct {
			Score int `json:"score"`
		} `json:"reputation"`
	}

	json.Unmarshal(body, &result)

	return result.Reputation.Score / 10
}

type GreyNoiseInfo struct {
	IsTor          bool
	IsCloud        bool
	Classification string
}

func (c *ThreatIntelClient) queryGreyNoise(ctx context.Context, ip string) GreyNoiseInfo {
	url := fmt.Sprintf("https://api.greynoise.io/v3/noise/context/%s", ip)
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return GreyNoiseInfo{}
	}

	req.Header.Set("Key", c.config.GreyNoiseAPIKey)
	req.Header.Set("Accept", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return GreyNoiseInfo{}
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	var result struct {
		Classification string `json:"classification"`
		Tor            bool   `json:"tor"`
		Bot            bool   `json:"bot"`
		Cloud          struct {
			Provider string `json:"provider"`
		} `json:"cloud"`
	}

	json.Unmarshal(body, &result)

	return GreyNoiseInfo{
		IsTor:          result.Tor,
		IsCloud:        result.Cloud.Provider != "",
		Classification: result.Classification,
	}
}

func (c *ThreatIntelClient) getCached(ip string) *IPReputation {
	if cached, ok := c.cache[ip]; ok {
		if time.Now().Before(cached.Expiry) {
			return cached.Reputation
		}
		delete(c.cache, ip)
	}
	return nil
}

func (c *ThreatIntelClient) setCached(ip string, reputation *IPReputation) {
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()

	c.cache[ip] = &CachedResult{
		Reputation: reputation,
		Expiry:     time.Now().Add(c.config.CacheDuration),
	}
}

func NewDefaultThreatIntelConfig() *ThreatIntelConfig {
	return &ThreatIntelConfig{
		CacheDuration: 1 * time.Hour,
		RateLimit:     100 * time.Millisecond,
	}
}
