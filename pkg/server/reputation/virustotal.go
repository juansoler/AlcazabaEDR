package reputation

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const defaultVirusTotalURL = "https://www.virustotal.com/api/v3/files/"

// VirusTotalProvider queries VirusTotal v3 by SHA-256 hash (never uploads files).
type VirusTotalProvider struct {
	baseURL       string
	apiKey        string
	minDetections int
	client        *http.Client
}

// NewVirusTotalProvider creates an optional VirusTotal hash-lookup provider.
func NewVirusTotalProvider(baseURL, apiKey string, minDetections int, client *http.Client) *VirusTotalProvider {
	if baseURL == "" {
		baseURL = defaultVirusTotalURL
	}
	if minDetections <= 0 {
		minDetections = 5
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &VirusTotalProvider{
		baseURL:       baseURL,
		apiKey:        strings.TrimSpace(apiKey),
		minDetections: minDetections,
		client:        client,
	}
}

func (p *VirusTotalProvider) Name() string { return "virustotal" }

func (p *VirusTotalProvider) Lookup(ctx context.Context, sha256 string) (Verdict, error) {
	if p.apiKey == "" {
		return Verdict{SHA256: sha256, Kind: VerdictUnknown, Source: p.Name(), CheckedAt: time.Now()}, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.baseURL+sha256, nil)
	if err != nil {
		return Verdict{}, err
	}
	req.Header.Set("x-apikey", p.apiKey)

	resp, err := p.client.Do(req)
	if err != nil {
		return Verdict{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return Verdict{SHA256: sha256, Kind: VerdictUnknown, Source: p.Name(), CheckedAt: time.Now()}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return Verdict{}, fmt.Errorf("virustotal: status %d", resp.StatusCode)
	}

	var parsed struct {
		Data struct {
			Attributes struct {
				LastAnalysisStats struct {
					Malicious  int `json:"malicious"`
					Suspicious int `json:"suspicious"`
					Undetected int `json:"undetected"`
					Harmless   int `json:"harmless"`
				} `json:"last_analysis_stats"`
				PopularThreatClassification struct {
					SuggestedThreatLabel string `json:"suggested_threat_label"`
				} `json:"popular_threat_classification"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return Verdict{}, err
	}
	stats := parsed.Data.Attributes.LastAnalysisStats
	total := stats.Malicious + stats.Suspicious + stats.Undetected + stats.Harmless
	kind := VerdictUnknown
	if stats.Malicious >= p.minDetections {
		kind = VerdictMalicious
	}
	return Verdict{
		SHA256:     sha256,
		Kind:       kind,
		Source:     p.Name(),
		Detections: stats.Malicious,
		Total:      total,
		Family:     parsed.Data.Attributes.PopularThreatClassification.SuggestedThreatLabel,
		CheckedAt:  time.Now(),
	}, nil
}
