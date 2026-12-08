package reputation

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

const defaultCIRCLURL = "https://hashlookup.circl.lu/lookup/sha256/"

// CIRCLProvider queries CIRCL hashlookup (NSRL + known-good software) to
// identify benign files and suppress false positives.
type CIRCLProvider struct {
	baseURL string
	client  *http.Client
}

// NewCIRCLProvider creates a CIRCL hashlookup provider.
func NewCIRCLProvider(baseURL string, client *http.Client) *CIRCLProvider {
	if baseURL == "" {
		baseURL = defaultCIRCLURL
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &CIRCLProvider{baseURL: baseURL, client: client}
}

func (p *CIRCLProvider) Name() string { return "circl_hashlookup" }

func (p *CIRCLProvider) Lookup(ctx context.Context, sha256 string) (Verdict, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.baseURL+sha256, nil)
	if err != nil {
		return Verdict{}, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := p.client.Do(req)
	if err != nil {
		return Verdict{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return Verdict{SHA256: sha256, Kind: VerdictUnknown, Source: p.Name(), CheckedAt: time.Now()}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return Verdict{}, fmt.Errorf("circl: status %d", resp.StatusCode)
	}

	var body struct {
		FileName string `json:"FileName"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return Verdict{}, err
	}
	return Verdict{
		SHA256:    sha256,
		Kind:      VerdictKnownGood,
		Source:    p.Name(),
		Family:    body.FileName,
		CheckedAt: time.Now(),
	}, nil
}
