package reputation

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const defaultCIRCLURL = "https://hashlookup.circl.lu/lookup/sha256/"

// CIRCLProvider queries CIRCL hashlookup (NSRL and other known-software
// sets) to tell known files apart from the rest. A record is known good,
// which suppresses false positives, unless hashlookup flags it as malicious.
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
		// KnownMalicious names the source that flagged the file when
		// hashlookup knows it as malicious ("malshare.com" for EICAR) and
		// is left out for ordinary records. A boolean is accepted too, in
		// case a record carries one.
		KnownMalicious interface{} `json:"KnownMalicious"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return Verdict{}, err
	}

	// hashlookup also indexes known malicious files: a record is not a
	// clean bill of health. Reading it as such turned EICAR into a
	// known-good file, and as this provider is asked first it kept the
	// other providers from being consulted.
	switch flagged := body.KnownMalicious.(type) {
	case string:
		if source := strings.TrimSpace(flagged); source != "" {
			return p.maliciousVerdict(sha256, source), nil
		}
	case bool:
		if flagged {
			return p.maliciousVerdict(sha256, "hashlookup"), nil
		}
	}
	return Verdict{
		SHA256:    sha256,
		Kind:      VerdictKnownGood,
		Source:    p.Name(),
		Family:    body.FileName,
		CheckedAt: time.Now(),
	}, nil
}

func (p *CIRCLProvider) maliciousVerdict(sha256, flaggedBy string) Verdict {
	return Verdict{
		SHA256:    sha256,
		Kind:      VerdictMalicious,
		Source:    p.Name(),
		Family:    "known malicious per " + flaggedBy,
		CheckedAt: time.Now(),
	}
}
