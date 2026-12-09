package enrichment

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const defaultOSVBaseURL = "https://api.osv.dev"

// PackageQuery identifies a software package for OSV.dev vulnerability lookup.
type PackageQuery struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem"`
}

// PackageVulnerability describes CVEs/advisories returned by OSV.dev for one package.
type PackageVulnerability struct {
	Package   string   `json:"package"`
	Version   string   `json:"version"`
	Ecosystem string   `json:"ecosystem"`
	VulnIDs   []string `json:"vuln_ids"`
}

// OSVClient queries OSV.dev's batch vulnerability API.
type OSVClient struct {
	baseURL    string
	httpClient *http.Client
}

// NewOSVClient creates an OSV.dev client. Empty baseURL defaults to https://api.osv.dev.
func NewOSVClient(baseURL string, client *http.Client) *OSVClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = defaultOSVBaseURL
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	return &OSVClient{
		baseURL:    strings.TrimRight(baseURL, "/"),
		httpClient: client,
	}
}

// QueryBatch checks up to 100 packages per request against /v1/querybatch.
func (c *OSVClient) QueryBatch(ctx context.Context, pkgs []PackageQuery) ([]PackageVulnerability, error) {
	var valid []PackageQuery
	for _, p := range pkgs {
		eco := normalizeOSVEcosystem(p.Ecosystem)
		if p.Name == "" || p.Version == "" || eco == "" {
			continue
		}
		valid = append(valid, PackageQuery{
			Name:      p.Name,
			Version:   p.Version,
			Ecosystem: eco,
		})
	}
	if len(valid) == 0 {
		return nil, nil
	}

	const chunkSize = 100
	var out []PackageVulnerability
	for i := 0; i < len(valid); i += chunkSize {
		end := min(i+chunkSize, len(valid))
		chunk := valid[i:end]
		vulns, err := c.queryChunk(ctx, chunk)
		if err != nil {
			return out, err
		}
		out = append(out, vulns...)
	}
	return out, nil
}

func (c *OSVClient) queryChunk(ctx context.Context, chunk []PackageQuery) ([]PackageVulnerability, error) {
	type osvPackage struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	}
	type osvQuery struct {
		Package osvPackage `json:"package"`
		Version string     `json:"version"`
	}
	reqBody := struct {
		Queries []osvQuery `json:"queries"`
	}{
		Queries: make([]osvQuery, len(chunk)),
	}
	for i, p := range chunk {
		reqBody.Queries[i] = osvQuery{
			Package: osvPackage{Name: p.Name, Ecosystem: p.Ecosystem},
			Version: p.Version,
		}
	}

	raw, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/querybatch", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("osv querybatch: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("osv querybatch: unexpected status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("osv querybatch read: %w", err)
	}

	var parsed struct {
		Results []struct {
			Vulns []struct {
				ID string `json:"id"`
			} `json:"vulns"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("osv querybatch decode: %w", err)
	}

	var out []PackageVulnerability
	for i, res := range parsed.Results {
		if i >= len(chunk) || len(res.Vulns) == 0 {
			continue
		}
		ids := make([]string, 0, len(res.Vulns))
		for _, v := range res.Vulns {
			if v.ID != "" {
				ids = append(ids, v.ID)
			}
		}
		if len(ids) > 0 {
			out = append(out, PackageVulnerability{
				Package:   chunk[i].Name,
				Version:   chunk[i].Version,
				Ecosystem: chunk[i].Ecosystem,
				VulnIDs:   ids,
			})
		}
	}
	return out, nil
}

func normalizeOSVEcosystem(eco string) string {
	switch strings.ToLower(strings.TrimSpace(eco)) {
	case "debian":
		return "Debian"
	case "ubuntu":
		return "Ubuntu"
	case "alpine":
		return "Alpine"
	case "pypi":
		return "PyPI"
	case "npm":
		return "npm"
	case "go":
		return "Go"
	default:
		return ""
	}
}
