package wazuh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const maxAPIResponseBytes = 8 << 20 // 8 MiB

// ManagerInfo summarizes Wazuh Manager version and cluster metadata.
type ManagerInfo struct {
	Version    string `json:"version"`
	Generation string `json:"generation"` // "4.x" | "5.x"
	Name       string `json:"name,omitempty"`
	Type       string `json:"type,omitempty"`
	Path       string `json:"path,omitempty"`
}

// WazuhAgent represents an agent returned by the Wazuh Manager API.
type WazuhAgent struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	IP            string            `json:"ip"`
	Status        string            `json:"status"`
	Version       string            `json:"version,omitempty"`
	NodeName      string            `json:"node_name,omitempty"`
	Group         []string          `json:"group,omitempty"`
	LastKeepAlive string            `json:"lastKeepAlive,omitempty"`
	OS            *WazuhAgentOSInfo `json:"os,omitempty"`
}

type WazuhAgentOSInfo struct {
	Name     string `json:"name,omitempty"`
	Version  string `json:"version,omitempty"`
	Platform string `json:"platform,omitempty"`
	Arch     string `json:"arch,omitempty"`
}

// VulnerabilityRecord represents a normalized CVE finding from Wazuh 4.x/5.x.
type VulnerabilityRecord struct {
	CVE       string  `json:"cve"`
	Title     string  `json:"title,omitempty"`
	Severity  string  `json:"severity"`
	CVSSScore float64 `json:"cvss_score,omitempty"`
	Package   string  `json:"package,omitempty"`
	Version   string  `json:"version,omitempty"`
	AgentID   string  `json:"agent_id,omitempty"`
	AgentName string  `json:"agent_name,omitempty"`
}

// IndexProbeResult reports whether a configured index pattern exists in Wazuh Indexer.
type IndexProbeResult struct {
	Pattern string   `json:"pattern"`
	Exists  bool     `json:"exists"`
	Matches []string `json:"matches,omitempty"`
	Error   string   `json:"error,omitempty"`
}

// ComponentCheck holds the real connectivity result for one Wazuh API component.
type ComponentCheck struct {
	Enabled    bool               `json:"enabled"`
	URL        string             `json:"url,omitempty"`
	Reachable  bool               `json:"reachable"`
	AuthOK     bool               `json:"auth_ok"`
	Version    string             `json:"version,omitempty"`
	Generation string             `json:"generation,omitempty"`
	LatencyMS  int64              `json:"latency_ms"`
	Indices    []IndexProbeResult `json:"indices,omitempty"`
	Daemons    map[string]string  `json:"daemons,omitempty"`
	Error      string             `json:"error,omitempty"`
}

// ConnectivityReport is returned by test-connection and validate-credentials.
type ConnectivityReport struct {
	CheckedAt  time.Time      `json:"checked_at"`
	Generation string         `json:"generation"`
	Manager    ComponentCheck `json:"manager"`
	Indexer    ComponentCheck `json:"indexer"`
}

// ManagerClient communicates with the Wazuh Manager REST API using JWT auth.
type ManagerClient struct {
	baseURL       string
	username      string
	password      string
	allowLoopback bool
	httpClient    *http.Client

	mu      sync.Mutex
	token   string
	tokenAt time.Time
}

func NewManagerClient(cfg Config) (*ManagerClient, error) {
	if _, err := ValidateOutboundURL(cfg.ManagerURL, cfg.AllowLoopback); err != nil {
		return nil, fmt.Errorf("wazuh manager: %w", err)
	}
	client, err := NewSafeHTTPClient(TLSOptions{
		CACertPEM:          cfg.TLSCACertPEM,
		ClientCertPEM:      cfg.TLSClientCertPEM,
		ClientKeyPEM:       cfg.TLSClientKeyPEM,
		InsecureSkipVerify: cfg.TLSInsecureSkipVerify,
		AllowLoopback:      cfg.AllowLoopback,
		Timeout:            15 * time.Second,
	})
	if err != nil {
		return nil, err
	}
	return &ManagerClient{
		baseURL:       strings.TrimRight(strings.TrimSpace(cfg.ManagerURL), "/"),
		username:      cfg.ManagerUsername,
		password:      cfg.ManagerPassword,
		allowLoopback: cfg.AllowLoopback,
		httpClient:    client,
	}, nil
}

func (m *ManagerClient) Authenticate(ctx context.Context) (string, error) {
	if m.username == "" || m.password == "" {
		return "", errors.New("wazuh manager credentials are not configured")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.baseURL+"/security/user/authenticate", nil)
	if err != nil {
		return "", err
	}
	req.SetBasicAuth(m.username, m.password)
	req.Header.Set("Accept", "application/json")

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("wazuh manager auth request failed: %s", RedactSecrets(err.Error(), m.password))
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("wazuh manager auth HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil || parsed.Data.Token == "" {
		return "", errors.New("wazuh manager auth response did not include a JWT token")
	}
	m.mu.Lock()
	m.token = parsed.Data.Token
	m.tokenAt = time.Now()
	m.mu.Unlock()
	return parsed.Data.Token, nil
}

func (m *ManagerClient) getToken(ctx context.Context, forceRefresh bool) (string, error) {
	m.mu.Lock()
	tok := m.token
	age := time.Since(m.tokenAt)
	m.mu.Unlock()
	if !forceRefresh && tok != "" && age < 12*time.Minute {
		return tok, nil
	}
	return m.Authenticate(ctx)
}

func (m *ManagerClient) doJSON(ctx context.Context, method, path string, reqBody interface{}, out interface{}) error {
	for attempt := 0; attempt < 2; attempt++ {
		tok, err := m.getToken(ctx, attempt > 0)
		if err != nil {
			return err
		}
		var bodyReader io.Reader
		if reqBody != nil {
			b, err := json.Marshal(reqBody)
			if err != nil {
				return err
			}
			bodyReader = bytes.NewReader(b)
		}
		req, err := http.NewRequestWithContext(ctx, method, m.baseURL+path, bodyReader)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Accept", "application/json")
		if reqBody != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := m.httpClient.Do(req)
		if err != nil {
			return fmt.Errorf("wazuh manager %s %s failed: %s", method, path, RedactSecrets(err.Error(), m.password, tok))
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes))
		resp.Body.Close()
		if readErr != nil {
			return readErr
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("wazuh manager %s %s returned HTTP %d", method, path, resp.StatusCode)
		}
		if out != nil && len(body) > 0 {
			if err := json.Unmarshal(body, out); err != nil {
				return fmt.Errorf("wazuh manager decode %s: %w", path, err)
			}
		}
		return nil
	}
	return errors.New("wazuh manager request failed after token refresh")
}

func (m *ManagerClient) GetInfo(ctx context.Context) (ManagerInfo, error) {
	var resp struct {
		Data struct {
			Version string `json:"version"`
			Name    string `json:"name"`
			Type    string `json:"type"`
			Path    string `json:"path"`
		} `json:"data"`
	}
	if err := m.doJSON(ctx, http.MethodGet, "/manager/info", nil, &resp); err != nil {
		return ManagerInfo{}, err
	}
	return ManagerInfo{
		Version:    resp.Data.Version,
		Generation: detectGenerationFromVersion(resp.Data.Version),
		Name:       resp.Data.Name,
		Type:       resp.Data.Type,
		Path:       resp.Data.Path,
	}, nil
}

func (m *ManagerClient) GetStatus(ctx context.Context) (map[string]string, error) {
	var resp struct {
		Data struct {
			AffectedItems []map[string]string `json:"affected_items"`
		} `json:"data"`
	}
	if err := m.doJSON(ctx, http.MethodGet, "/manager/status", nil, &resp); err != nil {
		return nil, err
	}
	if len(resp.Data.AffectedItems) > 0 {
		return resp.Data.AffectedItems[0], nil
	}
	return map[string]string{}, nil
}

func (m *ManagerClient) ListAgents(ctx context.Context, limit int) ([]WazuhAgent, error) {
	if limit <= 0 || limit > 1000 {
		limit = 500
	}
	var resp struct {
		Data struct {
			AffectedItems []WazuhAgent `json:"affected_items"`
		} `json:"data"`
	}
	path := fmt.Sprintf("/agents?limit=%d", limit)
	if err := m.doJSON(ctx, http.MethodGet, path, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Data.AffectedItems, nil
}

func (m *ManagerClient) GetAgentPackages(ctx context.Context, agentID string, limit int) ([]string, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var resp struct {
		Data struct {
			AffectedItems []struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"affected_items"`
		} `json:"data"`
	}
	path := fmt.Sprintf("/syscollector/%s/packages?limit=%d", url.PathEscape(agentID), limit)
	if err := m.doJSON(ctx, http.MethodGet, path, nil, &resp); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(resp.Data.AffectedItems))
	for _, p := range resp.Data.AffectedItems {
		if p.Name != "" {
			if p.Version != "" {
				out = append(out, p.Name+" "+p.Version)
			} else {
				out = append(out, p.Name)
			}
		}
	}
	return out, nil
}

func (m *ManagerClient) GetAgentSCA(ctx context.Context, agentID string) (int, string, error) {
	var resp struct {
		Data struct {
			AffectedItems []struct {
				PolicyID string `json:"policy_id"`
				Score    int    `json:"score"`
			} `json:"affected_items"`
		} `json:"data"`
	}
	path := fmt.Sprintf("/sca/%s", url.PathEscape(agentID))
	if err := m.doJSON(ctx, http.MethodGet, path, nil, &resp); err != nil {
		return 0, "", err
	}
	if len(resp.Data.AffectedItems) == 0 {
		return 0, "", nil
	}
	return resp.Data.AffectedItems[0].Score, resp.Data.AffectedItems[0].PolicyID, nil
}

func (m *ManagerClient) GetAgentVulnerabilities(ctx context.Context, agentID string, limit int) ([]VulnerabilityRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var resp struct {
		Data struct {
			AffectedItems []struct {
				CVE      string  `json:"cve"`
				Title    string  `json:"title"`
				Severity string  `json:"severity"`
				CVSS3    float64 `json:"cvss3_score"`
				Name     string  `json:"name"`
				Version  string  `json:"version"`
			} `json:"affected_items"`
		} `json:"data"`
	}
	path := fmt.Sprintf("/vulnerability/%s?limit=%d", url.PathEscape(agentID), limit)
	if err := m.doJSON(ctx, http.MethodGet, path, nil, &resp); err != nil {
		return nil, err
	}
	out := make([]VulnerabilityRecord, 0, len(resp.Data.AffectedItems))
	for _, item := range resp.Data.AffectedItems {
		out = append(out, VulnerabilityRecord{
			CVE:       item.CVE,
			Title:     item.Title,
			Severity:  strings.ToLower(item.Severity),
			CVSSScore: item.CVSS3,
			Package:   item.Name,
			Version:   item.Version,
			AgentID:   agentID,
		})
	}
	return out, nil
}

func (m *ManagerClient) ExecuteActiveResponse(ctx context.Context, agentID, command string, arguments []string, custom bool) (string, error) {
	if strings.TrimSpace(agentID) == "" || strings.TrimSpace(command) == "" {
		return "", errors.New("agent_id and command are required")
	}
	payload := map[string]interface{}{
		"command":   command,
		"arguments": arguments,
		"custom":    custom,
	}
	var resp struct {
		Message string `json:"message"`
		Error   int    `json:"error"`
	}
	path := "/active-response?agents_list=" + url.QueryEscape(agentID)
	if err := m.doJSON(ctx, http.MethodPut, path, payload, &resp); err != nil {
		return "", err
	}
	if resp.Error != 0 {
		return resp.Message, fmt.Errorf("wazuh active response error code %d: %s", resp.Error, resp.Message)
	}
	if resp.Message == "" {
		resp.Message = "active response command dispatched"
	}
	return resp.Message, nil
}

// IndexerClient communicates with the Wazuh Indexer (OpenSearch) REST API.
type IndexerClient struct {
	baseURL    string
	username   string
	password   string
	httpClient *http.Client
}

func NewIndexerClient(cfg Config) (*IndexerClient, error) {
	if _, err := ValidateOutboundURL(cfg.IndexerURL, cfg.AllowLoopback); err != nil {
		return nil, fmt.Errorf("wazuh indexer: %w", err)
	}
	client, err := NewSafeHTTPClient(TLSOptions{
		CACertPEM:          cfg.TLSCACertPEM,
		ClientCertPEM:      cfg.TLSClientCertPEM,
		ClientKeyPEM:       cfg.TLSClientKeyPEM,
		InsecureSkipVerify: cfg.TLSInsecureSkipVerify,
		AllowLoopback:      cfg.AllowLoopback,
		Timeout:            15 * time.Second,
	})
	if err != nil {
		return nil, err
	}
	return &IndexerClient{
		baseURL:    strings.TrimRight(strings.TrimSpace(cfg.IndexerURL), "/"),
		username:   cfg.IndexerUsername,
		password:   cfg.IndexerPassword,
		httpClient: client,
	}, nil
}

func (ic *IndexerClient) doJSON(ctx context.Context, method, path string, reqBody interface{}, out interface{}) error {
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, ic.baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	if ic.username != "" || ic.password != "" {
		req.SetBasicAuth(ic.username, ic.password)
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := ic.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("wazuh indexer %s %s failed: %s", method, path, RedactSecrets(err.Error(), ic.password))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("wazuh indexer %s %s returned HTTP %d", method, path, resp.StatusCode)
	}
	if out != nil && len(body) > 0 {
		if err := json.Unmarshal(body, out); err != nil {
			return fmt.Errorf("wazuh indexer decode %s: %w", path, err)
		}
	}
	return nil
}

func (ic *IndexerClient) GetInfo(ctx context.Context) (string, string, error) {
	var resp struct {
		ClusterName string `json:"cluster_name"`
		Version     struct {
			Number       string `json:"number"`
			Distribution string `json:"distribution"`
		} `json:"version"`
	}
	if err := ic.doJSON(ctx, http.MethodGet, "/", nil, &resp); err != nil {
		return "", "", err
	}
	return resp.Version.Number, resp.ClusterName, nil
}

func (ic *IndexerClient) ProbeIndices(ctx context.Context, patterns []string) []IndexProbeResult {
	results := make([]IndexProbeResult, 0, len(patterns))
	for _, pat := range patterns {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		var rows []struct {
			Index string `json:"index"`
		}
		path := "/_cat/indices/" + url.PathEscape(pat) + "?format=json"
		err := ic.doJSON(ctx, http.MethodGet, path, nil, &rows)
		pr := IndexProbeResult{Pattern: pat}
		if err != nil {
			pr.Error = err.Error()
		} else {
			for _, r := range rows {
				if r.Index != "" {
					pr.Matches = append(pr.Matches, r.Index)
				}
			}
			pr.Exists = len(pr.Matches) > 0
		}
		results = append(results, pr)
	}
	return results
}

// SearchAlerts fetches recent alerts/findings compatible with both 4.x (timestamp) and 5.x (@timestamp).
func (ic *IndexerClient) SearchAlerts(ctx context.Context, pattern, tsField string, since time.Time, size int) ([]json.RawMessage, error) {
	if strings.TrimSpace(pattern) == "" {
		pattern = "wazuh-alerts-*"
	}
	if tsField == "" {
		tsField = "timestamp"
	}
	if size <= 0 || size > 500 {
		size = 100
	}
	query := map[string]interface{}{
		"size": size,
		"sort": []map[string]string{{tsField: "desc"}},
	}
	if !since.IsZero() {
		query["query"] = map[string]interface{}{
			"range": map[string]interface{}{
				tsField: map[string]string{
					"gte": since.UTC().Format(time.RFC3339),
				},
			},
		}
	}
	var resp struct {
		Hits struct {
			Hits []struct {
				ID     string          `json:"_id"`
				Source json.RawMessage `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	path := "/" + url.PathEscape(pattern) + "/_search"
	if err := ic.doJSON(ctx, http.MethodPost, path, query, &resp); err != nil {
		return nil, err
	}
	out := make([]json.RawMessage, 0, len(resp.Hits.Hits))
	for _, h := range resp.Hits.Hits {
		if len(h.Source) > 0 {
			out = append(out, h.Source)
		}
	}
	return out, nil
}

// SearchVulnerabilities queries wazuh-states-vulnerabilities-* (4.8+ and 5.x).
func (ic *IndexerClient) SearchVulnerabilities(ctx context.Context, pattern, agentID, agentName string, size int) ([]VulnerabilityRecord, error) {
	if strings.TrimSpace(pattern) == "" {
		pattern = "wazuh-states-vulnerabilities-*"
	}
	if size <= 0 || size > 200 {
		size = 50
	}
	var filters []map[string]interface{}
	if agentID != "" {
		filters = append(filters, map[string]interface{}{
			"term": map[string]string{"agent.id": agentID},
		})
	} else if agentName != "" {
		filters = append(filters, map[string]interface{}{
			"term": map[string]string{"agent.name": agentName},
		})
	}
	body := map[string]interface{}{
		"size": size,
	}
	if len(filters) > 0 {
		body["query"] = map[string]interface{}{
			"bool": map[string]interface{}{"filter": filters},
		}
	}
	var resp struct {
		Hits struct {
			Hits []struct {
				Source struct {
					Agent struct {
						ID   string `json:"id"`
						Name string `json:"name"`
					} `json:"agent"`
					Package struct {
						Name    string `json:"name"`
						Version string `json:"version"`
					} `json:"package"`
					Vulnerability struct {
						ID       string `json:"id"`
						Title    string `json:"title"`
						Severity string `json:"severity"`
						Score    struct {
							Base float64 `json:"base"`
						} `json:"score"`
					} `json:"vulnerability"`
				} `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	path := "/" + url.PathEscape(pattern) + "/_search"
	if err := ic.doJSON(ctx, http.MethodPost, path, body, &resp); err != nil {
		return nil, err
	}
	out := make([]VulnerabilityRecord, 0, len(resp.Hits.Hits))
	for _, h := range resp.Hits.Hits {
		s := h.Source
		if s.Vulnerability.ID == "" {
			continue
		}
		out = append(out, VulnerabilityRecord{
			CVE:       s.Vulnerability.ID,
			Title:     s.Vulnerability.Title,
			Severity:  strings.ToLower(s.Vulnerability.Severity),
			CVSSScore: s.Vulnerability.Score.Base,
			Package:   s.Package.Name,
			Version:   s.Package.Version,
			AgentID:   s.Agent.ID,
			AgentName: s.Agent.Name,
		})
	}
	return out, nil
}

func detectGenerationFromVersion(ver string) string {
	v := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(ver)), "v")
	switch {
	case strings.HasPrefix(v, "5."):
		return "5.x"
	case strings.HasPrefix(v, "4."):
		return "4.x"
	default:
		return "unknown"
	}
}

// TestConnectivity probes Manager and Indexer APIs and returns a safe diagnostic report.
func TestConnectivity(ctx context.Context, cfg Config) ConnectivityReport {
	report := ConnectivityReport{
		CheckedAt:  time.Now().UTC(),
		Generation: cfg.Generation,
		Manager: ComponentCheck{
			Enabled: cfg.ManagerEnabled,
			URL:     cfg.ManagerURL,
		},
		Indexer: ComponentCheck{
			Enabled: cfg.IndexerEnabled,
			URL:     cfg.IndexerURL,
		},
	}

	if cfg.ManagerEnabled && strings.TrimSpace(cfg.ManagerURL) != "" {
		start := time.Now()
		mc, err := NewManagerClient(cfg)
		if err != nil {
			report.Manager.Error = err.Error()
		} else {
			info, err := mc.GetInfo(ctx)
			report.Manager.LatencyMS = time.Since(start).Milliseconds()
			if err != nil {
				report.Manager.Error = RedactSecrets(err.Error(), cfg.ManagerPassword)
				if strings.Contains(err.Error(), "HTTP 401") || strings.Contains(err.Error(), "HTTP 403") {
					report.Manager.Reachable = true
				}
			} else {
				report.Manager.Reachable = true
				report.Manager.AuthOK = true
				report.Manager.Version = info.Version
				report.Manager.Generation = info.Generation
				if daemons, derr := mc.GetStatus(ctx); derr == nil {
					report.Manager.Daemons = daemons
				}
			}
		}
	}

	if cfg.IndexerEnabled && strings.TrimSpace(cfg.IndexerURL) != "" {
		start := time.Now()
		ic, err := NewIndexerClient(cfg)
		if err != nil {
			report.Indexer.Error = err.Error()
		} else {
			ver, _, err := ic.GetInfo(ctx)
			report.Indexer.LatencyMS = time.Since(start).Milliseconds()
			if err != nil {
				report.Indexer.Error = RedactSecrets(err.Error(), cfg.IndexerPassword)
				if strings.Contains(err.Error(), "HTTP 401") || strings.Contains(err.Error(), "HTTP 403") {
					report.Indexer.Reachable = true
				}
			} else {
				report.Indexer.Reachable = true
				report.Indexer.AuthOK = true
				report.Indexer.Version = ver
				patterns := []string{cfg.AlertsIndexPattern, cfg.EventsV5IndexPattern, cfg.VulnsIndexPattern}
				report.Indexer.Indices = ic.ProbeIndices(ctx, patterns)
				for _, pr := range report.Indexer.Indices {
					if pr.Pattern == cfg.EventsV5IndexPattern && pr.Exists {
						report.Indexer.Generation = "5.x"
						break
					}
					if pr.Pattern == cfg.AlertsIndexPattern && pr.Exists {
						report.Indexer.Generation = "4.x"
					}
				}
			}
		}
	}

	if report.Generation == "auto" || report.Generation == "" {
		switch {
		case report.Manager.Generation == "5.x" || report.Indexer.Generation == "5.x":
			report.Generation = "5.x"
		case report.Manager.Generation == "4.x" || report.Indexer.Generation == "4.x":
			report.Generation = "4.x"
		default:
			report.Generation = "unknown"
		}
	}
	return report
}
