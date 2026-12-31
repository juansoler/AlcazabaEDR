package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/server/actions"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/wazuh"
)

func TestWazuhAPI_AuthMaskingIngestAndNoAutoKill(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tmp := t.TempDir()

	wm := wazuh.NewManager(context.Background(), nil, tmp, "test-master-secret", func() []wazuh.EndpointRef {
		return []wazuh.EndpointRef{{HostID: "edr-host-1", Hostname: "win-ws-01", IP: "10.0.1.25"}}
	})
	enabled := true
	_, err := wm.UpdateConfig(context.Background(), wazuh.ConfigUpdate{
		Enabled:         &enabled,
		IngestEnabled:   &enabled,
		ManagerEnabled:  &enabled,
		ManagerURL:      strPtr("https://wazuh.corp.local:55000"),
		ManagerPassword: strPtr("super-secret-manager-pass"),
	})
	if err != nil {
		t.Fatalf("UpdateConfig failed: %v", err)
	}
	tok, _, err := wm.Config.RotateToken(context.Background(), "ingest_token")
	if err != nil {
		t.Fatalf("RotateToken failed: %v", err)
	}

	srv := &Server{
		wazuhManager: wm,
		agents:       map[string]*AgentInfo{},
	}
	rs := NewResponseServer(nil, tmp, NewAgentStreamManager(), actions.NewActionManager())
	rs.prevention.SetMode(PreventionStrictContainment)

	// Critical safety check: EvaluateAutoPrevention MUST NOT auto-kill on Wazuh-imported alerts
	// even in strict_containment mode.
	wazuhAlert := detection.Alert{
		ID:              "wazuh_test_crit",
		RuleID:          "wazuh/550",
		Severity:        "critical",
		Source:          "wazuh",
		DetectionMethod: "siem",
		HostID:          "edr-host-1",
		Timestamp:       time.Now(),
		EventData:       map[string]interface{}{"pid": 4321, "process_name": "customapp.exe"},
	}
	if rs.EvaluateAutoPrevention(wazuhAlert) {
		t.Fatal("SECURITY: EvaluateAutoPrevention must never auto-contain alerts imported from Wazuh")
	}

	r := gin.New()
	registerWazuhIngestRoute(r, srv)
	api := r.Group("/api/v1")
	api.Use(apiKeyAuth("admin-api-key-test"))
	registerWazuhAdminRoutes(api, srv, rs)
	registerIncidentRoutes(api, nil, srv)

	// 1. Config GET must NEVER leak raw passwords or tokens.
	reqCfg := httptest.NewRequest(http.MethodGet, "/api/v1/wazuh/config", nil)
	reqCfg.Header.Set("X-API-Key", "admin-api-key-test")
	recCfg := httptest.NewRecorder()
	r.ServeHTTP(recCfg, reqCfg)
	if recCfg.Code != http.StatusOK {
		t.Fatalf("config GET = %d (%s)", recCfg.Code, recCfg.Body.String())
	}
	if bytes.Contains(recCfg.Body.Bytes(), []byte("super-secret-manager-pass")) || bytes.Contains(recCfg.Body.Bytes(), []byte(tok)) {
		t.Fatalf("SECURITY: raw secret leaked in /api/v1/wazuh/config: %s", recCfg.Body.String())
	}

	// 2. Ingest rejects missing/invalid token.
	body := `{"id":"wz-100","rule":{"id":"550","level":10,"description":"FIM changed"},"agent":{"id":"001","name":"win-ws-01","ip":"10.0.1.25"},"syscheck":{"path":"C:\\Temp\\evil.exe"}}`
	reqUnauth := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/wazuh", bytes.NewBufferString(body))
	recUnauth := httptest.NewRecorder()
	r.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", recUnauth.Code)
	}

	// 3. Ingest accepts valid dedicated token and deduplicates repeated alert ID.
	reqOK := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/wazuh", bytes.NewBufferString(body))
	reqOK.Header.Set("X-Wazuh-Token", tok)
	recOK := httptest.NewRecorder()
	r.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusAccepted {
		t.Fatalf("expected 202 with valid token, got %d (%s)", recOK.Code, recOK.Body.String())
	}
	var resp1 map[string]interface{}
	_ = json.Unmarshal(recOK.Body.Bytes(), &resp1)
	if resp1["accepted"].(float64) != 1 {
		t.Fatalf("expected accepted=1, got %+v", resp1)
	}

	reqDup := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/wazuh", bytes.NewBufferString(body))
	reqDup.Header.Set("X-Wazuh-Token", tok)
	recDup := httptest.NewRecorder()
	r.ServeHTTP(recDup, reqDup)
	var resp2 map[string]interface{}
	_ = json.Unmarshal(recDup.Body.Bytes(), &resp2)
	if resp2["deduplicated"].(float64) != 1 {
		t.Fatalf("expected deduplicated=1, got %+v", resp2)
	}

	// 4. Correlate with an Alcazaba execution on same file -> visible via /api/v1/incidents.
	wm.HandleAlcazabaAlert(detection.Alert{
		ID:              "alc-exec-1",
		RuleID:          "edr-010",
		RuleTitle:       "Execution of dropped binary",
		Severity:        "high",
		HostID:          "edr-host-1",
		Category:        "process",
		DetectionMethod: "sigma",
		Source:          "sigma",
		Timestamp:       time.Now().UTC(),
		EventData:       map[string]interface{}{"file_path": `C:\Temp\evil.exe`, "process_name": "evil.exe"},
	}, "win-ws-01", "10.0.1.25")

	reqInc := httptest.NewRequest(http.MethodGet, "/api/v1/incidents", nil)
	reqInc.Header.Set("X-API-Key", "admin-api-key-test")
	recInc := httptest.NewRecorder()
	r.ServeHTTP(recInc, reqInc)
	if recInc.Code != http.StatusOK {
		t.Fatalf("incidents GET = %d (%s)", recInc.Code, recInc.Body.String())
	}
	if !bytes.Contains(recInc.Body.Bytes(), []byte("corr-wazuh-fim-alcazaba-exec")) {
		t.Fatalf("expected correlated incident in /api/v1/incidents, got %s", recInc.Body.String())
	}
}

func strPtr(s string) *string { return &s }
