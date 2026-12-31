package wazuh

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"sentinel/pkg/server/detection"
)

func TestExporter_JSONLAntiLoopAndWebhookRetry(t *testing.T) {
	tmp := t.TempDir()
	jsonlPath := filepath.Join(tmp, "alcazaba-alerts.jsonl")

	var hits atomic.Int32
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer hookSrv.Close()

	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.ExportEnabled = true
	cfg.AllowLoopback = true
	cfg.ExportJSONLPath = jsonlPath
	cfg.ExportWebhookURL = hookSrv.URL
	cfg.ExportMinSeverity = "low"

	exp := NewExporter(cfg, nil)
	exp.Start()

	// Alert originating from Wazuh MUST be skipped.
	if exp.EnqueueAlert(detection.Alert{ID: "w1", Source: "wazuh", Engine: "wazuh", Severity: "critical"}, "", "h1", "10.0.0.1") {
		t.Fatal("exporter must never re-export alerts originating from Wazuh")
	}

	if !exp.EnqueueAlert(detection.Alert{
		ID:              "alc-1",
		RuleID:          "edr-001",
		RuleTitle:       "Test Sigma Alert",
		Severity:        "high",
		HostID:          "host-1",
		DetectionMethod: "sigma",
		Source:          "sigma",
		Timestamp:       time.Now().UTC(),
	}, "001", "ws-01", "10.0.0.5") {
		t.Fatal("expected Alcazaba alert to be queued")
	}

	exp.Stop()

	data, err := os.ReadFile(jsonlPath)
	if err != nil {
		t.Fatalf("read jsonl: %v", err)
	}
	if !strings.Contains(string(data), `"alcazaba_origin":true`) || !strings.Contains(string(data), `"integration":"alcazaba_edr"`) {
		t.Fatalf("unexpected exported JSONL: %s", string(data))
	}
	if exp.Stats().Exported != 1 || exp.Stats().Retries < 1 {
		t.Fatalf("expected 1 exported with >=1 retry, got %+v", exp.Stats())
	}
}
