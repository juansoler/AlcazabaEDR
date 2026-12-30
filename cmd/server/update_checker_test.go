package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/server/detection"
)

func TestIsNewerVersion(t *testing.T) {
	tests := []struct {
		latest  string
		current string
		want    bool
	}{
		{"v1.42.0", "1.41.2", true},
		{"1.42.0", "v1.41.2", true},
		{"v2.0.0", "1.99.99", true},
		{"v1.41.2", "1.41.2", false},
		{"v1.41.1", "1.41.2", false},
		{"v1.42.0", "dev", false},
		{"v1.42.0", "", false},
		{"v1.42.0-rc1", "1.41.2", true},
		{"v1.41.2-rc1", "1.41.2", false},
	}
	for _, tt := range tests {
		if got := isNewerVersion(tt.latest, tt.current); got != tt.want {
			t.Errorf("isNewerVersion(%q, %q) = %v, want %v", tt.latest, tt.current, got, tt.want)
		}
	}
}

func TestUpdateManager_CheckAndSignaturesReload(t *testing.T) {
	var rulesSHA atomic.Value
	rulesSHA.Store("aaaa1111bbbb2222cccc3333")

	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/acme/sentinel/releases/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name":     "v1.42.0",
				"html_url":     "https://github.com/acme/sentinel/releases/tag/v1.42.0",
				"body":         "New detection rules and fixes.",
				"published_at": "2026-12-24T09:00:00Z",
			})
		case "/repos/acme/sentinel/commits":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"sha":      rulesSHA.Load().(string),
					"html_url": "https://github.com/acme/sentinel/commit/new",
					"commit": map[string]any{
						"message":   "tune(sigma): reduce journalctl --rotate FP\n\ndetails",
						"committer": map[string]any{"date": "2026-12-24T09:05:00Z"},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer gh.Close()

	t.Setenv("SIGMA_RULES_PATH", t.TempDir())
	eng := detection.NewMasterEngine()
	if err := eng.Initialize(); err != nil {
		t.Fatal(err)
	}

	var synced atomic.Int32
	mgr := NewUpdateManager(UpdateManagerConfig{
		Repo:            "acme/sentinel",
		APIBase:         gh.URL,
		CurrentVersion:  "1.41.2",
		DetectionEngine: eng,
		HTTPClient:      gh.Client(),
		OnSyncAgents: func(ctx context.Context) {
			synced.Add(1)
		},
	})

	// First check: newer server version flagged, initial rules commit becomes baseline.
	st := mgr.Check(context.Background())
	if !st.UpdateAvailable || st.LatestVersion != "v1.42.0" {
		t.Fatalf("expected update available v1.42.0, got %+v", st)
	}
	if st.SignaturesUpdateAvailable {
		t.Fatalf("first check should set baseline without signature banner, got %+v", st)
	}
	if st.AppliedRulesSHA != "aaaa1111bbbb" {
		t.Fatalf("unexpected applied baseline SHA: %q", st.AppliedRulesSHA)
	}

	// Second check after new rules commit: signature update banner turns on.
	rulesSHA.Store("dddd4444eeee5555ffff6666")
	st = mgr.Check(context.Background())
	if !st.SignaturesUpdateAvailable || st.LatestRulesSHA != "dddd4444eeee" {
		t.Fatalf("expected signature update available, got %+v", st)
	}
	if st.LatestRulesMessage != "tune(sigma): reduce journalctl --rotate FP" {
		t.Fatalf("unexpected commit subject: %q", st.LatestRulesMessage)
	}

	// Gin routes: manual server update + signature reload.
	gin.SetMode(gin.TestMode)
	router := gin.New()
	api := router.Group("/api/v1")
	api.Use(func(c *gin.Context) {
		c.Set("auth_role", RoleAdmin)
		c.Next()
	})
	mgr.SetupRoutes(api)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/system/update", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 manual mode, got %d: %s", rec.Code, rec.Body.String())
	}
	var updResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &updResp); err != nil {
		t.Fatal(err)
	}
	if updResp["status"] != "manual" {
		t.Fatalf("expected status=manual, got %v", updResp["status"])
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/system/signatures/update", nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 signatures reload, got %d: %s", rec.Code, rec.Body.String())
	}

	after := mgr.Status()
	if after.SignaturesUpdateAvailable {
		t.Fatalf("expected signature update flag cleared after reload, got %+v", after)
	}
	if after.AppliedRulesSHA != "dddd4444eeee" {
		t.Fatalf("expected applied SHA updated to dddd4444eeee, got %q", after.AppliedRulesSHA)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && synced.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if synced.Load() == 0 {
		t.Fatal("expected OnSyncAgents callback to run after signature reload")
	}
}
