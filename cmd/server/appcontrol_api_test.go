package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/common"
)

func TestAppControlAPI_EndToEnd(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	api := r.Group("/api/v1")

	srv := NewAppControlServer(t.TempDir(), nil, nil, nil)
	srv.SetupRoutes(api)

	// Update policy to block_untrusted
	req := httptest.NewRequest(http.MethodPut, "/api/v1/appcontrol/policy", bytes.NewBufferString(`{"mode":"block_untrusted","block_installers":true,"block_portable_user_paths":true,"block_removable_drives":true,"allow_signed_trusted_publishers":true,"notify_user":true}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("PUT policy expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// Simulate blocked event from endpoint
	srv.HandleAgentEvent(context.Background(), nil, common.AppControlEventPayload{
		EventID:     "evt-1",
		HostID:      "WKSTN-01",
		Action:      "blocked",
		Category:    "portable",
		ProcessName: "portable.exe",
		SHA256:      "abc123",
	})

	// Approve hash via 1-click endpoint
	reqApr := httptest.NewRequest(http.MethodPost, "/api/v1/appcontrol/approve", bytes.NewBufferString(`{"kind":"sha256","value":"abc123"}`))
	reqApr.Header.Set("Content-Type", "application/json")
	wApr := httptest.NewRecorder()
	r.ServeHTTP(wApr, reqApr)
	if wApr.Code != http.StatusOK {
		t.Fatalf("POST approve expected 200, got %d: %s", wApr.Code, wApr.Body.String())
	}

	// Verify events list
	wEvt := httptest.NewRecorder()
	r.ServeHTTP(wEvt, httptest.NewRequest(http.MethodGet, "/api/v1/appcontrol/events", nil))
	if wEvt.Code != http.StatusOK || !bytes.Contains(wEvt.Body.Bytes(), []byte("portable.exe")) {
		t.Fatalf("GET events unexpected response: %d %s", wEvt.Code, wEvt.Body.String())
	}

	// Export 24h audit JSON
	wExp := httptest.NewRecorder()
	r.ServeHTTP(wExp, httptest.NewRequest(http.MethodGet, "/api/v1/appcontrol/audit/export?hours=24&download=true", nil))
	if wExp.Code != http.StatusOK || !bytes.Contains(wExp.Body.Bytes(), []byte("suggested_allowed_hashes")) {
		t.Fatalf("GET audit/export unexpected response: %d %s", wExp.Code, wExp.Body.String())
	}

	// Learn from exported JSON
	reqLearn := httptest.NewRequest(http.MethodPost, "/api/v1/appcontrol/audit/learn", bytes.NewBufferString(`{"hours":24,"approve_hashes":true,"approve_publishers":true}`))
	reqLearn.Header.Set("Content-Type", "application/json")
	wLearn := httptest.NewRecorder()
	r.ServeHTTP(wLearn, reqLearn)
	if wLearn.Code != http.StatusOK {
		t.Fatalf("POST audit/learn expected 200, got %d: %s", wLearn.Code, wLearn.Body.String())
	}

	// Simulate hash_updated event from endpoint -> auto-updates global policy
	srv.HandleAgentEvent(context.Background(), nil, common.AppControlEventPayload{
		EventID: "evt-upd", HostID: "WKSTN-01", Action: "hash_updated", Category: "baseline_update",
		ProcessName: "portable.exe", FilePath: `C:\Apps\portable.exe`, OldSHA256: "abc123", SHA256: "def456",
	})
	wPol := httptest.NewRecorder()
	r.ServeHTTP(wPol, httptest.NewRequest(http.MethodGet, "/api/v1/appcontrol/policy", nil))
	if !bytes.Contains(wPol.Body.Bytes(), []byte("def456")) {
		t.Fatalf("expected hash_updated to replace abc123 with def456, got %s", wPol.Body.String())
	}
}
