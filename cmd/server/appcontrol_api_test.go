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
}
