package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/server/actions"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/pipeline"
)

func TestSystemStatusRouteRegisteredAtTopLevel(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := detection.NewMasterEngine()
	_ = engine.Initialize()

	srv := &Server{
		detectionEngine: engine,
		eventPipeline:   pipeline.NewPipeline(pipeline.DefaultConfig()),
		agents:          make(map[string]*AgentInfo),
		sysStatus: &SystemStatusProvider{
			startedAt:            time.Now(),
			tlsEnabled:           true,
			virusTotalConfigured: true,
		},
	}

	router := gin.New()
	deploySrv := NewDeployServer(t.TempDir(), t.TempDir(), "50051", true)
	respSrv := NewResponseServer(nil, t.TempDir(), NewAgentStreamManager(), actions.NewActionManager())
	registerRoutes(router, srv, nil, NewAgentStreamManager(), NewWebSocketHub(), respSrv, deploySrv, nil, "secret-key", []string{"http://localhost:3002"}, true)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/system/status", nil)
	req.Header.Set("X-API-Key", "secret-key")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/system/status = %d, body = %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "secret-key") {
		t.Fatal("system/status must never leak API keys")
	}

	var payload map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if payload["server_version"] == nil || payload["signatures"] == nil || payload["integrations"] == nil {
		t.Fatalf("missing expected keys in system/status: %v", payload)
	}
}
