package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestPredictiveServer_EndpointsAndRBAC(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	ps := NewPredictiveServer()
	api := r.Group("/api/v1")
	api.Use(func(c *gin.Context) {
		c.Set("auth_role", RoleViewer)
		c.Next()
	})
	ps.SetupRoutes(api)

	for _, ep := range []string{"/api/v1/predictive/posture", "/api/v1/predictive/radar", "/api/v1/aisoc/status", "/api/v1/enterprise/metrics"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, ep, nil)
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d (%s)", ep, w.Code, w.Body.String())
		}
	}

	// Viewer must be blocked from deploying deception decoys.
	body, _ := json.Marshal(map[string]string{"host_id": "ws-01", "path": "/tmp/canary"})
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/predictive/deception/deploy", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer on deception/deploy, got %d", w.Code)
	}
}
