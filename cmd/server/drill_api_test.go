package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestDrillAPI_ScenariosRBACAndRunAll(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ps := NewPredictiveServer()

	// Viewer can list scenarios but cannot execute drills.
	rViewer := gin.New()
	apiV := rViewer.Group("/api/v1")
	apiV.Use(func(c *gin.Context) { c.Set("auth_role", RoleViewer); c.Next() })
	ps.SetupRoutes(apiV)

	wList := httptest.NewRecorder()
	rViewer.ServeHTTP(wList, httptest.NewRequest(http.MethodGet, "/api/v1/predictive/drill/scenarios", nil))
	if wList.Code != http.StatusOK {
		t.Fatalf("expected 200 on scenarios list, got %d", wList.Code)
	}
	wForb := httptest.NewRecorder()
	rViewer.ServeHTTP(wForb, httptest.NewRequest(http.MethodPost, "/api/v1/predictive/drill/run", bytes.NewReader([]byte(`{"scenario":"all"}`))))
	if wForb.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer on drill/run, got %d", wForb.Code)
	}

	// Admin runs all 16 scenarios.
	rAdmin := gin.New()
	apiA := rAdmin.Group("/api/v1")
	apiA.Use(func(c *gin.Context) { c.Set("auth_role", RoleAdmin); c.Set("username", "admin"); c.Next() })
	ps.SetupRoutes(apiA)

	wRun := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/predictive/drill/run", bytes.NewReader([]byte(`{"scenario":"all"}`)))
	req.Header.Set("Content-Type", "application/json")
	rAdmin.ServeHTTP(wRun, req)
	if wRun.Code != http.StatusOK {
		t.Fatalf("expected 200 on drill/run, got %d: %s", wRun.Code, wRun.Body.String())
	}

	var resp struct {
		TotalScenarios int           `json:"total_scenarios"`
		Passed         int           `json:"passed"`
		Failed         int           `json:"failed"`
		Results        []DrillResult `json:"results"`
	}
	if err := json.Unmarshal(wRun.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if resp.TotalScenarios != 16 || resp.Failed != 0 || resp.Passed != 16 {
		t.Fatalf("expected 16/16 passed drills, got %+v", resp)
	}
}
