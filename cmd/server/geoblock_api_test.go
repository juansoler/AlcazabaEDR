package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/geoblock"
)

func TestGeoBlockAndSSHAlertRoutes_RBACAndToggle(t *testing.T) {
	gin.SetMode(gin.TestMode)
	det := detection.NewMasterEngine()
	geo := geoblock.NewManager(t.TempDir())
	srv := &Server{
		detectionEngine: det,
		vpatchServer:    &VPatchServer{geoBlock: geo},
	}

	// Viewer cannot toggle SSH alerts or create geo-block policies.
	rViewer := gin.New()
	apiV := rViewer.Group("/api/v1")
	apiV.Use(func(c *gin.Context) { c.Set("auth_role", RoleViewer); c.Next() })
	registerGeoBlockAndSSHRoutes(apiV, srv)

	wCountries := httptest.NewRecorder()
	rViewer.ServeHTTP(wCountries, httptest.NewRequest(http.MethodGet, "/api/v1/geoblock/countries", nil))
	if wCountries.Code != http.StatusOK {
		t.Fatalf("expected 200 on countries, got %d", wCountries.Code)
	}
	wDeny := httptest.NewRecorder()
	rViewer.ServeHTTP(wDeny, httptest.NewRequest(http.MethodPost, "/api/v1/geoblock/policies", bytes.NewReader([]byte(`{"host_id":"web-1","country_codes":["RU"]}`))))
	if wDeny.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer on geoblock POST, got %d", wDeny.Code)
	}

	// Admin can toggle SSH alerts and create/delete a geo-block policy.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("5.188.0.0/16\n91.219.236.0/24\n"))
	}))
	defer ts.Close()
	geo.SetZoneBaseURL(ts.URL)

	rAdmin := gin.New()
	apiA := rAdmin.Group("/api/v1")
	apiA.Use(func(c *gin.Context) { c.Set("auth_role", RoleAdmin); c.Next() })
	registerGeoBlockAndSSHRoutes(apiA, srv)

	wSSH := httptest.NewRecorder()
	reqSSH := httptest.NewRequest(http.MethodPut, "/api/v1/settings/ssh-alerts", bytes.NewReader([]byte(`{"enabled":false}`)))
	reqSSH.Header.Set("Content-Type", "application/json")
	rAdmin.ServeHTTP(wSSH, reqSSH)
	if wSSH.Code != http.StatusOK || det.SSHAlertsEnabled() {
		t.Fatalf("expected SSH alerts disabled, code=%d enabled=%v", wSSH.Code, det.SSHAlertsEnabled())
	}

	wPost := httptest.NewRecorder()
	reqPost := httptest.NewRequest(http.MethodPost, "/api/v1/geoblock/policies", bytes.NewReader([]byte(`{"host_id":"web-1","country_codes":["RU"],"direction":"in","port":0,"protocol":"any"}`)))
	reqPost.Header.Set("Content-Type", "application/json")
	rAdmin.ServeHTTP(wPost, reqPost)
	if wPost.Code != http.StatusCreated {
		t.Fatalf("expected 201 on geoblock create, got %d: %s", wPost.Code, wPost.Body.String())
	}
	var created struct {
		Policy geoblock.Policy `json:"policy"`
	}
	_ = json.Unmarshal(wPost.Body.Bytes(), &created)
	if created.Policy.ID == "" || created.Policy.CIDRCount != 2 {
		t.Fatalf("unexpected created policy: %+v", created.Policy)
	}

	wDel := httptest.NewRecorder()
	rAdmin.ServeHTTP(wDel, httptest.NewRequest(http.MethodDelete, "/api/v1/geoblock/policies/"+created.Policy.ID, nil))
	if wDel.Code != http.StatusOK {
		t.Fatalf("expected 200 on geoblock delete, got %d", wDel.Code)
	}
}
