package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func setupTestAuthRouter(t *testing.T, apiKey string) (*gin.Engine, *Server) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	dir := t.TempDir()
	userMgr := NewUserManager(context.Background(), nil, dir)
	endpointAuth := NewEndpointAuthManager(context.Background(), nil, dir, nil)
	tiSettings := NewThreatIntelSettingsManager(context.Background(), nil, nil)

	srv := &Server{
		userManager:  userMgr,
		endpointAuth: endpointAuth,
		tiSettings:   tiSettings,
	}
	rs := &ResponseServer{
		prevention: NewPreventionController(dir),
	}
	deploySrv := NewDeployServer(dir, dir, "50051", false)
	deploySrv.SetAgentAPIKey(deriveAgentAPIKey(apiKey))

	router := gin.New()
	registerRoutes(router, srv, nil, NewAgentStreamManager(), NewWebSocketHub(), rs, deploySrv, nil, apiKey, []string{"*"}, false)
	return router, srv
}

func doJSONReq(r http.Handler, method, path string, body interface{}, headers map[string]string) *httptest.ResponseRecorder {
	var buf *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		buf = bytes.NewReader(raw)
	} else {
		buf = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestSetupWizard_FlowAndConflictOnSecondRun(t *testing.T) {
	router, _ := setupTestAuthRouter(t, "master-test-key-2026")

	// Before setup: needs_setup is true
	wStatus := doJSONReq(router, http.MethodGet, "/api/v1/setup/status", nil, nil)
	if wStatus.Code != http.StatusOK {
		t.Fatalf("GET /setup/status = %d (%s)", wStatus.Code, wStatus.Body.String())
	}
	var st map[string]interface{}
	_ = json.Unmarshal(wStatus.Body.Bytes(), &st)
	if st["needs_setup"] != true {
		t.Fatalf("expected needs_setup=true, got %+v", st)
	}

	// Complete setup creates initial admin and returns valid token
	wComplete := doJSONReq(router, http.MethodPost, "/api/v1/setup/complete", map[string]interface{}{
		"username":          "Admin",
		"display_name":      "Super Admin",
		"email":             "admin@example.com",
		"password":          "Str0ngAdminPass!",
		"organization_name": "Acme SOC",
		"prevention_mode":   PreventionStrictContainment,
	}, nil)
	if wComplete.Code != http.StatusCreated {
		t.Fatalf("POST /setup/complete = %d (%s)", wComplete.Code, wComplete.Body.String())
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(wComplete.Body.Bytes(), &resp)
	token, _ := resp["token"].(string)
	if token == "" {
		t.Fatal("expected session token from /setup/complete")
	}

	// After setup: needs_setup is false and org name persisted
	wStatus2 := doJSONReq(router, http.MethodGet, "/api/v1/setup/status", nil, nil)
	var st2 map[string]interface{}
	_ = json.Unmarshal(wStatus2.Body.Bytes(), &st2)
	if st2["needs_setup"] != false || st2["organization_name"] != "Acme SOC" {
		t.Fatalf("unexpected status after setup: %+v", st2)
	}

	// Second setup attempt must return 409 Conflict
	wDup := doJSONReq(router, http.MethodPost, "/api/v1/setup/complete", map[string]interface{}{
		"username": "attacker",
		"password": "AttackerPassword1!",
	}, nil)
	if wDup.Code != http.StatusConflict {
		t.Fatalf("expected 409 on second setup, got %d (%s)", wDup.Code, wDup.Body.String())
	}

	// Returned token works on /auth/me
	wMe := doJSONReq(router, http.MethodGet, "/api/v1/auth/me", nil, map[string]string{
		"Authorization": "Bearer " + token,
	})
	if wMe.Code != http.StatusOK {
		t.Fatalf("GET /auth/me = %d (%s)", wMe.Code, wMe.Body.String())
	}
}

func TestAuthAndRBAC_AdminAnalystViewerAndGuards(t *testing.T) {
	apiKey := "master-test-key-2026"
	router, _ := setupTestAuthRouter(t, apiKey)

	// Setup initial admin
	wSetup := doJSONReq(router, http.MethodPost, "/api/v1/setup/complete", map[string]interface{}{
		"username": "rootadmin",
		"password": "RootPassword123!",
	}, nil)
	if wSetup.Code != http.StatusCreated {
		t.Fatalf("setup failed: %d %s", wSetup.Code, wSetup.Body.String())
	}
	var setupResp struct {
		Token string     `json:"token"`
		User  UserPublic `json:"user"`
	}
	_ = json.Unmarshal(wSetup.Body.Bytes(), &setupResp)
	adminHeaders := map[string]string{"Authorization": "Bearer " + setupResp.Token}

	// Admin creates analyst and viewer users
	wAnalyst := doJSONReq(router, http.MethodPost, "/api/v1/users", map[string]interface{}{
		"username": "analista",
		"role":     RoleAnalyst,
		"password": "AnalystPassword1!",
	}, adminHeaders)
	if wAnalyst.Code != http.StatusCreated {
		t.Fatalf("create analyst = %d (%s)", wAnalyst.Code, wAnalyst.Body.String())
	}

	wViewer := doJSONReq(router, http.MethodPost, "/api/v1/users", map[string]interface{}{
		"username": "lector",
		"role":     RoleViewer,
		"password": "ViewerPassword1!",
	}, adminHeaders)
	if wViewer.Code != http.StatusCreated {
		t.Fatalf("create viewer = %d (%s)", wViewer.Code, wViewer.Body.String())
	}
	var viewerResp struct {
		User UserPublic `json:"user"`
	}
	_ = json.Unmarshal(wViewer.Body.Bytes(), &viewerResp)

	// Duplicate username rejected
	wDupUser := doJSONReq(router, http.MethodPost, "/api/v1/users", map[string]interface{}{
		"username": "ANALISTA",
		"role":     RoleViewer,
		"password": "Password123!",
	}, adminHeaders)
	if wDupUser.Code != http.StatusConflict {
		t.Fatalf("expected 409 for duplicate username, got %d", wDupUser.Code)
	}

	// Cannot delete self
	wDelSelf := doJSONReq(router, http.MethodDelete, "/api/v1/users/"+setupResp.User.ID, nil, adminHeaders)
	if wDelSelf.Code != http.StatusConflict {
		t.Fatalf("expected 409 deleting self, got %d (%s)", wDelSelf.Code, wDelSelf.Body.String())
	}

	// Cannot demote last active admin
	wDemote := doJSONReq(router, http.MethodPut, "/api/v1/users/"+setupResp.User.ID, map[string]interface{}{
		"role": RoleAnalyst,
	}, adminHeaders)
	if wDemote.Code != http.StatusConflict {
		t.Fatalf("expected 409 demoting last admin, got %d (%s)", wDemote.Code, wDemote.Body.String())
	}

	// Login as analyst
	wLoginA := doJSONReq(router, http.MethodPost, "/api/v1/auth/login", map[string]interface{}{
		"username": "analista",
		"password": "AnalystPassword1!",
	}, nil)
	if wLoginA.Code != http.StatusOK {
		t.Fatalf("analyst login = %d (%s)", wLoginA.Code, wLoginA.Body.String())
	}
	var loginAResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(wLoginA.Body.Bytes(), &loginAResp)
	analystHeaders := map[string]string{"Authorization": "Bearer " + loginAResp.Token}

	// Analyst gets 403 on admin routes
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/users"},
		{http.MethodPut, "/api/v1/policy/prevention"},
		{http.MethodPut, "/api/v1/settings/threat-intel"},
		{http.MethodDelete, "/api/v1/data/clear?confirm=CLEAR_ALL_DATA"},
	} {
		w := doJSONReq(router, tc.method, tc.path, map[string]interface{}{"mode": PreventionDetectOnly}, analystHeaders)
		if w.Code != http.StatusForbidden {
			t.Fatalf("analyst %s %s = %d, want 403", tc.method, tc.path, w.Code)
		}
	}

	// Analyst can access regular GET route
	if w := doJSONReq(router, http.MethodGet, "/api/v1/deploy/info", nil, analystHeaders); w.Code != http.StatusOK {
		t.Fatalf("analyst GET /deploy/info = %d, want 200", w.Code)
	}

	// Login as viewer
	wLoginV := doJSONReq(router, http.MethodPost, "/api/v1/auth/login", map[string]interface{}{
		"username": "lector",
		"password": "ViewerPassword1!",
	}, nil)
	if wLoginV.Code != http.StatusOK {
		t.Fatalf("viewer login = %d (%s)", wLoginV.Code, wLoginV.Body.String())
	}
	var loginVResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(wLoginV.Body.Bytes(), &loginVResp)
	viewerHeaders := map[string]string{"Authorization": "Bearer " + loginVResp.Token}

	// Viewer can GET non-admin endpoints, gets 403 on mutations and admin endpoints
	if w := doJSONReq(router, http.MethodGet, "/api/v1/auth/me", nil, viewerHeaders); w.Code != http.StatusOK {
		t.Fatalf("viewer GET /auth/me = %d, want 200", w.Code)
	}
	if w := doJSONReq(router, http.MethodPost, "/api/v1/events", map[string]interface{}{}, viewerHeaders); w.Code != http.StatusForbidden {
		t.Fatalf("viewer POST /events = %d, want 403", w.Code)
	}
	if w := doJSONReq(router, http.MethodGet, "/api/v1/users", nil, viewerHeaders); w.Code != http.StatusForbidden {
		t.Fatalf("viewer GET /users = %d, want 403", w.Code)
	}

	// Viewer can change own password; old token is revoked, new token works
	wChPw := doJSONReq(router, http.MethodPut, "/api/v1/auth/password", map[string]interface{}{
		"current_password": "ViewerPassword1!",
		"new_password":     "NewViewerPass2!",
	}, viewerHeaders)
	if wChPw.Code != http.StatusOK {
		t.Fatalf("viewer PUT /auth/password = %d (%s)", wChPw.Code, wChPw.Body.String())
	}
	var chPwResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(wChPw.Body.Bytes(), &chPwResp)
	if w := doJSONReq(router, http.MethodGet, "/api/v1/auth/me", nil, viewerHeaders); w.Code != http.StatusUnauthorized {
		t.Fatalf("old viewer token should be revoked after password change, got %d", w.Code)
	}
	newViewerHeaders := map[string]string{"Authorization": "Bearer " + chPwResp.Token}
	if w := doJSONReq(router, http.MethodGet, "/api/v1/auth/me", nil, newViewerHeaders); w.Code != http.StatusOK {
		t.Fatalf("new viewer token should work, got %d", w.Code)
	}

	// Viewer logout revokes token
	if w := doJSONReq(router, http.MethodPost, "/api/v1/auth/logout", nil, newViewerHeaders); w.Code != http.StatusOK {
		t.Fatalf("viewer logout = %d", w.Code)
	}
	if w := doJSONReq(router, http.MethodGet, "/api/v1/auth/me", nil, newViewerHeaders); w.Code != http.StatusUnauthorized {
		t.Fatalf("viewer token should be revoked after logout, got %d", w.Code)
	}

	// Disabled user cannot log in
	enabledFalse := false
	wDisable := doJSONReq(router, http.MethodPut, "/api/v1/users/"+viewerResp.User.ID, map[string]interface{}{
		"enabled": enabledFalse,
	}, adminHeaders)
	if wDisable.Code != http.StatusOK {
		t.Fatalf("disable viewer = %d (%s)", wDisable.Code, wDisable.Body.String())
	}
	wDisabledLogin := doJSONReq(router, http.MethodPost, "/api/v1/auth/login", map[string]interface{}{
		"username": "lector",
		"password": "NewViewerPass2!",
	}, nil)
	if wDisabledLogin.Code != http.StatusForbidden {
		t.Fatalf("disabled user login = %d, want 403", wDisabledLogin.Code)
	}

	// Master API key backward compatibility: authenticates as admin
	wAPIKey := doJSONReq(router, http.MethodGet, "/api/v1/users", nil, map[string]string{
		"X-API-Key": apiKey,
	})
	if wAPIKey.Code != http.StatusOK {
		t.Fatalf("master X-API-Key GET /users = %d, want 200", wAPIKey.Code)
	}

	// Least-privilege agent key remains restricted to deploy/rules
	agentKey := deriveAgentAPIKey(apiKey)
	if w := doJSONReq(router, http.MethodGet, "/api/v1/deploy/checksums", nil, map[string]string{"X-API-Key": agentKey}); w.Code != http.StatusOK {
		t.Fatalf("agent key GET /deploy/checksums = %d, want 200", w.Code)
	}
	if w := doJSONReq(router, http.MethodGet, "/api/v1/users", nil, map[string]string{"X-API-Key": agentKey}); w.Code != http.StatusForbidden {
		t.Fatalf("agent key GET /users = %d, want 403", w.Code)
	}

	// Rate limit kicks in after repeated failed logins
	var lastCode int
	for i := 0; i < loginRateLimitMax+1; i++ {
		w := doJSONReq(router, http.MethodPost, "/api/v1/auth/login", map[string]interface{}{
			"username": "rootadmin",
			"password": "WrongPassword!",
		}, nil)
		lastCode = w.Code
	}
	if lastCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 rate limit after repeated failures, got %d", lastCode)
	}
}
