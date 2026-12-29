package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/common"
	pb "sentinel/pkg/common"
)

func TestEndpointAuthManager_SetVerifyPersistClear(t *testing.T) {
	dir := t.TempDir()
	mgr := NewEndpointAuthManager(context.Background(), nil, dir, nil)

	if mgr.IsConfigured() {
		t.Fatal("expected unconfigured initially")
	}

	// Too short password rejected
	if _, _, err := mgr.SetPassword(context.Background(), "123", 30, "admin"); err == nil {
		t.Fatal("expected error for short password")
	}

	// Valid password accepted & bcrypt hashed
	st, _, err := mgr.SetPassword(context.Background(), "S3cr3tPass!", 45, "127.0.0.1")
	if err != nil {
		t.Fatalf("SetPassword failed: %v", err)
	}
	if !st.Configured || st.MaxPauseMinutes != 45 || st.StorageMode != "file" {
		t.Fatalf("unexpected status: %+v", st)
	}
	if !mgr.VerifyPassword("S3cr3tPass!") {
		t.Fatal("expected VerifyPassword to succeed")
	}
	if mgr.VerifyPassword("wrong") {
		t.Fatal("expected VerifyPassword to fail for wrong password")
	}

	// Verify file never stores plaintext password
	raw, err := os.ReadFile(filepath.Join(dir, "endpoint_override.json"))
	if err != nil {
		t.Fatalf("read persisted file: %v", err)
	}
	if strings.Contains(string(raw), "S3cr3tPass!") {
		t.Fatal("persisted file must NOT contain plaintext password")
	}
	if !strings.Contains(string(raw), "$2a$") && !strings.Contains(string(raw), "$2b$") {
		t.Fatalf("expected bcrypt hash in persisted file, got %s", string(raw))
	}

	// Reload from disk preserves configuration
	mgr2 := NewEndpointAuthManager(context.Background(), nil, dir, nil)
	if !mgr2.IsConfigured() || !mgr2.VerifyPassword("S3cr3tPass!") {
		t.Fatal("reloaded manager did not preserve password")
	}

	// Clear removes configuration
	st, _, err = mgr2.ClearPassword(context.Background(), "127.0.0.1")
	if err != nil {
		t.Fatalf("ClearPassword failed: %v", err)
	}
	if st.Configured || mgr2.IsConfigured() || mgr2.VerifyPassword("S3cr3tPass!") {
		t.Fatal("expected password cleared")
	}
}

func TestEndpointPasswordRoutes_AndSync(t *testing.T) {
	gin.SetMode(gin.TestMode)
	dir := t.TempDir()
	sm := NewAgentStreamManager()
	fakeStream := &capturingAgentStream{}
	sm.RegisterStream("host-1", fakeStream)

	mgr := NewEndpointAuthManager(context.Background(), nil, dir, sm)
	srv := &Server{endpointAuth: mgr}

	router := gin.New()
	api := router.Group("/api/v1")
	api.Use(func(c *gin.Context) {
		c.Set("auth_role", RoleAdmin)
		c.Next()
	})
	registerEndpointPasswordRoutes(api, srv)

	// PUT sets password and pushes sync_endpoint_auth
	body, _ := json.Marshal(map[string]interface{}{
		"password":          "DesktopOverride99",
		"max_pause_minutes": 120,
	})
	req := httptest.NewRequest(http.MethodPut, "/api/v1/settings/endpoint-password", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "DesktopOverride99") || strings.Contains(rec.Body.String(), "password_hash") {
		t.Fatalf("response leaked secret or hash: %s", rec.Body.String())
	}
	if len(fakeStream.sent) != 1 || fakeStream.sent[0].ActionType != "sync_endpoint_auth" {
		t.Fatalf("expected sync_endpoint_auth pushed, got %d actions", len(fakeStream.sent))
	}
	var params struct {
		EndpointAuthSync *common.EndpointAuthSyncPayload `json:"endpoint_auth_sync"`
	}
	if err := json.Unmarshal(fakeStream.sent[0].Parameters, &params); err != nil || params.EndpointAuthSync == nil {
		t.Fatalf("invalid sync payload: %v %s", err, string(fakeStream.sent[0].Parameters))
	}
	if params.EndpointAuthSync.MaxPauseMinutes != 120 || params.EndpointAuthSync.PasswordHash == "" {
		t.Fatalf("unexpected sync payload: %+v", params.EndpointAuthSync)
	}

	// GET returns safe status only
	reqGet := httptest.NewRequest(http.MethodGet, "/api/v1/settings/endpoint-password", nil)
	recGet := httptest.NewRecorder()
	router.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET = %d, want 200", recGet.Code)
	}
	if strings.Contains(recGet.Body.String(), "password_hash") || strings.Contains(recGet.Body.String(), "DesktopOverride99") {
		t.Fatalf("GET leaked hash or password: %s", recGet.Body.String())
	}

	// DELETE clears and syncs empty hash
	reqDel := httptest.NewRequest(http.MethodDelete, "/api/v1/settings/endpoint-password", nil)
	recDel := httptest.NewRecorder()
	router.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusOK {
		t.Fatalf("DELETE = %d, want 200", recDel.Code)
	}
	if len(fakeStream.sent) != 2 {
		t.Fatalf("expected second sync after delete, got %d", len(fakeStream.sent))
	}
}

type capturingAgentStream struct {
	pb.AgentService_StreamServer
	sent []*pb.Action
}

func (f *capturingAgentStream) Send(a *pb.Action) error {
	f.sent = append(f.sent, a)
	return nil
}
