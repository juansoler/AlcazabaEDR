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
	"time"

	"golang.org/x/crypto/bcrypt"

	"sentinel/pkg/agent/collectors"
	"sentinel/pkg/common"
	pb "sentinel/pkg/common"
)

func TestSyncEndpointAuth_VerifyAndRateLimit(t *testing.T) {
	redirectState(t)
	t.Cleanup(func() {
		globalState.SetAdminAuthPolicy("", 60)
		globalState.ResumeProtection()
	})

	hash, err := bcrypt.GenerateFromPassword([]byte("MiClaveSegura123"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(ActionParameters{
		TargetID: "host-1",
		EndpointAuthSync: &common.EndpointAuthSyncPayload{
			PasswordHash:    string(hash),
			MaxPauseMinutes: 90,
			UpdatedAt:       time.Now().Unix(),
		},
	})
	res := executeAction(&pb.Action{
		ActionId:   "act-sync-auth",
		ActionType: "sync_endpoint_auth",
		Parameters: payload,
	})
	if !res.Success {
		t.Fatalf("sync_endpoint_auth failed: %s", res.Message)
	}
	if !globalState.AdminPasswordConfigured() {
		t.Fatal("expected AdminPasswordConfigured=true")
	}
	if globalState.MaxPauseMinutes() != 90 {
		t.Fatalf("expected MaxPauseMinutes=90, got %d", globalState.MaxPauseMinutes())
	}

	ok, limited := globalState.VerifyAdminPassword("MiClaveSegura123")
	if !ok || limited {
		t.Fatalf("expected valid password accepted, got ok=%v limited=%v", ok, limited)
	}

	// 5 failed attempts trigger rate limit
	for i := 0; i < 5; i++ {
		ok, limited = globalState.VerifyAdminPassword("bad")
		if ok || limited {
			t.Fatalf("attempt %d: expected ok=false limited=false, got ok=%v limited=%v", i+1, ok, limited)
		}
	}
	ok, limited = globalState.VerifyAdminPassword("MiClaveSegura123")
	if ok || !limited {
		t.Fatalf("expected rate limited after 5 failures, got ok=%v limited=%v", ok, limited)
	}
}

func TestPauseProtection_AutoResumesOnExpiry(t *testing.T) {
	redirectState(t)
	t.Cleanup(func() { globalState.ResumeProtection() })

	globalState.SetAdminAuthPolicy("", 60)
	globalState.PauseProtection(10*time.Minute, "Mantenimiento")
	if !globalState.IsProtectionPaused() {
		t.Fatal("expected protection paused")
	}

	// Simulate expired deadline
	globalState.mu.Lock()
	globalState.pausedUntil = time.Now().Add(-1 * time.Second).Unix()
	globalState.mu.Unlock()

	if globalState.IsProtectionPaused() {
		t.Fatal("expected protection to auto-resume after deadline")
	}
}

func TestLocalSecurityMiddleware_AdminPasswordAndSafeRoutes(t *testing.T) {
	redirectState(t)
	t.Cleanup(func() {
		globalState.SetAdminAuthPolicy("", 60)
		globalState.ResumeProtection()
	})

	hash, _ := bcrypt.GenerateFromPassword([]byte("AdminPass42!"), bcrypt.DefaultCost)
	globalState.SetAdminAuthPolicy(string(hash), 60)

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	h := localSecurityMiddleware("secret-local-token", inner)

	// Safe UI route with X-Sentinel-Local-UI: 1 is allowed
	reqResume := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18443/local/api/protection/resume", nil)
	reqResume.Header.Set("X-Sentinel-Local-UI", "1")
	recResume := httptest.NewRecorder()
	h.ServeHTTP(recResume, reqResume)
	if recResume.Code != http.StatusOK {
		t.Fatalf("safe resume route = %d, want 200", recResume.Code)
	}

	// update/check with apply=true MUST require token or admin password
	reqUpd := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18443/local/api/update/check", bytes.NewReader([]byte(`{"apply":true}`)))
	reqUpd.Header.Set("X-Sentinel-Local-UI", "1")
	recUpd := httptest.NewRecorder()
	h.ServeHTTP(recUpd, reqUpd)
	if recUpd.Code != http.StatusForbidden {
		t.Fatalf("update apply without auth = %d, want 403", recUpd.Code)
	}

	// pause with wrong admin password -> 401
	reqBadPw := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18443/local/api/protection/pause", bytes.NewReader([]byte(`{"duration_minutes":15}`)))
	reqBadPw.Header.Set("X-Sentinel-Admin-Password", "wrong")
	recBadPw := httptest.NewRecorder()
	h.ServeHTTP(recBadPw, reqBadPw)
	if recBadPw.Code != http.StatusUnauthorized {
		t.Fatalf("pause with bad password = %d, want 401", recBadPw.Code)
	}

	// pause with valid admin password -> 200
	reqGoodPw := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18443/local/api/protection/pause", bytes.NewReader([]byte(`{"duration_minutes":15}`)))
	reqGoodPw.Header.Set("X-Sentinel-Admin-Password", "AdminPass42!")
	recGoodPw := httptest.NewRecorder()
	h.ServeHTTP(recGoodPw, reqGoodPw)
	if recGoodPw.Code != http.StatusOK {
		t.Fatalf("pause with valid password = %d (%s), want 200", recGoodPw.Code, recGoodPw.Body.String())
	}

	// restore quarantine with valid admin password works
	src := filepath.Join(t.TempDir(), "file.txt")
	if err := os.WriteFile(src, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	qRes := quarantineFile(src)
	if !qRes.Success {
		t.Fatalf("quarantineFile failed: %s", qRes.Message)
	}
	items := globalState.GetQuarantine()
	if len(items) != 1 {
		t.Fatalf("expected 1 quarantine item")
	}
	reqRestore := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18443/local/api/quarantine/"+items[0].ID+"/restore", nil)
	reqRestore.Header.Set("X-Sentinel-Admin-Password", "AdminPass42!")
	recRestore := httptest.NewRecorder()
	h.ServeHTTP(recRestore, reqRestore)
	if recRestore.Code != http.StatusOK {
		t.Fatalf("restore with valid password = %d, want 200", recRestore.Code)
	}
	if !strings.Contains(recRestore.Body.String(), `"ok":true`) {
		t.Fatalf("unexpected restore response: %s", recRestore.Body.String())
	}
}

func TestTrayHelpers(t *testing.T) {
	if !hasTrayFlag([]string{"--tray"}) || !hasTrayFlag([]string{"foo", "-tray"}) {
		t.Fatal("expected hasTrayFlag to detect --tray and -tray")
	}
	if hasTrayFlag([]string{"--other"}) {
		t.Fatal("expected hasTrayFlag=false")
	}
	t.Setenv("SENTINEL_AGENT_UI_ADDR", "")
	if got := localUIBaseURL(); got != "http://127.0.0.1:18443" {
		t.Fatalf("localUIBaseURL = %q, want http://127.0.0.1:18443", got)
	}
	t.Setenv("SENTINEL_AGENT_UI_ADDR", "127.0.0.1:19999")
	if got := localUIBaseURL(); got != "http://127.0.0.1:19999" {
		t.Fatalf("localUIBaseURL = %q, want http://127.0.0.1:19999", got)
	}
}

func TestPumpEvents_SkipsWhenProtectionPaused(t *testing.T) {
	redirectState(t)
	t.Cleanup(func() { globalState.ResumeProtection() })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	items := make(chan interface{}, 4)
	buffer := make(chan *pb.Event, 4)
	go pumpEvents(ctx, items, "host-test", buffer)

	globalState.PauseProtection(10*time.Minute, "Mantenimiento")
	items <- &collectors.RegistryData{
		Operation:    "create",
		TargetObject: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Test`,
		Severity:     "high",
		Timestamp:    time.Now().Unix(),
	}

	select {
	case ev := <-buffer:
		t.Fatalf("expected no event emitted while protection is paused, got %+v", ev)
	case <-time.After(100 * time.Millisecond):
	}

	globalState.ResumeProtection()
	items <- &collectors.RegistryData{
		Operation:    "create",
		TargetObject: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Test`,
		Severity:     "high",
		Timestamp:    time.Now().Unix(),
	}

	select {
	case ev := <-buffer:
		if ev.GetHash() == nil || !strings.HasPrefix(ev.GetHash().GetProcessName(), "reg:create") {
			t.Fatalf("unexpected event after resume: %+v", ev)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("expected event emitted after resuming protection")
	}
}
