package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/common"
	"sentinel/pkg/server/actions"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/maintenance"
	"sentinel/pkg/server/pipeline"
)

func TestMaintenanceAPI_CRUD_SignedSync_AndReconnect(t *testing.T) {
	gin.SetMode(gin.TestMode)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SENTINEL_SIGNING_KEY", hex.EncodeToString(priv))
	pubHex := hex.EncodeToString(pub)

	sm := NewAgentStreamManager()
	streamA := &fakeAgentStream{}
	streamB := &fakeAgentStream{}
	sm.RegisterStream("host-a", streamA)
	sm.RegisterStream("host-b", streamB)

	mgr := maintenance.NewManager(nil, t.TempDir())
	ms := NewMaintenanceServer(mgr, sm, nil)

	router := gin.New()
	api := router.Group("/api/v1")
	ms.SetupRoutes(api)

	now := time.Now()
	// 1. Validation failures -> 400
	for _, badBody := range []string{
		`{"host_id":"host-a","name":"","process_path":"/bin/tar"}`,
		`{"host_id":"host-a","name":"bad range","process_path":"/bin/tar","starts_at":200,"ends_at":100}`,
		`{"host_id":"host-a","name":"cron no dur","process_path":"/bin/tar","cron_expr":"0 2 * * *","duration_minutes":0}`,
	} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/maintenance-windows", strings.NewReader(badBody))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d (%s)", badBody, w.Code, w.Body.String())
		}
	}

	// 2. Create host-a specific window -> syncs ONLY to host-a with valid Ed25519 signature
	bodyA := `{"host_id":"host-a","name":"Backup A","process_path":"C:\\Backup\\run.exe","starts_at":` +
		jsonNumber(now.Add(-time.Minute).Unix()) + `,"ends_at":` + jsonNumber(now.Add(time.Hour).Unix()) + `}`
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/maintenance-windows", strings.NewReader(bodyA))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("POST status = %d, body = %s", w.Code, w.Body.String())
	}
	var created common.MaintenanceWindow
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	if created.ID == "" {
		t.Fatal("expected generated window ID")
	}

	if len(streamA.sent) != 1 || len(streamB.sent) != 0 {
		t.Fatalf("expected sync only to host-a: streamA=%d streamB=%d", len(streamA.sent), len(streamB.sent))
	}
	if streamA.sent[0].ActionType != "sync_maintenance_windows" {
		t.Fatalf("unexpected action type %q", streamA.sent[0].ActionType)
	}
	var syncParams struct {
		MaintenanceSync *common.MaintenanceSyncPayload `json:"maintenance_sync"`
	}
	_ = json.Unmarshal(streamA.sent[0].Parameters, &syncParams)
	if syncParams.MaintenanceSync == nil || !common.VerifyMaintenancePayload(pubHex, syncParams.MaintenanceSync) {
		t.Fatalf("expected valid Ed25519 signed sync payload, got %+v", syncParams.MaintenanceSync)
	}

	// 3. GET ?host_id=host-b&active_only=true -> empty; host-a -> 1
	wGetB := httptest.NewRecorder()
	router.ServeHTTP(wGetB, httptest.NewRequest(http.MethodGet, "/api/v1/maintenance-windows?host_id=host-b&active_only=true", nil))
	if wGetB.Code != http.StatusOK || !strings.Contains(wGetB.Body.String(), `"windows":[]`) {
		t.Fatalf("expected empty windows for host-b, got %s", wGetB.Body.String())
	}

	// 4. SyncHost on reconnect pushes active windows
	ms.SyncHost("host-a")
	if len(streamA.sent) != 2 {
		t.Fatalf("expected SyncHost to push second sync to host-a, got %d", len(streamA.sent))
	}

	// 5. DELETE revokes window and pushes updated sync; unknown ID -> 404
	wDel := httptest.NewRecorder()
	router.ServeHTTP(wDel, httptest.NewRequest(http.MethodDelete, "/api/v1/maintenance-windows/"+created.ID, nil))
	if wDel.Code != http.StatusOK {
		t.Fatalf("DELETE status = %d, body = %s", wDel.Code, wDel.Body.String())
	}
	if len(streamA.sent) != 3 {
		t.Fatalf("expected revoke to push updated sync, got %d", len(streamA.sent))
	}

	wDel404 := httptest.NewRecorder()
	router.ServeHTTP(wDel404, httptest.NewRequest(http.MethodDelete, "/api/v1/maintenance-windows/nonexistent", nil))
	if wDel404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown window, got %d", wDel404.Code)
	}
}

func TestUEBAAPI_HostProfileAndSummary(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := pipeline.DefaultUEBAConfig()
	cfg.LearningMinSamples = 2
	eng := pipeline.NewUEBAEngine(cfg, t.TempDir(), nil)

	ts := time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC)
	eng.ObserveResource("host-ueba-1", ts, 5.0, 1.0, 0.5)
	eng.ObserveResource("host-ueba-1", ts.Add(time.Minute), 6.0, 1.0, 0.5)
	eng.ObserveProcess("host-ueba-1", &pipeline.ProcessInfo{Name: "app.exe", ParentName: "services.exe", Hash: "aaaa"}, ts)

	us := NewUEBAServer(eng)
	router := gin.New()
	us.SetupRoutes(router.Group("/api/v1"))

	w1 := httptest.NewRecorder()
	router.ServeHTTP(w1, httptest.NewRequest(http.MethodGet, "/api/v1/ueba/hosts/host-ueba-1", nil))
	if w1.Code != http.StatusOK {
		t.Fatalf("GET host profile status = %d", w1.Code)
	}
	var prof pipeline.HostUEBAProfile
	_ = json.Unmarshal(w1.Body.Bytes(), &prof)
	if prof.HostID != "host-ueba-1" || prof.Learning || prof.ReadyBuckets == 0 || prof.KnownBinaries != 1 {
		t.Fatalf("unexpected profile: %+v", prof)
	}

	w2 := httptest.NewRecorder()
	router.ServeHTTP(w2, httptest.NewRequest(http.MethodGet, "/api/v1/ueba/summary", nil))
	if w2.Code != http.StatusOK || !strings.Contains(w2.Body.String(), "host-ueba-1") {
		t.Fatalf("unexpected summary: %s", w2.Body.String())
	}
}

func TestActionsAndPrevention_SuspendResumeAndEdgeCases(t *testing.T) {
	sm := NewAgentStreamManager()
	stream := &fakeAgentStream{}
	sm.RegisterStream("host-1", stream)
	rs := NewResponseServer(nil, t.TempDir(), sm, actions.NewActionManager())

	// 1. Dry-run suspend/resume via ExecuteAction
	for _, act := range []string{"suspend", "resume"} {
		_, w := postAction(t, rs, `{"action_type":"`+act+`","target_id":"1234","target_type":"process"}`)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"dry_run"`) {
			t.Fatalf("%s dry_run failed: %d %s", act, w.Code, w.Body.String())
		}
	}

	// 2. detect_only skips auto-suspend
	_ = rs.prevention.SetMode(PreventionDetectOnly)
	if rs.EvaluateAutoPrevention(detection.Alert{
		ID: "al-det", HostID: "host-1", RuleID: "behavior/entropy_burst", Severity: "critical", Score: 90,
		EventData: map[string]interface{}{"pid": "5001", "process_name": "evil.exe", "path": `C:\Temp\evil.exe`},
	}) {
		t.Fatal("detect_only must not auto-contain")
	}

	// 3. auto_suspended=true skips duplicate suspend for score 70
	_ = rs.prevention.SetMode(PreventionSmartQuarantine)
	if rs.EvaluateAutoPrevention(detection.Alert{
		ID: "al-already", HostID: "host-1", RuleID: "behavior/cpu_anomaly", Severity: "high", Score: 70,
		EventData: map[string]interface{}{"pid": "5002", "process_name": "proc.exe", "path": `C:\Temp\proc.exe`, "auto_suspended": true},
	}) {
		t.Fatal("already auto_suspended alert should not dispatch duplicate suspend")
	}

	// 4. auto_suspended counter increments on fresh suspend
	if !rs.EvaluateAutoPrevention(detection.Alert{
		ID: "al-fresh", HostID: "host-1", RuleID: "behavior/cpu_anomaly", Severity: "high", Score: 72,
		EventData: map[string]interface{}{"pid": "5003", "process_name": "proc2.exe", "path": `C:\Temp\proc2.exe`},
	}) {
		t.Fatal("expected smart_quarantine to auto-suspend score 72 alert")
	}
	if stats := rs.prevention.Stats(); stats["auto_suspended"].(int64) != 1 {
		t.Fatalf("expected auto_suspended=1, got %v", stats["auto_suspended"])
	}
}

func jsonNumber(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
