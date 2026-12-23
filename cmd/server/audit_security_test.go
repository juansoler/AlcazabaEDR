package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	pb "sentinel/pkg/common"
	"sentinel/pkg/server/actions"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/storage"
)

func TestLeastPrivilegeAgentKey_AllowedOnDeployForbiddenOnAdmin(t *testing.T) {
	gin.SetMode(gin.TestMode)
	adminKey := "super-secret-admin-key-2026"
	agentKey := deriveAgentAPIKey(adminKey)
	if agentKey == "" || agentKey == adminKey {
		t.Fatalf("expected distinct derived agent key, got %q", agentKey)
	}

	r := gin.New()
	api := r.Group("/api/v1")
	api.Use(apiKeyAuth(adminKey))

	deploySrv := NewDeployServer(t.TempDir(), t.TempDir(), "50051", true)
	deploySrv.SetAgentAPIKey(agentKey)
	deploySrv.SetupRoutes(api)

	api.GET("/rules/yara/bundle", func(c *gin.Context) { c.Status(http.StatusOK) })
	api.GET("/alerts", func(c *gin.Context) { c.Status(http.StatusOK) })
	api.DELETE("/data/clear", func(c *gin.Context) { c.Status(http.StatusOK) })

	// 1. Rendered script embeds agentKey, NEVER adminKey
	reqScript := httptest.NewRequest(http.MethodGet, "/api/v1/deploy/agent.ps1?api_key="+adminKey, nil)
	reqScript.Host = "edr.corp.internal:8080"
	wScript := httptest.NewRecorder()
	r.ServeHTTP(wScript, reqScript)
	if wScript.Code != http.StatusOK {
		t.Fatalf("script status = %d", wScript.Code)
	}
	if strings.Contains(wScript.Body.String(), adminKey) {
		t.Fatal("SECURITY: rendered installer script leaked master admin API key!")
	}
	if !strings.Contains(wScript.Body.String(), agentKey) {
		t.Fatal("expected rendered installer script to embed least-privilege agent key")
	}

	// 2. Agent key is accepted on GET /api/v1/deploy/checksums and GET /api/v1/rules/yara/bundle
	for _, path := range []string{"/api/v1/deploy/checksums", "/api/v1/rules/yara/bundle"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-API-Key", agentKey)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("agent key should be allowed on %s, got %d", path, w.Code)
		}
	}

	// 3. Agent key is FORBIDDEN (403) on admin/data endpoints
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/alerts"},
		{http.MethodDelete, "/api/v1/data/clear?confirm=CLEAR_ALL_DATA"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set("X-API-Key", agentKey)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("agent key on %s %s returned %d, want 403 Forbidden", tc.method, tc.path, w.Code)
		}
	}
}

func TestAgentStreamManager_ConcurrentSendAndReconnectSafety(t *testing.T) {
	sm := NewAgentStreamManager()
	oldStream := &fakeAgentStream{}
	newStream := &fakeAgentStream{}

	sm.RegisterStream("host-1", oldStream)
	// Simulate reconnect registering newStream BEFORE oldStream's deferred cleanup runs
	sm.RegisterStream("host-1", newStream)
	sm.UnregisterStreamIfMatch("host-1", oldStream)

	gotStream, ok := sm.GetStream("host-1")
	if !ok || gotStream != newStream {
		t.Fatal("UnregisterStreamIfMatch clobbered the newly reconnected stream")
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := sm.SendAction("host-1", &pb.Action{ActionId: "act", ActionType: "notify"}); err != nil {
				t.Errorf("SendAction error: %v", err)
			}
		}()
	}
	wg.Wait()
	if len(newStream.sentActions()) != 16 {
		t.Fatalf("expected 16 serialized sends, got %d", len(newStream.sentActions()))
	}
}

type zeroLatencyCallbackStream struct {
	fakeAgentStream
	rs *ResponseServer
}

func (z *zeroLatencyCallbackStream) Send(action *pb.Action) error {
	_ = z.fakeAgentStream.Send(action)
	// Immediately report action completion BEFORE Send() even returns to caller!
	z.rs.HandleActionResult(&pb.ActionResult{
		ActionId: action.ActionId,
		Success:  true,
		Result:   []byte(`{"message":"terminated immediately"}`),
	})
	return nil
}

func TestWriteAheadActionAudit_ZeroLatencyAgentResult(t *testing.T) {
	sm := NewAgentStreamManager()
	rs := NewResponseServer(nil, t.TempDir(), sm, actions.NewActionManager())
	zStream := &zeroLatencyCallbackStream{rs: rs}
	sm.RegisterStream("host-1", zStream)

	_, w := postAction(t, rs, `{"action_type":"terminate","target_id":"1234","target_type":"process","confirmed":true}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	actionID, _ := resp["action_id"].(string)
	rec, err := rs.responseMgr.GetResponseAction(actionID)
	if err != nil {
		t.Fatalf("GetResponseAction(%s): %v", actionID, err)
	}
	if rec.Result != "success" {
		t.Fatalf("write-ahead race regression: expected Result=success, got Status=%q Result=%q", rec.Status, rec.Result)
	}
}

func TestAutoPrevention_RefusesUnattributedSignedProcessKill(t *testing.T) {
	sm := NewAgentStreamManager()
	stream := &fakeAgentStream{}
	sm.RegisterStream("host-db", stream)
	rs := NewResponseServer(nil, t.TempDir(), sm, actions.NewActionManager())

	unattributedDBAlert := detection.Alert{
		ID:       "al-unattr-db",
		HostID:   "host-db",
		RuleID:   "behavior/canary_hit",
		Severity: "critical",
		Score:    95,
		EventData: map[string]interface{}{
			"pid":            "2200",
			"pid_attributed": false,
			"signed_valid":   true,
			"process_name":   "postgres.exe",
			"path":           `C:\Program Files\PostgreSQL\16\bin\postgres.exe`,
		},
		Timestamp: time.Now(),
	}
	if rs.EvaluateAutoPrevention(unattributedDBAlert) || len(stream.sentActions()) != 0 {
		t.Fatalf("must NOT auto-terminate signed Program Files binary on unattributed PID guess: %+v", stream.sentActions())
	}
}

func TestBuildIncidentsFromAlerts_GroupsCorrelatedChain(t *testing.T) {
	now := time.Now()
	meta1, _ := json.Marshal(map[string]interface{}{
		"tags":           []string{"attack.initial_access", "attack.t1566.001"},
		"correlation_id": "tree_abc123",
	})
	meta2, _ := json.Marshal(map[string]interface{}{
		"tags":           []string{"attack.execution", "attack.t1059.001"},
		"correlation_id": "tree_abc123",
	})
	records := []storage.AlertRecord{
		{
			AlertID:      "a1",
			HostID:       "WS-01",
			Severity:     "high",
			Title:        "Suspicious Process Creation",
			RuleID:       "edr-001",
			Score:        80,
			Timestamp:    now,
			Status:       "new",
			MetadataJSON: string(meta1),
			EventData:    map[string]interface{}{"correlation_id": "tree_abc123", "process_name": "powershell.exe", "pid": 8100},
		},
		{
			AlertID:      "a2",
			HostID:       "WS-01",
			Severity:     "critical",
			Title:        "Sequence: Document Spawned Shell Making External Connection",
			RuleID:       "seq-office-shell-net",
			Score:        95,
			Timestamp:    now.Add(5 * time.Second),
			Status:       "new",
			MetadataJSON: string(meta2),
			EventData:    map[string]interface{}{"correlation_id": "tree_abc123", "process_name": "powershell.exe", "pid": 8100},
		},
	}

	incidents := buildIncidentsFromAlerts(records, true)
	if len(incidents) != 1 {
		t.Fatalf("expected 1 correlated incident, got %d", len(incidents))
	}
	inc := incidents[0]
	if inc.Severity != "critical" || inc.AlertCount != 2 || inc.MaxScore != 95 || len(inc.MitreTechniques) < 2 {
		t.Fatalf("unexpected incident aggregation: %+v", inc)
	}
}
