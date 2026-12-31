package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"google.golang.org/grpc/metadata"

	pb "sentinel/pkg/common"
	"sentinel/pkg/server/actions"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/fleet"
	"sentinel/pkg/server/response"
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

func TestFleetDispatch_UsesEphemeralPackageTokenNeverAdminKey(t *testing.T) {
	gin.SetMode(gin.TestMode)
	adminKey := "master-admin-secret-key-999"
	sm := NewAgentStreamManager()
	stream := &fakeAgentStream{}
	sm.RegisterStream("host-42", stream)

	fm := fleet.NewManager(t.TempDir())
	srv := &Server{streamManager: sm, agents: make(map[string]*AgentInfo)}
	fs := NewFleetServer(fm, srv, nil, nil, adminKey)

	job := fleet.DeploymentJob{
		ID:          "job-1",
		Operation:   "install",
		PackageName: "agent-app",
		PackageID:   "pkg-abc",
		DownloadURL: "/api/v1/fleet/packages/pkg-abc/download",
	}
	sw := fs.softwareRequestFromJob(job)
	fs.dispatchJobTarget(job, "host-42", sw, "http://edr.local:8080")

	sent := stream.sentActions()
	if len(sent) != 1 {
		t.Fatalf("expected 1 dispatched action, got %d", len(sent))
	}
	var params actionDispatchParams
	if err := json.Unmarshal(sent[0].Parameters, &params); err != nil {
		t.Fatalf("unmarshal params: %v", err)
	}
	if params.APIKey == adminKey {
		t.Fatal("SECURITY: fleet dispatch leaked master admin API key to agent!")
	}
	if !strings.HasPrefix(params.APIKey, "pkt1.") {
		t.Fatalf("expected ephemeral pkt1.* token, got %q", params.APIKey)
	}

	r := gin.New()
	api := r.Group("/api/v1")
	api.Use(apiKeyAuth(adminKey))
	api.GET("/fleet/packages/:id/download", func(c *gin.Context) { c.Status(http.StatusOK) })
	api.GET("/alerts", func(c *gin.Context) { c.Status(http.StatusOK) })
	api.DELETE("/data/clear", func(c *gin.Context) { c.Status(http.StatusOK) })

	// Valid on exact package download
	reqOK := httptest.NewRequest(http.MethodGet, "/api/v1/fleet/packages/pkg-abc/download", nil)
	reqOK.Header.Set("X-API-Key", params.APIKey)
	wOK := httptest.NewRecorder()
	r.ServeHTTP(wOK, reqOK)
	if wOK.Code != http.StatusOK {
		t.Fatalf("valid pkt1 token on matching pkg returned %d, want 200", wOK.Code)
	}

	// Rejected on a different package ID
	reqOther := httptest.NewRequest(http.MethodGet, "/api/v1/fleet/packages/pkg-other/download", nil)
	reqOther.Header.Set("X-API-Key", params.APIKey)
	wOther := httptest.NewRecorder()
	r.ServeHTTP(wOther, reqOther)
	if wOther.Code != http.StatusUnauthorized {
		t.Fatalf("pkt1 token on different pkg returned %d, want 401", wOther.Code)
	}

	// Forbidden on admin routes
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/alerts"},
		{http.MethodDelete, "/api/v1/data/clear?confirm=CLEAR_ALL_DATA"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set("X-API-Key", params.APIKey)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("pkt1 token on %s %s returned %d, want 403", tc.method, tc.path, w.Code)
		}
	}
}

func TestRBAC_ViewerBlockedFromAgentKeyAndAnalystBlockedFromFleetRCE(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	role := RoleViewer
	api := r.Group("/api/v1")
	api.Use(func(c *gin.Context) {
		c.Set("auth_role", role)
		c.Next()
	})

	deploySrv := NewDeployServer(t.TempDir(), t.TempDir(), "50051", true)
	deploySrv.SetAgentAPIKey("agent-ro-key")
	deploySrv.SetupRoutes(api)

	fm := fleet.NewManager(t.TempDir())
	fs := NewFleetServer(fm, &Server{streamManager: NewAgentStreamManager()}, nil, nil, "admin-key")
	fs.SetupRoutes(api)

	updMgr := NewUpdateManager(UpdateManagerConfig{CurrentVersion: "1.45.2"})
	updMgr.SetupRoutes(api)

	// Viewer must NOT see agent_api_key in /deploy/info
	wInfo := httptest.NewRecorder()
	r.ServeHTTP(wInfo, httptest.NewRequest(http.MethodGet, "/api/v1/deploy/info", nil))
	if wInfo.Code != http.StatusOK {
		t.Fatalf("viewer /deploy/info status = %d", wInfo.Code)
	}
	if strings.Contains(wInfo.Body.String(), "agent-ro-key") {
		t.Fatal("SECURITY: viewer received agent_api_key from /deploy/info")
	}

	// Viewer must get 403 on /deploy/certs/agent.key
	wKey := httptest.NewRecorder()
	r.ServeHTTP(wKey, httptest.NewRequest(http.MethodGet, "/api/v1/deploy/certs/agent.key", nil))
	if wKey.Code != http.StatusForbidden {
		t.Fatalf("viewer /deploy/certs/agent.key status = %d, want 403", wKey.Code)
	}

	// Analyst must get 403 on RCE/admin routes
	role = RoleAnalyst
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/api/v1/fleet/jobs", `{"operation":"install","package_name":"x"}`},
		{http.MethodPost, "/api/v1/fleet/packages/upload", ``},
		{http.MethodPost, "/api/v1/agents/h1/power", `{"action":"reboot","confirmed":true}`},
		{http.MethodPost, "/api/v1/system/update", ``},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("analyst %s %s status = %d, want 403", tc.method, tc.path, w.Code)
		}
	}

	// Admin succeeds on /deploy/info (gets agent_api_key) and /system/update
	role = RoleAdmin
	wAdminInfo := httptest.NewRecorder()
	r.ServeHTTP(wAdminInfo, httptest.NewRequest(http.MethodGet, "/api/v1/deploy/info", nil))
	if wAdminInfo.Code != http.StatusOK || !strings.Contains(wAdminInfo.Body.String(), "agent-ro-key") {
		t.Fatalf("admin /deploy/info expected agent_api_key, got %d %s", wAdminInfo.Code, wAdminInfo.Body.String())
	}
	wAdminUpd := httptest.NewRecorder()
	r.ServeHTTP(wAdminUpd, httptest.NewRequest(http.MethodPost, "/api/v1/system/update", nil))
	if wAdminUpd.Code != http.StatusOK {
		t.Fatalf("admin /system/update status = %d, want 200", wAdminUpd.Code)
	}
}

func TestAutoPrevention_RespectsProcessNameAllowlistAndCircuitBreaker(t *testing.T) {
	sm := NewAgentStreamManager()
	stream := &fakeAgentStream{}
	sm.RegisterStream("host-p0", stream)
	rs := NewResponseServer(nil, t.TempDir(), sm, actions.NewActionManager())
	if err := rs.prevention.SetMode(PreventionStrictContainment); err != nil {
		t.Fatal(err)
	}

	// Scoped allowlist for benign-tool.exe (normalized internally to "process_name")
	if err := rs.responseMgr.AddToAllowlist(response.AllowlistEntry{
		EntryType:   "process_name",
		Value:       "benign-tool.exe",
		HostID:      "host-p0",
		Description: "approved",
		AddedBy:     "admin",
		Enabled:     true,
	}); err != nil {
		t.Fatal(err)
	}
	allowAlert := detection.Alert{
		ID:       "al-allow-proc",
		HostID:   "host-p0",
		RuleID:   "sigma/test",
		Severity: "critical",
		Score:    95,
		EventData: map[string]interface{}{
			"pid":          "5555",
			"process_name": "benign-tool.exe",
			"path":         `C:\Tools\benign-tool.exe`,
		},
		Timestamp: time.Now(),
	}
	if rs.EvaluateAutoPrevention(allowAlert) || len(stream.sentActions()) != 0 {
		t.Fatalf("expected process_name allowlist to suppress auto-kill, sent=%+v", stream.sentActions())
	}

	// Circuit breaker must cap auto-kills per host per minute at 5.
	for i := 1; i <= 7; i++ {
		if got := rs.prevention.allowAutoContainment("host-cb", "kill"); (i <= 5) != got {
			t.Fatalf("allowAutoContainment(kill #%d) = %v, want %v", i, got, i <= 5)
		}
	}
	for i := 1; i <= 4; i++ {
		if got := rs.prevention.allowAutoContainment("host-cb", "isolate"); (i <= 3) != got {
			t.Fatalf("allowAutoContainment(isolate #%d) = %v, want %v", i, got, i <= 3)
		}
	}
}

type mockMetadataStream struct {
	pb.AgentService_StreamServer
	ctx  context.Context
	recv chan *pb.Event
}

func (m *mockMetadataStream) Context() context.Context { return m.ctx }
func (m *mockMetadataStream) Recv() (*pb.Event, error) {
	ev, ok := <-m.recv
	if !ok {
		return nil, context.Canceled
	}
	return ev, nil
}
func (m *mockMetadataStream) Send(*pb.Action) error { return nil }

func TestStream_RegistersImmediatelyViaMetadata(t *testing.T) {
	sm := NewAgentStreamManager()
	srv := &Server{
		streamManager: sm,
		agents:        map[string]*AgentInfo{"debian13-test": {HostID: "debian13-test", Status: "offline"}},
	}
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-host-id", "debian13-test"))
	stream := &mockMetadataStream{ctx: ctx, recv: make(chan *pb.Event, 2)}

	done := make(chan error, 1)
	go func() {
		done <- srv.Stream(stream)
	}()

	// Stream MUST register before any real event is sent.
	deadline := time.Now().Add(2 * time.Second)
	registered := false
	for time.Now().Before(deadline) {
		if _, ok := sm.GetStream("debian13-test"); ok {
			registered = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !registered {
		t.Fatal("expected stream to register immediately via x-host-id metadata before first event")
	}

	// Handshake event must be ignored without panicking even with nil ingest service.
	stream.recv <- &pb.Event{EventId: "stream-hello-1", HostId: "debian13-test"}
	close(stream.recv)
	<-done
}

func TestVerifyAgentIdentity_RejectsEmptyHostID(t *testing.T) {
	if err := verifyAgentIdentity(t.Context(), ""); err == nil {
		t.Fatal("expected empty host_id to be rejected")
	}
}
