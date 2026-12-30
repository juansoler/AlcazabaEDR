package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/agent/posture"
	pb "sentinel/pkg/common"
	"sentinel/pkg/server/actions"
	"sentinel/pkg/server/fleet"
)

func newTestFleetRouter(t *testing.T) (*gin.Engine, *FleetServer, *Server, *AgentStreamManager) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	dir := t.TempDir()
	sm := NewAgentStreamManager()
	am := actions.NewActionManager()
	rs := NewResponseServer(nil, dir, sm, am)
	srv := &Server{
		streamManager: sm,
		actionManager: am,
		agents:        make(map[string]*AgentInfo),
	}
	fm := fleet.NewManager(dir)
	fs := NewFleetServer(fm, srv, rs, nil, "test-key")
	rs.onFleetActionResult = fs.HandleActionResult
	rs.onInventoryCollected = fs.RecordInventoryAndEvaluate
	srv.onHeartbeat = fm.RecordResourceSample
	srv.onStreamConnected = fs.DispatchQueuedJobsForHost

	router := gin.New()
	api := router.Group("/api/v1")
	api.Use(func(c *gin.Context) {
		c.Set("auth_role", RoleAdmin)
		c.Next()
	})
	fs.SetupRoutes(api)
	return router, fs, srv, sm
}

func TestFleetAPI_GroupsAndJobsAndOfflineDispatch(t *testing.T) {
	router, fs, _, sm := newTestFleetRouter(t)

	// 1. Create group
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/v1/fleet/groups", strings.NewReader(`{"name":"Engineering","host_ids":["h1","h2"]}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("create group status=%d body=%s", w.Code, w.Body.String())
	}
	var grpResp struct {
		Group fleet.HostGroup `json:"group"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &grpResp)
	if grpResp.Group.ID == "" || len(grpResp.Group.HostIDs) != 2 {
		t.Fatalf("unexpected group: %+v", grpResp.Group)
	}

	// 2. Register stream only for h1 (h2 is offline)
	streamH1 := &fakeAgentStream{}
	sm.RegisterStream("h1", streamH1)

	// 3. Dry-run job creation
	w = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/api/v1/fleet/jobs", strings.NewReader(`{"operation":"install","package_name":"7-Zip","provider":"winget","pkg_identifier":"7zip.7zip","group_ids":["`+grpResp.Group.ID+`"],"confirmed":false}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"dry_run"`) {
		t.Fatalf("expected dry_run, got %d %s", w.Code, w.Body.String())
	}
	if len(streamH1.sent) != 0 {
		t.Fatalf("dry run must not send action")
	}

	// 4. Confirmed job creation -> dispatches to h1, queues for h2
	w = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/api/v1/fleet/jobs", strings.NewReader(`{"operation":"install","package_name":"7-Zip","provider":"winget","pkg_identifier":"7zip.7zip","group_ids":["`+grpResp.Group.ID+`"],"confirmed":true}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("create job status=%d body=%s", w.Code, w.Body.String())
	}
	var jobResp struct {
		Job fleet.DeploymentJob `json:"job"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &jobResp)
	if len(streamH1.sent) != 1 || streamH1.sent[0].ActionType != "software_install" {
		t.Fatalf("expected software_install sent to h1, got %+v", streamH1.sent)
	}
	if jobResp.Job.Targets["h2"].Status != "queued" {
		t.Fatalf("expected h2 queued, got %s", jobResp.Job.Targets["h2"].Status)
	}

	// 5. Simulate h1 action result
	fs.HandleActionResult(&pb.ActionResult{
		ActionId: streamH1.sent[0].ActionId,
		Success:  true,
		Result:   []byte(`{"success":true,"output":"Installed"}`),
	})
	updated, _ := fs.manager.GetJob(jobResp.Job.ID)
	if updated.Targets["h1"].Status != "completed" {
		t.Fatalf("expected h1 completed, got %s", updated.Targets["h1"].Status)
	}

	// 6. Simulate h2 connecting -> queued job auto-dispatches
	streamH2 := &fakeAgentStream{}
	sm.RegisterStream("h2", streamH2)
	fs.DispatchQueuedJobsForHost("h2")
	if len(streamH2.sent) != 1 || streamH2.sent[0].ActionType != "software_install" {
		t.Fatalf("expected queued job dispatched to h2, got %+v", streamH2.sent)
	}
}

func TestFleetAPI_PackageUploadDownloadAndGuards(t *testing.T) {
	router, fs, _, _ := newTestFleetRouter(t)

	// Upload .msi package
	payload := []byte("MSI-PAYLOAD-12345")
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	_ = writer.WriteField("name", "CustomAgent")
	_ = writer.WriteField("version", "1.0.0")
	part, _ := writer.CreateFormFile("file", "custom.msi")
	_, _ = part.Write(payload)
	_ = writer.Close()

	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/v1/fleet/packages/upload", &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	router.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("upload status=%d body=%s", w.Code, w.Body.String())
	}
	var pkgResp struct {
		Package fleet.SoftwarePackage `json:"package"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &pkgResp)
	if pkgResp.Package.SHA256 != wantSHA {
		t.Fatalf("sha256 mismatch: got %s, want %s", pkgResp.Package.SHA256, wantSHA)
	}

	// Download package & check header
	w = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/api/v1/fleet/packages/"+pkgResp.Package.ID+"/download", nil)
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK || w.Header().Get("X-Package-SHA256") != wantSHA {
		t.Fatalf("download failed: status=%d sha_hdr=%q", w.Code, w.Header().Get("X-Package-SHA256"))
	}

	// Policy compliance + dry-run guard
	fs.RecordInventoryAndEvaluate("h1", "PC-1", "windows", 1000, []posture.PackageInfo{
		{Name: "AnyDesk", Version: "7.0.1", Ecosystem: "Windows"},
	}, nil)
	w = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/api/v1/fleet/policies", strings.NewReader(`{"name":"Block AnyDesk","enabled":true,"type":"prohibited","match_pattern":"anydesk","severity":"high"}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("create policy failed: %d %s", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/api/v1/fleet/compliance/remediate", strings.NewReader(`{"confirmed":false}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"dry_run"`) {
		t.Fatalf("expected compliance dry_run, got %d %s", w.Code, w.Body.String())
	}

	// Service control & power control require confirmed=true
	for _, tc := range []struct {
		path string
		body string
	}{
		{"/api/v1/agents/h1/services/control", `{"service_name":"spooler","action":"restart","confirmed":false}`},
		{"/api/v1/agents/h1/power", `{"action":"reboot","delay_seconds":30,"confirmed":false}`},
		{"/api/v1/agents/h1/updates/apply", `{"confirmed":false}`},
	} {
		w = httptest.NewRecorder()
		req = httptest.NewRequest("POST", tc.path, strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s without confirmed=true expected 400, got %d", tc.path, w.Code)
		}
	}
}

func TestFleetAPI_OSUpdatesApplyStatusAndCacheInvalidation(t *testing.T) {
	router, fs, _, sm := newTestFleetRouter(t)
	fs.applyWaitTimeout = 80 * time.Millisecond

	streamH1 := &fakeAgentStream{}
	sm.RegisterStream("h1", streamH1)

	// Seed cached updates report
	fs.osUpdatesMu.Lock()
	fs.osUpdatesCache["h1"] = json.RawMessage(`{"count":2,"updates":[{"id":"docker-ce"}]}`)
	fs.osUpdatesMu.Unlock()

	// 1. Completed apply returns 200 and invalidates cache
	go func() {
		for i := 0; i < 50; i++ {
			if len(streamH1.sent) >= 1 {
				fs.responseServer.HandleActionResult(&pb.ActionResult{
					ActionId: streamH1.sent[0].ActionId,
					Success:  true,
					Result:   []byte(`{"message":"upgraded 2 packages"}`),
				})
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()

	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/v1/agents/h1/updates/apply", strings.NewReader(`{"packages":[],"confirmed":true}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"completed"`) {
		t.Fatalf("expected 200 completed, got %d %s", w.Code, w.Body.String())
	}
	fs.osUpdatesMu.RLock()
	_, stillCached := fs.osUpdatesCache["h1"]
	fs.osUpdatesMu.RUnlock()
	if stillCached {
		t.Fatalf("expected osUpdatesCache invalidated after completed apply")
	}

	// 2. Failed apply returns 502 with error field
	go func() {
		for i := 0; i < 50; i++ {
			if len(streamH1.sent) >= 2 {
				fs.responseServer.HandleActionResult(&pb.ActionResult{
					ActionId:     streamH1.sent[1].ActionId,
					Success:      false,
					ErrorMessage: "apt-get failed: exit status 100",
				})
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()

	w = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/api/v1/agents/h1/updates/apply", strings.NewReader(`{"packages":["docker-ce"],"confirmed":true}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), `"status":"failed"`) || !strings.Contains(w.Body.String(), `"error":"apt-get failed: exit status 100"`) {
		t.Fatalf("expected 502 failed with error, got %d %s", w.Code, w.Body.String())
	}

	// 3. Async apply times out as sent, then HandleActionResult updates status endpoint and invalidates cache
	fs.osUpdatesMu.Lock()
	fs.osUpdatesCache["h1"] = json.RawMessage(`{"count":1,"updates":[{"id":"netbird"}]}`)
	fs.osUpdatesMu.Unlock()

	w = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/api/v1/agents/h1/updates/apply", strings.NewReader(`{"packages":["netbird"],"confirmed":true}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"sent"`) {
		t.Fatalf("expected 200 sent on timeout, got %d %s", w.Code, w.Body.String())
	}
	var asyncResp struct {
		ActionID string `json:"action_id"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &asyncResp)
	if asyncResp.ActionID == "" {
		t.Fatalf("expected action_id in response")
	}

	fs.HandleActionResult(&pb.ActionResult{
		ActionId: asyncResp.ActionID,
		Success:  true,
		Result:   []byte(`netbird upgraded`),
	})

	w = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/api/v1/agents/h1/updates/actions/"+asyncResp.ActionID, nil)
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"completed"`) {
		t.Fatalf("expected 200 completed from action status endpoint, got %d %s", w.Code, w.Body.String())
	}
	fs.osUpdatesMu.RLock()
	_, stillCached = fs.osUpdatesCache["h1"]
	fs.osUpdatesMu.RUnlock()
	if stillCached {
		t.Fatalf("expected osUpdatesCache invalidated after async HandleActionResult")
	}
}

func TestFleetAPI_SingleHostSoftwareUpdateWithoutOperationField(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mgr := fleet.NewManager(t.TempDir())
	srv := &Server{streamManager: NewAgentStreamManager()}
	fs := NewFleetServer(mgr, srv, nil, nil, "test-key")

	router := gin.New()
	api := router.Group("/api/v1")
	api.Use(func(c *gin.Context) {
		c.Set("auth_role", RoleAdmin)
		c.Next()
	})
	fs.SetupRoutes(api)

	body := `{"package_name":"fail2ban","pkg_identifier":"fail2ban","provider":"apt","confirmed":true}`
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/debian13-127215c440dc/software/update", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for /software/update without operation field, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"operation":"update"`) {
		t.Fatalf("expected job operation=update, got %s", w.Body.String())
	}

	// POST /fleet/jobs must still require operation.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/fleet/jobs", strings.NewReader(`{"host_ids":["h1"],"package_name":"fail2ban","confirmed":true}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for /fleet/jobs without operation, got %d: %s", w.Code, w.Body.String())
	}
}
