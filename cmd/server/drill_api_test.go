package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	pb "sentinel/pkg/common"
	"sentinel/pkg/server/actions"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/ingest"
	"sentinel/pkg/server/pipeline"
)

type noopDrillEventSink struct{}

func (noopDrillEventSink) StoreEvent(_ context.Context, _ *pb.Event) error { return nil }

type memDrillAlertPublisher struct{}

func (memDrillAlertPublisher) PublishAll(_ context.Context, alerts []detection.Alert) []detection.Alert {
	return alerts
}

func newRealIngestPredictiveServer(t *testing.T) *PredictiveServer {
	t.Helper()
	eng := detection.NewMasterEngine()
	if err := eng.Initialize(); err != nil {
		t.Fatalf("failed to initialize detection engine: %v", err)
	}
	pipe := pipeline.NewPipeline(pipeline.DefaultConfig())
	svc, err := ingest.New(pipe, eng, memDrillAlertPublisher{}, noopDrillEventSink{}, ingest.Options{
		EventTimeout:       5 * time.Second,
		AgentOS:            func(string) string { return "windows" },
		SeverityFor:        pipe.SeverityFor,
		SequenceCorrelator: pipeline.NewSequenceCorrelator(),
	})
	if err != nil {
		t.Fatalf("failed to create ingest service: %v", err)
	}
	ps := NewPredictiveServer()
	ps.SetServer(&Server{
		detectionEngine: eng,
		eventPipeline:   pipe,
		ingest:          svc,
	})
	return ps
}

func TestDrillAPI_ScenariosRBACAndRunAll(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ps := NewPredictiveServer()
	wantTotal := len(drillCatalog)
	if wantTotal != 24 {
		t.Fatalf("expected 24 drill scenarios, got %d", wantTotal)
	}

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

	// Admin runs all 24 scenarios.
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
	if resp.TotalScenarios != wantTotal || resp.Failed != 0 || resp.Passed != wantTotal {
		t.Fatalf("expected %d/%d passed drills, got %+v", wantTotal, wantTotal, resp)
	}
}

func TestDrillAPI_AllScenariosTriggerRealDetectionEngine(t *testing.T) {
	ps := newRealIngestPredictiveServer(t)
	ctx := context.Background()

	hasPrefix := func(rules []string, prefix string) bool {
		for _, r := range rules {
			if strings.HasPrefix(r, prefix) {
				return true
			}
		}
		return false
	}

	for _, sc := range drillCatalog {
		res := ps.executeDrill(ctx, sc)
		if !res.Passed {
			t.Errorf("scenario %s failed: alerts=%d rules=%v predictive=%v", sc.ID, res.AlertsTriggered, res.RuleIDs, res.PredictiveHits)
		}
		switch sc.ID {
		case "benign_noise_fp":
			if res.AlertsTriggered != 0 {
				t.Errorf("benign_noise_fp triggered %d false positives: %v", res.AlertsTriggered, res.RuleIDs)
			}
		case "virus_eicar_yara":
			if !hasPrefix(res.RuleIDs, "yara/") {
				t.Errorf("virus_eicar_yara expected yara/ rule, got %v", res.RuleIDs)
			}
		case "phishing_email":
			if !hasPrefix(res.RuleIDs, "email/") {
				t.Errorf("phishing_email expected email/ rule, got %v", res.RuleIDs)
			}
		case "ransomware":
			if !hasPrefix(res.RuleIDs, "edr-015") || !hasPrefix(res.RuleIDs, "behavior/") {
				t.Errorf("ransomware expected edr-015 and behavior/ rules, got %v", res.RuleIDs)
			}
		case "exfiltration":
			if !hasPrefix(res.RuleIDs, "edr-025") || !hasPrefix(res.RuleIDs, "behavior/") {
				t.Errorf("exfiltration expected edr-025 and behavior/ rules, got %v", res.RuleIDs)
			}
		case "cryptominer":
			if !hasPrefix(res.RuleIDs, "behavior/cpu_anomaly") {
				t.Errorf("cryptominer expected behavior/cpu_anomaly rule, got %v", res.RuleIDs)
			}
		case "cve_exploit":
			if !hasPrefix(res.RuleIDs, "vpatch/") {
				t.Errorf("cve_exploit expected vpatch/ rule, got %v", res.RuleIDs)
			}
		case "network_tunneling":
			if !hasPrefix(res.RuleIDs, "edr-010") && !hasPrefix(res.RuleIDs, "edr-016") {
				t.Errorf("network_tunneling expected edr-010 or edr-016 rule, got %v", res.RuleIDs)
			}
		}
	}
}

func TestDrillSessions_StepModeResponseAndSafety(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ps := newRealIngestPredictiveServer(t)

	r := gin.New()
	api := r.Group("/api/v1")
	api.Use(func(c *gin.Context) {
		c.Set("auth_role", RoleAnalyst)
		c.Set("auth_username", "analyst1")
		c.Next()
	})
	ps.SetupRoutes(api)

	// Start in step mode with a non-SIM host name -> MUST be sanitized to SIM-*
	startBody := `{"scenario_id":"ransomware","mode":"step","host_id":"PROD-DB-01"}`
	wStart := httptest.NewRecorder()
	reqStart := httptest.NewRequest(http.MethodPost, "/api/v1/drills/sessions", bytes.NewReader([]byte(startBody)))
	reqStart.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(wStart, reqStart)
	if wStart.Code != http.StatusCreated {
		t.Fatalf("expected 201 on start session, got %d: %s", wStart.Code, wStart.Body.String())
	}

	var sess DrillSession
	if err := json.Unmarshal(wStart.Body.Bytes(), &sess); err != nil {
		t.Fatalf("decode start session: %v", err)
	}
	if sess.HostID != "SIM-PROD-DB-01" {
		t.Fatalf("expected sanitized SIM-PROD-DB-01 host, got %q", sess.HostID)
	}
	if sess.Status != "paused" || sess.TotalSteps != 5 {
		t.Fatalf("unexpected initial step session state: status=%s steps=%d", sess.Status, sess.TotalSteps)
	}

	// Advance through all steps manually
	for i := 0; i < sess.TotalSteps; i++ {
		wStep := httptest.NewRecorder()
		r.ServeHTTP(wStep, httptest.NewRequest(http.MethodPost, "/api/v1/drills/sessions/"+sess.ID+"/step", nil))
		if wStep.Code != http.StatusOK {
			t.Fatalf("step %d failed with %d: %s", i, wStep.Code, wStep.Body.String())
		}
		if err := json.Unmarshal(wStep.Body.Bytes(), &sess); err != nil {
			t.Fatalf("decode step %d: %v", i, err)
		}
		if len(sess.Steps[i].Telemetry) == 0 {
			t.Errorf("step %d expected telemetry items", i)
		}
		if len(sess.Steps[i].PipelineStages) == 0 {
			t.Errorf("step %d expected pipeline stages", i)
		}
	}

	if sess.Status != "completed" || !sess.Passed || sess.AlertsTriggered == 0 {
		t.Fatalf("expected completed passed session with alerts, got status=%s passed=%v alerts=%d",
			sess.Status, sess.Passed, sess.AlertsTriggered)
	}

	// Interactive containment action
	wTerm := httptest.NewRecorder()
	reqTerm := httptest.NewRequest(http.MethodPost, "/api/v1/drills/sessions/"+sess.ID+"/respond",
		bytes.NewReader([]byte(`{"action_type":"terminate_process","target":"locker_sim.exe"}`)))
	reqTerm.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(wTerm, reqTerm)
	if wTerm.Code != http.StatusOK {
		t.Fatalf("expected 200 on terminate_process, got %d: %s", wTerm.Code, wTerm.Body.String())
	}
	var respTerm struct {
		Session DrillSession              `json:"session"`
		Action  DrillResponseActionRecord `json:"action"`
	}
	if err := json.Unmarshal(wTerm.Body.Bytes(), &respTerm); err != nil {
		t.Fatalf("decode respond: %v", err)
	}
	if !respTerm.Session.Contained {
		t.Fatal("expected session.Contained to be true after terminate_process")
	}

	// AI SOC interactive investigation
	wAI := httptest.NewRecorder()
	reqAI := httptest.NewRequest(http.MethodPost, "/api/v1/drills/sessions/"+sess.ID+"/respond",
		bytes.NewReader([]byte(`{"action_type":"investigate_aisoc"}`)))
	reqAI.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(wAI, reqAI)
	if wAI.Code != http.StatusOK {
		t.Fatalf("expected 200 on investigate_aisoc, got %d: %s", wAI.Code, wAI.Body.String())
	}
	var respAI struct {
		Action DrillResponseActionRecord `json:"action"`
	}
	if err := json.Unmarshal(wAI.Body.Bytes(), &respAI); err != nil {
		t.Fatalf("decode aisoc respond: %v", err)
	}
	if strings.TrimSpace(respAI.Action.Details) == "" {
		t.Fatal("expected non-empty AI SOC details")
	}
}

func TestDrillSessions_RealtimeModeAndRBAC(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ps := newRealIngestPredictiveServer(t)

	// Start in realtime fast mode
	sc, ok := findDrillScenario("virus_eicar_yara")
	if !ok {
		t.Fatal("missing virus_eicar_yara scenario")
	}
	sess := ps.ensureDrillMgr().StartSession(sc, "realtime", "fast", "", "admin")

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		cur, exists := ps.ensureDrillMgr().Get(sess.ID)
		if !exists {
			t.Fatal("session disappeared")
		}
		if cur.Status == "completed" {
			if !cur.Passed || cur.CurrentStep != cur.TotalSteps || cur.AlertsTriggered == 0 {
				t.Fatalf("unexpected completed realtime session: %+v", cur)
			}
			goto checkRBAC
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("realtime session did not complete within timeout")

checkRBAC:
	// Analyst cannot cleanup SIM-* data
	rAnalyst := gin.New()
	apiAn := rAnalyst.Group("/api/v1")
	apiAn.Use(func(c *gin.Context) { c.Set("auth_role", RoleAnalyst); c.Next() })
	ps.SetupRoutes(apiAn)

	wCleanForb := httptest.NewRecorder()
	rAnalyst.ServeHTTP(wCleanForb, httptest.NewRequest(http.MethodDelete, "/api/v1/drills/cleanup", nil))
	if wCleanForb.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for analyst on cleanup, got %d", wCleanForb.Code)
	}

	// Admin can cleanup SIM-* data
	rAdmin := gin.New()
	apiAd := rAdmin.Group("/api/v1")
	apiAd.Use(func(c *gin.Context) { c.Set("auth_role", RoleAdmin); c.Next() })
	ps.SetupRoutes(apiAd)

	wCleanOK := httptest.NewRecorder()
	rAdmin.ServeHTTP(wCleanOK, httptest.NewRequest(http.MethodDelete, "/api/v1/drills/cleanup", nil))
	if wCleanOK.Code != http.StatusOK {
		t.Fatalf("expected 200 for admin on cleanup, got %d: %s", wCleanOK.Code, wCleanOK.Body.String())
	}

	// Viewer is blocked by combinedAuth on mutations (POST /api/v1/drills/sessions)
	if isViewerAllowedMutation(http.MethodPost, "/api/v1/drills/sessions") {
		t.Fatal("viewer must not be allowed to POST /api/v1/drills/sessions")
	}
}

type drillCallbackStream struct {
	fakeAgentStream
	rs      *ResponseServer
	srv     *Server
	hostID  string
	actions []string
}

func (s *drillCallbackStream) Send(a *pb.Action) error {
	if err := s.fakeAgentStream.Send(a); err != nil {
		return err
	}
	s.actions = append(s.actions, a.ActionType)
	go func() {
		switch a.ActionType {
		case "run_drill_probe":
			var p actionDispatchParams
			_ = json.Unmarshal(a.Parameters, &p)
			probeRes := pb.DrillProbeResult{
				SessionID:       p.DrillProbe.SessionID,
				ScenarioID:      p.DrillProbe.ScenarioID,
				StepIndex:       p.DrillProbe.StepIndex,
				HostID:          s.hostID,
				Hostname:        "WIN-REAL-01",
				OS:              "windows",
				Arch:            "amd64",
				SandboxDir:      `C:\Temp\sentinel-drill-real`,
				SandboxFilePath: `C:\Temp\sentinel-drill-real\eicar.exe`,
				SandboxPID:      42424,
				EventsEmitted:   1,
				ActionsPerformed: []string{
					"EICAR creado en sandbox",
				},
			}
			// Simulate real event arriving through gRPC processEvent
			s.srv.processEvent(context.Background(), &pb.Event{
				EventId:   p.DrillProbe.EventIDPrefix + "yara",
				HostId:    s.hostID,
				EventType: pb.EventType_EVENT_TYPE_HASH,
				Timestamp: time.Now().Unix(),
				EventData: &pb.Event_Hash{Hash: &pb.HashEvent{
					FilePath:    probeRes.SandboxFilePath,
					Sha256:      "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
					ProcessName: "yara:Win32_Polymorphic_Virus|critical|Win32.Sality.Gen",
					Pid:         42424,
					Timestamp:   time.Now().Unix(),
				}},
			})
			raw, _ := json.Marshal(probeRes)
			s.rs.HandleActionResult(&pb.ActionResult{ActionId: a.ActionId, Success: true, Result: raw})
		case "quarantine":
			s.rs.HandleActionResult(&pb.ActionResult{ActionId: a.ActionId, Success: true, Result: []byte("quarantined sandbox file")})
		case "terminate":
			s.rs.HandleActionResult(&pb.ActionResult{ActionId: a.ActionId, Success: true, Result: []byte("terminated dummy pid")})
		case "cleanup_drill_sandbox":
			s.rs.HandleActionResult(&pb.ActionResult{ActionId: a.ActionId, Success: true, Result: []byte("sandbox cleaned")})
		}
	}()
	return nil
}

func TestDrillRealAgent_RBACConfirmationAndEndToEnd(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ps := newRealIngestPredictiveServer(t)
	sm := NewAgentStreamManager()
	am := actions.NewActionManager()
	am.SetDryRun(false)
	am.SetRequireApproval(false)
	rs := NewResponseServer(nil, t.TempDir(), sm, am)
	rs.resultWaitTimeout = 3 * time.Second
	rs.isDrillSafeSuppress = ps.ShouldSuppressAutoPrevention

	ps.server.streamManager = sm
	ps.server.agents = map[string]*AgentInfo{
		"REAL-WIN-01": {HostID: "REAL-WIN-01", Hostname: "WIN-REAL-01", OS: "windows", Status: "online"},
	}
	ps.server.predictiveServer = ps
	ps.SetResponseServer(rs)

	// 1. Analyst forbidden for real agent drills
	rAnalyst := gin.New()
	apiAn := rAnalyst.Group("/api/v1")
	apiAn.Use(func(c *gin.Context) { c.Set("auth_role", RoleAnalyst); c.Next() })
	ps.SetupRoutes(apiAn)

	wForb := httptest.NewRecorder()
	reqForb := httptest.NewRequest(http.MethodPost, "/api/v1/drills/sessions",
		bytes.NewReader([]byte(`{"scenario_id":"virus_eicar_yara","target_type":"agent","host_id":"REAL-WIN-01","confirmed":true}`)))
	reqForb.Header.Set("Content-Type", "application/json")
	rAnalyst.ServeHTTP(wForb, reqForb)
	if wForb.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for analyst on real-agent drill, got %d", wForb.Code)
	}

	// Admin router
	rAdmin := gin.New()
	apiAd := rAdmin.Group("/api/v1")
	apiAd.Use(func(c *gin.Context) { c.Set("auth_role", RoleAdmin); c.Set("auth_username", "admin"); c.Next() })
	ps.SetupRoutes(apiAd)

	// 2. Missing confirmation -> 400
	wNoConf := httptest.NewRecorder()
	reqNoConf := httptest.NewRequest(http.MethodPost, "/api/v1/drills/sessions",
		bytes.NewReader([]byte(`{"scenario_id":"virus_eicar_yara","target_type":"agent","host_id":"REAL-WIN-01","confirmed":false}`)))
	reqNoConf.Header.Set("Content-Type", "application/json")
	rAdmin.ServeHTTP(wNoConf, reqNoConf)
	if wNoConf.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 without confirmation, got %d", wNoConf.Code)
	}

	// 3. Offline agent -> 409
	wOff := httptest.NewRecorder()
	reqOff := httptest.NewRequest(http.MethodPost, "/api/v1/drills/sessions",
		bytes.NewReader([]byte(`{"scenario_id":"virus_eicar_yara","target_type":"agent","host_id":"REAL-WIN-01","confirmed":true}`)))
	reqOff.Header.Set("Content-Type", "application/json")
	rAdmin.ServeHTTP(wOff, reqOff)
	if wOff.Code != http.StatusConflict {
		t.Fatalf("expected 409 for offline agent, got %d", wOff.Code)
	}

	// 4. Connected agent end-to-end with sandbox_containment
	fakeStream := &drillCallbackStream{rs: rs, srv: ps.server, hostID: "REAL-WIN-01"}
	sm.RegisterStream("REAL-WIN-01", fakeStream)

	wStart := httptest.NewRecorder()
	reqStart := httptest.NewRequest(http.MethodPost, "/api/v1/drills/sessions",
		bytes.NewReader([]byte(`{"scenario_id":"virus_eicar_yara","mode":"step","target_type":"agent","containment_mode":"sandbox_containment","host_id":"REAL-WIN-01","confirmed":true}`)))
	reqStart.Header.Set("Content-Type", "application/json")
	rAdmin.ServeHTTP(wStart, reqStart)
	if wStart.Code != http.StatusCreated {
		t.Fatalf("expected 201 starting real-agent drill, got %d: %s", wStart.Code, wStart.Body.String())
	}
	var sess DrillSession
	if err := json.Unmarshal(wStart.Body.Bytes(), &sess); err != nil {
		t.Fatalf("decode session: %v", err)
	}

	// Suppression check: non-sandbox path MUST be suppressed, sandbox path allowed
	if !ps.ShouldSuppressAutoPrevention(detection.Alert{HostID: "REAL-WIN-01", EventData: map[string]interface{}{"file_path": `C:\Users\alice\doc.txt`}}) {
		t.Fatal("expected auto-prevention suppressed for non-sandbox path during real-agent drill")
	}
	if ps.ShouldSuppressAutoPrevention(detection.Alert{HostID: "REAL-WIN-01", EventData: map[string]interface{}{"file_path": `C:\Temp\sentinel-drill-real\eicar.exe`}}) {
		t.Fatal("expected auto-prevention allowed for sandbox path in sandbox_containment mode")
	}

	// Advance step 0
	wStep := httptest.NewRecorder()
	rAdmin.ServeHTTP(wStep, httptest.NewRequest(http.MethodPost, "/api/v1/drills/sessions/"+sess.ID+"/step", nil))
	if wStep.Code != http.StatusOK {
		t.Fatalf("step 0 failed: %d %s", wStep.Code, wStep.Body.String())
	}
	if err := json.Unmarshal(wStep.Body.Bytes(), &sess); err != nil {
		t.Fatalf("decode step: %v", err)
	}
	if sess.Steps[0].ExecutionSource != "real_agent" || sess.Steps[0].AgentProbe == nil {
		t.Fatalf("expected real_agent execution with AgentProbe, got %+v", sess.Steps[0])
	}
	if sess.AlertsTriggered == 0 {
		t.Fatalf("expected real YARA alert correlated on step 0, got 0")
	}

	// Real quarantine and terminate on sandbox artifacts
	wQ := httptest.NewRecorder()
	reqQ := httptest.NewRequest(http.MethodPost, "/api/v1/drills/sessions/"+sess.ID+"/respond",
		bytes.NewReader([]byte(`{"action_type":"quarantine_file"}`)))
	reqQ.Header.Set("Content-Type", "application/json")
	rAdmin.ServeHTTP(wQ, reqQ)
	if wQ.Code != http.StatusOK {
		t.Fatalf("quarantine_file failed: %d %s", wQ.Code, wQ.Body.String())
	}

	wK := httptest.NewRecorder()
	reqK := httptest.NewRequest(http.MethodPost, "/api/v1/drills/sessions/"+sess.ID+"/respond",
		bytes.NewReader([]byte(`{"action_type":"terminate_process"}`)))
	reqK.Header.Set("Content-Type", "application/json")
	rAdmin.ServeHTTP(wK, reqK)
	if wK.Code != http.StatusOK {
		t.Fatalf("terminate_process failed: %d %s", wK.Code, wK.Body.String())
	}

	hasAction := func(want string) bool {
		for _, a := range fakeStream.actions {
			if a == want {
				return true
			}
		}
		return false
	}
	if !hasAction("run_drill_probe") || !hasAction("quarantine") || !hasAction("terminate") {
		t.Fatalf("expected run_drill_probe, quarantine and terminate sent to agent, got %v", fakeStream.actions)
	}
}
