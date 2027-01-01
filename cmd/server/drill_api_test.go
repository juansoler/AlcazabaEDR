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
