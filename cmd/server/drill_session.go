package main

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/server/aisoc"
)

const maxDrillSessionHistory = 50

var simHostSanitizerRe = regexp.MustCompile(`[^A-Za-z0-9_-]+`)

// sanitizeSimHostID guarantees the safety invariant that drill telemetry can
// only ever target synthetic SIM-* hosts and never a real managed endpoint.
func sanitizeSimHostID(raw, defaultHost string) string {
	fallback := strings.TrimSpace(defaultHost)
	if fallback == "" {
		fallback = "SIM-LAB"
	}
	if !strings.HasPrefix(strings.ToUpper(fallback), "SIM-") {
		fallback = "SIM-" + fallback
	}

	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return fallback
	}
	cleaned = simHostSanitizerRe.ReplaceAllString(cleaned, "-")
	cleaned = strings.Trim(cleaned, "-")
	if cleaned == "" {
		return fallback
	}
	if !strings.HasPrefix(strings.ToUpper(cleaned), "SIM-") {
		cleaned = "SIM-" + cleaned
	}
	if len(cleaned) > 48 {
		cleaned = cleaned[:48]
	}
	return cleaned
}

func drillSpeedDelay(speed string) time.Duration {
	switch strings.ToLower(strings.TrimSpace(speed)) {
	case "slow":
		return 2200 * time.Millisecond
	case "fast":
		return 450 * time.Millisecond
	default:
		return 1200 * time.Millisecond
	}
}

func drillEmitDelay(speed string) time.Duration {
	switch strings.ToLower(strings.TrimSpace(speed)) {
	case "slow":
		return 220 * time.Millisecond
	case "fast":
		return 80 * time.Millisecond
	default:
		return 180 * time.Millisecond
	}
}

// DrillTelemetryItem captures a single event flowing through the Sentinel pipeline.
type DrillTelemetryItem struct {
	EventID       string                 `json:"event_id"`
	Timestamp     int64                  `json:"timestamp"`
	HostID        string                 `json:"host_id"`
	TelemetryType string                 `json:"telemetry_type"`
	Summary       string                 `json:"summary"`
	Fields        map[string]interface{} `json:"fields,omitempty"`
	PipelineScore int                    `json:"pipeline_score"`
	ScoreFactors  []string               `json:"score_factors,omitempty"`
	CorrelationID string                 `json:"correlation_id,omitempty"`
	Duplicate     bool                   `json:"duplicate,omitempty"`
}

// DrillAlertSnapshot captures a real alert produced during a drill step.
type DrillAlertSnapshot struct {
	ID              string   `json:"id"`
	RuleID          string   `json:"rule_id"`
	RuleTitle       string   `json:"rule_title"`
	Severity        string   `json:"severity"`
	Description     string   `json:"description"`
	HostID          string   `json:"host_id"`
	Engine          string   `json:"engine"`
	DetectionMethod string   `json:"detection_method"`
	Source          string   `json:"source"`
	Score           int      `json:"score"`
	MITRETags       []string `json:"mitre_tags,omitempty"`
	Timestamp       int64    `json:"timestamp"`
}

// DrillStepExecution represents the live state and captured telemetry of one attack step.
type DrillStepExecution struct {
	Index          int                  `json:"index"`
	Phase          string               `json:"phase"`
	Title          string               `json:"title"`
	Description    string               `json:"description"`
	TelemetryType  string               `json:"telemetry_type"`
	MITRE          string               `json:"mitre"`
	ExpectedEngine string               `json:"expected_engine"`
	Status         string               `json:"status"` // pending | emitting | analyzing | detected | clean
	StartedAt      int64                `json:"started_at,omitempty"`
	CompletedAt    int64                `json:"completed_at,omitempty"`
	DurationMs     int64                `json:"duration_ms,omitempty"`
	PipelineStages []string             `json:"pipeline_stages,omitempty"`
	Telemetry      []DrillTelemetryItem `json:"telemetry,omitempty"`
	Alerts         []DrillAlertSnapshot `json:"alerts,omitempty"`
	PredictiveHits []string             `json:"predictive_hits,omitempty"`
}

// DrillResponseActionRecord logs an operator response action taken on a SIM-* session.
type DrillResponseActionRecord struct {
	ID         string `json:"id"`
	ActionType string `json:"action_type"`
	Label      string `json:"label"`
	Target     string `json:"target,omitempty"`
	Actor      string `json:"actor"`
	Status     string `json:"status"`
	Details    string `json:"details"`
	Timestamp  int64  `json:"timestamp"`
}

// DrillSession holds the full real-time state of an interactive drill execution.
type DrillSession struct {
	ID              string                      `json:"id"`
	ScenarioID      string                      `json:"scenario_id"`
	Title           string                      `json:"title"`
	Category        string                      `json:"category"`
	CategoryLabel   string                      `json:"category_label"`
	Severity        string                      `json:"severity"`
	MITRE           string                      `json:"mitre"`
	HostID          string                      `json:"host_id"`
	Mode            string                      `json:"mode"`  // realtime | step
	Speed           string                      `json:"speed"` // slow | normal | fast
	Status          string                      `json:"status"`
	CurrentStep     int                         `json:"current_step"`
	TotalSteps      int                         `json:"total_steps"`
	EventsSent      int                         `json:"events_sent"`
	AlertsTriggered int                         `json:"alerts_triggered"`
	MaxScore        int                         `json:"max_score"`
	Passed          bool                        `json:"passed"`
	Contained       bool                        `json:"contained"`
	EnginesFired    []string                    `json:"engines_fired,omitempty"`
	PredictiveHits  []string                    `json:"predictive_hits,omitempty"`
	Steps           []DrillStepExecution        `json:"steps"`
	ResponseActions []DrillResponseActionRecord `json:"response_actions,omitempty"`
	StartedAt       int64                       `json:"started_at"`
	CompletedAt     int64                       `json:"completed_at,omitempty"`
	DurationMs      int64                       `json:"duration_ms,omitempty"`
	CreatedBy       string                      `json:"created_by,omitempty"`
}

func cloneDrillSession(s *DrillSession) *DrillSession {
	if s == nil {
		return nil
	}
	cp := *s
	if len(s.EnginesFired) > 0 {
		cp.EnginesFired = append([]string(nil), s.EnginesFired...)
	}
	if len(s.PredictiveHits) > 0 {
		cp.PredictiveHits = append([]string(nil), s.PredictiveHits...)
	}
	if len(s.ResponseActions) > 0 {
		cp.ResponseActions = append([]DrillResponseActionRecord(nil), s.ResponseActions...)
	}
	if len(s.Steps) > 0 {
		cp.Steps = make([]DrillStepExecution, len(s.Steps))
		for i, st := range s.Steps {
			stCp := st
			if len(st.PipelineStages) > 0 {
				stCp.PipelineStages = append([]string(nil), st.PipelineStages...)
			}
			if len(st.PredictiveHits) > 0 {
				stCp.PredictiveHits = append([]string(nil), st.PredictiveHits...)
			}
			if len(st.Alerts) > 0 {
				stCp.Alerts = make([]DrillAlertSnapshot, len(st.Alerts))
				for j, a := range st.Alerts {
					aCp := a
					if len(a.MITRETags) > 0 {
						aCp.MITRETags = append([]string(nil), a.MITRETags...)
					}
					stCp.Alerts[j] = aCp
				}
			}
			if len(st.Telemetry) > 0 {
				stCp.Telemetry = make([]DrillTelemetryItem, len(st.Telemetry))
				for j, t := range st.Telemetry {
					tCp := t
					if len(t.ScoreFactors) > 0 {
						tCp.ScoreFactors = append([]string(nil), t.ScoreFactors...)
					}
					if len(t.Fields) > 0 {
						tCp.Fields = make(map[string]interface{}, len(t.Fields))
						for k, v := range t.Fields {
							tCp.Fields[k] = v
						}
					}
					stCp.Telemetry[j] = tCp
				}
			}
			cp.Steps[i] = stCp
		}
	}
	return &cp
}

type managedDrillSession struct {
	session  *DrillSession
	scenario DrillScenario
	idPrefix string
	cancel   context.CancelFunc
	runGen   uint64
}

// DrillSessionManager orchestrates live, step-by-step and interactive drill sessions.
type DrillSessionManager struct {
	mu       sync.RWMutex
	ps       *PredictiveServer
	sessions map[string]*managedDrillSession
	order    []string
	simHosts map[string]struct{}
}

func NewDrillSessionManager(ps *PredictiveServer) *DrillSessionManager {
	return &DrillSessionManager{
		ps:       ps,
		sessions: make(map[string]*managedDrillSession),
		simHosts: make(map[string]struct{}),
	}
}

func (m *DrillSessionManager) broadcast(snap *DrillSession) {
	if snap == nil || m.ps == nil || m.ps.server == nil || m.ps.server.wsHub == nil {
		return
	}
	m.ps.server.wsHub.BroadcastEvent(map[string]interface{}{
		"kind":        "drill_session_update",
		"session_id":  snap.ID,
		"scenario_id": snap.ScenarioID,
		"status":      snap.Status,
		"session":     snap,
	})
}

func (m *DrillSessionManager) appendHistoryLocked(id string) {
	m.order = append(m.order, id)
	for len(m.order) > maxDrillSessionHistory {
		oldest := m.order[0]
		m.order = m.order[1:]
		if ms, ok := m.sessions[oldest]; ok {
			if ms.cancel != nil {
				ms.cancel()
			}
			delete(m.sessions, oldest)
		}
	}
}

func (m *DrillSessionManager) StartSession(sc DrillScenario, mode, speed, hostID, createdBy string) *DrillSession {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "step" {
		mode = "realtime"
	}
	speed = strings.ToLower(strings.TrimSpace(speed))
	switch speed {
	case "slow", "fast", "normal":
	default:
		speed = "normal"
	}
	safeHost := sanitizeSimHostID(hostID, sc.DefaultHost)
	now := time.Now()
	id := fmt.Sprintf("ds_%s_%d", sc.ID, now.UnixNano())
	idPrefix := fmt.Sprintf("drill_%s_%d", sc.ID, now.UnixNano())

	steps := make([]DrillStepExecution, len(sc.Steps))
	for i, st := range sc.Steps {
		steps[i] = DrillStepExecution{
			Index:          st.Index,
			Phase:          st.Phase,
			Title:          st.Title,
			Description:    st.Description,
			TelemetryType:  st.TelemetryType,
			MITRE:          st.MITRE,
			ExpectedEngine: st.ExpectedEngine,
			Status:         "pending",
		}
	}

	status := "running"
	if mode == "step" {
		status = "paused"
	}

	sess := &DrillSession{
		ID:            id,
		ScenarioID:    sc.ID,
		Title:         sc.Title,
		Category:      sc.Category,
		CategoryLabel: sc.CategoryLabel,
		Severity:      sc.Severity,
		MITRE:         sc.MITRE,
		HostID:        safeHost,
		Mode:          mode,
		Speed:         speed,
		Status:        status,
		CurrentStep:   0,
		TotalSteps:    len(steps),
		Steps:         steps,
		StartedAt:     now.UnixMilli(),
		CreatedBy:     createdBy,
	}

	ms := &managedDrillSession{
		session:  sess,
		scenario: sc,
		idPrefix: idPrefix,
	}

	var runCtx context.Context
	var runGen uint64

	m.mu.Lock()
	m.simHosts[safeHost] = struct{}{}
	m.sessions[id] = ms
	m.appendHistoryLocked(id)
	if mode == "realtime" {
		runCtx, ms.cancel = context.WithCancel(context.Background())
		ms.runGen++
		runGen = ms.runGen
	}
	snap := cloneDrillSession(sess)
	m.mu.Unlock()

	m.broadcast(snap)

	if mode == "realtime" {
		go m.runRealtimeLoop(runCtx, id, runGen)
	}
	return snap
}

func (m *DrillSessionManager) runRealtimeLoop(ctx context.Context, sessionID string, gen uint64) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		m.mu.Lock()
		ms, ok := m.sessions[sessionID]
		if !ok || ms.runGen != gen || ms.session.Status != "running" {
			m.mu.Unlock()
			return
		}
		stepIdx := ms.session.CurrentStep
		total := ms.session.TotalSteps
		speed := ms.session.Speed
		sc := ms.scenario
		host := ms.session.HostID
		prefix := ms.idPrefix
		if stepIdx >= total {
			m.finalizeSessionLocked(ms.session)
			snap := cloneDrillSession(ms.session)
			ms.cancel = nil
			m.mu.Unlock()
			m.broadcast(snap)
			return
		}
		ms.session.Steps[stepIdx].Status = "emitting"
		ms.session.Steps[stepIdx].StartedAt = time.Now().UnixMilli()
		emitSnap := cloneDrillSession(ms.session)
		m.mu.Unlock()

		m.broadcast(emitSnap)

		select {
		case <-ctx.Done():
			return
		case <-time.After(drillEmitDelay(speed)):
		}

		m.mu.Lock()
		ms, ok = m.sessions[sessionID]
		if !ok || ms.runGen != gen || ms.session.Status != "running" {
			m.mu.Unlock()
			return
		}
		ms.session.Steps[stepIdx].Status = "analyzing"
		analyzeSnap := cloneDrillSession(ms.session)
		m.mu.Unlock()

		m.broadcast(analyzeSnap)

		exec := m.ps.executeDrillStep(ctx, sc, host, stepIdx, prefix)

		m.mu.Lock()
		ms, ok = m.sessions[sessionID]
		if !ok || ms.runGen != gen || ms.session.Status != "running" {
			m.mu.Unlock()
			return
		}
		m.applyStepExecutionLocked(ms.session, stepIdx, exec)
		done := ms.session.CurrentStep >= ms.session.TotalSteps
		if done {
			m.finalizeSessionLocked(ms.session)
			ms.cancel = nil
		}
		afterSnap := cloneDrillSession(ms.session)
		m.mu.Unlock()

		m.broadcast(afterSnap)

		if done {
			return
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(drillSpeedDelay(speed)):
		}
	}
}

func (m *DrillSessionManager) applyStepExecutionLocked(sess *DrillSession, stepIdx int, exec DrillStepExecution) {
	if stepIdx >= 0 && stepIdx < len(sess.Steps) {
		sess.Steps[stepIdx] = exec
	}
	sess.EventsSent += len(exec.Telemetry)
	sess.AlertsTriggered += len(exec.Alerts)
	sess.PredictiveHits = append(sess.PredictiveHits, exec.PredictiveHits...)

	engineSet := make(map[string]struct{}, len(sess.EnginesFired))
	for _, e := range sess.EnginesFired {
		engineSet[e] = struct{}{}
	}
	for _, t := range exec.Telemetry {
		if t.PipelineScore > sess.MaxScore {
			sess.MaxScore = t.PipelineScore
		}
	}
	for _, a := range exec.Alerts {
		if a.Score > sess.MaxScore {
			sess.MaxScore = a.Score
		}
		if a.Engine != "" {
			if _, exists := engineSet[a.Engine]; !exists {
				engineSet[a.Engine] = struct{}{}
				sess.EnginesFired = append(sess.EnginesFired, a.Engine)
			}
		}
	}
	sort.Strings(sess.EnginesFired)
	sess.CurrentStep = stepIdx + 1
}

func (m *DrillSessionManager) finalizeSessionLocked(sess *DrillSession) {
	sess.Status = "completed"
	now := time.Now().UnixMilli()
	sess.CompletedAt = now
	sess.DurationMs = now - sess.StartedAt
	if sess.DurationMs < 0 {
		sess.DurationMs = 0
	}
	if sess.ScenarioID == "benign_noise_fp" {
		sess.Passed = sess.AlertsTriggered == 0
	} else {
		sess.Passed = sess.AlertsTriggered > 0 || len(sess.PredictiveHits) > 0
	}
}

func (m *DrillSessionManager) StepNext(ctx context.Context, sessionID string) (*DrillSession, error) {
	m.mu.Lock()
	ms, ok := m.sessions[sessionID]
	if !ok {
		m.mu.Unlock()
		return nil, fmt.Errorf("drill session not found")
	}
	if ms.session.Status == "completed" || ms.session.Status == "stopped" {
		snap := cloneDrillSession(ms.session)
		m.mu.Unlock()
		return snap, nil
	}
	if ms.cancel != nil {
		ms.cancel()
		ms.cancel = nil
		ms.runGen++
	}
	stepIdx := ms.session.CurrentStep
	if stepIdx >= ms.session.TotalSteps {
		m.finalizeSessionLocked(ms.session)
		snap := cloneDrillSession(ms.session)
		m.mu.Unlock()
		m.broadcast(snap)
		return snap, nil
	}
	ms.session.Status = "paused"
	ms.session.Steps[stepIdx].Status = "emitting"
	ms.session.Steps[stepIdx].StartedAt = time.Now().UnixMilli()
	sc := ms.scenario
	host := ms.session.HostID
	prefix := ms.idPrefix
	emitSnap := cloneDrillSession(ms.session)
	m.mu.Unlock()

	m.broadcast(emitSnap)

	exec := m.ps.executeDrillStep(ctx, sc, host, stepIdx, prefix)

	m.mu.Lock()
	ms, ok = m.sessions[sessionID]
	if !ok {
		m.mu.Unlock()
		return nil, fmt.Errorf("drill session not found")
	}
	m.applyStepExecutionLocked(ms.session, stepIdx, exec)
	if ms.session.CurrentStep >= ms.session.TotalSteps {
		m.finalizeSessionLocked(ms.session)
	}
	snap := cloneDrillSession(ms.session)
	m.mu.Unlock()

	m.broadcast(snap)
	return snap, nil
}

func (m *DrillSessionManager) Pause(sessionID string) (*DrillSession, error) {
	m.mu.Lock()
	ms, ok := m.sessions[sessionID]
	if !ok {
		m.mu.Unlock()
		return nil, fmt.Errorf("drill session not found")
	}
	if ms.cancel != nil {
		ms.cancel()
		ms.cancel = nil
		ms.runGen++
	}
	if ms.session.Status == "running" {
		ms.session.Status = "paused"
	}
	snap := cloneDrillSession(ms.session)
	m.mu.Unlock()

	m.broadcast(snap)
	return snap, nil
}

func (m *DrillSessionManager) Resume(sessionID string) (*DrillSession, error) {
	m.mu.Lock()
	ms, ok := m.sessions[sessionID]
	if !ok {
		m.mu.Unlock()
		return nil, fmt.Errorf("drill session not found")
	}
	if ms.session.Status == "completed" || ms.session.Status == "stopped" {
		snap := cloneDrillSession(ms.session)
		m.mu.Unlock()
		return snap, nil
	}
	if ms.cancel != nil {
		ms.cancel()
		ms.cancel = nil
	}
	ms.session.Status = "running"
	ms.session.Mode = "realtime"
	runCtx, cancel := context.WithCancel(context.Background())
	ms.cancel = cancel
	ms.runGen++
	gen := ms.runGen
	snap := cloneDrillSession(ms.session)
	m.mu.Unlock()

	m.broadcast(snap)
	go m.runRealtimeLoop(runCtx, sessionID, gen)
	return snap, nil
}

func (m *DrillSessionManager) Stop(sessionID string) (*DrillSession, error) {
	m.mu.Lock()
	ms, ok := m.sessions[sessionID]
	if !ok {
		m.mu.Unlock()
		return nil, fmt.Errorf("drill session not found")
	}
	if ms.cancel != nil {
		ms.cancel()
		ms.cancel = nil
		ms.runGen++
	}
	if ms.session.Status != "completed" {
		ms.session.Status = "stopped"
		ms.session.CompletedAt = time.Now().UnixMilli()
		ms.session.DurationMs = ms.session.CompletedAt - ms.session.StartedAt
		if ms.session.DurationMs < 0 {
			ms.session.DurationMs = 0
		}
	}
	snap := cloneDrillSession(ms.session)
	m.mu.Unlock()

	m.broadcast(snap)
	return snap, nil
}

func (m *DrillSessionManager) Get(sessionID string) (*DrillSession, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ms, ok := m.sessions[sessionID]
	if !ok {
		return nil, false
	}
	return cloneDrillSession(ms.session), true
}

func (m *DrillSessionManager) List() []*DrillSession {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*DrillSession, 0, len(m.order))
	for i := len(m.order) - 1; i >= 0; i-- {
		if ms, ok := m.sessions[m.order[i]]; ok {
			out = append(out, cloneDrillSession(ms.session))
		}
	}
	return out
}

func drillActionLabel(actionType string) string {
	switch actionType {
	case "terminate_process":
		return "Terminar Proceso"
	case "quarantine_file":
		return "Cuarentena de Archivo"
	case "isolate_host":
		return "Aislar Host SIM-*"
	case "block_network":
		return "Bloquear IP / Dominio"
	case "apply_vpatch":
		return "Aplicar Escudo Virtual"
	case "investigate_aisoc":
		return "Investigar con AI SOC"
	default:
		return actionType
	}
}

func (m *DrillSessionManager) ExecuteResponse(ctx context.Context, sessionID, actionType, target, actor string) (*DrillSession, *DrillResponseActionRecord, error) {
	actionType = strings.ToLower(strings.TrimSpace(actionType))
	switch actionType {
	case "terminate_process", "quarantine_file", "isolate_host", "block_network", "apply_vpatch", "investigate_aisoc":
	default:
		return nil, nil, fmt.Errorf("acción de simulacro no soportada: %s", actionType)
	}

	m.mu.RLock()
	ms, ok := m.sessions[sessionID]
	if !ok {
		m.mu.RUnlock()
		return nil, nil, fmt.Errorf("drill session not found")
	}
	host := ms.session.HostID
	title := ms.session.Title
	var alertIDs []string
	var gtEvents []aisoc.GroundTruthEvent
	for _, st := range ms.session.Steps {
		for _, a := range st.Alerts {
			alertIDs = append(alertIDs, a.ID)
			gtEvents = append(gtEvents, aisoc.GroundTruthEvent{
				EventID:  a.ID,
				HostID:   a.HostID,
				Summary:  fmt.Sprintf("[%s] %s (%s)", a.RuleID, a.RuleTitle, a.Description),
				Severity: a.Severity,
			})
		}
		if len(st.Alerts) == 0 {
			for _, t := range st.Telemetry {
				gtEvents = append(gtEvents, aisoc.GroundTruthEvent{
					EventID:  t.EventID,
					HostID:   t.HostID,
					Summary:  t.Summary,
					Severity: "medium",
				})
			}
		}
	}
	m.mu.RUnlock()

	if target == "" {
		target = host
	}
	if actor == "" {
		actor = "operator"
	}

	now := time.Now()
	rec := DrillResponseActionRecord{
		ID:         fmt.Sprintf("dra_%d", now.UnixNano()),
		ActionType: actionType,
		Label:      drillActionLabel(actionType),
		Target:     target,
		Actor:      actor,
		Status:     "completed",
		Timestamp:  now.UnixMilli(),
	}

	if actionType == "investigate_aisoc" {
		if m.ps == nil || m.ps.aisocCoord == nil {
			rec.Details = "Coordinador AI SOC no disponible en esta instancia."
		} else {
			rep := m.ps.aisocCoord.Investigate(aisoc.InvestigationRequest{
				SubjectID: sessionID,
				Question:  fmt.Sprintf("Analiza el simulacro '%s' en el host aislado %s y recomienda contención.", title, host),
				Events:    gtEvents,
			})
			rec.Details = fmt.Sprintf("[%s] %s (Prompt Injection bloqueadas: %d)", rep.Mode, rep.Summary, rep.PromptInjBlocked)
		}
	} else {
		rec.Details = fmt.Sprintf("Contención simulada '%s' aplicada sobre %s (entorno aislado %s, ningún endpoint real afectado).", rec.Label, target, host)
		if m.ps != nil && m.ps.server != nil && m.ps.server.chClient != nil {
			for _, alertID := range alertIDs {
				_ = m.ps.server.chClient.UpdateAlertStatus(ctx, alertID, "mitigated", "Simulacro contenido por "+actor+": "+rec.Label)
			}
		}
	}

	m.mu.Lock()
	ms, ok = m.sessions[sessionID]
	if !ok {
		m.mu.Unlock()
		return nil, nil, fmt.Errorf("drill session not found")
	}
	if actionType != "investigate_aisoc" {
		ms.session.Contained = true
	}
	ms.session.ResponseActions = append(ms.session.ResponseActions, rec)
	snap := cloneDrillSession(ms.session)
	m.mu.Unlock()

	m.broadcast(snap)
	return snap, &rec, nil
}

func (m *DrillSessionManager) Cleanup(ctx context.Context) (int64, int64, int) {
	hostSet := make(map[string]struct{})
	for _, sc := range drillCatalog {
		if sc.DefaultHost != "" && strings.HasPrefix(strings.ToUpper(sc.DefaultHost), "SIM-") {
			hostSet[sc.DefaultHost] = struct{}{}
		}
	}
	// Known secondary SIM-* hosts emitted by multi-host scenarios
	for _, extra := range []string{"SIM-LNX-C2", "SIM-LNX-PERSIST"} {
		hostSet[extra] = struct{}{}
	}

	m.mu.Lock()
	for h := range m.simHosts {
		if strings.HasPrefix(strings.ToUpper(h), "SIM-") {
			hostSet[h] = struct{}{}
		}
	}
	removedSessions := 0
	for id, ms := range m.sessions {
		if ms.session.Status != "running" {
			delete(m.sessions, id)
			removedSessions++
		}
	}
	newOrder := make([]string, 0, len(m.order))
	for _, id := range m.order {
		if _, exists := m.sessions[id]; exists {
			newOrder = append(newOrder, id)
		}
	}
	m.order = newOrder
	m.mu.Unlock()

	var eventsCleared, alertsCleared int64
	if m.ps != nil && m.ps.server != nil && m.ps.server.chClient != nil {
		for host := range hostSet {
			if !strings.HasPrefix(strings.ToUpper(host), "SIM-") {
				continue
			}
			if ev, err := m.ps.server.chClient.ClearEventsByHost(ctx, host); err == nil {
				eventsCleared += ev
			}
			if al, err := m.ps.server.chClient.ClearAlertsByHost(ctx, host); err == nil {
				alertsCleared += al
			}
		}
	}
	return eventsCleared, alertsCleared, removedSessions
}

// ============================================
// HTTP Handlers (/api/v1/drills/*)
// ============================================

func (ps *PredictiveServer) ensureDrillMgr() *DrillSessionManager {
	if ps.drillMgr == nil {
		ps.drillMgr = NewDrillSessionManager(ps)
	}
	return ps.drillMgr
}

func (ps *PredictiveServer) ListDrillCatalogV2(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"scenarios":  drillCatalog,
		"categories": buildDrillCategories(),
		"total":      len(drillCatalog),
	})
}

func (ps *PredictiveServer) ListDrillSessions(c *gin.Context) {
	sessions := ps.ensureDrillMgr().List()
	c.JSON(http.StatusOK, gin.H{"sessions": sessions, "count": len(sessions)})
}

func (ps *PredictiveServer) GetDrillSession(c *gin.Context) {
	sess, ok := ps.ensureDrillMgr().Get(c.Param("id"))
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "sesión de simulacro no encontrada"})
		return
	}
	c.JSON(http.StatusOK, sess)
}

func (ps *PredictiveServer) StartDrillSession(c *gin.Context) {
	var body struct {
		ScenarioID string `json:"scenario_id"`
		Mode       string `json:"mode"`
		Speed      string `json:"speed"`
		HostID     string `json:"host_id"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "solicitud inválida"})
		return
	}
	sc, ok := findDrillScenario(body.ScenarioID)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "escenario de simulacro desconocido"})
		return
	}
	actor := c.GetString("auth_username")
	if actor == "" {
		actor = c.GetString("username")
	}
	sess := ps.ensureDrillMgr().StartSession(sc, body.Mode, body.Speed, body.HostID, actor)
	c.JSON(http.StatusCreated, sess)
}

func (ps *PredictiveServer) StepDrillSession(c *gin.Context) {
	sess, err := ps.ensureDrillMgr().StepNext(c.Request.Context(), c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, sess)
}

func (ps *PredictiveServer) PauseDrillSession(c *gin.Context) {
	sess, err := ps.ensureDrillMgr().Pause(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, sess)
}

func (ps *PredictiveServer) ResumeDrillSession(c *gin.Context) {
	sess, err := ps.ensureDrillMgr().Resume(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, sess)
}

func (ps *PredictiveServer) StopDrillSession(c *gin.Context) {
	sess, err := ps.ensureDrillMgr().Stop(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, sess)
}

func (ps *PredictiveServer) RespondDrillSession(c *gin.Context) {
	var body struct {
		ActionType string `json:"action_type"`
		Target     string `json:"target"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "solicitud inválida"})
		return
	}
	actor := c.GetString("auth_username")
	if actor == "" {
		actor = c.GetString("username")
	}
	sess, rec, err := ps.ensureDrillMgr().ExecuteResponse(c.Request.Context(), c.Param("id"), body.ActionType, body.Target, actor)
	if err != nil {
		code := http.StatusBadRequest
		if strings.Contains(err.Error(), "not found") {
			code = http.StatusNotFound
		}
		c.JSON(code, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"session": sess, "action": rec})
}

func (ps *PredictiveServer) CleanupDrills(c *gin.Context) {
	eventsCleared, alertsCleared, sessionsRemoved := ps.ensureDrillMgr().Cleanup(c.Request.Context())
	c.JSON(http.StatusOK, gin.H{
		"message":          "Datos de simulacros SIM-* limpiados correctamente",
		"events_cleared":   eventsCleared,
		"alerts_cleared":   alertsCleared,
		"sessions_removed": sessionsRemoved,
	})
}
