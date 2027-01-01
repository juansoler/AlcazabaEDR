package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/common"
	pb "sentinel/pkg/common"
	"sentinel/pkg/server/aisoc"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/ingest"
)

const maxDrillSessionHistory = 50

var simHostSanitizerRe = regexp.MustCompile(`[^A-Za-z0-9_-]+`)
var drillEventStepRe = regexp.MustCompile(`^drill_([^_].+?)_s(\d+)_`)

// sanitizeSimHostID guarantees the safety invariant that simulated drill telemetry
// can only ever target synthetic SIM-* hosts and never a real managed endpoint.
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
	Index           int                      `json:"index"`
	Phase           string                   `json:"phase"`
	Title           string                   `json:"title"`
	Description     string                   `json:"description"`
	TelemetryType   string                   `json:"telemetry_type"`
	MITRE           string                   `json:"mitre"`
	ExpectedEngine  string                   `json:"expected_engine"`
	ExecutionSource string                   `json:"execution_source,omitempty"` // server_sim | real_agent
	Status          string                   `json:"status"`                     // pending | emitting | analyzing | detected | clean
	Error           string                   `json:"error,omitempty"`
	StartedAt       int64                    `json:"started_at,omitempty"`
	CompletedAt     int64                    `json:"completed_at,omitempty"`
	DurationMs      int64                    `json:"duration_ms,omitempty"`
	PipelineStages  []string                 `json:"pipeline_stages,omitempty"`
	Telemetry       []DrillTelemetryItem     `json:"telemetry,omitempty"`
	Alerts          []DrillAlertSnapshot     `json:"alerts,omitempty"`
	PredictiveHits  []string                 `json:"predictive_hits,omitempty"`
	AgentProbe      *common.DrillProbeResult `json:"agent_probe,omitempty"`
}

// DrillResponseActionRecord logs an operator response action taken on a drill session.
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
	TargetType      string                      `json:"target_type"`      // sim | agent
	ContainmentMode string                      `json:"containment_mode"` // observe_only | sandbox_containment
	AgentOS         string                      `json:"agent_os,omitempty"`
	AgentHostname   string                      `json:"agent_hostname,omitempty"`
	SandboxDir      string                      `json:"sandbox_dir,omitempty"`
	SandboxFilePath string                      `json:"sandbox_file_path,omitempty"`
	SandboxPID      int                         `json:"sandbox_pid,omitempty"`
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
			if st.AgentProbe != nil {
				ap := *st.AgentProbe
				if len(st.AgentProbe.LocalYARAMatches) > 0 {
					ap.LocalYARAMatches = append([]string(nil), st.AgentProbe.LocalYARAMatches...)
				}
				if len(st.AgentProbe.ActionsPerformed) > 0 {
					ap.ActionsPerformed = append([]string(nil), st.AgentProbe.ActionsPerformed...)
				}
				stCp.AgentProbe = &ap
			}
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

// DrillSessionOptions configures a newly started drill session.
type DrillSessionOptions struct {
	Mode            string
	Speed           string
	HostID          string
	TargetType      string // sim | agent
	ContainmentMode string // observe_only | sandbox_containment
	AgentOS         string
	AgentHostname   string
	CreatedBy       string
}

// DrillSessionManager orchestrates live, step-by-step and interactive drill sessions
// both on isolated SIM-* hosts and on connected real endpoint agents.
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

// StartSession creates a SIM-* drill session (legacy signature preserved).
func (m *DrillSessionManager) StartSession(sc DrillScenario, mode, speed, hostID, createdBy string) *DrillSession {
	return m.StartSessionWithOptions(sc, DrillSessionOptions{
		Mode:            mode,
		Speed:           speed,
		HostID:          hostID,
		TargetType:      "sim",
		ContainmentMode: common.DrillContainmentObserveOnly,
		CreatedBy:       createdBy,
	})
}

// StartSessionWithOptions creates either a SIM-* or real-agent drill session.
func (m *DrillSessionManager) StartSessionWithOptions(sc DrillScenario, opts DrillSessionOptions) *DrillSession {
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode != "step" {
		mode = "realtime"
	}
	speed := strings.ToLower(strings.TrimSpace(opts.Speed))
	switch speed {
	case "slow", "fast", "normal":
	default:
		speed = "normal"
	}
	targetType := strings.ToLower(strings.TrimSpace(opts.TargetType))
	if targetType != "agent" {
		targetType = "sim"
	}
	containmentMode := strings.ToLower(strings.TrimSpace(opts.ContainmentMode))
	if containmentMode != common.DrillContainmentSandbox {
		containmentMode = common.DrillContainmentObserveOnly
	}

	host := strings.TrimSpace(opts.HostID)
	if targetType == "sim" {
		host = sanitizeSimHostID(opts.HostID, sc.DefaultHost)
	}

	now := time.Now()
	id := fmt.Sprintf("ds_%s_%d", sc.ID, now.UnixNano())
	idPrefix := fmt.Sprintf("drill_%s", id)

	steps := make([]DrillStepExecution, len(sc.Steps))
	for i, st := range sc.Steps {
		execSrc := "server_sim"
		if targetType == "agent" {
			execSrc = "real_agent"
		}
		steps[i] = DrillStepExecution{
			Index:           st.Index,
			Phase:           st.Phase,
			Title:           st.Title,
			Description:     st.Description,
			TelemetryType:   st.TelemetryType,
			MITRE:           st.MITRE,
			ExpectedEngine:  st.ExpectedEngine,
			ExecutionSource: execSrc,
			Status:          "pending",
		}
	}

	status := "running"
	if mode == "step" {
		status = "paused"
	}

	sess := &DrillSession{
		ID:              id,
		ScenarioID:      sc.ID,
		Title:           sc.Title,
		Category:        sc.Category,
		CategoryLabel:   sc.CategoryLabel,
		Severity:        sc.Severity,
		MITRE:           sc.MITRE,
		HostID:          host,
		TargetType:      targetType,
		ContainmentMode: containmentMode,
		AgentOS:         opts.AgentOS,
		AgentHostname:   opts.AgentHostname,
		Mode:            mode,
		Speed:           speed,
		Status:          status,
		CurrentStep:     0,
		TotalSteps:      len(steps),
		Steps:           steps,
		StartedAt:       now.UnixMilli(),
		CreatedBy:       opts.CreatedBy,
	}

	ms := &managedDrillSession{
		session:  sess,
		scenario: sc,
		idPrefix: idPrefix,
	}

	var runCtx context.Context
	var runGen uint64

	m.mu.Lock()
	if targetType == "sim" {
		m.simHosts[host] = struct{}{}
	}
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

func (m *DrillSessionManager) ShouldSuppressAutoPrevention(alert detection.Alert) bool {
	if alert.HostID == "" {
		return false
	}
	nowMs := time.Now().UnixMilli()
	m.mu.RLock()
	defer m.mu.RUnlock()

	for _, ms := range m.sessions {
		s := ms.session
		if s.TargetType != "agent" || s.HostID != alert.HostID {
			continue
		}
		active := s.Status == "running" || s.Status == "paused" ||
			(s.CompletedAt > 0 && nowMs-s.CompletedAt < 30_000)
		if !active {
			continue
		}
		if s.ContainmentMode == common.DrillContainmentObserveOnly {
			return true
		}
		// In sandbox_containment mode, allow auto-action only on explicit sandbox paths.
		if alert.EventData != nil {
			for _, k := range []string{"file_path", "path"} {
				if v, ok := alert.EventData[k].(string); ok && common.IsDrillSandboxPath(v) {
					return false
				}
			}
		}
		return true
	}
	return false
}

func buildTelemetryFromEvent(ev *pb.Event, res ingest.Result) (DrillTelemetryItem, []DrillAlertSnapshot) {
	telemetryType := "event"
	summary := ev.EventId
	fields := make(map[string]interface{})

	if p := ev.GetProcess(); p != nil {
		telemetryType = "process"
		summary = fmt.Sprintf("Proceso %s (PID %d)", p.Name, p.Pid)
		fields["pid"] = p.Pid
		fields["process_name"] = p.Name
		if p.Path != "" {
			fields["path"] = p.Path
		}
		if p.ParentName != "" {
			fields["parent_name"] = p.ParentName
		}
		if p.CommandLine != "" {
			fields["command_line"] = p.CommandLine
		}
		if p.User != "" {
			fields["user"] = p.User
		}
	} else if n := ev.GetNetwork(); n != nil {
		telemetryType = "network"
		summary = fmt.Sprintf("%s %s -> %s:%d", n.Protocol, n.ProcessName, n.RemoteAddress, n.RemotePort)
		fields["protocol"] = n.Protocol
		fields["local"] = fmt.Sprintf("%s:%d", n.LocalAddress, n.LocalPort)
		fields["remote"] = fmt.Sprintf("%s:%d", n.RemoteAddress, n.RemotePort)
		fields["state"] = n.State
		if n.ProcessName != "" {
			fields["process_name"] = n.ProcessName
		}
		if n.Pid > 0 {
			fields["pid"] = n.Pid
		}
	} else if h := ev.GetHash(); h != nil {
		telemetryType = "hash"
		summary = "Artefacto " + h.FilePath
		switch {
		case strings.HasPrefix(h.ProcessName, "yara:"):
			telemetryType = "yara"
			summary = "Coincidencia YARA en " + h.FilePath
		case strings.HasPrefix(h.ProcessName, "fim:"):
			telemetryType = "fim"
			summary = "Evento FIM en " + h.FilePath
		case strings.HasPrefix(h.ProcessName, "reg:"):
			telemetryType = "registry"
			summary = "Evento de Registro en " + h.FilePath
		case strings.HasPrefix(h.ProcessName, common.BehaviorEventPrefix):
			telemetryType = "behavior"
			summary = "Anomalía de comportamiento en " + h.FilePath
		case strings.HasPrefix(h.ProcessName, common.EmailEventPrefix):
			telemetryType = "email"
			summary = "Inspección de correo " + h.FilePath
		case strings.HasPrefix(h.ProcessName, common.URLEventPrefix):
			telemetryType = "url"
			summary = "Acceso URL " + h.FilePath
		case strings.HasPrefix(h.ProcessName, common.VirtualPatchPrefix):
			telemetryType = "vpatch"
			summary = "Escudo Virtual en " + h.FilePath
		}
		if h.FilePath != "" {
			fields["file_path"] = h.FilePath
		}
		if h.Sha256 != "" {
			fields["sha256"] = h.Sha256
		}
		if h.Pid > 0 {
			fields["pid"] = h.Pid
		}
	} else if r := ev.GetResource(); r != nil {
		telemetryType = "resource"
		summary = fmt.Sprintf("Recursos %s (CPU %.1f%%)", r.ProcessName, r.CpuPercent)
		fields["pid"] = r.Pid
		fields["process_name"] = r.ProcessName
		fields["cpu_percent"] = r.CpuPercent
		fields["memory_bytes"] = r.MemoryBytes
		fields["thread_count"] = r.ThreadCount
	}

	item := DrillTelemetryItem{
		EventID:       ev.EventId,
		Timestamp:     ev.Timestamp,
		HostID:        ev.HostId,
		TelemetryType: telemetryType,
		Summary:       summary,
		Fields:        fields,
		Duplicate:     res.Duplicate,
	}
	if res.Normalized != nil {
		item.PipelineScore = res.Normalized.Score
		item.CorrelationID = res.Normalized.CorrelationID
		for _, f := range res.Normalized.Factors {
			item.ScoreFactors = append(item.ScoreFactors, fmt.Sprintf("%s (+%d)", f.Name, f.Points))
		}
	}

	alerts := make([]DrillAlertSnapshot, 0, len(res.Alerts))
	for _, a := range res.Alerts {
		alerts = append(alerts, DrillAlertSnapshot{
			ID:              a.ID,
			RuleID:          a.RuleID,
			RuleTitle:       a.RuleTitle,
			Severity:        a.Severity,
			Description:     a.Description,
			HostID:          a.HostID,
			Engine:          a.Engine,
			DetectionMethod: a.DetectionMethod,
			Source:          a.Source,
			Score:           int(a.Score),
			MITRETags:       a.Tags,
			Timestamp:       a.Timestamp.UnixMilli(),
		})
	}
	return item, alerts
}

// ObserveLiveDrillEvent attaches real gRPC events from an endpoint agent to the matching drill step.
func (m *DrillSessionManager) ObserveLiveDrillEvent(ev *pb.Event, res ingest.Result) {
	if ev == nil || !strings.HasPrefix(ev.EventId, "drill_") {
		return
	}
	match := drillEventStepRe.FindStringSubmatch(ev.EventId)
	if len(match) != 3 {
		return
	}
	sessionID := match[1]
	stepIdx, err := strconv.Atoi(match[2])
	if err != nil {
		return
	}

	item, alerts := buildTelemetryFromEvent(ev, res)

	m.mu.Lock()
	ms, ok := m.sessions[sessionID]
	if !ok || stepIdx < 0 || stepIdx >= len(ms.session.Steps) {
		m.mu.Unlock()
		return
	}
	st := &ms.session.Steps[stepIdx]
	for _, existing := range st.Telemetry {
		if existing.EventID == item.EventID {
			m.mu.Unlock()
			return
		}
	}
	st.Telemetry = append(st.Telemetry, item)
	st.Alerts = append(st.Alerts, alerts...)
	ensureStage := func(stg string) {
		for _, cur := range st.PipelineStages {
			if cur == stg {
				return
			}
		}
		st.PipelineStages = append(st.PipelineStages, stg)
	}
	ensureStage("telemetry_captured")
	ensureStage("normalized")
	ensureStage("scored")
	ensureStage("rules_evaluated")
	if len(st.Alerts) > 0 || (ms.session.ScenarioID != "benign_noise_fp" && len(st.PredictiveHits) > 0) {
		ensureStage("alert_published")
		st.Status = "detected"
	} else if st.Status != "detected" {
		ensureStage("clean_verified")
	}

	ms.session.EventsSent++
	ms.session.AlertsTriggered += len(alerts)
	if item.PipelineScore > ms.session.MaxScore {
		ms.session.MaxScore = item.PipelineScore
	}
	engSet := make(map[string]struct{}, len(ms.session.EnginesFired))
	for _, e := range ms.session.EnginesFired {
		engSet[e] = struct{}{}
	}
	for _, a := range alerts {
		if a.Score > ms.session.MaxScore {
			ms.session.MaxScore = a.Score
		}
		if a.Engine != "" {
			if _, exists := engSet[a.Engine]; !exists {
				engSet[a.Engine] = struct{}{}
				ms.session.EnginesFired = append(ms.session.EnginesFired, a.Engine)
			}
		}
	}
	sort.Strings(ms.session.EnginesFired)
	snap := cloneDrillSession(ms.session)
	m.mu.Unlock()

	m.broadcast(snap)
}

func (m *DrillSessionManager) executeRealAgentStep(ctx context.Context, sessionID string, sc DrillScenario, hostID, containmentMode string, stepIdx int, idPrefix string) DrillStepExecution {
	stepStart := time.Now()
	var preview DrillStepPreview
	if stepIdx >= 0 && stepIdx < len(sc.Steps) {
		preview = sc.Steps[stepIdx]
	} else {
		preview = DrillStepPreview{Index: stepIdx, Phase: "Ejecución", Title: sc.Title, TelemetryType: "process", MITRE: sc.MITRE}
	}

	exec := DrillStepExecution{
		Index:           preview.Index,
		Phase:           preview.Phase,
		Title:           preview.Title,
		Description:     preview.Description,
		TelemetryType:   preview.TelemetryType,
		MITRE:           preview.MITRE,
		ExpectedEngine:  preview.ExpectedEngine,
		ExecutionSource: "real_agent",
		Status:          "analyzing",
		StartedAt:       stepStart.UnixMilli(),
		PipelineStages:  []string{"telemetry_captured"},
	}

	if m.ps == nil || m.ps.responseServer == nil {
		exec.Status = "clean"
		exec.Error = "ResponseServer no disponible para enviar acciones gRPC al agente."
		exec.DurationMs = time.Since(stepStart).Milliseconds()
		return exec
	}

	eventPrefix := fmt.Sprintf("%s_s%d_", idPrefix, stepIdx)
	actionID := fmt.Sprintf("drill_probe_%d", time.Now().UnixNano())
	params := actionDispatchParams{
		TargetID:   hostID,
		TargetType: "host",
		AlertID:    "drill",
		DrillProbe: &common.DrillProbeRequest{
			SessionID:       sessionID,
			ScenarioID:      sc.ID,
			StepIndex:       stepIdx,
			EventIDPrefix:   eventPrefix,
			ContainmentMode: containmentMode,
		},
	}

	status, msg := m.ps.responseServer.dispatchConfirmedAndWait(ctx, actionID, hostID, "run_drill_probe", params, "Safe drill probe on endpoint", 20*time.Second)
	if status != "completed" {
		if strings.Contains(strings.ToLower(msg), "unsupported action") {
			exec.Error = "El agente conectado es una versión anterior y no soporta 'run_drill_probe'. Actualízalo desde la pestaña Agentes."
		} else {
			exec.Error = fmt.Sprintf("Error ejecutando probe en agente (%s): %s", status, msg)
		}
		exec.Status = "clean"
		exec.CompletedAt = time.Now().UnixMilli()
		exec.DurationMs = time.Since(stepStart).Milliseconds()
		return exec
	}

	var probeRes common.DrillProbeResult
	if err := json.Unmarshal([]byte(msg), &probeRes); err == nil {
		exec.AgentProbe = &probeRes
		m.mu.Lock()
		if ms, ok := m.sessions[sessionID]; ok {
			if probeRes.SandboxDir != "" {
				ms.session.SandboxDir = probeRes.SandboxDir
			}
			if probeRes.SandboxFilePath != "" {
				ms.session.SandboxFilePath = probeRes.SandboxFilePath
			}
			if probeRes.SandboxPID > 0 {
				ms.session.SandboxPID = probeRes.SandboxPID
			}
		}
		m.mu.Unlock()
	}

	// Wait briefly for real agent events streamed via gRPC to be processed by ObserveLiveDrillEvent.
	deadline := time.Now().Add(1200 * time.Millisecond)
	expectedEvents := 0
	if exec.AgentProbe != nil {
		expectedEvents = exec.AgentProbe.EventsEmitted
	}
	for expectedEvents > 0 && time.Now().Before(deadline) {
		m.mu.RLock()
		ms, ok := m.sessions[sessionID]
		got := 0
		if ok && stepIdx < len(ms.session.Steps) {
			got = len(ms.session.Steps[stepIdx].Telemetry)
		}
		m.mu.RUnlock()
		if got >= expectedEvents {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	// Merge any live telemetry/alerts already correlated by ObserveLiveDrillEvent.
	m.mu.RLock()
	if ms, ok := m.sessions[sessionID]; ok && stepIdx < len(ms.session.Steps) {
		cur := ms.session.Steps[stepIdx]
		exec.Telemetry = append([]DrillTelemetryItem(nil), cur.Telemetry...)
		exec.Alerts = append([]DrillAlertSnapshot(nil), cur.Alerts...)
		exec.PredictiveHits = append([]string(nil), cur.PredictiveHits...)
		if len(cur.PipelineStages) > 0 {
			exec.PipelineStages = append([]string(nil), cur.PipelineStages...)
		}
	}
	m.mu.RUnlock()

	ensureStage := func(stg string) {
		for _, cur := range exec.PipelineStages {
			if cur == stg {
				return
			}
		}
		exec.PipelineStages = append(exec.PipelineStages, stg)
	}
	ensureStage("normalized")
	ensureStage("scored")
	ensureStage("rules_evaluated")

	if len(exec.Alerts) > 0 || (sc.ID != "benign_noise_fp" && len(exec.PredictiveHits) > 0) {
		ensureStage("alert_published")
		exec.Status = "detected"
	} else {
		ensureStage("clean_verified")
		exec.Status = "clean"
	}

	exec.CompletedAt = time.Now().UnixMilli()
	exec.DurationMs = time.Since(stepStart).Milliseconds()
	return exec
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
		targetType := ms.session.TargetType
		containmentMode := ms.session.ContainmentMode
		prefix := ms.idPrefix
		if stepIdx >= total {
			m.finalizeSessionLocked(ms.session)
			snap := cloneDrillSession(ms.session)
			ms.cancel = nil
			m.mu.Unlock()
			m.broadcast(snap)
			if targetType == "agent" && containmentMode == common.DrillContainmentObserveOnly {
				go m.CleanupSandbox(context.Background(), sessionID)
			}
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

		var exec DrillStepExecution
		if targetType == "agent" {
			exec = m.executeRealAgentStep(ctx, sessionID, sc, host, containmentMode, stepIdx, prefix)
		} else {
			exec = m.ps.executeDrillStep(ctx, sc, host, stepIdx, prefix)
			exec.ExecutionSource = "server_sim"
		}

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
			if targetType == "agent" && containmentMode == common.DrillContainmentObserveOnly {
				go m.CleanupSandbox(context.Background(), sessionID)
			}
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
	if exec.ExecutionSource != "real_agent" {
		sess.EventsSent += len(exec.Telemetry)
		sess.AlertsTriggered += len(exec.Alerts)
	}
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
	targetType := ms.session.TargetType
	containmentMode := ms.session.ContainmentMode
	prefix := ms.idPrefix
	emitSnap := cloneDrillSession(ms.session)
	m.mu.Unlock()

	m.broadcast(emitSnap)

	var exec DrillStepExecution
	if targetType == "agent" {
		exec = m.executeRealAgentStep(ctx, sessionID, sc, host, containmentMode, stepIdx, prefix)
	} else {
		exec = m.ps.executeDrillStep(ctx, sc, host, stepIdx, prefix)
		exec.ExecutionSource = "server_sim"
	}

	m.mu.Lock()
	ms, ok = m.sessions[sessionID]
	if !ok {
		m.mu.Unlock()
		return nil, fmt.Errorf("drill session not found")
	}
	m.applyStepExecutionLocked(ms.session, stepIdx, exec)
	done := ms.session.CurrentStep >= ms.session.TotalSteps
	if done {
		m.finalizeSessionLocked(ms.session)
	}
	snap := cloneDrillSession(ms.session)
	m.mu.Unlock()

	m.broadcast(snap)
	if done && targetType == "agent" && containmentMode == common.DrillContainmentObserveOnly {
		go m.CleanupSandbox(context.Background(), sessionID)
	}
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
	isAgent := ms.session.TargetType == "agent"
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
	if isAgent {
		go m.CleanupSandbox(context.Background(), sessionID)
	}
	return snap, nil
}

func (m *DrillSessionManager) CleanupSandbox(ctx context.Context, sessionID string) (string, error) {
	m.mu.RLock()
	ms, ok := m.sessions[sessionID]
	if !ok {
		m.mu.RUnlock()
		return "", fmt.Errorf("drill session not found")
	}
	targetType := ms.session.TargetType
	host := ms.session.HostID
	m.mu.RUnlock()

	if targetType != "agent" {
		return "No aplica en entorno SIM-*", nil
	}
	if m.ps == nil || m.ps.responseServer == nil {
		return "", fmt.Errorf("ResponseServer no disponible")
	}

	actionID := fmt.Sprintf("drill_cleanup_%d", time.Now().UnixNano())
	status, msg := m.ps.responseServer.dispatchConfirmedAndWait(ctx, actionID, host, "cleanup_drill_sandbox", actionDispatchParams{
		TargetID:   sessionID,
		TargetType: "host",
		AlertID:    "drill",
		DrillProbe: &common.DrillProbeRequest{SessionID: sessionID},
	}, "Cleanup drill sandbox", 10*time.Second)

	m.mu.Lock()
	if ms, ok := m.sessions[sessionID]; ok && status == "completed" {
		ms.session.SandboxPID = 0
		ms.session.SandboxFilePath = ""
		snap := cloneDrillSession(ms.session)
		m.mu.Unlock()
		m.broadcast(snap)
	} else {
		m.mu.Unlock()
	}

	if status != "completed" {
		return "", fmt.Errorf("cleanup %s: %s", status, msg)
	}
	return msg, nil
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
		return "Aislar Host"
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
	targetType := ms.session.TargetType
	containmentMode := ms.session.ContainmentMode
	sandboxFile := ms.session.SandboxFilePath
	sandboxPID := ms.session.SandboxPID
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

	switch actionType {
	case "investigate_aisoc":
		if m.ps == nil || m.ps.aisocCoord == nil {
			rec.Details = "Coordinador AI SOC no disponible en esta instancia."
		} else {
			rep := m.ps.aisocCoord.Investigate(aisoc.InvestigationRequest{
				SubjectID: sessionID,
				Question:  fmt.Sprintf("Analiza el simulacro '%s' en %s y recomienda contención.", title, host),
				Events:    gtEvents,
			})
			rec.Details = fmt.Sprintf("[%s] %s (Prompt Injection bloqueadas: %d)", rep.Mode, rep.Summary, rep.PromptInjBlocked)
		}

	case "quarantine_file":
		if targetType == "agent" && containmentMode == common.DrillContainmentSandbox && m.ps != nil && m.ps.responseServer != nil && common.IsDrillSandboxPath(sandboxFile) {
			actionID := fmt.Sprintf("drill_quar_%d", time.Now().UnixNano())
			status, msg := m.ps.responseServer.dispatchConfirmedAndWait(ctx, actionID, host, "quarantine", actionDispatchParams{
				TargetID:   sandboxFile,
				TargetType: "file",
				FilePath:   sandboxFile,
				AlertID:    "drill",
			}, "Real sandbox quarantine test from Drills Lab", 10*time.Second)
			rec.Target = sandboxFile
			rec.Status = status
			rec.Details = fmt.Sprintf("[REAL SANDBOX %s] Cuarentena en %s sobre %s: %s", strings.ToUpper(status), host, sandboxFile, msg)
		} else {
			rec.Details = fmt.Sprintf("Contención simulada '%s' aplicada sobre %s (modo seguro sin modificar archivos reales).", rec.Label, target)
		}

	case "terminate_process":
		if targetType == "agent" && containmentMode == common.DrillContainmentSandbox && m.ps != nil && m.ps.responseServer != nil && sandboxPID > 0 {
			pidStr := strconv.Itoa(sandboxPID)
			actionID := fmt.Sprintf("drill_kill_%d", time.Now().UnixNano())
			status, msg := m.ps.responseServer.dispatchConfirmedAndWait(ctx, actionID, host, "terminate", actionDispatchParams{
				TargetID:   pidStr,
				TargetType: "process",
				AlertID:    "drill",
				NotAfter:   time.Now().Unix() + 60,
			}, "Real sandbox process termination test from Drills Lab", 10*time.Second)
			rec.Target = "PID " + pidStr
			rec.Status = status
			rec.Details = fmt.Sprintf("[REAL SANDBOX %s] Terminación en %s del proceso señuelo PID %s: %s", strings.ToUpper(status), host, pidStr, msg)
		} else {
			rec.Details = fmt.Sprintf("Contención simulada '%s' aplicada sobre %s (modo seguro sin matar procesos reales).", rec.Label, target)
		}

	case "isolate_host":
		if targetType == "agent" {
			rec.Details = fmt.Sprintf("Aislamiento de host desactivado por seguridad durante simulacros en equipos reales (%s) para evitar pérdida de acceso.", host)
		} else {
			rec.Details = fmt.Sprintf("Aislamiento simulado aplicado sobre %s (entorno aislado SIM-*).", host)
		}

	default:
		rec.Details = fmt.Sprintf("Contención simulada '%s' aplicada sobre %s (entorno controlado, ningún servicio real afectado).", rec.Label, target)
	}

	if actionType != "investigate_aisoc" && rec.Status == "completed" && m.ps != nil && m.ps.server != nil && m.ps.server.chClient != nil {
		for _, alertID := range alertIDs {
			_ = m.ps.server.chClient.UpdateAlertStatus(ctx, alertID, "mitigated", "Simulacro contenido por "+actor+": "+rec.Label)
		}
	}

	m.mu.Lock()
	ms, ok = m.sessions[sessionID]
	if !ok {
		m.mu.Unlock()
		return nil, nil, fmt.Errorf("drill session not found")
	}
	if actionType != "investigate_aisoc" && !(targetType == "agent" && actionType == "isolate_host") && rec.Status == "completed" {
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
		ScenarioID      string `json:"scenario_id"`
		Mode            string `json:"mode"`
		Speed           string `json:"speed"`
		HostID          string `json:"host_id"`
		TargetType      string `json:"target_type"`
		ContainmentMode string `json:"containment_mode"`
		Confirmed       bool   `json:"confirmed"`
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

	targetType := strings.ToLower(strings.TrimSpace(body.TargetType))
	if targetType != "agent" {
		targetType = "sim"
	}

	var agentOS, agentHostname string
	if targetType == "agent" {
		if c.GetString("auth_role") != RoleAdmin {
			c.JSON(http.StatusForbidden, gin.H{"error": "solo un administrador puede ejecutar simulacros en un agente real"})
			return
		}
		if !body.Confirmed {
			c.JSON(http.StatusBadRequest, gin.H{"error": "se requiere confirmación explícita para ejecutar un simulacro sobre un agente real"})
			return
		}
		hostID := strings.TrimSpace(body.HostID)
		if hostID == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "debes seleccionar un agente online"})
			return
		}
		if ps.server == nil || ps.server.streamManager == nil {
			c.JSON(http.StatusConflict, gin.H{"error": "el gestor de streams gRPC no está disponible"})
			return
		}
		if _, connected := ps.server.streamManager.GetStream(hostID); !connected {
			c.JSON(http.StatusConflict, gin.H{"error": "el agente seleccionado no está conectado en tiempo real"})
			return
		}
		ps.server.agentsMu.RLock()
		if info, exists := ps.server.agents[hostID]; exists && info != nil {
			agentOS = info.OS
			agentHostname = info.Hostname
		}
		ps.server.agentsMu.RUnlock()
	}

	actor := c.GetString("auth_username")
	if actor == "" {
		actor = c.GetString("username")
	}
	sess := ps.ensureDrillMgr().StartSessionWithOptions(sc, DrillSessionOptions{
		Mode:            body.Mode,
		Speed:           body.Speed,
		HostID:          body.HostID,
		TargetType:      targetType,
		ContainmentMode: body.ContainmentMode,
		AgentOS:         agentOS,
		AgentHostname:   agentHostname,
		CreatedBy:       actor,
	})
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

func (ps *PredictiveServer) CleanupDrillSandbox(c *gin.Context) {
	msg, err := ps.ensureDrillMgr().CleanupSandbox(c.Request.Context(), c.Param("id"))
	if err != nil {
		code := http.StatusBadGateway
		if strings.Contains(err.Error(), "not found") {
			code = http.StatusNotFound
		}
		c.JSON(code, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": msg})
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
