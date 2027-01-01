package ingest

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pb "sentinel/pkg/common"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/pipeline"
)

// HeuristicRuleID identifies the alert raised by the pipeline score alone.
const HeuristicRuleID = "heuristic-score"

// EventSink stores a raw event exactly as it arrived. Every event is handed
// to it, including the ones that failed validation, so that malformed
// telemetry is kept for analysis instead of being dropped silently.
type EventSink interface {
	StoreEvent(ctx context.Context, event *pb.Event) error
}

// Engine evaluates an event against the detection rules.
type Engine interface {
	EvaluateEvent(ctx context.Context, event *pb.Event, agentOS string) ([]detection.Alert, error)
}

// AlertPublisher persists alerts and publishes the ones it stored.
type AlertPublisher interface {
	PublishAll(ctx context.Context, alerts []detection.Alert) []detection.Alert
}

// Options configures the service.
type Options struct {
	// EventTimeout bounds the processing of one event (pipeline, engines,
	// alert persistence, storage). The deadline is derived from the
	// caller's context, so cancelling a stream cancels its events too.
	EventTimeout time.Duration
	// AgentOS returns the operating system an agent registered with, or ""
	// when it is unknown.
	AgentOS func(hostID string) string
	// SeverityFor maps a heuristic score to an alert severity.
	SeverityFor func(score int) string
	// Logf receives the diagnostics of the service; log.Printf by default.
	Logf func(format string, args ...interface{})
	// OnAlert is invoked asynchronously for each published alert (e.g. for
	// SMTP notifications or automatic response policy evaluation).
	OnAlert func(alert detection.Alert)
	// SequenceCorrelator optionally detects multi-event attack chains across a host.
	SequenceCorrelator *pipeline.SequenceCorrelator
	// UEBA optionally learns hourly resource baselines and process lineage.
	UEBA *pipeline.UEBAEngine
	// IsInMaintenanceWindow optionally suppresses resource-only UEBA anomalies when a preaviso is active.
	IsInMaintenanceWindow func(hostID, processPath string, ts time.Time) bool
	// ShouldExclude optionally suppresses an alert when a controlled, scoped, non-expired exclusion matches.
	ShouldExclude func(alert detection.Alert, ev *pipeline.NormalizedEvent) bool
	// EvaluateVirtualPatch evaluates Layer-3 runtime virtual patch shields for an event.
	EvaluateVirtualPatch func(hostID string, ev *pipeline.NormalizedEvent) []detection.Alert
}

// DefaultEventTimeout is the processing budget of one event.
const DefaultEventTimeout = 5 * time.Second

func DefaultOptions() Options {
	return Options{
		EventTimeout: DefaultEventTimeout,
		AgentOS:      func(string) string { return "" },
		SeverityFor:  defaultSeverityFor,
		Logf:         log.Printf,
	}
}

func defaultSeverityFor(score int) string {
	switch {
	case score >= 95:
		return "critical"
	case score >= 80:
		return "high"
	case score >= 50:
		return "medium"
	default:
		return "low"
	}
}

// ServiceStats are the counters of the service exposed by the API.
type ServiceStats struct {
	Processed  int64 `json:"processed"`
	Invalid    int64 `json:"invalid_events"`
	Duplicates int64 `json:"duplicates"`
	// EngineErrors counts events whose rule evaluation failed. The event
	// was still stored.
	EngineErrors int64 `json:"engine_errors"`
	// StoreFailed counts events the sink refused.
	StoreFailed int64 `json:"store_failed"`
	// InvalidSHA256 and InvalidIP count events that carried a hash or an
	// address which is not one. The value is kept as sent, but it is never
	// compared.
	InvalidSHA256   int64 `json:"invalid_sha256"`
	InvalidIP       int64 `json:"invalid_ip"`
	AlertsPublished int64 `json:"alerts_published"`
	// Suppressed counts alerts dropped because a repeated benign alert for
	// the same host, rule and process was published within the dedup window.
	Suppressed int64 `json:"suppressed"`
}

// Result describes what one event produced.
type Result struct {
	// Normalized is nil when the event failed validation.
	Normalized *pipeline.NormalizedEvent
	Duplicate  bool
	// Alerts holds the alerts that were published for the event.
	Alerts []detection.Alert
	// Err is the validation or evaluation error, when there was one. The
	// event was stored in any case.
	Err error
}

// Alerted reports whether at least one alert of the event was published.
func (r Result) Alerted() bool { return len(r.Alerts) > 0 }

// Service is the single processing path of an event. Both ingestion RPCs
// (Stream and SendEvents) and the HTTP ingestion route go through it, so an
// event has the same outcome whichever way it arrived.
//
// The stages are independent: a failure in the pipeline or in an engine is
// recorded and the event is still stored; an alert produced by a rule is
// persisted whatever the heuristic score of the event is.
type Service struct {
	pipeline  *pipeline.Pipeline
	sequences *pipeline.SequenceCorrelator
	ueba      *pipeline.UEBAEngine
	engine    Engine
	alerts    AlertPublisher
	events    EventSink
	options   Options

	stats struct {
		processed, invalid, engineErrors, storeFailed, suppressed atomic.Int64
		invalidHashes, invalidIPs, published                      atomic.Int64
	}

	// suppressed tracks recently-published alerts keyed by "hostID:ruleID:processName".
	// It suppresses repeated benign alerts within the dedup window defined by
	// config.DedupWindow, preventing false positives from the same process firing
	// multiple times (e.g. node.exe running .js files).
	suppressed map[string]time.Time
	mu         sync.RWMutex
}

// New wires the service. Every dependency is required: a missing one is a
// programming error and is reported instead of becoming a nil panic on the
// first event.
func New(eventPipeline *pipeline.Pipeline, engine Engine, alerts AlertPublisher, events EventSink, options Options) (*Service, error) {
	switch {
	case eventPipeline == nil:
		return nil, errors.New("ingest: the pipeline is required")
	case engine == nil:
		return nil, errors.New("ingest: the detection engine is required")
	case alerts == nil:
		return nil, errors.New("ingest: the alert publisher is required")
	case events == nil:
		return nil, errors.New("ingest: the event sink is required")
	}
	if options.EventTimeout <= 0 {
		options.EventTimeout = DefaultEventTimeout
	}
	if options.AgentOS == nil {
		options.AgentOS = func(string) string { return "" }
	}
	if options.SeverityFor == nil {
		options.SeverityFor = defaultSeverityFor
	}
	if options.Logf == nil {
		options.Logf = log.Printf
	}
	return &Service{
		pipeline:   eventPipeline,
		sequences:  options.SequenceCorrelator,
		ueba:       options.UEBA,
		engine:     engine,
		alerts:     alerts,
		events:     events,
		options:    options,
		suppressed: make(map[string]time.Time),
	}, nil
}

// Process runs one event through every stage and returns what it produced.
// It never returns an error: problems are described in the Result and
// counted, because an event that cannot be evaluated must still be stored.
func (s *Service) Process(parent context.Context, event *pb.Event) Result {
	// One bounded context per event, derived from the caller's: a stream
	// that goes away takes its pending work with it, and no stage can hang
	// on an event.
	ctx, cancel := context.WithTimeout(parent, s.options.EventTimeout)
	defer cancel()

	var result Result
	s.stats.processed.Add(1)

	normalized, err := NormalizeEvent(event, time.Now())
	if err != nil {
		// A malformed event is neither scored nor matched. It is still
		// stored as it arrived, so that nothing is lost, and it is
		// reported with its cause.
		s.stats.invalid.Add(1)
		result.Err = err
		s.logEvery(&s.stats.invalid, "ingest: rejecting event from %q: %v", event.GetHostId(), err)
	} else {
		result.Normalized = normalized
		s.countWarnings(normalized)

		if result.Duplicate, err = s.pipeline.ProcessEvent(ctx, normalized); err != nil {
			result.Err = fmt.Errorf("pipeline: %w", err)
			s.options.Logf("ingest: %v", result.Err)
		}

		// Signature detection sees the original event (plus pipeline-enriched
		// fields like parent_command_line) on every delivery.
		type contextEngine interface {
			EvaluateEventWithContext(ctx context.Context, event *pb.Event, agentOS string, extra map[string]interface{}) ([]detection.Alert, error)
		}
		var engineAlerts []detection.Alert
		if ce, ok := s.engine.(contextEngine); ok {
			engineAlerts, err = ce.EvaluateEventWithContext(ctx, event, s.options.AgentOS(event.GetHostId()), normalized.EnrichedData)
		} else {
			engineAlerts, err = s.engine.EvaluateEvent(ctx, event, s.options.AgentOS(event.GetHostId()))
		}
		if err != nil {
			s.stats.engineErrors.Add(1)
			result.Err = errors.Join(result.Err, fmt.Errorf("detection: %w", err))
			s.options.Logf("ingest: detection failed for event %q: %v", event.GetEventId(), err)
		}

		alerts := make([]detection.Alert, 0, len(engineAlerts)+1)
		alerts = append(alerts, engineAlerts...)
		// The heuristic score raises its own alert independently of the
		// rules: the scoring incident and the rule alerts describe
		// different facts and neither hides the other.
		if !result.Duplicate && s.pipeline.ShouldAlert(result.Normalized) {
			alerts = append(alerts, HeuristicAlert(result.Normalized, s.options.SeverityFor(result.Normalized.Score)))
		}

		if !result.Duplicate && s.sequences != nil {
			for _, sm := range s.sequences.Evaluate(result.Normalized) {
				alerts = append(alerts, detection.Alert{
					ID:              fmt.Sprintf("seq_%s_%s_%d", sm.RuleID, event.GetHostId(), time.Now().UnixNano()),
					RuleID:          sm.RuleID,
					RuleTitle:       sm.Title,
					Severity:        sm.Severity,
					Description:     sm.Description,
					HostID:          event.GetHostId(),
					EventID:         event.GetEventId(),
					Timestamp:       time.Now(),
					EventData:       sm.EventData,
					Category:        "correlation",
					Tags:            sm.MitreTags,
					Status:          "new",
					Score:           sm.Score,
					DetectionMethod: "sequence",
					DetectionType:   "correlation",
					Engine:          "sequence_correlator",
					EngineVersion:   "1",
					Source:          "pipeline",
				})
			}
		}

		if !result.Duplicate && s.options.EvaluateVirtualPatch != nil {
			alerts = append(alerts, s.options.EvaluateVirtualPatch(event.GetHostId(), result.Normalized)...)
		}

		if !result.Duplicate && s.ueba != nil {
			if result.Normalized.Type == pipeline.EventTypeResource && result.Normalized.Resource != nil {
				r := result.Normalized.Resource
				findings := s.ueba.ObserveResource(result.Normalized.HostID, result.Normalized.Timestamp, r.CPUPercent, -1, -1)
				for _, f := range findings {
					if s.options.IsInMaintenanceWindow != nil && s.options.IsInMaintenanceWindow(f.HostID, r.ProcessName, result.Normalized.Timestamp) {
						continue
					}
					alerts = append(alerts, detection.Alert{
						ID:          fmt.Sprintf("ueba_%s_%s_%d", f.MetricName, f.HostID, time.Now().UnixNano()),
						RuleID:      "ueba/hourly_resource_anomaly",
						RuleTitle:   fmt.Sprintf("UEBA: Anomalía horaria de %s", f.MetricName),
						Severity:    "low",
						Description: fmt.Sprintf("Consumo anómalo de %s (%.1f vs media %.1f ± %.1f a las %02d:00h).", f.MetricName, f.Value, f.Mean, f.StdDev, f.HourOfDay),
						HostID:      f.HostID,
						EventID:     event.GetEventId(),
						Timestamp:   time.Now(),
						EventData: map[string]interface{}{
							"metric":       f.MetricName,
							"value":        f.Value,
							"mean":         f.Mean,
							"std_dev":      f.StdDev,
							"threshold":    f.Threshold,
							"hour_of_day":  f.HourOfDay,
							"is_weekend":   f.IsWeekend,
							"process_name": r.ProcessName,
							"pid":          r.PID,
						},
						Category:        "ueba",
						Tags:            []string{"ueba", "baseline_anomaly"},
						Status:          "new",
						Score:           40,
						DetectionMethod: "ueba",
						DetectionType:   "behavioral_baseline",
						Engine:          "ueba_engine",
						EngineVersion:   "1",
						Source:          "pipeline",
					})
				}
			} else if result.Normalized.Type == pipeline.EventTypeProcess && result.Normalized.Process != nil {
				procRes := s.ueba.ObserveProcess(result.Normalized.HostID, result.Normalized.Process, result.Normalized.Timestamp)
				if result.Normalized.EnrichedData == nil {
					result.Normalized.EnrichedData = map[string]interface{}{}
				}
				result.Normalized.EnrichedData["ueba_first_seen"] = procRes.FirstSeenBinary
				result.Normalized.EnrichedData["ueba_unseen_lineage"] = procRes.UnseenLineage
				if procRes.UnseenLineage && procRes.SensitiveParent && !isTrustedInstalledLineageChild(result.Normalized.Process) {
					p := result.Normalized.Process
					alerts = append(alerts, detection.Alert{
						ID:          fmt.Sprintf("ueba_lineage_%s_%d", result.Normalized.HostID, time.Now().UnixNano()),
						RuleID:      "ueba/sensitive_unseen_lineage",
						RuleTitle:   "UEBA: Linaje Padre->Hijo inusual desde proceso crítico",
						Severity:    "high",
						Description: fmt.Sprintf("Proceso crítico %q lanzó por primera vez a %q (PID %d).", p.ParentName, p.Name, p.PID),
						HostID:      result.Normalized.HostID,
						EventID:     event.GetEventId(),
						Timestamp:   time.Now(),
						EventData: map[string]interface{}{
							"pid":          p.PID,
							"process_name": p.Name,
							"path":         p.Path,
							"parent_name":  p.ParentName,
							"command_line": p.CommandLine,
							"sha256":       p.Hash,
						},
						Category:        "ueba",
						Tags:            []string{"ueba", "lineage"},
						Status:          "new",
						Score:           70,
						DetectionMethod: "ueba",
						DetectionType:   "lineage",
						Engine:          "ueba_engine",
						EngineVersion:   "1",
						Source:          "pipeline",
					})
				}
			}
		}

		alerts = s.enrichAndFilterAlerts(result.Normalized, alerts)

		// Drop repeated benign alerts from the same process inside the
		// deduplication window. The event deduplicator keys on PID, so a benign
		// process that is relaunched with a new PID would otherwise alert on
		// every run (e.g. node.exe running .js files).
		if !result.Duplicate {
			alerts = s.suppressRepeatedAlerts(result.Normalized, alerts)
		}

		result.Alerts = s.alerts.PublishAll(ctx, alerts)
		s.stats.published.Add(int64(len(result.Alerts)))
		if s.options.OnAlert != nil {
			for _, a := range result.Alerts {
				go s.options.OnAlert(a)
			}
		}
	}

	if err := s.events.StoreEvent(ctx, event); err != nil {
		s.stats.storeFailed.Add(1)
		result.Err = errors.Join(result.Err, fmt.Errorf("storing event: %w", err))
		s.logEvery(&s.stats.storeFailed, "ingest: cannot store event %q: %v", event.GetEventId(), err)
	}
	return result
}

// countWarnings records the values of the event that are kept as sent but
// excluded from every comparison.
func (s *Service) countWarnings(event *pipeline.NormalizedEvent) {
	if event.EnrichedData[warnInvalidSHA256] == true {
		s.stats.invalidHashes.Add(1)
	}
	if event.EnrichedData[warnInvalidIP] == true {
		s.stats.invalidIPs.Add(1)
	}
}

// suppressRepeatedAlerts drops alerts that repeat a (host, rule, process)
// alert published inside the deduplication window. It is a false-positive
// control: the deduplicator keys events on PID, but many benign processes
// (e.g. node.exe) are relaunched with a new PID and would otherwise alert
// on every run.
func (s *Service) suppressRepeatedAlerts(event *pipeline.NormalizedEvent, alerts []detection.Alert) []detection.Alert {
	if event == nil || len(alerts) == 0 {
		return alerts
	}
	// Use the same key as the deduplicator for consistency: host + process name + alert type.
	procName := ""
	switch {
	case event.Process != nil:
		procName = event.Process.Name
	case event.Network != nil:
		procName = event.Network.ProcessName
	case event.Hash != nil:
		procName = event.Hash.ProcessName
	}
	window := s.pipeline.DedupWindow()
	now := time.Now()

	s.mu.Lock()
	defer s.mu.Unlock()

	// Purge expired keys so the map cannot grow without bound.
	if len(s.suppressed) > maxSuppressedKeys {
		for key, last := range s.suppressed {
			if now.Sub(last) >= window {
				delete(s.suppressed, key)
			}
		}
	}

	kept := make([]detection.Alert, 0, len(alerts))
	for _, alert := range alerts {
		// High and critical alerts are never suppressed: a malicious
		// process that is relaunched must alert on every run.
		if neverSuppressed(alert.Severity) {
			kept = append(kept, alert)
			continue
		}
		key := fmt.Sprintf("%s:%s:%s", alert.HostID, alert.RuleID, procName)
		if last, ok := s.suppressed[key]; ok && now.Sub(last) < window {
			s.suppressed[key] = now
			s.stats.suppressed.Add(1)
			continue
		}
		s.suppressed[key] = now
		kept = append(kept, alert)
	}
	return kept
}

// maxSuppressedKeys is the size above which expired suppression keys are purged.
const maxSuppressedKeys = 10000

// neverSuppressed reports whether alerts of this severity bypass suppression.
func neverSuppressed(severity string) bool {
	switch strings.ToLower(severity) {
	case "high", "critical":
		return true
	}
	return false
}

// logEvery logs the first occurrence and then every hundredth, so that a
// flood of malformed events cannot flood the log while the first one is
// still reported with its cause.
func (s *Service) logEvery(counter *atomic.Int64, format string, args ...interface{}) {
	if n := counter.Load(); n == 1 || n%100 == 0 {
		s.options.Logf(format, args...)
	}
}

// Stats returns a copy of the counters of the service and of its pipeline.
func (s *Service) Stats() ServiceStats {
	pipelineStats := s.pipeline.GetStats()
	return ServiceStats{
		Processed:       s.stats.processed.Load(),
		Invalid:         s.stats.invalid.Load(),
		Duplicates:      pipelineStats.Duplicates,
		EngineErrors:    s.stats.engineErrors.Load(),
		StoreFailed:     s.stats.storeFailed.Load(),
		InvalidSHA256:   s.stats.invalidHashes.Load(),
		InvalidIP:       s.stats.invalidIPs.Load(),
		AlertsPublished: s.stats.published.Load(),
		Suppressed:      s.stats.suppressed.Load(),
	}
}

// HeuristicAlert turns a pipeline score into the same alert shape the rule
// engines produce, so the UI and the storage layer handle one type. The
// alert lists the factor behind every point, so it explains itself.
func HeuristicAlert(event *pipeline.NormalizedEvent, severity string) detection.Alert {
	factors := make([]string, 0, len(event.Factors))
	details := make(map[string]interface{}, len(event.Factors))
	scoreFactors := make([]detection.ScoreFactor, 0, len(event.Factors))
	for _, factor := range event.Factors {
		factors = append(factors, factor.Name)
		details[factor.Name] = factor.Detail
		scoreFactors = append(scoreFactors, detection.ScoreFactor{
			Name:        factor.Name,
			Weight:      float64(factor.Points),
			Description: factor.Detail,
		})
	}

	description := "Heuristic score based on: " + strings.Join(factors, ", ")
	if event.Process != nil {
		description = fmt.Sprintf("%s (%s)", event.Process.Name, description)
	}

	eventData := map[string]interface{}{"factors": details, "correlation_id": event.CorrelationID}
	if event.Process != nil {
		eventData["pid"] = event.Process.PID
		eventData["name"] = event.Process.Name
		eventData["path"] = event.Process.Path
	}

	return detection.Alert{
		ID:              fmt.Sprintf("heuristic_%s_%s", event.HostID, event.ID),
		RuleID:          HeuristicRuleID,
		RuleTitle:       "Suspicious activity: " + strings.Join(factors, ", "),
		Severity:        severity,
		Description:     description,
		HostID:          event.HostID,
		EventID:         event.ID,
		Timestamp:       event.Timestamp,
		EventData:       eventData,
		Category:        string(event.Type),
		Tags:            heuristicTags(factors),
		Status:          "new",
		Score:           float64(event.Score),
		ScoreBreakdown:  &detection.ScoreBreakdown{BaseScore: float64(event.Score), FinalScore: float64(event.Score), Factors: scoreFactors},
		DetectionMethod: "heuristic",
		DetectionType:   "behavior",
		Engine:          detection.PipelineEngineName,
		EngineVersion:   detection.PipelineEngineVersion,
		Source:          "heuristic",
	}
}

// heuristicFactorMITRE maps each heuristic scoring factor to the ATT&CK
// tactic and technique tags the factor is evidence of, so a heuristic alert
// is readable in the MITRE ATT&CK tab like a rule alert.
var heuristicFactorMITRE = map[string][]string{
	"system_binary_outside_system_dir":     {"attack.defense_evasion", "attack.t1036.005"},
	"lookalike_system_binary_name":         {"attack.defense_evasion", "attack.t1036.005"},
	"credential_theft_tool":                {"attack.credential_access", "attack.t1003"},
	"credential_dump_command_args":         {"attack.credential_access", "attack.t1003.001"},
	"execution_from_user_writable_dir":     {"attack.defense_evasion", "attack.t1036"},
	"service_control_spawns_user_writable": {"attack.lateral_movement", "attack.t1569.002"},
	"renamed_lolbin_dll_export_exec":       {"attack.defense_evasion", "attack.t1218.011", "attack.t1036.003"},
	"office_to_script_interpreter":         {"attack.execution", "attack.t1059"},
	"webserver_spawns_shell":               {"attack.initial_access", "attack.t1505.003", "attack.t1059"},
	"encoded_or_hidden_script_execution":   {"attack.execution", "attack.t1059.001", "attack.t1027"},
	"unauthorized_persistence_tamper":      {"attack.persistence", "attack.t1098.004"},
	"clickfix_lure_execution":              {"attack.execution", "attack.t1204.002"},
	"infostealer_vault_access":             {"attack.credential_access", "attack.t1555.003"},
	"data_exfil_tool_usage":                {"attack.exfiltration", "attack.t1567.002"},
	"script_interpreter_network":           {"attack.command_and_control", "attack.t1071"},
	"commonly_abused_port":                 {"attack.command_and_control", "attack.t1071"},
}

func (s *Service) enrichAndFilterAlerts(ev *pipeline.NormalizedEvent, alerts []detection.Alert) []detection.Alert {
	if len(alerts) == 0 {
		return alerts
	}
	hasMediumOrHigher := false
	for i := range alerts {
		sev := strings.ToLower(strings.TrimSpace(alerts[i].Severity))
		if sev == "medium" || sev == "high" || sev == "critical" {
			hasMediumOrHigher = true
			break
		}
	}

	kept := make([]detection.Alert, 0, len(alerts))
	for i := range alerts {
		a := alerts[i]
		if ev != nil {
			if a.EventData == nil {
				a.EventData = make(map[string]interface{})
			}
			if ev.CorrelationID != "" {
				if _, ok := a.EventData["correlation_id"]; !ok {
					a.EventData["correlation_id"] = ev.CorrelationID
				}
			}
			if chain, ok := ev.EnrichedData["lineage_chain"].(string); ok && chain != "" {
				a.EventData["lineage_chain"] = chain
			}
			if cls, ok := ev.EnrichedData["activity_class"].(string); ok && cls != "" {
				a.EventData["activity_class"] = cls
			}
			for _, key := range []string{"parent_name", "parent_path", "process_path", "command_line", "user"} {
				if val, ok := ev.EnrichedData[key].(string); ok && val != "" {
					if existing, has := a.EventData[key]; !has || existing == "" {
						a.EventData[key] = val
					}
				}
			}
			if ppid, ok := ev.EnrichedData["parent_pid"].(int); ok && ppid > 0 {
				if existing, has := a.EventData["parent_pid"]; !has || existing == 0 {
					a.EventData["parent_pid"] = ppid
				}
			}
		}

		// Local corpus informational/low building-block rules (e.g. standalone whoami
		// or non-interactive PowerShell) only become operator alerts when corroborated
		// by anomalous heuristic score (>=25) or another medium+ detection on the event.
		if a.Source == detection.RuleSourceLocal {
			sev := strings.ToLower(strings.TrimSpace(a.Severity))
			if (sev == "informational" || sev == "low") && !hasMediumOrHigher && (ev == nil || ev.Score < 25) {
				s.stats.suppressed.Add(1)
				continue
			}
		}

		if s.options.ShouldExclude != nil && s.options.ShouldExclude(a, ev) {
			s.stats.suppressed.Add(1)
			continue
		}
		kept = append(kept, a)
	}
	return kept
}

// isTrustedInstalledLineageChild prevents UEBA unseen-lineage false positives when
// a sensitive parent (such as Outlook or IIS) launches a legitimate installed
// non-shell component from Program Files or system directories (e.g. msedgewebview2.exe, csc.exe).
func isTrustedInstalledLineageChild(p *pipeline.ProcessInfo) bool {
	if p == nil || strings.TrimSpace(p.Path) == "" {
		return false
	}
	lowerName := strings.ToLower(strings.TrimSpace(p.Name))
	if idx := strings.LastIndexAny(lowerName, `/\`); idx >= 0 {
		lowerName = lowerName[idx+1:]
	}
	switch lowerName {
	case "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
		"mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
		"sh", "bash", "dash", "zsh", "python", "python3", "perl", "nc", "ncat", "curl", "wget":
		return false
	}
	// Self-spawning service workers (e.g. nginx -> nginx worker, postgres -> postgres checkpointer).
	lowerParent := strings.ToLower(strings.TrimSpace(p.ParentName))
	if idx := strings.LastIndexAny(lowerParent, `/\`); idx >= 0 {
		lowerParent = lowerParent[idx+1:]
	}
	if lowerName != "" && lowerName == lowerParent {
		return true
	}
	normPath := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p.Path), "/", `\`))
	for _, prefix := range []string{
		`c:\program files\`,
		`c:\program files (x86)\`,
		`c:\windows\microsoft.net\`,
		`\usr\bin\`,
		`\usr\sbin\`,
		`\usr\local\bin\`,
		`\usr\lib\`,
		`\usr\libexec\`,
	} {
		if strings.HasPrefix(normPath, prefix) {
			return true
		}
	}
	return false
}

// heuristicTags combines the factor names with their ATT&CK tags, without
// repeating a tag that several factors share.
func heuristicTags(factors []string) []string {
	seen := make(map[string]bool, len(factors)*2)
	tags := make([]string, 0, len(factors)*2)
	add := func(tag string) {
		if seen[tag] {
			return
		}
		seen[tag] = true
		tags = append(tags, tag)
	}
	for _, factor := range factors {
		add(factor)
		for _, tag := range heuristicFactorMITRE[factor] {
			add(tag)
		}
	}
	return tags
}
