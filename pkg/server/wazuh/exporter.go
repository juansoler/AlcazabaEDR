package wazuh

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"sentinel/pkg/server/detection"
)

// ExportEnvelope is the structured JSON document emitted by AlcazabaEDR for Wazuh
// (picked up via <localfile><log_format>json</log_format> and custom decoders/rules).
type ExportEnvelope struct {
	Integration      string                 `json:"integration"`
	AlcazabaOrigin   bool                   `json:"alcazaba_origin"`
	OriginInstanceID string                 `json:"origin_instance_id"`
	SchemaVersion    string                 `json:"schema_version"`
	EventKind        string                 `json:"event_kind"` // "alert" | "incident" | "response_action"
	Timestamp        string                 `json:"timestamp"`
	AlertID          string                 `json:"alcazaba_alert_id,omitempty"`
	IncidentID       string                 `json:"incident_id,omitempty"`
	RuleID           string                 `json:"rule_id,omitempty"`
	RuleTitle        string                 `json:"rule_title,omitempty"`
	Severity         string                 `json:"severity"`
	Score            float64                `json:"score,omitempty"`
	Category         string                 `json:"category,omitempty"`
	DetectionMethod  string                 `json:"detection_method,omitempty"`
	Engine           string                 `json:"engine,omitempty"`
	HostID           string                 `json:"host_id,omitempty"`
	Hostname         string                 `json:"hostname,omitempty"`
	HostIP           string                 `json:"host_ip,omitempty"`
	WazuhAgentID     string                 `json:"wazuh_agent_id,omitempty"`
	Description      string                 `json:"description,omitempty"`
	MitreTechniques  []string               `json:"mitre_techniques,omitempty"`
	Indicators       []string               `json:"indicators,omitempty"`
	IOCType          string                 `json:"ioc_type,omitempty"`
	IOCValue         string                 `json:"ioc_value,omitempty"`
	Process          map[string]interface{} `json:"process,omitempty"`
	Network          map[string]interface{} `json:"network,omitempty"`
	File             map[string]interface{} `json:"file,omitempty"`
	JEV              interface{}            `json:"jev,omitempty"`
	Extra            map[string]interface{} `json:"extra,omitempty"`
}

// ExportStats holds runtime counters for the exporter.
type ExportStats struct {
	Exported     int64     `json:"exported"`
	Dropped      int64     `json:"dropped"`
	Retries      int64     `json:"retries"`
	Errors       int64     `json:"errors"`
	LastExportAt time.Time `json:"last_export_at,omitempty"`
	LastError    string    `json:"last_error,omitempty"`
	QueueDepth   int       `json:"queue_depth"`
	CircuitOpen  bool      `json:"circuit_open"`
}

// Exporter delivers AlcazabaEDR telemetry asynchronously to rotating JSONL files
// and/or an optional HTTP webhook without ever blocking detection or ingestion.
type Exporter struct {
	cfgMu     sync.RWMutex
	cfg       Config
	fileMu    sync.Mutex
	queue     chan ExportEnvelope
	stopCh    chan struct{}
	doneCh    chan struct{}
	startOnce sync.Once
	stopOnce  sync.Once

	exported atomic.Int64
	dropped  atomic.Int64
	retries  atomic.Int64
	errors   atomic.Int64

	stateMu        sync.RWMutex
	lastExportAt   time.Time
	lastError      string
	consecutiveErr int
	circuitUntil   time.Time

	onExchange func(direction, kind, summary, status string)
}

func NewExporter(cfg Config, onExchange func(direction, kind, summary, status string)) *Exporter {
	return &Exporter{
		cfg:        cfg,
		queue:      make(chan ExportEnvelope, 4096),
		stopCh:     make(chan struct{}),
		doneCh:     make(chan struct{}),
		onExchange: onExchange,
	}
}

func (e *Exporter) UpdateConfig(cfg Config) {
	e.cfgMu.Lock()
	e.cfg = cfg
	e.cfgMu.Unlock()
}

func (e *Exporter) getConfig() Config {
	e.cfgMu.RLock()
	defer e.cfgMu.RUnlock()
	return e.cfg
}

func (e *Exporter) Start() {
	e.startOnce.Do(func() {
		go e.run()
	})
}

func (e *Exporter) Stop() {
	e.stopOnce.Do(func() {
		close(e.stopCh)
		<-e.doneCh
	})
}

func (e *Exporter) run() {
	defer close(e.doneCh)
	for {
		select {
		case env := <-e.queue:
			e.deliver(env)
		case <-e.stopCh:
			for {
				select {
				case env := <-e.queue:
					e.deliver(env)
				default:
					return
				}
			}
		}
	}
}

// EnqueueAlert filters and queues an Alcazaba alert for export.
// Alerts originating from Wazuh are NEVER re-exported (anti-loop guarantee).
func (e *Exporter) EnqueueAlert(alert detection.Alert, wazuhAgentID, hostname, hostIP string) bool {
	if strings.EqualFold(alert.Source, "wazuh") || strings.EqualFold(alert.Engine, "wazuh") {
		return false
	}
	cfg := e.getConfig()
	if !cfg.Enabled || !cfg.ExportEnabled {
		return false
	}
	if severityRank(alert.Severity) < severityRank(cfg.ExportMinSeverity) {
		return false
	}
	if len(cfg.ExportCategories) > 0 && !containsFold(cfg.ExportCategories, alert.Category) {
		return false
	}
	ts := alert.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	env := ExportEnvelope{
		Integration:      "alcazaba_edr",
		AlcazabaOrigin:   true,
		OriginInstanceID: cfg.OriginInstanceID,
		SchemaVersion:    "1.0",
		EventKind:        "alert",
		Timestamp:        ts.UTC().Format(time.RFC3339Nano),
		AlertID:          alert.ID,
		RuleID:           alert.RuleID,
		RuleTitle:        alert.RuleTitle,
		Severity:         strings.ToLower(alert.Severity),
		Score:            alert.Score,
		Category:         alert.Category,
		DetectionMethod:  alert.DetectionMethod,
		Engine:           alert.Engine,
		HostID:           alert.HostID,
		Hostname:         hostname,
		HostIP:           hostIP,
		WazuhAgentID:     wazuhAgentID,
		Description:      alert.Description,
		MitreTechniques:  alert.MitreTechniques,
		Indicators:       alert.Indicators,
		IOCType:          alert.IOCType,
		IOCValue:         alert.IOCValue,
		JEV:              alert.JEV,
	}
	if len(alert.EventData) > 0 {
		proc := pickKeys(alert.EventData, "pid", "process_name", "name", "path", "process_path", "command_line", "parent_name", "parent_pid", "user")
		if len(proc) > 0 {
			env.Process = proc
		}
		netMap := pickKeys(alert.EventData, "src_ip", "dst_ip", "remote_address", "remote_port", "src_port", "dst_port", "protocol", "domain", "url")
		if len(netMap) > 0 {
			env.Network = netMap
		}
		fileMap := pickKeys(alert.EventData, "file_path", "sha256", "md5", "action_taken")
		if len(fileMap) > 0 {
			env.File = fileMap
		}
	}
	return e.enqueue(env)
}

func (e *Exporter) EnqueueIncident(inc CorrelatedIncident) bool {
	cfg := e.getConfig()
	if !cfg.Enabled || !cfg.ExportEnabled {
		return false
	}
	env := ExportEnvelope{
		Integration:      "alcazaba_edr",
		AlcazabaOrigin:   true,
		OriginInstanceID: cfg.OriginInstanceID,
		SchemaVersion:    "1.0",
		EventKind:        "incident",
		Timestamp:        time.Now().UTC().Format(time.RFC3339Nano),
		IncidentID:       inc.IncidentID,
		RuleID:           inc.CorrelationRule,
		RuleTitle:        inc.Title,
		Severity:         strings.ToLower(inc.Severity),
		Category:         "correlation",
		DetectionMethod:  "cross_platform_correlation",
		Engine:           "alcazaba_wazuh_correlator",
		HostID:           inc.HostID,
		WazuhAgentID:     inc.WazuhAgentID,
		Description:      inc.Explanation,
		MitreTechniques:  inc.MitreTechniques,
		Extra: map[string]interface{}{
			"correlation_id":  inc.CorrelationID,
			"platforms":       inc.Platforms,
			"shared_entities": inc.SharedEntities,
			"evidence_count":  len(inc.Timeline),
		},
	}
	return e.enqueue(env)
}

func (e *Exporter) EnqueueActionAudit(rec ActionAuditRecord) bool {
	cfg := e.getConfig()
	if !cfg.Enabled || !cfg.ExportEnabled {
		return false
	}
	env := ExportEnvelope{
		Integration:      "alcazaba_edr",
		AlcazabaOrigin:   true,
		OriginInstanceID: cfg.OriginInstanceID,
		SchemaVersion:    "1.0",
		EventKind:        "response_action",
		Timestamp:        rec.CreatedAt.UTC().Format(time.RFC3339Nano),
		AlertID:          rec.AlertID,
		IncidentID:       rec.IncidentID,
		RuleID:           "response/" + rec.Action,
		RuleTitle:        fmt.Sprintf("Coordinated response: %s (%s)", rec.Action, rec.Status),
		Severity:         "medium",
		Category:         "response",
		DetectionMethod:  "soar",
		Engine:           "alcazaba_response",
		HostID:           rec.HostID,
		WazuhAgentID:     rec.WazuhAgentID,
		Description:      rec.Message,
		Extra: map[string]interface{}{
			"audit_id":        rec.AuditID,
			"requested_by":    rec.RequestedBy,
			"source_platform": rec.SourcePlatform,
			"target_platform": rec.TargetPlatform,
			"target_id":       rec.TargetID,
			"dry_run":         rec.DryRun,
			"confirmed":       rec.Confirmed,
			"status":          rec.Status,
		},
	}
	return e.enqueue(env)
}

func (e *Exporter) enqueue(env ExportEnvelope) bool {
	select {
	case e.queue <- env:
		return true
	default:
		e.dropped.Add(1)
		return false
	}
}

func (e *Exporter) deliver(env ExportEnvelope) {
	cfg := e.getConfig()
	raw, err := json.Marshal(env)
	if err != nil {
		e.recordError(err.Error())
		return
	}

	deliveredAny := false
	if strings.TrimSpace(cfg.ExportJSONLPath) != "" {
		if err := e.writeJSONL(cfg, raw); err != nil {
			e.recordError("jsonl export: " + err.Error())
			if e.onExchange != nil {
				e.onExchange("export", env.EventKind, env.RuleTitle, "error")
			}
		} else {
			deliveredAny = true
		}
	}

	if strings.TrimSpace(cfg.ExportWebhookURL) != "" {
		if err := e.postWebhookWithRetry(cfg, raw); err != nil {
			e.recordError("webhook export: " + RedactSecrets(err.Error(), cfg.ExportWebhookToken))
			if e.onExchange != nil {
				e.onExchange("export", env.EventKind, env.RuleTitle, "error")
			}
		} else {
			deliveredAny = true
		}
	}

	if deliveredAny {
		e.exported.Add(1)
		e.stateMu.Lock()
		e.lastExportAt = time.Now().UTC()
		e.consecutiveErr = 0
		e.circuitUntil = time.Time{}
		e.stateMu.Unlock()
		if e.onExchange != nil {
			e.onExchange("export", env.EventKind, env.RuleTitle, "ok")
		}
	}
}

func (e *Exporter) writeJSONL(cfg Config, line []byte) error {
	e.fileMu.Lock()
	defer e.fileMu.Unlock()

	path := cfg.ExportJSONLPath
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}

	maxBytes := int64(cfg.ExportMaxSizeMB) * 1024 * 1024
	if maxBytes > 0 {
		if fi, err := os.Stat(path); err == nil && fi.Size()+int64(len(line)+1) > maxBytes {
			e.rotateLocked(path, cfg.ExportMaxBackups)
		}
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	return nil
}

func (e *Exporter) rotateLocked(path string, maxBackups int) {
	if maxBackups < 1 {
		maxBackups = 3
	}
	oldest := fmt.Sprintf("%s.%d", path, maxBackups)
	_ = os.Remove(oldest)
	for i := maxBackups - 1; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", path, i)
		dst := fmt.Sprintf("%s.%d", path, i+1)
		if _, err := os.Stat(src); err == nil {
			_ = os.Rename(src, dst)
		}
	}
	_ = os.Rename(path, path+".1")
}

func (e *Exporter) postWebhookWithRetry(cfg Config, raw []byte) error {
	e.stateMu.RLock()
	openUntil := e.circuitUntil
	e.stateMu.RUnlock()
	if time.Now().Before(openUntil) {
		return fmt.Errorf("webhook circuit breaker open until %s", openUntil.Format(time.RFC3339))
	}

	if _, err := ValidateOutboundURL(cfg.ExportWebhookURL, cfg.AllowLoopback); err != nil {
		return err
	}
	client, err := NewSafeHTTPClient(TLSOptions{
		CACertPEM:          cfg.TLSCACertPEM,
		ClientCertPEM:      cfg.TLSClientCertPEM,
		ClientKeyPEM:       cfg.TLSClientKeyPEM,
		InsecureSkipVerify: cfg.TLSInsecureSkipVerify,
		AllowLoopback:      cfg.AllowLoopback,
		Timeout:            10 * time.Second,
	})
	if err != nil {
		return err
	}

	var lastErr error
	backoffs := []time.Duration{0, 200 * time.Millisecond, 600 * time.Millisecond}
	for attempt, wait := range backoffs {
		if wait > 0 {
			e.retries.Add(1)
			select {
			case <-time.After(wait):
			case <-e.stopCh:
				return fmt.Errorf("exporter stopping during retry")
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.ExportWebhookURL, bytes.NewReader(raw))
		if err != nil {
			cancel()
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Alcazaba-Origin", "true")
		if cfg.ExportWebhookToken != "" {
			req.Header.Set("Authorization", "Bearer "+cfg.ExportWebhookToken)
		}
		resp, err := client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			cancel()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return nil
			}
			lastErr = fmt.Errorf("HTTP %d on attempt %d", resp.StatusCode, attempt+1)
		} else {
			cancel()
			lastErr = err
		}
	}

	e.stateMu.Lock()
	e.consecutiveErr++
	if e.consecutiveErr >= 5 {
		e.circuitUntil = time.Now().Add(60 * time.Second)
	}
	e.stateMu.Unlock()
	return lastErr
}

func (e *Exporter) recordError(msg string) {
	e.errors.Add(1)
	e.stateMu.Lock()
	e.lastError = msg
	e.stateMu.Unlock()
}

func (e *Exporter) Stats() ExportStats {
	e.stateMu.RLock()
	lastAt := e.lastExportAt
	lastErr := e.lastError
	open := time.Now().Before(e.circuitUntil)
	e.stateMu.RUnlock()
	return ExportStats{
		Exported:     e.exported.Load(),
		Dropped:      e.dropped.Load(),
		Retries:      e.retries.Load(),
		Errors:       e.errors.Load(),
		LastExportAt: lastAt,
		LastError:    lastErr,
		QueueDepth:   len(e.queue),
		CircuitOpen:  open,
	}
}

func pickKeys(src map[string]interface{}, keys ...string) map[string]interface{} {
	out := make(map[string]interface{})
	for _, k := range keys {
		if v, ok := src[k]; ok && v != nil && v != "" {
			out[k] = v
		}
	}
	return out
}

func containsFold(slice []string, target string) bool {
	for _, s := range slice {
		if strings.EqualFold(strings.TrimSpace(s), strings.TrimSpace(target)) {
			return true
		}
	}
	return false
}

func severityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}
