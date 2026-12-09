package detection

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	pb "sentinel/pkg/common"
	"sentinel/pkg/server/pipeline"
)

// MasterEngine runs the detection engines over an event and returns the
// alerts they produce. It holds no state about the events themselves: the
// pipeline owns scoring, deduplication and correlation.
//
// The engines are Sigma rules and IOC indicators from a threat-intelligence
// feed (for example ThreatFox file hashes). YARA rules in rules/ are
// file-content rules: evaluating them requires a real YARA scanner and file
// events, neither of which the agent produces yet. Matching their string
// literals against process command lines (as an earlier version did) is not
// YARA and produced meaningless alerts, so it was removed.
type MasterEngine struct {
	sigmaEngine *DetectionEngine
	iocEngine   *IOCEngine
	enabled     bool
	mu          sync.RWMutex
}

func NewMasterEngine() *MasterEngine {
	return &MasterEngine{
		sigmaEngine: NewDetectionEngine(),
		iocEngine:   NewIOCEngine(nil),
		enabled:     true,
	}
}

// Initialize loads the rule sets. A rule file that cannot be parsed is
// reported and skipped; it never prevents the server from starting, because
// partial detection is better than no detection.
func (m *MasterEngine) Initialize() error {
	return m.sigmaEngine.LoadSigmaRules()
}

// EvaluateEvent evaluates the event against every engine. Errors from one
// engine do not stop the others.
func (m *MasterEngine) EvaluateEvent(ctx context.Context, event *pb.Event, agentOS string) ([]Alert, error) {
	m.mu.RLock()
	enabled := m.enabled
	m.mu.RUnlock()
	if !enabled || event == nil {
		return nil, nil
	}

	alerts, err := m.sigmaEngine.EvaluateEvent(ctx, event, agentOS)
	if err != nil {
		log.Printf("sigma engine: %v", err)
	}
	var allAlerts []Alert
	allAlerts = append(allAlerts, alerts...)
	// The IOC engine raises its own alerts independently of the rules.
	if m.iocEngine != nil && m.iocEngine.IsEnabled() {
		iocAlerts := m.iocEngine.EvaluateEvent(ctx, event)
		for _, i := range iocAlerts {
			allAlerts = append(allAlerts, i)
		}
	}
	// Agent-side YARA, FIM, and Registry matches are reported via HashEvent.ProcessName.
	allAlerts = append(allAlerts, evaluateAgentYARAHit(event)...)
	allAlerts = append(allAlerts, evaluateAgentFIMEvent(event)...)
	allAlerts = append(allAlerts, evaluateAgentRegistryEvent(event)...)
	return allAlerts, nil
}

func evaluateAgentYARAHit(event *pb.Event) []Alert {
	h := event.GetHash()
	if h == nil || !strings.HasPrefix(h.ProcessName, "yara:") {
		return nil
	}
	raw := strings.TrimPrefix(h.ProcessName, "yara:")
	parts := strings.SplitN(raw, "|", 3)
	rule := strings.TrimSpace(parts[0])
	if rule == "" {
		rule = "unknown"
	}
	severity := "high"
	if len(parts) >= 2 {
		switch strings.ToLower(strings.TrimSpace(parts[1])) {
		case "critical", "high", "medium", "low":
			severity = strings.ToLower(strings.TrimSpace(parts[1]))
		}
	}
	threatName := rule
	if len(parts) >= 3 && strings.TrimSpace(parts[2]) != "" {
		threatName = strings.TrimSpace(parts[2])
	}
	score := 85.0
	switch severity {
	case "critical":
		score = 95.0
	case "medium":
		score = 65.0
	case "low":
		score = 45.0
	}
	sha := pipeline.CanonicalSHA256(h.Sha256)
	return []Alert{{
		ID:          fmt.Sprintf("yara_%s_%s_%d", rule, event.HostId, time.Now().UnixNano()),
		RuleID:      "yara/" + rule,
		RuleTitle:   fmt.Sprintf("YARA Match: %s", threatName),
		Severity:    severity,
		Description: fmt.Sprintf("File %q (SHA-256 %s) matched YARA signature %s on host %q.", h.FilePath, sha, rule, event.HostId),
		HostID:      event.HostId,
		EventID:     event.EventId,
		Timestamp:   time.Now(),
		EventData: map[string]interface{}{
			"file_path":   h.FilePath,
			"path":        h.FilePath,
			"sha256":      sha,
			"file_size":   h.FileSize,
			"pid":         h.Pid,
			"yara_rule":   rule,
			"threat_name": threatName,
		},
		Category:        "file",
		Tags:            []string{"yara", "malware"},
		Status:          "new",
		Score:           score,
		DetectionMethod: "yara",
		DetectionType:   "yara",
		Engine:          "yara",
		EngineVersion:   "1",
		Source:          "agent_yara",
		IOCType:         "file",
		IOCValue:        sha,
	}}
}

func evaluateAgentFIMEvent(event *pb.Event) []Alert {
	h := event.GetHash()
	if h == nil || !strings.HasPrefix(h.ProcessName, "fim:") {
		return nil
	}
	parts := strings.SplitN(strings.TrimPrefix(h.ProcessName, "fim:"), "|", 3)
	op := strings.TrimSpace(parts[0])
	if op == "" {
		op = "modified"
	}
	sev := "high"
	if len(parts) >= 2 {
		switch strings.ToLower(strings.TrimSpace(parts[1])) {
		case "critical", "high", "medium", "low":
			sev = strings.ToLower(strings.TrimSpace(parts[1]))
		}
	}
	sha := pipeline.CanonicalSHA256(h.Sha256)
	return []Alert{{
		ID:          fmt.Sprintf("fim_%s_%s_%d", op, event.HostId, time.Now().UnixNano()),
		RuleID:      "fim/" + op,
		RuleTitle:   fmt.Sprintf("File Integrity Change (%s): %s", op, h.FilePath),
		Severity:    sev,
		Description: fmt.Sprintf("Critical monitored file %q was %s on host %q.", h.FilePath, op, event.HostId),
		HostID:      event.HostId,
		EventID:     event.EventId,
		Timestamp:   time.Now(),
		EventData: map[string]interface{}{
			"file_path": h.FilePath,
			"path":      h.FilePath,
			"operation": op,
			"sha256":    sha,
			"file_size": h.FileSize,
		},
		Category:        "file",
		Tags:            []string{"fim", "integrity"},
		Status:          "new",
		Score:           severityScore(sev),
		DetectionMethod: "fim",
		DetectionType:   "integrity",
		Engine:          "fim",
		EngineVersion:   "1",
		Source:          "agent_fim",
		IOCType:         "file",
		IOCValue:        sha,
	}}
}

func evaluateAgentRegistryEvent(event *pb.Event) []Alert {
	h := event.GetHash()
	if h == nil || !strings.HasPrefix(h.ProcessName, "reg:") {
		return nil
	}
	parts := strings.SplitN(strings.TrimPrefix(h.ProcessName, "reg:"), "|", 3)
	op := strings.TrimSpace(parts[0])
	if op == "" {
		op = "set"
	}
	sev := "high"
	if len(parts) >= 2 {
		switch strings.ToLower(strings.TrimSpace(parts[1])) {
		case "critical", "high", "medium", "low":
			sev = strings.ToLower(strings.TrimSpace(parts[1]))
		}
	}
	details := ""
	if len(parts) >= 3 {
		details = strings.TrimSpace(parts[2])
	}
	return []Alert{{
		ID:          fmt.Sprintf("reg_%s_%s_%d", op, event.HostId, time.Now().UnixNano()),
		RuleID:      "registry/" + op,
		RuleTitle:   fmt.Sprintf("Registry Persistence Modification (%s)", op),
		Severity:    sev,
		Description: fmt.Sprintf("High-signal registry key %q was %s on host %q.", h.FilePath, op, event.HostId),
		HostID:      event.HostId,
		EventID:     event.EventId,
		Timestamp:   time.Now(),
		EventData: map[string]interface{}{
			"target_object": h.FilePath,
			"operation":     op,
			"details":       details,
			"pid":           h.Pid,
		},
		Category:        "registry",
		Tags:            []string{"registry", "persistence"},
		Status:          "new",
		Score:           severityScore(sev),
		DetectionMethod: "registry",
		DetectionType:   "persistence",
		Engine:          "registry",
		EngineVersion:   "1",
		Source:          "agent_registry",
	}}
}

func (m *MasterEngine) GetEngineStats() map[string]interface{} {
	return map[string]interface{}{
		"sigma":   m.sigmaEngine.GetRuleStats(),
		"yara":    map[string]interface{}{"enabled": true, "source": "agent_bundle"},
		"ioc":     map[string]interface{}{"enabled": m.iocEngine != nil && m.iocEngine.IsEnabled()},
		"engines": 3,
		"enabled": m.IsEnabled(),
	}
}

func (m *MasterEngine) Enable() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.enabled = true
	m.sigmaEngine.Enable()
	if m.iocEngine != nil {
		m.iocEngine.Enable()
	}
}

func (m *MasterEngine) Disable() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.enabled = false
	m.sigmaEngine.Disable()
	if m.iocEngine != nil {
		m.iocEngine.Disable()
	}
}

func (m *MasterEngine) IsEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.enabled
}

// SetFileIOCMatcher attaches the feed matcher used to raise IOC alerts.
func (m *MasterEngine) SetFileIOCMatcher(matcher FileIOCMatcher) *IOCEngine {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.iocEngine = NewIOCEngine(matcher)
	return m.iocEngine
}

// SigmaRuleCount reports how many Sigma rules are loaded.
func (m *MasterEngine) SigmaRuleCount() int {
	return len(m.sigmaEngine.sigmaRules)
}
