package detection

import (
	"context"
	"log"
	"sync"

	pb "sentinel/pkg/common"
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
	return allAlerts, nil
}

func (m *MasterEngine) GetEngineStats() map[string]interface{} {
	return map[string]interface{}{
		"sigma":   m.sigmaEngine.GetRuleStats(),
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
