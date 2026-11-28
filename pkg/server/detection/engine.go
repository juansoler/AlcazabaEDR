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
// The only engine today is the Sigma engine. The YARA rules in rules/ are
// file-content rules: evaluating them requires a real YARA scanner and file
// events, neither of which the agent produces yet. Matching their string
// literals against process command lines (as an earlier version did) is not
// YARA and produced meaningless alerts, so it was removed.
type MasterEngine struct {
	sigmaEngine *DetectionEngine
	enabled     bool
	mu          sync.RWMutex
}

func NewMasterEngine() *MasterEngine {
	return &MasterEngine{
		sigmaEngine: NewDetectionEngine(),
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
	return alerts, nil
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
}

func (m *MasterEngine) Disable() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.enabled = false
	m.sigmaEngine.Disable()
}

func (m *MasterEngine) IsEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.enabled
}

// SigmaRuleCount reports how many Sigma rules are loaded.
func (m *MasterEngine) SigmaRuleCount() int {
	return len(m.sigmaEngine.sigmaRules)
}
