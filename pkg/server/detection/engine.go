package detection

import (
	"context"
	"log"
	"sync"

	pb "sentinel/pkg/common"
)

type MasterEngine struct {
	sigmaEngine     *DetectionEngine
	yaraEngine      *YaraEngine
	heuristicEngine *HeuristicEngine
	enabled         bool
	alertChannel    chan Alert
	mu              sync.RWMutex
}

func NewMasterEngine() *MasterEngine {
	return &MasterEngine{
		sigmaEngine:     NewDetectionEngine(),
		yaraEngine:      NewYaraEngine(),
		heuristicEngine: NewHeuristicEngine(),
		enabled:         true,
		alertChannel:    make(chan Alert, 1000),
	}
}

func (m *MasterEngine) Initialize() error {
	log.Println("Initializing master detection engine...")

	// Load all rule sets
	if err := m.sigmaEngine.LoadSigmaRules(); err != nil {
		return err
	}

	if err := m.yaraEngine.LoadRules(); err != nil {
		return err
	}

	if err := m.heuristicEngine.LoadRules(); err != nil {
		return err
	}

	// Start alert processor
	go m.alertProcessor()

	log.Println("Master detection engine initialized successfully")
	return nil
}

func (m *MasterEngine) EvaluateEvent(ctx context.Context, event *pb.Event) ([]Alert, error) {
	if !m.enabled {
		return nil, nil
	}

	var allAlerts []Alert

	// Evaluate against all engines
	sigmaAlerts, err := m.sigmaEngine.EvaluateEvent(ctx, event)
	if err != nil {
		log.Printf("Sigma engine error: %v", err)
	} else {
		allAlerts = append(allAlerts, sigmaAlerts...)
	}

	yaraAlerts, err := m.yaraEngine.EvaluateEvent(ctx, event)
	if err != nil {
		log.Printf("YARA engine error: %v", err)
	} else {
		allAlerts = append(allAlerts, yaraAlerts...)
	}

	heuristicAlerts, err := m.heuristicEngine.EvaluateEvent(ctx, event)
	if err != nil {
		log.Printf("Heuristic engine error: %v", err)
	} else {
		allAlerts = append(allAlerts, heuristicAlerts...)
	}

	// Send alerts to channel for processing
	for _, alert := range allAlerts {
		select {
		case m.alertChannel <- alert:
		default:
			log.Printf("Alert channel full, dropping alert: %s", alert.ID)
		}
	}

	return allAlerts, nil
}

func (m *MasterEngine) GetAlertChannel() <-chan Alert {
	return m.alertChannel
}

func (m *MasterEngine) alertProcessor() {
	for alert := range m.alertChannel {
		log.Printf("ALERT: %s - %s (Severity: %s)", alert.RuleID, alert.RuleTitle, alert.Severity)

		// Here we would:
		// 1. Deduplicate alerts
		// 2. Apply correlation rules
		// 3. Score alerts
		// 4. Send to storage/notifications
	}
}

func (m *MasterEngine) GetEngineStats() map[string]interface{} {
	m.mu.RLock()
	defer m.mu.RUnlock()

	stats := make(map[string]interface{})

	// Sigma stats
	stats["sigma"] = m.sigmaEngine.GetRuleStats()

	// YARA stats
	stats["yara"] = map[string]int{
		"total_rules": len(m.yaraEngine.rules),
		"enabled":     boolToInt(m.yaraEngine.enabled),
	}

	// Heuristic stats
	stats["heuristics"] = map[string]int{
		"total_rules": len(m.heuristicEngine.rules),
		"enabled":     boolToInt(m.heuristicEngine.enabled),
	}

	// Overall stats
	stats["total_engines"] = 3
	stats["enabled"] = boolToInt(m.enabled)

	return stats
}

func (m *MasterEngine) Enable() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.enabled = true
	m.sigmaEngine.Enable()
	m.yaraEngine.enabled = true
	m.heuristicEngine.enabled = true
	log.Println("Detection engine enabled")
}

func (m *MasterEngine) Disable() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.enabled = false
	m.sigmaEngine.Disable()
	m.yaraEngine.enabled = false
	m.heuristicEngine.enabled = false
	log.Println("Detection engine disabled")
}

func (m *MasterEngine) IsEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.enabled
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
