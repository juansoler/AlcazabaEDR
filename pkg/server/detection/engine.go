package detection

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	pb "sentinel/pkg/common"
	"sentinel/pkg/server/ml"
)

type MasterEngine struct {
	sigmaEngine        *DetectionEngine
	yaraEngine         *YaraEngine
	heuristicEngine    *HeuristicEngine
	mlClassifier       *ml.MalwareClassifier
	mlFeatureExtractor *ml.FeatureExtractor
	enabled            bool
	alertChannel       chan Alert
	mu                 sync.RWMutex
}

func NewMasterEngine() *MasterEngine {
	return &MasterEngine{
		sigmaEngine:        NewDetectionEngine(),
		yaraEngine:         NewYaraEngine(),
		heuristicEngine:    NewHeuristicEngine(),
		mlClassifier:       ml.NewMalwareClassifier(),
		mlFeatureExtractor: ml.NewFeatureExtractor(),
		enabled:            true,
		alertChannel:       make(chan Alert, 1000),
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

func (m *MasterEngine) EvaluateEvent(ctx context.Context, event *pb.Event, agentOS string) ([]Alert, error) {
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

	yaraAlerts, err := m.yaraEngine.EvaluateEvent(ctx, event, agentOS)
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

	// ML Classification
	mlAlert := m.evaluateWithML(event)
	if mlAlert != nil {
		allAlerts = append(allAlerts, *mlAlert)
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

// evaluateWithML performs ML-based classification on events
func (m *MasterEngine) evaluateWithML(event *pb.Event) *Alert {
	if event == nil || m.mlClassifier == nil {
		return nil
	}

	// Only evaluate process events with command line
	if event.EventType != pb.EventType_EVENT_TYPE_PROCESS {
		return nil
	}

	// Get process data
	processData := event.GetProcess()
	if processData == nil || processData.CommandLine == "" {
		return nil
	}

	// Extract features for ML classification
	data := map[string]interface{}{
		"path":         processData.Path,
		"command_line": processData.CommandLine,
		"parent_name":  processData.ParentName,
	}

	features := m.mlFeatureExtractor.ExtractFeatures(data)
	result := m.mlClassifier.Classify(features)

	// Only create alert if ML detects malicious activity
	if result.IsMalicious {
		// Generate unique alert ID
		alertID := fmt.Sprintf("ml-%d-%s", event.Timestamp, event.HostId)

		alert := Alert{
			ID:              alertID,
			RuleID:          "ml-classifier-001",
			RuleTitle:       "ML Classification: " + result.Reason,
			Severity:        classifySeverityFromScore(result.Confidence),
			Description:     result.Reason,
			Category:        "ml",
			Tags:            []string{"ml", "classifier"},
			HostID:          event.HostId,
			EventID:         event.EventId,
			Timestamp:       time.Unix(event.Timestamp, 0),
			Score:           result.Confidence * 100,
			DetectionMethod: "ml",
			DetectionType:   "machine_learning",
		}

		// Add MITRE techniques
		alert.MitreTechniques = result.MITRETechniques

		// Add indicators
		indicators := []string{}
		if features.SuspiciousImports > 0.3 {
			indicators = append(indicators, "suspicious_imports")
		}
		if features.ProcessAPIs > 0.3 {
			indicators = append(indicators, "process_apis")
		}
		if features.NetworkAPIs > 0.3 {
			indicators = append(indicators, "network_apis")
		}
		if features.CryptoAPIs > 0.2 {
			indicators = append(indicators, "crypto_apis")
		}
		if len(indicators) > 0 {
			alert.Indicators = indicators
		}

		// Add score breakdown
		alert.ScoreBreakdown = &ScoreBreakdown{
			BaseScore:  50,
			FinalScore: result.Confidence * 100,
			Factors: []ScoreFactor{
				{Name: "ML Confidence", Weight: result.Confidence, Description: "ML model confidence score"},
				{Name: "Suspicious Imports", Weight: features.SuspiciousImports, Description: "Import analysis"},
				{Name: "Process APIs", Weight: features.ProcessAPIs, Description: "Process manipulation indicators"},
				{Name: "Network APIs", Weight: features.NetworkAPIs, Description: "Network communication indicators"},
			},
		}

		log.Printf("ML Alert: %s (confidence: %.2f)", alert.RuleTitle, result.Confidence)
		return &alert
	}

	return nil
}

func classifySeverityFromScore(score float64) string {
	if score >= 0.8 {
		return "critical"
	} else if score >= 0.6 {
		return "high"
	} else if score >= 0.4 {
		return "medium"
	}
	return "low"
}
