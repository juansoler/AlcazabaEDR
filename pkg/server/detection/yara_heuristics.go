package detection

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	pb "sentinel/pkg/common"
)

type YaraRule struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Author      string   `json:"author"`
	Date        string   `json:"date"`
	RuleText    string   `json:"rule_text"`
	Category    string   `json:"category"`
	Severity    string   `json:"severity"`
	Tags        []string `json:"tags"`
}

type YaraEngine struct {
	rules   []YaraRule
	enabled bool
}

type HeuristicEngine struct {
	rules   []HeuristicRule
	enabled bool
}

type HeuristicRule struct {
	ID          string                               `json:"id"`
	Name        string                               `json:"name"`
	Description string                               `json:"description"`
	Category    string                               `json:"category"`
	Threshold   float64                              `json:"threshold"`
	TimeWindow  int                                  `json:"time_window_seconds"`
	CheckFunc   func(map[string]interface{}) float64 `json:"-"`
}

func NewYaraEngine() *YaraEngine {
	return &YaraEngine{
		rules:   make([]YaraRule, 0),
		enabled: true,
	}
}

func (y *YaraEngine) LoadRules() error {
	log.Println("Loading built-in YARA rules...")

	rules := []YaraRule{
		{
			Name:        "Suspicious_PowerShell",
			Description: "Detects suspicious PowerShell activity",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/01",
			RuleText:    `rule Suspicious_PowerShell { meta: description = "Suspicious PowerShell activity" strings: $a = "powershell.exe" $b = "-enc" $c = "-nop" $d = "bypass" condition: filesize < 1MB and $a and ($b or $c or $d) }`,
			Category:    "process_creation",
			Severity:    "high",
			Tags:        []string{"attack.execution", "attack.t1059.001"},
		},
		{
			Name:        "Suspicious_Command_Line",
			Description: "Detects suspicious command line arguments",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/01",
			RuleText:    `rule Suspicious_Command_Line { meta: description = "Suspicious command line arguments" strings: $a = "downloadstring" $b = "invoke-expression" $c = "base64" $d = "iex" condition: filesize < 500KB and any of them }`,
			Category:    "process_creation",
			Severity:    "medium",
			Tags:        []string{"attack.defense_evasion", "attack.t1027"},
		},
		{
			Name:        "Malicious_File_Hash",
			Description: "Matches known malicious file hashes",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/01",
			RuleText:    `rule Malicious_File_Hash { meta: description = "Known malicious file hash" hashes: $a = {md5:"d41d8cd98f00b204e9800998ecf8427e"} $b = {sha256:"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"} condition: filesize < 10MB and ($a or $b) }`,
			Category:    "file_hash",
			Severity:    "critical",
			Tags:        []string{"attack.initial_access", "attack.t1204"},
		},
	}

	y.rules = rules
	log.Printf("Loaded %d YARA rules", len(y.rules))
	return nil
}

func (y *YaraEngine) EvaluateEvent(ctx context.Context, event *pb.Event) ([]Alert, error) {
	if !y.enabled {
		return nil, nil
	}

	var alerts []Alert
	eventData := y.eventToMap(event)

	for _, rule := range y.rules {
		if y.matchesRule(rule, event, eventData) {
			alert := Alert{
				ID:          fmt.Sprintf("yara_%s_%s_%d", rule.Name, event.HostId, time.Now().Unix()),
				RuleID:      rule.Name,
				RuleTitle:   rule.Name,
				Severity:    rule.Severity,
				Description: rule.Description,
				HostID:      event.HostId,
				EventID:     event.EventId,
				Timestamp:   time.Now(),
				EventData:   eventData,
				Category:    rule.Category,
				Tags:        rule.Tags,
				Status:      "new",
			}
			alerts = append(alerts, alert)
		}
	}

	return alerts, nil
}

func (y *YaraEngine) matchesRule(rule YaraRule, event *pb.Event, eventData map[string]interface{}) bool {
	if !y.matchesCategory(rule, event) {
		return false
	}

	// Simple pattern matching simulation
	ruleText := strings.ToLower(rule.RuleText)
	eventText := y.eventToText(eventData)

	// Check for hash matches
	if strings.Contains(ruleText, "hashes:") && strings.Contains(rule.Category, "file_hash") {
		return y.checkHashMatch(ruleText, eventData)
	}

	// Check for string matches
	if strings.Contains(ruleText, "strings:") {
		return y.checkStringMatch(ruleText, eventText)
	}

	return false
}

func (y *YaraEngine) checkHashMatch(ruleText string, eventData map[string]interface{}) bool {
	md5Hash, md5Exists := eventData["md5"].(string)
	sha256Hash, sha256Exists := eventData["sha256"].(string)

	if strings.Contains(ruleText, "d41d8cd98f00b204e9800998ecf8427e") && md5Exists {
		if md5Hash == "d41d8cd98f00b204e9800998ecf8427e" {
			return true
		}
	}

	if strings.Contains(ruleText, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") && sha256Exists {
		if sha256Hash == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
			return true
		}
	}

	return false
}

func (y *YaraEngine) checkStringMatch(ruleText, eventText string) bool {
	patterns := []string{
		"powershell.exe",
		"-enc",
		"-nop",
		"downloadstring",
		"invoke-expression",
		"iex",
		"base64",
	}

	for _, pattern := range patterns {
		if strings.Contains(ruleText, pattern) && strings.Contains(eventText, pattern) {
			return true
		}
	}

	return false
}

func (y *YaraEngine) matchesCategory(rule YaraRule, event *pb.Event) bool {
	switch rule.Category {
	case "process_creation":
		return event.EventType == pb.EventType_EVENT_TYPE_PROCESS
	case "file_hash":
		return event.EventType == pb.EventType_EVENT_TYPE_HASH
	case "network_connection":
		return event.EventType == pb.EventType_EVENT_TYPE_NETWORK
	default:
		return false
	}
}

func (y *YaraEngine) eventToMap(event *pb.Event) map[string]interface{} {
	data := make(map[string]interface{})

	data["event_id"] = event.EventId
	data["host_id"] = event.HostId
	data["event_type"] = event.EventType.String()

	switch e := event.EventData.(type) {
	case *pb.Event_Process:
		p := e.Process
		data["pid"] = p.Pid
		data["name"] = p.Name
		data["path"] = p.Path
		data["command_line"] = p.CommandLine
		data["parent_name"] = p.ParentName
		data["parent_pid"] = p.ParentPid
		data["user"] = p.User
		data["hash"] = p.Hash
		data["session_id"] = p.SessionId

	case *pb.Event_Hash:
		h := e.Hash
		data["file_path"] = h.FilePath
		data["md5"] = h.Md5
		data["sha1"] = h.Sha1
		data["sha256"] = h.Sha256
		data["file_size"] = h.FileSize
		data["process_name"] = h.ProcessName
		data["pid"] = h.Pid
	}

	return data
}

func (y *YaraEngine) eventToText(eventData map[string]interface{}) string {
	var parts []string

	if name, ok := eventData["name"].(string); ok {
		parts = append(parts, name)
	}
	if commandLine, ok := eventData["command_line"].(string); ok {
		parts = append(parts, commandLine)
	}
	if processName, ok := eventData["process_name"].(string); ok {
		parts = append(parts, processName)
	}

	return strings.Join(parts, " ")
}

func NewHeuristicEngine() *HeuristicEngine {
	return &HeuristicEngine{
		rules:   []HeuristicRule{},
		enabled: true,
	}
}

func (h *HeuristicEngine) LoadRules() error {
	log.Println("Loading heuristic rules...")

	rules := []HeuristicRule{
		{
			ID:          "heuristic_001",
			Name:        "High Frequency Process Creation",
			Description: "Detects unusually high frequency of process creation",
			Category:    "process_creation",
			Threshold:   10.0,
			TimeWindow:  60,
			CheckFunc: func(data map[string]interface{}) float64 {
				// Simplified heuristic - would need time-series data for real implementation
				if name, ok := data["name"].(string); ok {
					if strings.Contains(strings.ToLower(name), "powershell") {
						return 8.0 // Weight higher for suspicious processes
					}
					return 1.0
				}
				return 0.0
			},
		},
		{
			ID:          "heuristic_002",
			Name:        "Unusual Network Activity",
			Description: "Detects unusual network connection patterns",
			Category:    "network_connection",
			Threshold:   5.0,
			TimeWindow:  300,
			CheckFunc: func(data map[string]interface{}) float64 {
				if remotePort, ok := data["remote_port"].(int32); ok {
					// Weight higher for suspicious ports
					if remotePort == 4444 || remotePort == 1337 || remotePort == 9999 {
						return 9.0
					}
					if remotePort > 10000 {
						return 5.0
					}
					return 1.0
				}
				return 0.0
			},
		},
		{
			ID:          "heuristic_003",
			Name:        "Anomalous Resource Usage",
			Description: "Detects anomalous CPU or memory usage patterns",
			Category:    "resource_usage",
			Threshold:   7.0,
			TimeWindow:  120,
			CheckFunc: func(data map[string]interface{}) float64 {
				score := 0.0

				if cpu, ok := data["cpu_percent"].(float64); ok {
					if cpu > 80 {
						score += 5.0
					} else if cpu > 50 {
						score += 2.0
					}
				}

				if memory, ok := data["memory_bytes"].(int64); ok {
					memoryMB := memory / (1024 * 1024)
					if memoryMB > 1024 { // > 1GB
						score += 4.0
					} else if memoryMB > 512 { // > 512MB
						score += 2.0
					}
				}

				return score
			},
		},
	}

	h.rules = rules
	log.Printf("Loaded %d heuristic rules", len(h.rules))
	return nil
}

func (h *HeuristicEngine) EvaluateEvent(ctx context.Context, event *pb.Event) ([]Alert, error) {
	if !h.enabled {
		return nil, nil
	}

	var alerts []Alert
	eventData := h.eventToMap(event)

	for _, rule := range h.rules {
		if h.matchesCategory(rule, event) {
			score := rule.CheckFunc(eventData)
			if score >= rule.Threshold {
				alert := Alert{
					ID:          fmt.Sprintf("heuristic_%s_%s_%d", rule.ID, event.HostId, time.Now().Unix()),
					RuleID:      rule.ID,
					RuleTitle:   rule.Name,
					Severity:    h.calculateSeverity(score, rule.Threshold),
					Description: fmt.Sprintf("%s (Score: %.1f, Threshold: %.1f)", rule.Description, score, rule.Threshold),
					HostID:      event.HostId,
					EventID:     event.EventId,
					Timestamp:   time.Now(),
					EventData:   eventData,
					Category:    rule.Category,
					Tags:        []string{"heuristic", "anomaly"},
					Status:      "new",
				}
				alerts = append(alerts, alert)
			}
		}
	}

	return alerts, nil
}

func (h *HeuristicEngine) matchesCategory(rule HeuristicRule, event *pb.Event) bool {
	switch rule.Category {
	case "process_creation":
		return event.EventType == pb.EventType_EVENT_TYPE_PROCESS
	case "network_connection":
		return event.EventType == pb.EventType_EVENT_TYPE_NETWORK
	case "resource_usage":
		return event.EventType == pb.EventType_EVENT_TYPE_RESOURCE
	default:
		return false
	}
}

func (h *HeuristicEngine) calculateSeverity(score, threshold float64) string {
	ratio := score / threshold
	if ratio >= 2.0 {
		return "critical"
	} else if ratio >= 1.5 {
		return "high"
	} else if ratio >= 1.0 {
		return "medium"
	}
	return "low"
}

func (h *HeuristicEngine) eventToMap(event *pb.Event) map[string]interface{} {
	data := make(map[string]interface{})

	data["event_id"] = event.EventId
	data["host_id"] = event.HostId
	data["event_type"] = event.EventType.String()

	switch e := event.EventData.(type) {
	case *pb.Event_Process:
		p := e.Process
		data["pid"] = p.Pid
		data["name"] = p.Name
		data["path"] = p.Path
		data["command_line"] = p.CommandLine

	case *pb.Event_Network:
		n := e.Network
		data["pid"] = n.Pid
		data["process_name"] = n.ProcessName
		data["remote_port"] = n.RemotePort

	case *pb.Event_Resource:
		r := e.Resource
		data["pid"] = r.Pid
		data["process_name"] = r.ProcessName
		data["cpu_percent"] = r.CpuPercent
		data["memory_bytes"] = r.MemoryBytes
	}

	return data
}
