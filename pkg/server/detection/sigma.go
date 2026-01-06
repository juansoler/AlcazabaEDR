package detection

import (
	"context"
	"fmt"
	"log"
	"regexp"
	"strings"
	"time"

	pb "sentinel/pkg/common"
)

type SigmaRule struct {
	ID             string                 `json:"id"`
	Title          string                 `json:"title"`
	Description    string                 `json:"description"`
	Level          string                 `json:"level"`
	Status         string                 `json:"status"`
	Author         string                 `json:"author"`
	Date           string                 `json:"date"`
	Modified       string                 `json:"modified"`
	Log            SigmaLog               `json:"logsource"`
	Detection      SigmaDetection         `json:"detection"`
	Falsepositives []string               `json:"falsepositives"`
	Tags           []string               `json:"tags"`
	Raw            map[string]interface{} `json:"-"`
}

type SigmaLog struct {
	Category   string `json:"category"`
	Product    string `json:"product"`
	Service    string `json:"service"`
	Definition string `json:"definition"`
}

type SigmaDetection struct {
	Condition string                 `json:"condition"`
	Selectors map[string]interface{} `json:"selectors"`
	Timeframe string                 `json:"timeframe"`
}

type DetectionEngine struct {
	sigmaRules  []SigmaRule
	enabled     bool
	lastCompile time.Time
}

type Alert struct {
	ID             string                 `json:"id"`
	RuleID         string                 `json:"rule_id"`
	RuleTitle      string                 `json:"rule_title"`
	Severity       string                 `json:"severity"`
	Description    string                 `json:"description"`
	HostID         string                 `json:"host_id"`
	EventID        string                 `json:"event_id"`
	Timestamp      time.Time              `json:"timestamp"`
	EventData      map[string]interface{} `json:"event_data"`
	Category       string                 `json:"category"`
	Tags           []string               `json:"tags"`
	FalsePositives []string               `json:"false_positives"`
	Status         string                 `json:"status"`
}

func NewDetectionEngine() *DetectionEngine {
	return &DetectionEngine{
		sigmaRules:  make([]SigmaRule, 0),
		enabled:     true,
		lastCompile: time.Now(),
	}
}

func (d *DetectionEngine) LoadSigmaRules() error {
	log.Println("Loading built-in Sigma rules for EDR...")

	// Comprehensive EDR-specific Sigma rules
	rules := []SigmaRule{
		// EDR-001 to EDR-005 (existing rules)
		{
			ID:          "edr-001",
			Title:       "Suspicious Process Creation",
			Description: "Detects creation of suspicious processes with common attack patterns",
			Level:       "high",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/01",
			Modified:    "2024/01/01",
			Log: SigmaLog{
				Category: "process_creation",
				Product:  "windows",
				Service:  "security",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"suspicious_image": []string{
						"*\\powershell.exe*",
						"*\\cmd.exe*",
						"*\\wscript.exe*",
						"*\\cscript.exe*",
						"*\\rundll32.exe*",
					},
					"suspicious_args": []string{
						"-enc *",
						"-nop *",
						"*bypass*",
						"*downloadstring*",
					},
				},
				Condition: "suspicious_image and suspicious_args",
			},
			Tags: []string{"attack.execution", "attack.t1059.001"},
		},
		// New detection rules
		{
			ID:          "edr-006",
			Title:       "Ransomware File Activity",
			Description: "Detects mass file encryption typical of ransomware attacks",
			Level:       "critical",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/06",
			Modified:    "2024/01/06",
			Log: SigmaLog{
				Category: "file_activity",
				Product:  "windows",
				Service:  "filesystem",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"ransomware_extensions": []string{
						"*.locked",
						"*.encrypted",
						"*.crypt",
						"*.ransom",
						"*.wnry",
						"*.crypted",
						"*.locky",
					},
				},
				Condition: "ransomware_extensions",
			},
			Tags: []string{"attack.impact", "attack.t1486"},
		},
		{
			ID:          "edr-007",
			Title:       "Credential Dumping Activity",
			Description: "Detects tools and techniques commonly used for credential dumping",
			Level:       "critical",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/06",
			Modified:    "2024/01/06",
			Log: SigmaLog{
				Category: "process_creation",
				Product:  "windows",
				Service:  "security",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"credential_tools": []string{
						"*mimikatz*",
						"*procdump*",
						"*lsass*",
						"*pypykatz*",
						"*credential*",
						"*sekurlsa*",
						"*dumping*",
					},
				},
				Condition: "credential_tools",
			},
			Tags: []string{"attack.credential_access", "attack.t1003"},
		},
		{
			ID:          "edr-008",
			Title:       "Lateral Movement - WMIExec",
			Description: "Detects WMI-based lateral movement techniques",
			Level:       "high",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/06",
			Modified:    "2024/01/06",
			Log: SigmaLog{
				Category: "process_creation",
				Product:  "windows",
				Service:  "security",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"wmi_process": []string{
						"*wmic*",
						"*wmiexec*",
						"*impacket*",
					},
					"lateral_movement_args": []string{
						"*process*call*",
						"*shadow*copy*",
						"*create*",
					},
				},
				Condition: "wmi_process",
			},
			Tags: []string{"attack.lateral_movement", "attack.t1021.003"},
		},
		{
			ID:          "edr-009",
			Title:       "Suspicious Scheduled Task Creation",
			Description: "Detects creation of scheduled tasks for persistence",
			Level:       "medium",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/06",
			Modified:    "2024/01/06",
			Log: SigmaLog{
				Category: "scheduled_task",
				Product:  "windows",
				Service:  "task_scheduler",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"suspicious_task_names": []string{
						"*update*",
						"*backup*",
						"*sync*",
						"*cleaner*",
						"*maintenance*",
						"*adobe*",
						"*google*",
						"*office*",
					},
				},
				Condition: "suspicious_task_names",
			},
			Tags: []string{"attack.persistence", "attack.t1053"},
		},
		{
			ID:          "edr-010",
			Title:       "DNS Tunneling Detection",
			Description: "Detects potential DNS tunneling activity",
			Level:       "high",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/06",
			Modified:    "2024/01/06",
			Log: SigmaLog{
				Category: "network_connection",
				Product:  "windows",
				Service:  "dns",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"suspicious_dns": []string{
						"*.dns*.com",
						"*.dns*.net",
						"*.dns*.org",
						"*dns*tunnel*",
						"*exfil*",
						"*long-domain*",
					},
				},
				Condition: "suspicious_dns",
			},
			Tags: []string{"attack.command_and_control", "attack.t1071.004"},
		},
		{
			ID:          "edr-011",
			Title:       "DLL Search Order Hijacking",
			Description: "Detects DLL search order hijacking techniques",
			Level:       "medium",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/06",
			Modified:    "2024/01/06",
			Log: SigmaLog{
				Category: "dll_loading",
				Product:  "windows",
				Service:  "security",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"suspicious_dll": []string{
						"*verclsid*",
						"*setupapi*",
						"*cryptsp*",
						"*samlib*",
						"*winhttp*",
					},
				},
				Condition: "suspicious_dll",
			},
			Tags: []string{"attack.defense_evasion", "attack.t1578"},
		},
		{
			ID:          "edr-012",
			Title:       "PowerShell AMSI Bypass",
			Description: "Detects attempts to bypass AMSI scanning",
			Level:       "high",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/06",
			Modified:    "2024/01/06",
			Log: SigmaLog{
				Category: "process_creation",
				Product:  "windows",
				Service:  "security",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"amsi_bypass": []string{
						"*amsiInitFailed*",
						"*[Ref].Assembly.GetType*",
						"*SecurityException*",
						"*s%AmsiScanBuffer*",
					},
				},
				Condition: "amsi_bypass",
			},
			Tags: []string{"attack.defense_evasion", "attack.t1562"},
		},
		{
			ID:          "edr-013",
			Title:       "Browser Credential Theft",
			Description: "Detects processes accessing browser credential storage",
			Level:       "high",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/06",
			Modified:    "2024/01/06",
			Log: SigmaLog{
				Category: "file_access",
				Product:  "windows",
				Service:  "security",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"browser_paths": []string{
						"*Chrome*",
						"*Firefox*",
						"*Edge*",
						"*Opera*",
						"*Browser*",
					},
					"credential_files": []string{
						"*Login*",
						"*Key4*",
						"*Key3*",
						"*WebData*",
						"*cookies*",
					},
				},
				Condition: "browser_paths and credential_files",
			},
			Tags: []string{"attack.credential_access", "attack.t1555"},
		},
		{
			ID:          "edr-014",
			Title:       "Suspicious Explorer Child Process",
			Description: "Detects unusual child processes spawned by explorer.exe",
			Level:       "medium",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/06",
			Modified:    "2024/01/06",
			Log: SigmaLog{
				Category: "process_creation",
				Product:  "windows",
				Service:  "security",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"explorer_parent": []string{
						"explorer.exe",
					},
					"suspicious_children": []string{
						"cmd.exe",
						"powershell.exe",
						"wscript.exe",
						"cscript.exe",
						"rundll32.exe",
						"mshta.exe",
						"regsvr32.exe",
					},
				},
				Condition: "explorer_parent and suspicious_children",
			},
			Tags: []string{"attack.execution", "attack.t1059"},
		},
		{
			ID:          "edr-015",
			Title:       "High Frequency File Deletion",
			Description: "Detects mass file deletion indicating potential data destruction",
			Level:       "critical",
			Status:      "stable",
			Author:      "Sentinel EDR Team",
			Date:        "2024/01/06",
			Modified:    "2024/01/06",
			Log: SigmaLog{
				Category: "file_activity",
				Product:  "windows",
				Service:  "filesystem",
			},
			Detection: SigmaDetection{
				Selectors: map[string]interface{}{
					"destructive_tools": []string{
						"*del*",
						"*rm*",
						"*format*",
						"*cipher*",
						"*vssadmin*",
						"*wbadmin*",
					},
				},
				Condition: "destructive_tools",
			},
			Tags: []string{"attack.impact", "attack.t1485"},
		},
	}

	d.sigmaRules = rules
	d.lastCompile = time.Now()

	log.Printf("Loaded %d Sigma rules", len(d.sigmaRules))
	return nil
}

func (d *DetectionEngine) EvaluateEvent(ctx context.Context, event *pb.Event) ([]Alert, error) {
	if !d.enabled {
		return nil, nil
	}

	var alerts []Alert
	eventData := d.eventToMap(event)

	for _, rule := range d.sigmaRules {
		alert, err := d.evaluateRule(rule, event, eventData)
		if err != nil {
			log.Printf("Error evaluating rule %s: %v", rule.ID, err)
			continue
		}
		if alert != nil {
			alerts = append(alerts, *alert)
		}
	}

	return alerts, nil
}

func (d *DetectionEngine) evaluateRule(rule SigmaRule, event *pb.Event, eventData map[string]interface{}) (*Alert, error) {
	if !d.matchesLogSource(rule, event) {
		return nil, nil
	}

	matched := d.evaluateCondition(rule.Detection, eventData)
	if !matched {
		return nil, nil
	}

	alert := &Alert{
		ID:             fmt.Sprintf("alert_%s_%s_%d", rule.ID, event.HostId, time.Now().Unix()),
		RuleID:         rule.ID,
		RuleTitle:      rule.Title,
		Severity:       rule.Level,
		Description:    rule.Description,
		HostID:         event.HostId,
		EventID:        event.EventId,
		Timestamp:      time.Now(),
		EventData:      eventData,
		Category:       rule.Log.Category,
		Tags:           rule.Tags,
		FalsePositives: rule.Falsepositives,
		Status:         "new",
	}

	return alert, nil
}

func (d *DetectionEngine) matchesLogSource(rule SigmaRule, event *pb.Event) bool {
	// Simple log source matching based on event type
	switch event.EventType {
	case pb.EventType_EVENT_TYPE_PROCESS:
		return rule.Log.Category == "process_creation"
	case pb.EventType_EVENT_TYPE_NETWORK:
		return rule.Log.Category == "network_connection"
	case pb.EventType_EVENT_TYPE_RESOURCE:
		return rule.Log.Category == "resource_usage"
	case pb.EventType_EVENT_TYPE_HASH:
		return rule.Log.Category == "file_hash"
	default:
		return false
	}
}

func (d *DetectionEngine) evaluateCondition(detection SigmaDetection, eventData map[string]interface{}) bool {
	if detection.Condition == "" {
		return false
	}

	// Simple condition evaluation
	conditions := strings.Fields(detection.Condition)

	for _, condition := range conditions {
		switch condition {
		case "and", "or":
			continue // Skip logical operators for now
		default:
			if selector, exists := detection.Selectors[condition]; exists {
				if !d.evaluateSelector(selector, eventData) {
					if strings.Contains(detection.Condition, " and ") {
						return false // All conditions must match for AND
					}
				}
			}
		}
	}

	// For simplicity, return true if any selector matches
	return true
}

func (d *DetectionEngine) evaluateSelector(selector interface{}, eventData map[string]interface{}) bool {
	switch s := selector.(type) {
	case []interface{}:
		for _, pattern := range s {
			if patternStr, ok := pattern.(string); ok {
				if d.matchesPattern(patternStr, eventData) {
					return true
				}
			}
		}
	case map[string]interface{}:
		for field, condition := range s {
			if d.evaluateFieldCondition(field, condition, eventData) {
				return true
			}
		}
	}
	return false
}

func (d *DetectionEngine) evaluateFieldCondition(field string, condition interface{}, eventData map[string]interface{}) bool {
	value, exists := eventData[field]
	if !exists {
		return false
	}

	condMap, ok := condition.(map[string]interface{})
	if !ok {
		return false
	}

	operator, ok := condMap["operator"].(string)
	if !ok {
		return false
	}

	threshold, ok := condMap["value"].(float64)
	if !ok {
		return false
	}

	switch operator {
	case ">":
		if val, ok := value.(float64); ok {
			return val > threshold
		}
	case "<":
		if val, ok := value.(float64); ok {
			return val < threshold
		}
	case "=":
		if val, ok := value.(float64); ok {
			return val == threshold
		}
	}

	return false
}

func (d *DetectionEngine) matchesPattern(pattern string, eventData map[string]interface{}) bool {
	// Remove wildcards and create regex
	regexPattern := strings.ReplaceAll(pattern, "*", ".*")
	regexPattern = strings.ReplaceAll(regexPattern, "?", ".")

	regex, err := regexp.Compile("(?i)" + regexPattern)
	if err != nil {
		log.Printf("Invalid regex pattern: %s", pattern)
		return false
	}

	// Check against relevant fields
	fields := []string{"name", "path", "command_line", "process_name", "local_address", "remote_address"}

	for _, field := range fields {
		if value, exists := eventData[field]; exists {
			if str, ok := value.(string); ok {
				if regex.MatchString(str) {
					return true
				}
			}
		}
	}

	return false
}

func (d *DetectionEngine) eventToMap(event *pb.Event) map[string]interface{} {
	data := make(map[string]interface{})

	data["event_id"] = event.EventId
	data["host_id"] = event.HostId
	data["event_type"] = event.EventType.String()
	data["timestamp"] = event.Timestamp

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

	case *pb.Event_Network:
		n := e.Network
		data["protocol"] = n.Protocol
		data["local_address"] = n.LocalAddress
		data["local_port"] = n.LocalPort
		data["remote_address"] = n.RemoteAddress
		data["remote_port"] = n.RemotePort
		data["state"] = n.State
		data["pid"] = n.Pid
		data["process_name"] = n.ProcessName
		data["remote"] = fmt.Sprintf("%s:%d", n.RemoteAddress, n.RemotePort)

	case *pb.Event_Resource:
		r := e.Resource
		data["pid"] = r.Pid
		data["process_name"] = r.ProcessName
		data["cpu_percent"] = r.CpuPercent
		data["memory_bytes"] = r.MemoryBytes
		data["thread_count"] = r.ThreadCount
		data["handle_count"] = r.HandleCount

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

func (d *DetectionEngine) GetRuleStats() map[string]int {
	stats := make(map[string]int)
	stats["total_rules"] = len(d.sigmaRules)

	severityCount := make(map[string]int)
	for _, rule := range d.sigmaRules {
		severityCount[rule.Level]++
	}

	stats["critical"] = severityCount["critical"]
	stats["high"] = severityCount["high"]
	stats["medium"] = severityCount["medium"]
	stats["low"] = severityCount["low"]

	return stats
}

func (d *DetectionEngine) Enable() {
	d.enabled = true
}

func (d *DetectionEngine) Disable() {
	d.enabled = false
}

func (d *DetectionEngine) IsEnabled() bool {
	return d.enabled
}
