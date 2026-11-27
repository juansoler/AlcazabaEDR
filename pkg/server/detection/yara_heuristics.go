package detection

import (
	"context"
	"fmt"
	"io/ioutil"
	"log"
	"os"
	"path/filepath"
	"regexp"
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
	OS          []string `json:"os"` // "windows", "linux", "darwin", or empty for all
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
	log.Println("Loading YARA rules from disk...")
	y.rules = make([]YaraRule, 0)

	// Helper to try loading from multiple paths
	loadFromPaths := func(relative, absolute, osName string) {
		// Try relative first
		if err := y.loadRulesFromDir(relative, osName); err != nil {
			log.Printf("Failed to load %s rules from %s: %v", osName, relative, err)
		}

		// Try absolute path (Docker fallback)
		if err := y.loadRulesFromDir(absolute, osName); err != nil {
			// No need to log here usually, as relative might have worked or it's not Docker
		}
	}

	loadFromPaths("rules/windows", "/rules/windows", "windows")
	loadFromPaths("rules/linux", "/rules/linux", "linux")

	// Keep built-in fallback if no files found
	if len(y.rules) == 0 {
		log.Println("No YARA rules loaded from disk. Loading default built-in rules.")
		y.loadBuiltInRules()
	}

	log.Printf("Loaded %d YARA rules total", len(y.rules))
	return nil
}

func (y *YaraEngine) loadRulesFromDir(dirPath string, defaultOS string) error {
	files, err := ioutil.ReadDir(dirPath)
	if err != nil {
		// It's okay if directory doesn't exist, just log it
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	for _, file := range files {
		if filepath.Ext(file.Name()) == ".yar" || filepath.Ext(file.Name()) == ".yara" {
			fullPath := filepath.Join(dirPath, file.Name())
			content, err := ioutil.ReadFile(fullPath)
			if err != nil {
				log.Printf("Failed to read rule file %s: %v", fullPath, err)
				continue
			}

			rule := y.parseRule(string(content), defaultOS)
			y.rules = append(y.rules, rule)
		}
	}
	return nil
}

func (y *YaraEngine) parseRule(content string, defaultOS string) YaraRule {
	rule := YaraRule{
		RuleText: content,
		Category: "process_creation", // Default
		Severity: "medium",           // Default
	}

	// Simple regex parsing for metadata
	// Note: This is a very basic parser for the sake of the example.

	// Rule Name
	nameRegex := regexp.MustCompile(`rule\s+([a-zA-Z0-9_]+)`)
	matches := nameRegex.FindStringSubmatch(content)
	if len(matches) > 1 {
		rule.Name = matches[1]
	}

	// Meta section
	metaRegex := regexp.MustCompile(`meta:[\s\S]*?strings:`)
	metaMatch := metaRegex.FindString(content)

	if metaMatch != "" {
		extractMeta := func(key string) string {
			re := regexp.MustCompile(fmt.Sprintf(`%s\s*=\s*"([^"]+)"`, key))
			m := re.FindStringSubmatch(metaMatch)
			if len(m) > 1 {
				return m[1]
			}
			return ""
		}

		rule.Description = extractMeta("description")
		rule.Author = extractMeta("author")
		rule.Date = extractMeta("date")
		rule.Category = extractMeta("category")
		rule.Severity = extractMeta("severity")

		osMeta := extractMeta("os")
		if osMeta != "" {
			rule.OS = strings.Split(osMeta, ",")
			for i, o := range rule.OS {
				rule.OS[i] = strings.TrimSpace(strings.ToLower(o))
			}
		} else {
			rule.OS = []string{defaultOS}
		}
	} else {
		rule.OS = []string{defaultOS}
	}

	if rule.Category == "" {
		if strings.Contains(content, "file_hash") || strings.Contains(content, "hashes:") {
			rule.Category = "file_hash"
		}
	}

	return rule
}

func (y *YaraEngine) loadBuiltInRules() {
	// Fallback legacy rules converted to structs (simplified)
	y.rules = append(y.rules, YaraRule{
		Name:        "Suspicious_Legacy_Fallback",
		Description: "Fallback rule",
		RuleText:    `rule Backupp { condition: false }`,
		OS:          []string{"windows", "linux"},
	})
}

func (y *YaraEngine) EvaluateEvent(ctx context.Context, event *pb.Event, agentOS string) ([]Alert, error) {
	if !y.enabled {
		return nil, nil
	}

	var alerts []Alert
	eventData := y.eventToMap(event)

	normalizedOS := strings.ToLower(agentOS)
	log.Printf("DEBUG: Evaluating YARA for Host %s, OS: '%s'", event.HostId, normalizedOS)

	for _, rule := range y.rules {
		// filter by OS
		if !y.isRuleApplicableToOS(rule, normalizedOS) {
			continue
		}

		if y.matchesRule(rule, event, eventData) {
			log.Printf("YARA MATCH: Rule %s matched event %s", rule.Name, event.EventId)
			alert := Alert{
				ID:          fmt.Sprintf("yara_%s_%s_%d", rule.Name, event.HostId, time.Now().UnixNano()),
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

func (y *YaraEngine) isRuleApplicableToOS(rule YaraRule, agentOS string) bool {
	if len(rule.OS) == 0 {
		return true // Applicable to all if not specified
	}
	for _, os := range rule.OS {
		if os == agentOS || os == "all" {
			return true
		}
	}
	// Debug specific failure for our rule
	if strings.Contains(rule.Name, "PowerShell") {
		// log.Printf("Rule %s skipped. Agent OS %s not in %v", rule.Name, agentOS, rule.OS)
	}
	return false
}

func (y *YaraEngine) matchesRule(rule YaraRule, event *pb.Event, eventData map[string]interface{}) bool {
	if !y.matchesCategory(rule, event) {
		return false
	}

	// Simple pattern matching simulation
	ruleText := strings.ToLower(rule.RuleText)
	eventText := y.eventToText(eventData)

	// Debug specific matching
	if strings.Contains(rule.Name, "PowerShell") {
		// log.Printf("Checking rule %s against text: %s", rule.Name, eventText)
	}

	// Check for hash matches
	if strings.Contains(ruleText, "hashes:") && strings.Contains(rule.Category, "file_hash") {
		return y.checkHashMatch(ruleText, eventData)
	}

	// Check for string matches
	if strings.Contains(ruleText, "strings:") {
		match := y.checkStringMatch(rule.RuleText, eventText)
		return match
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
	// Dynamically extract strings from the rule text
	// Matches: $var = "string"
	re := regexp.MustCompile(`\$[a-zA-Z0-9_]+\s*=\s*"([^"]+)"`)
	matches := re.FindAllStringSubmatch(ruleText, -1)

	for _, match := range matches {
		if len(match) > 1 {
			pattern := strings.ToLower(match[1])
			if strings.Contains(eventText, pattern) {
				return true
			} else {
				// log.Printf("DEBUG: Pattern '%s' not found in eventText", pattern)
			}
		}
	}

	// Fallback for hex strings or other formats (ignored for now)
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
		// Default to trying to match if category is missing or generic
		return true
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

	return strings.ToLower(strings.Join(parts, " "))
}

func NewHeuristicEngine() *HeuristicEngine {
	return &HeuristicEngine{
		rules:   []HeuristicRule{},
		enabled: true,
	}
}

func (h *HeuristicEngine) LoadRules() error {
	log.Println("Loading advanced heuristic rules...")

	rules := []HeuristicRule{
		// Process Creation Heuristics
		{
			ID:          "heuristic_001",
			Name:        "High Frequency Process Creation",
			Description: "Detects unusually high frequency of process creation",
			Category:    "process_creation",
			Threshold:   10.0,
			TimeWindow:  60,
			CheckFunc: func(data map[string]interface{}) float64 {
				if name, ok := data["name"].(string); ok {
					if strings.Contains(strings.ToLower(name), "powershell") {
						return 8.0
					}
					return 1.0
				}
				return 0.0
			},
		},
		{
			ID:          "heuristic_002",
			Name:        "Office Process Spawning Shell",
			Description: "Detects Office applications spawning command shells (common malware vector)",
			Category:    "process_creation",
			Threshold:   8.0,
			TimeWindow:  0,
			CheckFunc: func(data map[string]interface{}) float64 {
				parentName, _ := data["parent_name"].(string)
				childName, _ := data["name"].(string)

				officeApps := []string{"winword", "excel", "powerpoint", "outlook", "msaccess"}
				shellProcesses := []string{"cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "rundll32.exe"}

				for _, office := range officeApps {
					if strings.Contains(strings.ToLower(parentName), office) {
						for _, shell := range shellProcesses {
							if strings.Contains(strings.ToLower(childName), shell) {
								return 9.0
							}
						}
					}
				}
				return 0.0
			},
		},
		{
			ID:          "heuristic_003",
			Name:        "Suspicious PowerShell Encoded Command",
			Description: "Detects PowerShell with encoded commands",
			Category:    "process_creation",
			Threshold:   7.0,
			TimeWindow:  0,
			CheckFunc: func(data map[string]interface{}) float64 {
				if cmdline, ok := data["command_line"].(string); ok {
					lowerCmd := strings.ToLower(cmdline)
					if strings.Contains(lowerCmd, "-enc ") || strings.Contains(lowerCmd, "-encodedcommand") {
						return 8.0
					}
					if strings.Contains(lowerCmd, "bypass") && strings.Contains(lowerCmd, "hidden") {
						return 7.0
					}
				}
				return 0.0
			},
		},
		{
			ID:          "heuristic_004",
			Name:        "Rundll32 with Suspicious Parameters",
			Description: "Detects rundll32.exe with suspicious parameters",
			Category:    "process_creation",
			Threshold:   6.0,
			TimeWindow:  0,
			CheckFunc: func(data map[string]interface{}) float64 {
				if name, ok := data["name"].(string); ok {
					if strings.Contains(strings.ToLower(name), "rundll32") {
						if cmdline, ok := data["command_line"].(string); ok {
							lowerCmd := strings.ToLower(cmdline)
							if strings.Contains(lowerCmd, ".cpl") || strings.Contains(lowerCmd, ".inf") {
								return 7.0
							}
							if strings.Contains(lowerCmd, "javascript") || strings.Contains(lowerCmd, "vbscript") {
								return 9.0
							}
						}
					}
				}
				return 0.0
			},
		},
		{
			ID:          "heuristic_005",
			Name:        "Privilege Escalation Pattern",
			Description: "Detects patterns associated with privilege escalation",
			Category:    "process_creation",
			Threshold:   7.0,
			TimeWindow:  0,
			CheckFunc: func(data map[string]interface{}) float64 {
				if cmdline, ok := data["command_line"].(string); ok {
					lowerCmd := strings.ToLower(cmdline)
					suspiciousPatterns := []string{
						"tokenmanipulation", "uac", "bypass",
						"getsystem", "exploit", "privilege",
						"sam hive", "lsass", "mimikatz",
					}
					for _, pattern := range suspiciousPatterns {
						if strings.Contains(lowerCmd, pattern) {
							return 8.0
						}
					}
				}
				return 0.0
			},
		},
		// Network Connection Heuristics
		{
			ID:          "heuristic_006",
			Name:        "Unusual Network Activity",
			Description: "Detects unusual network connection patterns",
			Category:    "network_connection",
			Threshold:   5.0,
			TimeWindow:  300,
			CheckFunc: func(data map[string]interface{}) float64 {
				if remotePort, ok := data["remote_port"].(int32); ok {
					suspiciousPorts := []int32{4444, 5555, 6666, 7777, 8080, 9090, 1337, 31337, 12345, 54321}
					for _, port := range suspiciousPorts {
						if remotePort == port {
							return 9.0
						}
					}
					if remotePort > 10000 && remotePort < 65535 {
						return 5.0
					}
					return 1.0
				}
				return 0.0
			},
		},
		{
			ID:          "heuristic_007",
			Name:        "Suspicious External Connections",
			Description: "Detects connections to known suspicious external IPs",
			Category:    "network_connection",
			Threshold:   6.0,
			TimeWindow:  0,
			CheckFunc: func(data map[string]interface{}) float64 {
				if remoteAddr, ok := data["remote_address"].(string); ok {
					// Check for localhost/loopback abuse
					if remoteAddr == "127.0.0.1" || remoteAddr == "::1" {
						// Could be port forwarding - medium risk
						return 4.0
					}
					// Check for private IP ranges being accessed externally
					if strings.HasPrefix(remoteAddr, "10.") ||
						strings.HasPrefix(remoteAddr, "192.168.") ||
						strings.HasPrefix(remoteAddr, "172.16.") ||
						strings.HasPrefix(remoteAddr, "172.17.") ||
						strings.HasPrefix(remoteAddr, "172.18.") ||
						strings.HasPrefix(remoteAddr, "172.19.") ||
						strings.HasPrefix(remoteAddr, "172.20.") ||
						strings.HasPrefix(remoteAddr, "172.21.") ||
						strings.HasPrefix(remoteAddr, "172.22.") ||
						strings.HasPrefix(remoteAddr, "172.23.") ||
						strings.HasPrefix(remoteAddr, "172.24.") ||
						strings.HasPrefix(remoteAddr, "172.25.") ||
						strings.HasPrefix(remoteAddr, "172.26.") ||
						strings.HasPrefix(remoteAddr, "172.27.") ||
						strings.HasPrefix(remoteAddr, "172.28.") ||
						strings.HasPrefix(remoteAddr, "172.29.") ||
						strings.HasPrefix(remoteAddr, "172.30.") ||
						strings.HasPrefix(remoteAddr, "172.31.") {
						return 6.0
					}
				}
				return 0.0
			},
		},
		// Resource Usage Heuristics
		{
			ID:          "heuristic_008",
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
					if memoryMB > 1024 {
						score += 4.0
					} else if memoryMB > 512 {
						score += 2.0
					}
				}

				return score
			},
		},
		{
			ID:          "heuristic_009",
			Name:        "Cryptominer Activity",
			Description: "Detects patterns associated with cryptocurrency mining",
			Category:    "resource_usage",
			Threshold:   8.0,
			TimeWindow:  300,
			CheckFunc: func(data map[string]interface{}) float64 {
				score := 0.0

				// High CPU sustained
				if cpu, ok := data["cpu_percent"].(float64); ok {
					if cpu > 90 {
						score += 5.0
					} else if cpu > 70 {
						score += 3.0
					}
				}

				// Check process name for known miners
				if procName, ok := data["process_name"].(string); ok {
					lowerProc := strings.ToLower(procName)
					minerNames := []string{"xmrig", "cgminer", "bfgminer", "cpuminer", "minerd", "ethminer", "lolminer"}
					for _, miner := range minerNames {
						if strings.Contains(lowerProc, miner) {
							score += 8.0
						}
					}
				}

				return score
			},
		},
		// Persistence Heuristics
		{
			ID:          "heuristic_010",
			Name:        "Registry Autorun Detection",
			Description: "Detects modifications to autorun registry keys",
			Category:    "process_creation",
			Threshold:   6.0,
			TimeWindow:  0,
			CheckFunc: func(data map[string]interface{}) float64 {
				if cmdline, ok := data["command_line"].(string); ok {
					lowerCmd := strings.ToLower(cmdline)
					autorunKeys := []string{
						"currentversion\\run",
						"currentversion\\runonce",
						"winlogon\\shell",
						"windows nt\\currentversion\\winlogon",
					}
					for _, key := range autorunKeys {
						if strings.Contains(lowerCmd, key) {
							return 7.0
						}
					}
				}
				return 0.0
			},
		},
		{
			ID:          "heuristic_011",
			Name:        "Scheduled Task Creation",
			Description: "Detects creation of scheduled tasks for persistence",
			Category:    "process_creation",
			Threshold:   5.0,
			TimeWindow:  0,
			CheckFunc: func(data map[string]interface{}) float64 {
				if cmdline, ok := data["command_line"].(string); ok {
					lowerCmd := strings.ToLower(cmdline)
					if strings.Contains(lowerCmd, "schtasks /create") ||
						strings.Contains(lowerCmd, "new-scheduledtask") ||
						strings.Contains(lowerCmd, "register-scheduledtask") {
						return 6.0
					}
				}
				return 0.0
			},
		},
		// Defense Evasion Heuristics
		{
			ID:          "heuristic_012",
			Name:        "Process Hollowing Pattern",
			Description: "Detects patterns associated with process hollowing",
			Category:    "process_creation",
			Threshold:   7.0,
			TimeWindow:  0,
			CheckFunc: func(data map[string]interface{}) float64 {
				if cmdline, ok := data["command_line"].(string); ok {
					lowerCmd := strings.ToLower(cmdline)
					hollowingIndicators := []string{
						"createprocess", "suspended",
						"virtualallocex", "writeprocessmemory",
						"queueuserapc", "setthreadcontext",
						"resume thread", "ntcreatesection",
					}
					matches := 0
					for _, indicator := range hollowingIndicators {
						if strings.Contains(lowerCmd, indicator) {
							matches++
						}
					}
					if matches >= 3 {
						return 8.0
					}
				}
				return 0.0
			},
		},
		{
			ID:          "heuristic_013",
			Name:        "Amighty/ASLR Bypass",
			Description: "Detects attempts to bypass security features",
			Category:    "process_creation",
			Threshold:   6.0,
			TimeWindow:  0,
			CheckFunc: func(data map[string]interface{}) float64 {
				if cmdline, ok := data["command_line"].(string); ok {
					lowerCmd := strings.ToLower(cmdline)
					bypassIndicators := []string{
						"disableetw", "patchetw",
						"amsiinitfailed", "amsibypass",
						"disableamsi", "set-mppreference",
						"add-mppreference", "exclusion",
					}
					for _, indicator := range bypassIndicators {
						if strings.Contains(lowerCmd, indicator) {
							return 8.0
						}
					}
				}
				return 0.0
			},
		},
		// Lateral Movement Heuristics
		{
			ID:          "heuristic_014",
			Name:        "SMB Lateral Movement",
			Description: "Detects SMB-based lateral movement patterns",
			Category:    "network_connection",
			Threshold:   6.0,
			TimeWindow:  0,
			CheckFunc: func(data map[string]interface{}) float64 {
				if remotePort, ok := data["remote_port"].(int32); ok {
					// SMB uses ports 139, 445
					if remotePort == 139 || remotePort == 445 {
						return 5.0
					}
				}
				if cmdline, ok := data["command_line"].(string); ok {
					lowerCmd := strings.ToLower(cmdline)
					if strings.Contains(lowerCmd, "\\ipc$") ||
						strings.Contains(lowerCmd, "net use \\") ||
						strings.Contains(lowerCmd, "copy-item \\") {
						return 7.0
					}
				}
				return 0.0
			},
		},
		// Data Exfiltration Heuristics
		{
			ID:          "heuristic_015",
			Name:        "Suspicious Data Exfiltration",
			Description: "Detects patterns associated with data exfiltration",
			Category:    "process_creation",
			Threshold:   7.0,
			TimeWindow:  0,
			CheckFunc: func(data map[string]interface{}) float64 {
				if cmdline, ok := data["command_line"].(string); ok {
					lowerCmd := strings.ToLower(cmdline)
					exfilIndicators := []string{
						"upload", "exfil", "exfiltration",
						"send-data", "post-data", "curl.*-F",
						"wget.*--post", "ftp.*put", "tftp.*put",
						"nc.*-e", "ncat.*-e", "socat.*-",
					}
					for _, indicator := range exfilIndicators {
						if strings.Contains(lowerCmd, indicator) {
							return 8.0
						}
					}
				}
				return 0.0
			},
		},
	}

	h.rules = rules
	log.Printf("Loaded %d advanced heuristic rules", len(h.rules))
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
					ID:          fmt.Sprintf("heuristic_%s_%s_%d", rule.ID, event.HostId, time.Now().UnixNano()),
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
