package detection

import (
	"context"
	"fmt"
	"io/ioutil"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
	pb "sentinel/pkg/common"
)

func getSigmaRulesPath() string {
	if path := os.Getenv("SIGMA_RULES_PATH"); path != "" {
		return path
	}

	cwd, err := os.Getwd()
	if err == nil {
		rulesPath := filepath.Join(cwd, "rules", "sigma")
		if _, err := os.Stat(rulesPath); err == nil {
			return rulesPath
		}
	}

	execPath, err := os.Executable()
	if err == nil {
		execDir := filepath.Dir(execPath)
		rulesPath := filepath.Join(execDir, "rules", "sigma")
		if _, err := os.Stat(rulesPath); err == nil {
			return rulesPath
		}
	}

	return "rules/sigma"
}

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
	Category   string `json:"category,omitempty"`
	Product    string `json:"product,omitempty"`
	Service    string `json:"service,omitempty"`
	Definition string `json:"definition,omitempty"`
}

type SigmaDetection struct {
	Condition string                 `json:"condition,omitempty"`
	Selectors map[string]interface{} `json:"selectors,omitempty"`
	Timeframe string                 `json:"timeframe,omitempty"`
}

type DetectionEngine struct {
	sigmaRules  []SigmaRule
	enabled     bool
	lastCompile time.Time
}

type Alert struct {
	ID              string                 `json:"id"`
	RuleID          string                 `json:"rule_id"`
	RuleTitle       string                 `json:"rule_title"`
	Severity        string                 `json:"severity"`
	Description     string                 `json:"description"`
	HostID          string                 `json:"host_id"`
	EventID         string                 `json:"event_id"`
	Timestamp       time.Time              `json:"timestamp"`
	EventData       map[string]interface{} `json:"event_data"`
	Category        string                 `json:"category"`
	Tags            []string               `json:"tags"`
	FalsePositives  []string               `json:"false_positives"`
	Status          string                 `json:"status"`
	Score           float64                `json:"score,omitempty"`
	DetectionMethod string                 `json:"detection_method,omitempty"`
	DetectionType   string                 `json:"detection_type,omitempty"`
	MitreTechniques []string               `json:"mitre_techniques,omitempty"`
	Indicators      []string               `json:"indicators,omitempty"`
	ScoreBreakdown  *ScoreBreakdown        `json:"score_breakdown,omitempty"`
}

type ScoreBreakdown struct {
	BaseScore  float64       `json:"base_score"`
	FinalScore float64       `json:"final_score"`
	Factors    []ScoreFactor `json:"factors"`
}

type ScoreFactor struct {
	Name        string  `json:"name"`
	Weight      float64 `json:"weight"`
	Description string  `json:"description"`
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

	fileRules, err := d.loadSigmaRulesFromFiles()
	if err != nil {
		log.Printf("Warning: Could not load Sigma rules from files: %v", err)
	} else {
		rules = append(rules, fileRules...)
		log.Printf("Loaded %d Sigma rules from files", len(fileRules))
	}

	d.sigmaRules = rules
	d.lastCompile = time.Now()

	log.Printf("Loaded %d total Sigma rules", len(d.sigmaRules))
	return nil
}

func (d *DetectionEngine) loadSigmaRulesFromFiles() ([]SigmaRule, error) {
	var rules []SigmaRule

	rulesPath := getSigmaRulesPath()
	log.Printf("Loading Sigma rules from: %s", rulesPath)

	entries, err := os.ReadDir(rulesPath)
	if err != nil {
		if os.IsNotExist(err) {
			log.Printf("Sigma rules directory not found: %s", rulesPath)
			return rules, nil
		}
		return nil, fmt.Errorf("failed to read sigma rules directory: %w", err)
	}

	log.Printf("Found %d entries in sigma rules directory", len(entries))

	for _, entry := range entries {
		if entry.IsDir() {
			subRules, err := d.loadSigmaRulesFromDir(filepath.Join(rulesPath, entry.Name()))
			if err != nil {
				log.Printf("Error loading rules from %s: %v", entry.Name(), err)
				continue
			}
			rules = append(rules, subRules...)
		} else if filepath.Ext(entry.Name()) == ".yml" || filepath.Ext(entry.Name()) == ".yaml" {
			rule, err := d.loadSigmaRuleFromFile(filepath.Join(rulesPath, entry.Name()))
			if err != nil {
				log.Printf("Error loading rule %s: %v", entry.Name(), err)
				continue
			}
			if rule != nil {
				rules = append(rules, *rule)
			}
		}
	}

	return rules, nil
}

func (d *DetectionEngine) loadSigmaRulesFromDir(dirPath string) ([]SigmaRule, error) {
	var rules []SigmaRule

	entries, err := os.ReadDir(dirPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read directory %s: %w", dirPath, err)
	}

	for _, entry := range entries {
		if entry.IsDir() {
			subRules, err := d.loadSigmaRulesFromDir(filepath.Join(dirPath, entry.Name()))
			if err != nil {
				log.Printf("Error loading rules from %s: %v", entry.Name(), err)
				continue
			}
			rules = append(rules, subRules...)
		} else if filepath.Ext(entry.Name()) == ".yml" || filepath.Ext(entry.Name()) == ".yaml" {
			rule, err := d.loadSigmaRuleFromFile(filepath.Join(dirPath, entry.Name()))
			if err != nil {
				log.Printf("Error loading rule %s: %v", entry.Name(), err)
				continue
			}
			if rule != nil {
				rules = append(rules, *rule)
			}
		}
	}

	return rules, nil
}

func (d *DetectionEngine) loadSigmaRuleFromFile(filePath string) (*SigmaRule, error) {
	data, err := ioutil.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read file %s: %w", filePath, err)
	}

	var rule SigmaRule
	if err := yaml.Unmarshal(data, &rule); err != nil {
		return nil, fmt.Errorf("failed to parse YAML from %s: %w", filePath, err)
	}

	if rule.ID == "" {
		rule.ID = filepath.Base(filePath)
	}

	log.Printf("Loaded Sigma rule: %s (%s)", rule.Title, rule.ID)
	return &rule, nil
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
		ID:             fmt.Sprintf("alert_%s_%s_%d", rule.ID, event.HostId, time.Now().UnixNano()),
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

	parsedCondition := d.parseSigmaCondition(detection.Condition)

	for _, term := range parsedCondition.Terms {
		if term.Negated {
			if d.evaluateDetectionTerm(term, detection, eventData) {
				return false
			}
		} else {
			if !d.evaluateDetectionTerm(term, detection, eventData) {
				if parsedCondition.Operator == "and" {
					return false
				}
			}
		}
	}

	if parsedCondition.Operator == "or" {
		for _, term := range parsedCondition.Terms {
			if d.evaluateDetectionTerm(term, detection, eventData) {
				return true
			}
		}
		return false
	}

	return true
}

type SigmaCondition struct {
	Operator string
	Terms    []SigmaConditionTerm
}

type SigmaConditionTerm struct {
	Name     string
	Negated  bool
	Wildcard bool
}

func (d *DetectionEngine) parseSigmaCondition(condition string) SigmaCondition {
	cond := SigmaCondition{Operator: "and"}

	condition = strings.TrimSpace(condition)

	if strings.Contains(condition, " and ") {
		cond.Operator = "and"
	} else if strings.Contains(condition, " or ") {
		cond.Operator = "or"
	}

	if condition == "all of *" || condition == "1 of *" {
		cond.Operator = "and"
		cond.Terms = append(cond.Terms, SigmaConditionTerm{Wildcard: true})
		return cond
	}

	terms := strings.Fields(condition)
	for _, term := range terms {
		term = strings.TrimSpace(term)
		if term == "" || term == "and" || term == "or" || term == "all" || term == "of" {
			continue
		}

		negated := false
		if strings.HasPrefix(term, "not ") {
			negated = true
			term = strings.TrimPrefix(term, "not ")
		}

		if strings.HasSuffix(term, "*") {
			wildcardName := strings.TrimSuffix(term, "*")
			cond.Terms = append(cond.Terms, SigmaConditionTerm{Name: wildcardName, Negated: negated, Wildcard: true})
		} else {
			cond.Terms = append(cond.Terms, SigmaConditionTerm{Name: term, Negated: negated, Wildcard: false})
		}
	}

	return cond
}

func (d *DetectionEngine) evaluateDetectionTerm(term SigmaConditionTerm, detection SigmaDetection, eventData map[string]interface{}) bool {
	var matchingSelectors []string

	if term.Wildcard {
		for selectorName := range detection.Selectors {
			if strings.HasPrefix(selectorName, term.Name) {
				matchingSelectors = append(matchingSelectors, selectorName)
			}
		}
	} else {
		if _, exists := detection.Selectors[term.Name]; exists {
			matchingSelectors = append(matchingSelectors, term.Name)
		}
	}

	for _, selectorName := range matchingSelectors {
		if selector, exists := detection.Selectors[selectorName]; exists {
			if d.evaluateSelector(selector, eventData) {
				return true
			}
		}
	}

	return false
}

func (d *DetectionEngine) evaluateSelector(selector interface{}, eventData map[string]interface{}) bool {
	switch s := selector.(type) {
	case []interface{}:
		for _, item := range s {
			if d.evaluateSelectorItem(item, eventData) {
				return true
			}
		}
	case map[string]interface{}:
		for field, condition := range s {
			if d.evaluateFieldCondition(field, condition, eventData) {
				return true
			}
		}
	case interface{}:
		if sMap, ok := s.(map[string]interface{}); ok {
			for field, condition := range sMap {
				if d.evaluateFieldCondition(field, condition, eventData) {
					return true
				}
			}
		}
	}
	return false
}

func (d *DetectionEngine) evaluateSelectorItem(item interface{}, eventData map[string]interface{}) bool {
	switch i := item.(type) {
	case string:
		return d.matchesPattern(i, eventData)
	case map[string]interface{}:
		for field, condition := range i {
			if d.evaluateFieldCondition(field, condition, eventData) {
				return true
			}
		}
	}
	return false
}

func (d *DetectionEngine) matchesPatternWithModifier(pattern string, value string) bool {
	parts := strings.SplitN(pattern, "|", 2)
	basePattern := parts[0]
	modifier := ""
	if len(parts) > 1 {
		modifier = parts[1]
	}

	regexPattern := strings.ReplaceAll(basePattern, "*", ".*")
	regexPattern = strings.ReplaceAll(regexPattern, "?", ".")

	regex, err := regexp.Compile("(?i)" + regexPattern)
	if err != nil {
		log.Printf("Invalid regex pattern: %s", pattern)
		return false
	}

	switch modifier {
	case "contains":
		return strings.Contains(strings.ToLower(value), strings.ToLower(basePattern))
	case "endswith":
		return strings.HasSuffix(value, basePattern)
	case "startswith":
		return strings.HasPrefix(value, basePattern)
	default:
		return regex.MatchString(value)
	}
}

func (d *DetectionEngine) evaluateFieldCondition(field string, condition interface{}, eventData map[string]interface{}) bool {
	value, exists := eventData[field]
	if !exists {
		return false
	}

	valueStr, isString := value.(string)
	if !isString {
		valueFloat, isFloat := value.(float64)
		if isFloat {
			valueStr = fmt.Sprintf("%f", valueFloat)
		} else {
			valueStr = fmt.Sprintf("%v", value)
		}
	}

	switch c := condition.(type) {
	case string:
		return d.matchesPatternWithModifier(c, valueStr)
	case []interface{}:
		for _, item := range c {
			if d.evaluateFieldCondition(field, item, eventData) {
				return true
			}
		}
	case map[string]interface{}:
		for modifier, modValue := range c {
			if d.evaluateModifier(field, modifier, modValue, valueStr, eventData) {
				return true
			}
		}
	}

	return false
}

func (d *DetectionEngine) evaluateModifier(field, modifier string, modValue interface{}, fieldValue string, eventData map[string]interface{}) bool {
	switch modifier {
	case "contains":
		if val, ok := modValue.(string); ok {
			return strings.Contains(strings.ToLower(fieldValue), strings.ToLower(val))
		}
	case "endswith":
		if val, ok := modValue.(string); ok {
			return strings.HasSuffix(fieldValue, val)
		}
	case "startswith":
		if val, ok := modValue.(string); ok {
			return strings.HasPrefix(fieldValue, val)
		}
	case "|contains":
		if val, ok := modValue.(string); ok {
			return strings.Contains(strings.ToLower(fieldValue), strings.ToLower(val))
		}
	case "|endswith":
		if val, ok := modValue.(string); ok {
			return strings.HasSuffix(fieldValue, val)
		}
	case "|startswith":
		if val, ok := modValue.(string); ok {
			return strings.HasPrefix(fieldValue, val)
		}
	case "gt":
		if val, err := strconv.ParseFloat(fmt.Sprintf("%v", modValue), 64); err == nil {
			if fieldFloat, err := strconv.ParseFloat(fieldValue, 64); err == nil {
				return fieldFloat > val
			}
		}
	case "lt":
		if val, err := strconv.ParseFloat(fmt.Sprintf("%v", modValue), 64); err == nil {
			if fieldFloat, err := strconv.ParseFloat(fieldValue, 64); err == nil {
				return fieldFloat < val
			}
		}
	case "gte":
		if val, err := strconv.ParseFloat(fmt.Sprintf("%v", modValue), 64); err == nil {
			if fieldFloat, err := strconv.ParseFloat(fieldValue, 64); err == nil {
				return fieldFloat >= val
			}
		}
	case "lte":
		if val, err := strconv.ParseFloat(fmt.Sprintf("%v", modValue), 64); err == nil {
			if fieldFloat, err := strconv.ParseFloat(fieldValue, 64); err == nil {
				return fieldFloat <= val
			}
		}
	case "equals":
		if val, ok := modValue.(string); ok {
			return strings.EqualFold(fieldValue, val)
		}
	case "not_equals":
		if val, ok := modValue.(string); ok {
			return !strings.EqualFold(fieldValue, val)
		}
	case "re":
		if val, ok := modValue.(string); ok {
			regex, err := regexp.Compile("(?i)" + val)
			if err == nil {
				return regex.MatchString(fieldValue)
			}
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
