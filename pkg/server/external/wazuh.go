package external

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"sentinel/pkg/server/detection"
)

const maxWazuhRawBytes = 8192

// WazuhParseOptions controls filtering and loop prevention for Wazuh payloads.
type WazuhParseOptions struct {
	DefaultHost       string
	MinLevel          int
	ExcludeGroups     []string
	AlcazabaRuleIDMin int
	AlcazabaRuleIDMax int
}

// WazuhEvidence carries structured security metadata extracted from one Wazuh alert/finding
// for host mapping and cross-platform correlation without forcing it into a synthetic process event.
type WazuhEvidence struct {
	WazuhAlertID    string    `json:"wazuh_alert_id"`
	RuleID          string    `json:"rule_id"`
	RuleTitle       string    `json:"rule_title"`
	Level           int       `json:"level"`
	Severity        string    `json:"severity"`
	Score           float64   `json:"score"`
	Groups          []string  `json:"groups,omitempty"`
	Category        string    `json:"category"`
	SchemaVersion   string    `json:"schema_version"` // "4.x" | "5.x"
	AgentID         string    `json:"agent_id,omitempty"`
	AgentName       string    `json:"agent_name,omitempty"`
	AgentIP         string    `json:"agent_ip,omitempty"`
	ManagerName     string    `json:"manager_name,omitempty"`
	Timestamp       time.Time `json:"timestamp"`
	SrcIP           string    `json:"src_ip,omitempty"`
	DstIP           string    `json:"dst_ip,omitempty"`
	SrcPort         int       `json:"src_port,omitempty"`
	DstPort         int       `json:"dst_port,omitempty"`
	Domain          string    `json:"domain,omitempty"`
	User            string    `json:"user,omitempty"`
	ProcessName     string    `json:"process_name,omitempty"`
	PID             int       `json:"pid,omitempty"`
	CommandLine     string    `json:"command_line,omitempty"`
	FilePath        string    `json:"file_path,omitempty"`
	SHA256          string    `json:"sha256,omitempty"`
	MD5             string    `json:"md5,omitempty"`
	CVE             string    `json:"cve,omitempty"`
	MitreTechniques []string  `json:"mitre_techniques,omitempty"`
	Description     string    `json:"description,omitempty"`
	RawSHA256       string    `json:"raw_sha256"`
}

// WazuhParseResult holds structured Wazuh alerts, correlation evidence, and counters.
type WazuhParseResult struct {
	Alerts        []detection.Alert
	Evidence      []WazuhEvidence
	Parsed        int
	Skipped       int
	Filtered      int
	LoopPrevented int
	SchemasSeen   map[string]int
}

// ParseWazuhPayload parses Wazuh 4.x and 5.x alerts/findings from:
//   - a single JSON object
//   - a JSON array of objects
//   - NDJSON (one JSON object per line)
//   - {"alerts":[...]} or OpenSearch {"hits":{"hits":[{"_source":{...}}]}}
func ParseWazuhPayload(data []byte, opts WazuhParseOptions) (WazuhParseResult, error) {
	if opts.DefaultHost == "" {
		opts.DefaultHost = "wazuh-manager"
	}
	if opts.AlcazabaRuleIDMin <= 0 {
		opts.AlcazabaRuleIDMin = 100500
	}
	if opts.AlcazabaRuleIDMax < opts.AlcazabaRuleIDMin {
		opts.AlcazabaRuleIDMax = 100599
	}

	excludeSet := make(map[string]bool, len(opts.ExcludeGroups))
	for _, g := range opts.ExcludeGroups {
		g = strings.ToLower(strings.TrimSpace(g))
		if g != "" {
			excludeSet[g] = true
		}
	}

	docs, err := extractWazuhDocuments(data)
	if err != nil {
		return WazuhParseResult{}, err
	}

	res := WazuhParseResult{
		SchemasSeen: make(map[string]int),
	}

	for _, rawDoc := range docs {
		var doc map[string]interface{}
		if err := json.Unmarshal(rawDoc, &doc); err != nil || len(doc) == 0 {
			res.Skipped++
			continue
		}

		// Layer 1-3 loop prevention: never re-ingest alerts originally produced by AlcazabaEDR.
		if isAlcazabaOriginDoc(doc, opts.AlcazabaRuleIDMin, opts.AlcazabaRuleIDMax) {
			res.LoopPrevented++
			continue
		}

		ev, ok := normalizeWazuhDoc(doc, rawDoc, opts.DefaultHost)
		if !ok {
			res.Skipped++
			continue
		}
		res.Parsed++
		res.SchemasSeen[ev.SchemaVersion]++

		if ev.Level > 0 && ev.Level < opts.MinLevel {
			res.Filtered++
			continue
		}
		if hasExcludedGroup(ev.Groups, excludeSet) {
			res.Filtered++
			continue
		}

		alert := buildWazuhAlert(ev, rawDoc)
		res.Alerts = append(res.Alerts, alert)
		res.Evidence = append(res.Evidence, ev)
	}

	return res, nil
}

func extractWazuhDocuments(data []byte) ([][]byte, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty wazuh payload")
	}

	if trimmed[0] == '[' {
		var arr []json.RawMessage
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return nil, fmt.Errorf("invalid wazuh JSON array: %w", err)
		}
		out := make([][]byte, 0, len(arr))
		for _, item := range arr {
			out = append(out, bytes.TrimSpace(item))
		}
		return out, nil
	}

	// Single JSON object or wrapper.
	if trimmed[0] == '{' {
		var wrapper struct {
			Alerts []json.RawMessage `json:"alerts"`
			Events []json.RawMessage `json:"events"`
			Hits   *struct {
				Hits []struct {
					Source json.RawMessage `json:"_source"`
				} `json:"hits"`
			} `json:"hits"`
		}
		if json.Unmarshal(trimmed, &wrapper) == nil {
			if len(wrapper.Alerts) > 0 {
				out := make([][]byte, 0, len(wrapper.Alerts))
				for _, a := range wrapper.Alerts {
					out = append(out, bytes.TrimSpace(a))
				}
				return out, nil
			}
			if len(wrapper.Events) > 0 {
				out := make([][]byte, 0, len(wrapper.Events))
				for _, e := range wrapper.Events {
					out = append(out, bytes.TrimSpace(e))
				}
				return out, nil
			}
			if wrapper.Hits != nil && len(wrapper.Hits.Hits) > 0 {
				out := make([][]byte, 0, len(wrapper.Hits.Hits))
				for _, h := range wrapper.Hits.Hits {
					if len(h.Source) > 0 {
						out = append(out, bytes.TrimSpace(h.Source))
					}
				}
				return out, nil
			}
			return [][]byte{trimmed}, nil
		}
	}

	// Fallback: NDJSON lines.
	lines := splitJSONLines(trimmed)
	if len(lines) == 0 {
		return nil, fmt.Errorf("no valid JSON records found")
	}
	return lines, nil
}

func isAlcazabaOriginDoc(doc map[string]interface{}, ruleMin, ruleMax int) bool {
	// Layer 1: explicit origin marker in data, event.module, or labels.
	if v, ok := doc["alcazaba_origin"].(bool); ok && v {
		return true
	}
	if strings.EqualFold(getPathString(doc, "integration"), "alcazaba_edr") {
		return true
	}
	if strings.EqualFold(getPathString(doc, "event", "module"), "alcazaba_edr") {
		return true
	}
	if strings.EqualFold(getPathString(doc, "data", "integration"), "alcazaba_edr") {
		return true
	}
	if b, ok := getPathBool(doc, "data", "alcazaba_origin"); ok && b {
		return true
	}
	if b, ok := getPathBool(doc, "labels", "alcazaba_origin"); ok && b {
		return true
	}
	if strings.EqualFold(getPathString(doc, "labels", "integration"), "alcazaba_edr") {
		return true
	}

	// Layer 2: decoder name or rule group belonging to AlcazabaEDR.
	dec := strings.ToLower(getPathString(doc, "decoder", "name"))
	if strings.HasPrefix(dec, "alcazaba") {
		return true
	}
	for _, g := range getPathStringSlice(doc, "rule", "groups") {
		if strings.EqualFold(g, "alcazaba_edr") {
			return true
		}
	}
	for _, g := range getPathStringSlice(doc, "wazuh", "rule", "groups") {
		if strings.EqualFold(g, "alcazaba_edr") {
			return true
		}
	}

	// Layer 3: rule ID inside Alcazaba custom rule range.
	ruleIDStr := firstNonEmpty(
		getPathString(doc, "rule", "id"),
		getPathString(doc, "wazuh", "rule", "id"),
	)
	if ruleIDStr != "" {
		if rid, err := strconv.Atoi(ruleIDStr); err == nil && rid >= ruleMin && rid <= ruleMax {
			return true
		}
	}
	return false
}

func normalizeWazuhDoc(doc map[string]interface{}, rawDoc []byte, defaultHost string) (WazuhEvidence, bool) {
	isV5 := isWazuhV5Schema(doc)
	schema := "4.x"
	if isV5 {
		schema = "5.x"
	}

	ruleID := firstNonEmpty(
		getPathString(doc, "rule", "id"),
		getPathString(doc, "wazuh", "rule", "id"),
		getPathString(doc, "vulnerability", "id"),
	)
	ruleTitle := firstNonEmpty(
		getPathString(doc, "rule", "description"),
		getPathString(doc, "wazuh", "rule", "description"),
		getPathString(doc, "rule", "name"),
		getPathString(doc, "event", "reason"),
		getPathString(doc, "vulnerability", "title"),
		getPathString(doc, "message"),
	)
	if ruleID == "" && ruleTitle == "" {
		return WazuhEvidence{}, false
	}
	if ruleID == "" {
		ruleID = "generic"
	}
	if ruleTitle == "" {
		ruleTitle = "Wazuh alert " + ruleID
	}

	rawSum := sha256.Sum256(rawDoc)
	rawSHA := hex.EncodeToString(rawSum[:])

	wazuhID := firstNonEmpty(
		getPathString(doc, "id"),
		getPathString(doc, "event", "id"),
		getPathString(doc, "_id"),
	)
	if wazuhID == "" {
		wazuhID = rawSHA[:24]
	}

	level := getPathInt(doc, "rule", "level")
	if level == 0 {
		level = getPathInt(doc, "wazuh", "rule", "level")
	}
	sevStr := firstNonEmpty(
		getPathString(doc, "event", "severity_name"),
		getPathString(doc, "wazuh", "rule", "severity"),
		getPathString(doc, "vulnerability", "severity"),
	)
	if level == 0 && sevStr != "" {
		level = wazuhLevelFromSeverity(sevStr)
	}
	if level == 0 {
		level = 5
	}
	severity := mapWazuhSeverity(level, sevStr)

	groups := getPathStringSlice(doc, "rule", "groups")
	if len(groups) == 0 {
		groups = getPathStringSlice(doc, "wazuh", "rule", "groups")
	}

	agentID := firstNonEmpty(
		getPathString(doc, "agent", "id"),
		getPathString(doc, "wazuh", "agent", "id"),
	)
	agentName := firstNonEmpty(
		getPathString(doc, "agent", "name"),
		getPathString(doc, "wazuh", "agent", "name"),
		getPathString(doc, "host", "hostname"),
		getPathString(doc, "host", "name"),
		defaultHost,
	)
	agentIP := firstNonEmpty(
		getPathString(doc, "agent", "ip"),
		getPathString(doc, "wazuh", "agent", "ip"),
		getPathString(doc, "host", "ip"),
	)
	managerName := firstNonEmpty(
		getPathString(doc, "manager", "name"),
		getPathString(doc, "wazuh", "cluster", "node"),
		getPathString(doc, "wazuh", "manager", "name"),
	)

	tsStr := firstNonEmpty(
		getPathString(doc, "timestamp"),
		getPathString(doc, "@timestamp"),
		getPathString(doc, "event", "created"),
	)
	ts := time.Unix(parseFlexibleTimestamp(tsStr), 0).UTC()

	srcIP := firstNonEmpty(
		getPathString(doc, "data", "srcip"),
		getPathString(doc, "data", "src_ip"),
		getPathString(doc, "source", "ip"),
		getPathString(doc, "data", "win", "eventdata", "ipAddress"),
	)
	dstIP := firstNonEmpty(
		getPathString(doc, "data", "dstip"),
		getPathString(doc, "data", "dst_ip"),
		getPathString(doc, "destination", "ip"),
		getPathString(doc, "data", "win", "eventdata", "destinationIp"),
	)
	srcPort := firstPositiveInt(
		getPathInt(doc, "data", "srcport"),
		getPathInt(doc, "data", "src_port"),
		getPathInt(doc, "source", "port"),
	)
	dstPort := firstPositiveInt(
		getPathInt(doc, "data", "dstport"),
		getPathInt(doc, "data", "dst_port"),
		getPathInt(doc, "destination", "port"),
	)
	domain := firstNonEmpty(
		getPathString(doc, "data", "dns", "rrname"),
		getPathString(doc, "dns", "question", "name"),
		getPathString(doc, "url", "domain"),
	)
	user := firstNonEmpty(
		getPathString(doc, "data", "dstuser"),
		getPathString(doc, "data", "srcuser"),
		getPathString(doc, "data", "win", "eventdata", "targetUserName"),
		getPathString(doc, "data", "win", "eventdata", "subjectUserName"),
		getPathString(doc, "user", "name"),
	)
	processName := firstNonEmpty(
		getPathString(doc, "data", "audit", "exe"),
		getPathString(doc, "data", "win", "eventdata", "image"),
		getPathString(doc, "process", "executable"),
		getPathString(doc, "process", "name"),
	)
	pid := firstPositiveInt(
		getPathInt(doc, "data", "audit", "pid"),
		getPathInt(doc, "data", "win", "eventdata", "processId"),
		getPathInt(doc, "process", "pid"),
	)
	cmdLine := firstNonEmpty(
		getPathString(doc, "data", "audit", "command"),
		getPathString(doc, "data", "win", "eventdata", "commandLine"),
		getPathString(doc, "process", "command_line"),
	)
	filePath := firstNonEmpty(
		getPathString(doc, "syscheck", "path"),
		getPathString(doc, "file", "path"),
		getPathString(doc, "data", "file"),
	)
	sha256Val := strings.ToLower(firstNonEmpty(
		getPathString(doc, "syscheck", "sha256_after"),
		getPathString(doc, "file", "hash", "sha256"),
		getPathString(doc, "data", "sha256"),
	))
	md5Val := strings.ToLower(firstNonEmpty(
		getPathString(doc, "syscheck", "md5_after"),
		getPathString(doc, "file", "hash", "md5"),
		getPathString(doc, "data", "md5"),
	))
	cve := firstNonEmpty(
		getPathString(doc, "data", "vulnerability", "cve"),
		getPathString(doc, "vulnerability", "id"),
	)
	description := firstNonEmpty(
		getPathString(doc, "full_log"),
		getPathString(doc, "message"),
		getPathString(doc, "vulnerability", "description"),
		ruleTitle,
	)

	mitre := extractWazuhMitre(doc)
	category := classifyWazuhCategory(groups, filePath, cve, srcIP, dstIP, processName)

	return WazuhEvidence{
		WazuhAlertID:    wazuhID,
		RuleID:          ruleID,
		RuleTitle:       ruleTitle,
		Level:           level,
		Severity:        severity,
		Score:           scoreForSeverity(severity),
		Groups:          groups,
		Category:        category,
		SchemaVersion:   schema,
		AgentID:         agentID,
		AgentName:       agentName,
		AgentIP:         agentIP,
		ManagerName:     managerName,
		Timestamp:       ts,
		SrcIP:           srcIP,
		DstIP:           dstIP,
		SrcPort:         srcPort,
		DstPort:         dstPort,
		Domain:          domain,
		User:            user,
		ProcessName:     processName,
		PID:             pid,
		CommandLine:     cmdLine,
		FilePath:        filePath,
		SHA256:          sha256Val,
		MD5:             md5Val,
		CVE:             cve,
		MitreTechniques: mitre,
		Description:     description,
		RawSHA256:       rawSHA,
	}, true
}

func isWazuhV5Schema(doc map[string]interface{}) bool {
	if _, ok := doc["@timestamp"]; ok {
		if _, hasRule := doc["wazuh"]; hasRule {
			return true
		}
		if _, hasEvent := doc["event"]; hasEvent {
			return true
		}
	}
	if _, ok := doc["wazuh"]; ok {
		return true
	}
	if kind := getPathString(doc, "event", "kind"); kind == "alert" || kind == "event" || kind == "state" {
		return true
	}
	return false
}

func mapWazuhSeverity(level int, sevStr string) string {
	switch strings.ToLower(strings.TrimSpace(sevStr)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	case "informational", "info":
		return "low"
	}
	switch {
	case level >= 12:
		return "critical"
	case level >= 8:
		return "high"
	case level >= 5:
		return "medium"
	default:
		return "low"
	}
}

func wazuhLevelFromSeverity(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 13
	case "high":
		return 10
	case "medium":
		return 6
	case "low":
		return 3
	default:
		return 2
	}
}

func classifyWazuhCategory(groups []string, filePath, cve, srcIP, dstIP, processName string) string {
	joined := strings.ToLower(strings.Join(groups, ","))
	switch {
	case cve != "" || strings.Contains(joined, "vulnerability"):
		return "vulnerability"
	case filePath != "" || strings.Contains(joined, "syscheck") || strings.Contains(joined, "fim"):
		return "fim"
	case strings.Contains(joined, "authentication") || strings.Contains(joined, "sshd") || strings.Contains(joined, "win_authentication") || strings.Contains(joined, "brute"):
		return "authentication"
	case strings.Contains(joined, "sca") || strings.Contains(joined, "pci_dss") || strings.Contains(joined, "cis"):
		return "sca"
	case strings.Contains(joined, "persistence") || strings.Contains(joined, "service") || strings.Contains(joined, "scheduled") || strings.Contains(joined, "cron"):
		return "persistence"
	case strings.Contains(joined, "ids") || strings.Contains(joined, "suricata") || strings.Contains(joined, "firewall") || (srcIP != "" && dstIP != ""):
		return "network"
	case processName != "" || strings.Contains(joined, "sysmon") || strings.Contains(joined, "audit"):
		return "process"
	default:
		return "siem"
	}
}

func extractWazuhMitre(doc map[string]interface{}) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(id string) {
		id = strings.ToUpper(strings.TrimSpace(id))
		if id != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, id := range getPathStringSlice(doc, "rule", "mitre", "id") {
		add(id)
	}
	for _, id := range getPathStringSlice(doc, "wazuh", "rule", "mitre", "id") {
		add(id)
	}
	for _, id := range getPathStringSlice(doc, "threat", "technique", "id") {
		add(id)
	}
	return out
}

func buildWazuhAlert(ev WazuhEvidence, rawDoc []byte) detection.Alert {
	eventID := "wazuh:" + ev.WazuhAlertID
	hostID := ev.AgentName
	if hostID == "" && ev.AgentID != "" {
		hostID = "wazuh:" + ev.AgentID
	}
	tags := make([]string, 0, len(ev.Groups)+len(ev.MitreTechniques)+2)
	tags = append(tags, "wazuh", "wazuh_"+strings.ReplaceAll(ev.SchemaVersion, ".", "_"))
	for _, g := range ev.Groups {
		if len(tags) >= 16 {
			break
		}
		tags = append(tags, g)
	}
	for _, tech := range ev.MitreTechniques {
		tags = append(tags, "attack."+strings.ToLower(tech))
	}

	rawPreview := string(rawDoc)
	if len(rawPreview) > maxWazuhRawBytes {
		rawPreview = rawPreview[:maxWazuhRawBytes]
	}

	data := map[string]interface{}{
		"wazuh_alert_id": ev.WazuhAlertID,
		"wazuh_rule_id":  ev.RuleID,
		"wazuh_level":    ev.Level,
		"wazuh_schema":   ev.SchemaVersion,
		"wazuh_agent_id": ev.AgentID,
		"wazuh_raw_sha":  ev.RawSHA256,
		"wazuh_raw":      rawPreview,
	}
	if ev.AgentName != "" {
		data["wazuh_agent_name"] = ev.AgentName
	}
	if ev.AgentIP != "" {
		data["wazuh_agent_ip"] = ev.AgentIP
	}
	if ev.ManagerName != "" {
		data["wazuh_manager"] = ev.ManagerName
	}
	if ev.SrcIP != "" {
		data["src_ip"] = ev.SrcIP
	}
	if ev.DstIP != "" {
		data["dst_ip"] = ev.DstIP
		data["remote_address"] = ev.DstIP
	}
	if ev.SrcPort > 0 {
		data["src_port"] = ev.SrcPort
	}
	if ev.DstPort > 0 {
		data["dst_port"] = ev.DstPort
		data["remote_port"] = ev.DstPort
	}
	if ev.Domain != "" {
		data["domain"] = ev.Domain
	}
	if ev.User != "" {
		data["user"] = ev.User
	}
	if ev.ProcessName != "" {
		data["process_name"] = ev.ProcessName
	}
	if ev.PID > 0 {
		data["pid"] = ev.PID
	}
	if ev.CommandLine != "" {
		data["command_line"] = ev.CommandLine
	}
	if ev.FilePath != "" {
		data["file_path"] = ev.FilePath
	}
	if ev.SHA256 != "" {
		data["sha256"] = ev.SHA256
	}
	if ev.MD5 != "" {
		data["md5"] = ev.MD5
	}
	if ev.CVE != "" {
		data["cve_id"] = ev.CVE
	}

	iocType, iocVal := "", ""
	switch {
	case ev.SHA256 != "":
		iocType, iocVal = "file", ev.SHA256
	case ev.CVE != "":
		iocType, iocVal = "cve", ev.CVE
	case ev.DstIP != "":
		iocType, iocVal = "ip", ev.DstIP
	case ev.Domain != "":
		iocType, iocVal = "domain", ev.Domain
	}

	return detection.Alert{
		ID:              "wazuh_" + ev.RawSHA256[:16],
		RuleID:          "wazuh/" + ev.RuleID,
		RuleTitle:       ev.RuleTitle,
		Severity:        ev.Severity,
		Description:     ev.Description,
		HostID:          hostID,
		EventID:         eventID,
		Timestamp:       ev.Timestamp,
		EventData:       data,
		Category:        ev.Category,
		Tags:            tags,
		Status:          "new",
		Score:           ev.Score,
		MitreTechniques: ev.MitreTechniques,
		DetectionMethod: "siem",
		DetectionType:   ev.Category,
		Engine:          "wazuh",
		EngineVersion:   ev.SchemaVersion,
		Source:          "wazuh",
		IOCType:         iocType,
		IOCValue:        iocVal,
	}
}

func hasExcludedGroup(groups []string, exclude map[string]bool) bool {
	if len(exclude) == 0 {
		return false
	}
	for _, g := range groups {
		if exclude[strings.ToLower(strings.TrimSpace(g))] {
			return true
		}
	}
	return false
}

func getPath(doc map[string]interface{}, keys ...string) (interface{}, bool) {
	var cur interface{} = doc
	for _, k := range keys {
		m, ok := cur.(map[string]interface{})
		if !ok {
			return nil, false
		}
		v, exists := m[k]
		if !exists {
			return nil, false
		}
		cur = v
	}
	return cur, true
}

func getPathString(doc map[string]interface{}, keys ...string) string {
	v, ok := getPath(doc, keys...)
	if !ok || v == nil {
		return ""
	}
	switch s := v.(type) {
	case string:
		return strings.TrimSpace(s)
	case float64:
		return strconv.FormatInt(int64(s), 10)
	case json.Number:
		return s.String()
	default:
		return ""
	}
}

func getPathBool(doc map[string]interface{}, keys ...string) (bool, bool) {
	v, ok := getPath(doc, keys...)
	if !ok {
		return false, false
	}
	b, ok := v.(bool)
	return b, ok
}

func getPathInt(doc map[string]interface{}, keys ...string) int {
	v, ok := getPath(doc, keys...)
	if !ok || v == nil {
		return 0
	}
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case string:
		if parsed, err := strconv.Atoi(strings.TrimSpace(n)); err == nil {
			return parsed
		}
	}
	return 0
}

func getPathStringSlice(doc map[string]interface{}, keys ...string) []string {
	v, ok := getPath(doc, keys...)
	if !ok || v == nil {
		return nil
	}
	switch s := v.(type) {
	case []interface{}:
		out := make([]string, 0, len(s))
		for _, item := range s {
			if str, ok := item.(string); ok && strings.TrimSpace(str) != "" {
				out = append(out, strings.TrimSpace(str))
			}
		}
		return out
	case []string:
		return s
	case string:
		if strings.TrimSpace(s) != "" {
			return []string{strings.TrimSpace(s)}
		}
	}
	return nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func firstPositiveInt(vals ...int) int {
	for _, v := range vals {
		if v > 0 {
			return v
		}
	}
	return 0
}
