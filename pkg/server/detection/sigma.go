package detection

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
	pb "sentinel/pkg/common"
	"sentinel/pkg/server/pipeline"
)

// Rule sources: where a rule came from. Assigned by the loader.
const (
	RuleSourceBuiltin = "builtin"
	RuleSourceLocal   = "local"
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

// sigmaText decodes a YAML scalar or list into a single string: some rules
// write "author: [a, b]" where others write a plain string.
type sigmaText string

func (t *sigmaText) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		*t = sigmaText(value.Value)
	case yaml.SequenceNode:
		parts := make([]string, 0, len(value.Content))
		for _, item := range value.Content {
			parts = append(parts, item.Value)
		}
		*t = sigmaText(strings.Join(parts, ", "))
	}
	return nil
}

// sigmaStringList accepts a scalar or a list of scalars.
type sigmaStringList []string

func (l *sigmaStringList) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		*l = []string{value.Value}
	case yaml.SequenceNode:
		items := make([]string, 0, len(value.Content))
		for _, item := range value.Content {
			items = append(items, item.Value)
		}
		*l = items
	}
	return nil
}

type SigmaRule struct {
	ID             string          `yaml:"id" json:"id"`
	Title          string          `yaml:"title" json:"title"`
	Description    string          `yaml:"description" json:"description"`
	Level          string          `yaml:"level" json:"level"`
	Status         string          `yaml:"status" json:"status"`
	Author         sigmaText       `yaml:"author" json:"author"`
	Date           sigmaText       `yaml:"date" json:"date"`
	Modified       sigmaText       `yaml:"modified" json:"modified"`
	Log            SigmaLog        `yaml:"logsource" json:"logsource"`
	Detection      SigmaDetection  `yaml:"detection" json:"detection"`
	Falsepositives sigmaStringList `yaml:"falsepositives" json:"falsepositives"`
	Tags           []string        `yaml:"tags" json:"tags"`
	// Source is where the rule came from: "builtin" (shipped in the server
	// binary) or "local" (a file under the rules directory). It is assigned
	// by the loader, never read from the YAML, so a rule file cannot claim
	// to be a built-in rule.
	Source string `yaml:"-" json:"source,omitempty"`

	// condition and compileErr are filled in by LoadSigmaRules. Rules that
	// cannot be evaluated are kept in the slice (so the stats can report
	// them) but skipped by EvaluateEvent.
	condition  sigmaNode
	compileErr error
}

type SigmaLog struct {
	Category   string `yaml:"category" json:"category,omitempty"`
	Product    string `yaml:"product" json:"product,omitempty"`
	Service    string `yaml:"service" json:"service,omitempty"`
	Definition string `yaml:"definition" json:"definition,omitempty"`
}

type SigmaDetection struct {
	Condition string                 `yaml:"condition" json:"condition,omitempty"`
	Timeframe string                 `yaml:"timeframe" json:"timeframe,omitempty"`
	Selectors map[string]interface{} `yaml:"-" json:"selectors,omitempty"`
}

// UnmarshalYAML keeps the selectors and lifts "condition" and "timeframe" out
// of the same mapping, which is how Sigma writes the detection section.
func (d *SigmaDetection) UnmarshalYAML(value *yaml.Node) error {
	var raw map[string]interface{}
	if err := value.Decode(&raw); err != nil {
		return err
	}
	d.Selectors = make(map[string]interface{}, len(raw))
	for key, item := range raw {
		switch key {
		case "condition":
			d.Condition = fmt.Sprintf("%v", item)
		case "timeframe":
			d.Timeframe = fmt.Sprintf("%v", item)
		default:
			d.Selectors[key] = item
		}
	}
	return nil
}

type DetectionEngine struct {
	mu            sync.RWMutex
	sigmaRules    []SigmaRule
	categoryIndex map[string][]int
	enabled       bool
	lastCompile   time.Time
	skippedRules  int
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
	// Engine, EngineVersion, Source and RulesVersion say which code and
	// which rule set produced the alert. RulesVersion stays empty until
	// rule bundles are versioned; an empty value is never filled with a
	// guess.
	Engine        string `json:"engine,omitempty"`
	EngineVersion string `json:"engine_version,omitempty"`
	Source        string `json:"source,omitempty"`
	RulesVersion  string `json:"rules_version,omitempty"`
	// IOCType and IOCValue hold the indicator that matched, when the alert
	// comes from threat intelligence.
	IOCType         string          `json:"ioc_type,omitempty"`
	IOCValue        string          `json:"ioc_value,omitempty"`
	MitreTechniques []string        `json:"mitre_techniques,omitempty"`
	Indicators      []string        `json:"indicators,omitempty"`
	ScoreBreakdown  *ScoreBreakdown `json:"score_breakdown,omitempty"`
	JEV             *DecisionJEV    `json:"jev,omitempty"`
}

type ScoreBreakdown struct {
	BaseScore             float64       `json:"base_score"`
	FinalScore            float64       `json:"final_score"`
	DetectionConfidence   *int          `json:"detection_confidence,omitempty"`
	ThreatRiskScore       *int          `json:"threat_risk_score,omitempty"`
	AttributionConfidence *int          `json:"attribution_confidence,omitempty"`
	CorrelationConfidence *int          `json:"correlation_confidence,omitempty"`
	Factors               []ScoreFactor `json:"factors"`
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

// LoadSigmaRules loads the built-in rules and every rule file under
// rules/sigma, then compiles the conditions once. Compiling at load time
// keeps the per-event path to matching only. It is safe to call again at
// runtime to hot-reload rules without blocking ongoing evaluations.
func (d *DetectionEngine) LoadSigmaRules() error {
	rules := builtinSigmaRules()
	for i := range rules {
		rules[i].Source = RuleSourceBuiltin
	}

	fileRules, err := d.loadSigmaRulesFromFiles()
	if err != nil {
		log.Printf("sigma: could not load rules from files: %v", err)
	} else {
		rules = append(rules, fileRules...)
	}

	skipped := compileRules(rules)
	idx := buildCategoryIndex(rules)

	d.mu.Lock()
	d.sigmaRules = rules
	d.skippedRules = skipped
	d.categoryIndex = idx
	d.lastCompile = time.Now()
	d.mu.Unlock()

	loaded := len(rules) - skipped
	log.Printf("sigma: %d rules loaded from %s (%d skipped as unsupported)",
		loaded, getSigmaRulesPath(), skipped)
	return nil
}

// compile compiles the engine's current rules in place.
func (d *DetectionEngine) compile() {
	d.mu.Lock()
	d.skippedRules = compileRules(d.sigmaRules)
	d.categoryIndex = buildCategoryIndex(d.sigmaRules)
	d.mu.Unlock()
}

// compileRules parses every condition and rejects rules that use constructs
// this engine does not implement, returning the number of skipped rules.
func compileRules(rules []SigmaRule) int {
	skipped := 0
	for i := range rules {
		rule := &rules[i]
		rule.compileErr = nil

		if rule.Detection.Condition == "" {
			rule.compileErr = fmt.Errorf("rule has no condition")
			skipped++
			continue
		}
		node, err := parseSigmaCondition(rule.Detection.Condition)
		if err != nil {
			rule.compileErr = err
			skipped++
			continue
		}
		rule.condition = node

		if err := validateSigmaSelectors(rule.Detection.Selectors); err != nil {
			rule.compileErr = err
			skipped++
			continue
		}
		if err := validateConditionSelectors(node, rule.Detection.Selectors); err != nil {
			rule.compileErr = err
			skipped++
		}
	}
	return skipped
}

func buildCategoryIndex(rules []SigmaRule) map[string][]int {
	idx := make(map[string][]int, 8)
	for i := range rules {
		if rules[i].compileErr != nil {
			continue
		}
		cat := strings.ToLower(rules[i].Log.Category)
		idx[cat] = append(idx[cat], i)
	}
	return idx
}

func (d *DetectionEngine) RuleCount() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.sigmaRules)
}

func (d *DetectionEngine) LastCompile() time.Time {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.lastCompile
}

// validateConditionSelectors rejects a rule whose condition references a
// selector that does not exist: it could never match, and silently returning
// false would hide the mistake.
func validateConditionSelectors(node sigmaNode, selectors map[string]interface{}) error {
	switch n := node.(type) {
	case sigmaTerm:
		if _, ok := selectors[n.name]; !ok {
			return fmt.Errorf("condition references unknown selector %q", n.name)
		}
	case sigmaQuantifier:
		if n.them {
			if len(selectors) == 0 {
				return fmt.Errorf("condition uses \"them\" without selectors")
			}
			return nil
		}
		for _, pattern := range n.patterns {
			found := false
			for name := range selectors {
				if sigmaGlobMatch(pattern, name) {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("condition references unknown selector %q", pattern)
			}
		}
	case sigmaAnd:
		if err := validateConditionSelectors(n.left, selectors); err != nil {
			return err
		}
		return validateConditionSelectors(n.right, selectors)
	case sigmaOr:
		if err := validateConditionSelectors(n.left, selectors); err != nil {
			return err
		}
		return validateConditionSelectors(n.right, selectors)
	case sigmaNot:
		return validateConditionSelectors(n.child, selectors)
	}
	return nil
}

func (d *DetectionEngine) loadSigmaRulesFromFiles() ([]SigmaRule, error) {
	rulesPath := getSigmaRulesPath()

	entries, err := os.ReadDir(rulesPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("directory %s not found", rulesPath)
		}
		return nil, fmt.Errorf("reading %s: %w", rulesPath, err)
	}

	var rules []SigmaRule
	for _, entry := range entries {
		path := filepath.Join(rulesPath, entry.Name())
		if entry.IsDir() {
			subRules, err := d.loadSigmaRulesFromDir(path)
			if err != nil {
				log.Printf("sigma: %v", err)
				continue
			}
			rules = append(rules, subRules...)
			continue
		}
		if ext := filepath.Ext(entry.Name()); ext != ".yml" && ext != ".yaml" {
			continue
		}
		rule, err := d.loadSigmaRuleFromFile(path)
		if err != nil {
			log.Printf("sigma: %v", err)
			continue
		}
		rules = append(rules, *rule)
	}
	return rules, nil
}

func (d *DetectionEngine) loadSigmaRulesFromDir(dirPath string) ([]SigmaRule, error) {
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", dirPath, err)
	}

	var rules []SigmaRule
	for _, entry := range entries {
		path := filepath.Join(dirPath, entry.Name())
		if entry.IsDir() {
			subRules, err := d.loadSigmaRulesFromDir(path)
			if err != nil {
				log.Printf("sigma: %v", err)
				continue
			}
			rules = append(rules, subRules...)
			continue
		}
		if ext := filepath.Ext(entry.Name()); ext != ".yml" && ext != ".yaml" {
			continue
		}
		rule, err := d.loadSigmaRuleFromFile(path)
		if err != nil {
			log.Printf("sigma: %v", err)
			continue
		}
		rules = append(rules, *rule)
	}
	return rules, nil
}

func (d *DetectionEngine) loadSigmaRuleFromFile(filePath string) (*SigmaRule, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", filePath, err)
	}

	var rule SigmaRule
	if err := yaml.Unmarshal(data, &rule); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", filePath, err)
	}
	// The source is decided here, by where the rule was read from: a rule
	// file cannot present itself as a built-in rule.
	rule.Source = RuleSourceLocal
	if rule.ID == "" {
		rule.ID = filepath.Base(filePath)
	}
	if rule.Title == "" {
		rule.Title = rule.ID
	}
	return &rule, nil
}

// EvaluateEvent runs every compiled rule that applies to the event's log
// source. A rule that fails to evaluate is skipped silently: it was already
// reported at load time.
func (d *DetectionEngine) EvaluateEvent(ctx context.Context, event *pb.Event, agentOS string) ([]Alert, error) {
	return d.EvaluateEventWithContext(ctx, event, agentOS, nil)
}

// EvaluateEventWithContext behaves like EvaluateEvent while merging optional
// pipeline-enriched attributes (such as parent_command_line from ProcessTree).
func (d *DetectionEngine) EvaluateEventWithContext(ctx context.Context, event *pb.Event, agentOS string, extra map[string]interface{}) ([]Alert, error) {
	if !d.IsEnabled() || event == nil {
		return nil, nil
	}

	eventData := d.eventToMap(event)
	for _, key := range []string{
		"parent_command_line",
		"original_file_name",
		"integrity_level",
		"current_directory",
		"initiated",
		"destination_hostname",
	} {
		if _, exists := eventData[key]; exists {
			continue
		}
		if v, ok := extra[key]; ok && v != nil {
			if s, isStr := v.(string); isStr && strings.TrimSpace(s) == "" {
				continue
			}
			eventData[key] = v
		}
	}
	var alerts []Alert

	d.mu.RLock()
	rules := d.sigmaRules
	idxMap := d.categoryIndex
	d.mu.RUnlock()

	if idxMap == nil {
		d.mu.Lock()
		if d.categoryIndex == nil {
			d.categoryIndex = buildCategoryIndex(d.sigmaRules)
		}
		rules = d.sigmaRules
		idxMap = d.categoryIndex
		d.mu.Unlock()
	}

	var sharedText string
	var textReady bool
	for _, idx := range candidateRuleIndicesFromMap(idxMap, event.EventType) {
		rule := &rules[idx]
		if shouldSkipLocalRuleByProfile(rule) {
			continue
		}
		if !d.matchesLogSource(rule, event, agentOS) {
			continue
		}

		matcher := newSigmaMatcherLazy(rule.Detection.Selectors, eventData, &sharedText, &textReady)
		matched, err := rule.condition.eval(matcher)
		if err != nil || !matched {
			continue
		}
		if isBenignLocalSigmaException(rule, event, eventData) {
			continue
		}
		alerts = append(alerts, *rule.buildAlert(event, eventData))
	}

	return alerts, nil
}

func candidateRuleIndicesFromMap(idxMap map[string][]int, et pb.EventType) []int {
	var cats []string
	switch et {
	case pb.EventType_EVENT_TYPE_PROCESS:
		cats = []string{"process_creation", "ps_script"}
	case pb.EventType_EVENT_TYPE_NETWORK:
		cats = []string{"network_connection", "dns_query", "dns"}
	case pb.EventType_EVENT_TYPE_HASH:
		cats = []string{"file_event", "file_activity", "file_change", "file_delete", "registry_event", "registry_set", "registry_add", "registry_delete"}
	}
	var out []int
	for _, cat := range cats {
		out = append(out, idxMap[cat]...)
	}
	out = append(out, idxMap[""]...)
	return out
}

func (r *SigmaRule) buildAlert(event *pb.Event, eventData map[string]interface{}) *Alert {
	level := strings.ToLower(r.Level)
	if level == "" {
		level = "medium"
	}
	return &Alert{
		ID:              fmt.Sprintf("sigma_%s_%s_%d", r.ID, event.HostId, time.Now().UnixNano()),
		RuleID:          r.ID,
		RuleTitle:       r.Title,
		Severity:        level,
		Description:     r.Description,
		HostID:          event.HostId,
		EventID:         event.EventId,
		Timestamp:       time.Now(),
		EventData:       eventData,
		Category:        r.Log.Category,
		Tags:            r.Tags,
		FalsePositives:  r.Falsepositives,
		Status:          "new",
		Score:           severityScore(level),
		DetectionMethod: "sigma",
		DetectionType:   "signature",
		Engine:          SigmaEngineName,
		EngineVersion:   SigmaEngineVersion,
		Source:          r.Source,
	}
}

// severityScore turns the Sigma level into the 0-100 score used by the UI.
func severityScore(level string) float64 {
	switch strings.ToLower(level) {
	case "critical":
		return 95
	case "high":
		return 80
	case "medium":
		return 55
	case "low":
		return 30
	case "informational":
		return 10
	default:
		return 50
	}
}

// matchesLogSource decides whether a rule can see the event. Only the log
// sources the agent actually produces are evaluated; a registry rule, for
// example, can never match a process event.
func (d *DetectionEngine) matchesLogSource(rule *SigmaRule, event *pb.Event, agentOS string) bool {
	if product := strings.ToLower(rule.Log.Product); product != "" && agentOS != "" {
		if !sigmaProductMatches(product, strings.ToLower(agentOS)) {
			return false
		}
	}

	switch strings.ToLower(rule.Log.Category) {
	case "process_creation":
		if event.EventType != pb.EventType_EVENT_TYPE_PROCESS {
			return false
		}
		if p := event.GetProcess(); p != nil && strings.EqualFold(p.Name, "powershell_scriptblock") {
			return false
		}
		return true
	case "ps_script":
		p := event.GetProcess()
		return p != nil && strings.EqualFold(p.Name, "powershell_scriptblock")
	case "network_connection":
		n := event.GetNetwork()
		return n != nil && !strings.EqualFold(n.Protocol, "dns")
	case "dns_query", "dns":
		n := event.GetNetwork()
		return n != nil && strings.EqualFold(n.Protocol, "dns")
	case "file_event", "file_activity", "file_change", "file_delete":
		h := event.GetHash()
		return h != nil && !isNonFileHashEnvelope(h.ProcessName)
	case "registry_event", "registry_set", "registry_add", "registry_delete":
		h := event.GetHash()
		return h != nil && strings.HasPrefix(h.ProcessName, "reg:")
	case "":
		if h := event.GetHash(); h != nil && isNonFileHashEnvelope(h.ProcessName) {
			return false
		}
		if ruleRequiresEventLogID(rule) {
			return false
		}
		// Rules without a category (cloud, identity, ...) are only useful if
		// they reference a field the agent collects.
		return ruleTargetsEndpoint(rule) && event.EventType != pb.EventType_EVENT_TYPE_UNSPECIFIED
	default:
		return false
	}
}

// isNonFileHashEnvelope reports whether a HashEvent carries a synthetic
// telemetry payload multiplexed over EVENT_TYPE_HASH (registry, behavior,
// URL/browser history, email, FIM, or agent YARA hit) rather than a raw file
// activity/hash event.
func isNonFileHashEnvelope(processName string) bool {
	return strings.HasPrefix(processName, "reg:") ||
		strings.HasPrefix(processName, pb.BehaviorEventPrefix) ||
		strings.HasPrefix(processName, pb.URLEventPrefix) ||
		strings.HasPrefix(processName, pb.EmailEventPrefix) ||
		strings.HasPrefix(processName, pb.VirtualPatchPrefix) ||
		strings.HasPrefix(processName, "fim:") ||
		strings.HasPrefix(processName, "yara:")
}

func sigmaProductMatches(product, agentOS string) bool {
	if agentOS == "darwin" {
		agentOS = "macos"
	}
	return product == agentOS
}

// endpointFields are the event fields the agent produces. A rule that does not
// reference any of them cannot match.
var endpointFields = map[string]bool{
	"path": true, "name": true, "processname": true, "commandline": true,
	"parentname": true, "parentprocessid": true, "processid": true, "pid": true,
	"user": true, "username": true, "remoteaddress": true, "remoteport": true,
	"localaddress": true, "localport": true, "protocol": true, "hashes": true,
	"md5": true, "sha1": true, "sha256": true, "filepath": true,
	"queryname": true, "targetobject": true, "details": true, "scriptblocktext": true,
}

func ruleTargetsEndpoint(rule *SigmaRule) bool {
	found := false
	var walk func(selector interface{})
	walk = func(selector interface{}) {
		if found {
			return
		}
		switch s := widen(selector).(type) {
		case map[string]interface{}:
			for field, condition := range s {
				if endpointFields[normalizeSigmaField(strings.Split(field, "|")[0])] {
					found = true
					return
				}
				walk(condition)
			}
		case []interface{}:
			for _, item := range s {
				walk(item)
			}
		}
	}
	for _, selector := range rule.Detection.Selectors {
		walk(selector)
	}
	return found
}

// ruleRequiresEventLogID reports whether a category-less Sigma rule filters by
// numeric Windows EventLog EventID, which is not comparable to agent UUIDs.
func ruleRequiresEventLogID(rule *SigmaRule) bool {
	found := false
	var walk func(selector interface{})
	walk = func(selector interface{}) {
		if found {
			return
		}
		switch s := widen(selector).(type) {
		case map[string]interface{}:
			for field, condition := range s {
				norm := normalizeSigmaField(strings.Split(field, "|")[0])
				if norm == "eventid" {
					found = true
					return
				}
				walk(condition)
			}
		case []interface{}:
			for _, item := range s {
				walk(item)
			}
		}
	}
	for _, selector := range rule.Detection.Selectors {
		walk(selector)
	}
	return found
}

// shouldSkipLocalRuleByProfile enforces SENTINEL_SIGMA_PROFILE (default: "balanced").
// In "balanced" mode, noisy SigmaHQ hunting rules (local informational/low, or
// experimental rules at medium or lower) are skipped while preserving all built-in
// EDR rules and all high/critical or stable detections. Set SENTINEL_SIGMA_PROFILE=all
// to evaluate every local Sigma rule.
func shouldSkipLocalRuleByProfile(rule *SigmaRule) bool {
	if rule == nil || rule.Source != RuleSourceLocal {
		return false
	}
	profile := strings.ToLower(strings.TrimSpace(os.Getenv("SENTINEL_SIGMA_PROFILE")))
	if profile == "all" || profile == "hunting" {
		return false
	}
	level := strings.ToLower(strings.TrimSpace(rule.Level))
	status := strings.ToLower(strings.TrimSpace(rule.Status))
	switch level {
	case "informational", "low":
		return true
	case "medium":
		return status == "experimental"
	}
	return false
}

// isBenignLocalSigmaException suppresses well-known Windows OS, Chromium
// NativeMessaging, and Program Files IDE false positives on experimental/test
// corpus rules (plus narrowly scoped rule-ID exceptions) while preserving
// detection whenever untrusted paths, shell chaining, or offensive flags are present.
func isBenignLocalSigmaException(rule *SigmaRule, event *pb.Event, eventData map[string]interface{}) bool {
	if rule == nil || rule.Source != RuleSourceLocal {
		return false
	}

	// DNS rule: Telegram Bot API Request from standard installed non-LOLBin executables.
	if rule.ID == "c64c5175-5189-431b-a55e-6d9882158251" {
		if n := event.GetNetwork(); n != nil {
			procPath := strings.TrimSpace(n.ProcessName)
			if p, ok := eventData["path"].(string); ok && strings.TrimSpace(p) != "" {
				procPath = strings.TrimSpace(p)
			}
			if isTrustedInstalledNonLOLBin(procPath) {
				return true
			}
		}
		return false
	}

	// File rule: PSScriptPolicyTest Creation By Uncommon Process when creator Image is unpopulated.
	if rule.ID == "1027d292-dd87-4a1a-8701-2abe04d7783c" {
		if event.GetHash() != nil {
			creatorPath, _ := eventData["path"].(string)
			if strings.TrimSpace(creatorPath) == "" {
				return true
			}
		}
		return false
	}

	p := event.GetProcess()
	if p == nil {
		return false
	}
	img := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p.Path), "/", `\`))
	parent := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(firstNonEmpty(p.ParentPath, p.ParentName)), "/", `\`))
	cmd := strings.ToLower(strings.TrimSpace(p.CommandLine))

	// Stable rule exception: routine rotated numbered log archive cleanup on Linux.
	if rule.ID == "80915f59-9b56-4616-9de0-fd0dea6c12fe" {
		if isRoutineRotatedLogCleanup(cmd) {
			return true
		}
		return false
	}

	if !strings.EqualFold(rule.Status, "test") {
		return false
	}

	// 1. Windows Explorer or Control Panel opening a standard .cpl applet via shell32.dll,Control_RunDLL.
	if (strings.HasSuffix(img, `\windows\system32\rundll32.exe`) || strings.HasSuffix(img, `\windows\syswow64\rundll32.exe`)) &&
		(strings.HasSuffix(parent, `\explorer.exe`) || strings.HasSuffix(parent, `\control.exe`)) &&
		strings.Contains(cmd, `shell32.dll,control_rundll`) && strings.Contains(cmd, `.cpl`) {
		if !containsAnySubstring(cmd, "http:", "https:", `\\`, "javascript:", `\temp\`, `\users\`, `\public\`, `\appdata\`, "&", "|", ";") {
			return true
		}
	}

	// 2. Installed IDE/MSI tool in Program Files launching a PowerShell script residing inside read-only Program Files.
	if (strings.HasSuffix(img, `\powershell.exe`) || strings.HasSuffix(img, `\pwsh.exe`)) &&
		(strings.Contains(parent, `:\program files\`) || strings.Contains(parent, `:\program files (x86)\`) || strings.HasSuffix(parent, `\msiexec.exe`)) &&
		(strings.Contains(cmd, `-file "c:\program files\`) || strings.Contains(cmd, `-file "c:\program files (x86)\`) ||
			strings.Contains(cmd, `-file c:\program files\`)) {
		if !containsAnySubstring(cmd, " -enc", " /enc", "downloadstring", "downloadfile", "invoke-expression", "iex(", "frombase64string", " hidden") {
			return true
		}
	}

	// 3. Chromium / Firefox NativeMessaging host bridge executing an installed binary in Program Files.
	if strings.HasSuffix(img, `\windows\system32\cmd.exe`) &&
		(strings.HasSuffix(parent, `\chrome.exe`) || strings.HasSuffix(parent, `\msedge.exe`) ||
			strings.HasSuffix(parent, `\brave.exe`) || strings.HasSuffix(parent, `\firefox.exe`)) &&
		strings.Contains(cmd, `/d /s /c`) &&
		(strings.Contains(cmd, `:\program files\`) || strings.Contains(cmd, `:\program files (x86)\`)) {
		if !containsAnySubstring(cmd, "&", "|", ";", "powershell", "pwsh", "mshta", "rundll32", "regsvr32", "curl ", "wget ") {
			return true
		}
	}

	// 4. Windows CSRSS console attachment (conhost.exe 0xffffffff -ForceV1) from a Windows system binary
	// when ParentCommandLine telemetry was not captured to evaluate SigmaHQ's svchost service filter.
	if _, hasParentCmd := eventData["parent_command_line"]; !hasParentCmd {
		if strings.HasSuffix(img, `\windows\system32\conhost.exe`) &&
			strings.Contains(parent, `:\windows\`) &&
			strings.Contains(cmd, `0xffffffff`) {
			if !containsAnySubstring(cmd, "--headless", "cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "http", `\temp\`, `\users\`) {
				return true
			}
		}
	}

	// 5. Localhost-only curl healthchecks on Linux (ea34fb97-e2c4-4afb-810f-785e4459b194).
	if rule.ID == "ea34fb97-e2c4-4afb-810f-785e4459b194" &&
		(strings.Contains(cmd, "http://localhost") || strings.Contains(cmd, "http://127.0.0.1") || strings.Contains(cmd, "http://[::1]")) &&
		!containsAnySubstring(cmd, " -o ", " --output", " -O", " -d ", " --data", " -F ", "|", ";", "&&") {
		return true
	}

	// 6. Standard flock lock wrapper misclassified as Pnscan binary activity (97de11cd-4b67-4abf-9a8b-1020e670aa9e).
	if rule.ID == "97de11cd-4b67-4abf-9a8b-1020e670aa9e" &&
		(strings.HasSuffix(img, "/flock") || strings.EqualFold(strings.TrimSpace(p.Name), "flock")) {
		return true
	}

	// 7. apt-key temporary keyring directory chmod (6419afd1-3742-47a5-a7e6-b50386cd15f8).
	if rule.ID == "6419afd1-3742-47a5-a7e6-b50386cd15f8" &&
		strings.Contains(cmd, "/tmp/apt-key-gpghome.") {
		return true
	}

	// 8. Routine systemd journal rotation without deletion/vacuum (3fcc9b35-39e4-44c0-a2ad-9e82b6902b31).
	if rule.ID == "3fcc9b35-39e4-44c0-a2ad-9e82b6902b31" &&
		strings.Contains(cmd, "journalctl") && strings.Contains(cmd, "--rotate") &&
		!containsAnySubstring(cmd, "--vacuum", "rm ", "unlink", "truncate") {
		return true
	}

	// 9. PowerShell loading Microsoft's built-in MSFT_FileShare CDXML module (66a4d409-451b-4151-94f4-a55d559c49b0).
	if rule.ID == "66a4d409-451b-4151-94f4-a55d559c49b0" &&
		strings.Contains(cmd, "root/microsoft/windows/storage/msft_fileshare") &&
		strings.Contains(cmd, "fileshare.cdxml-help.xml") {
		return true
	}

	// 10. Normal sshd.exe child execution without ProxyCommand/LocalCommand (7d6d30b8-5b91-4b90-a891-46cccaf29598).
	if rule.ID == "7d6d30b8-5b91-4b90-a891-46cccaf29598" &&
		!strings.Contains(cmd, "proxycommand=") && !strings.Contains(cmd, "localcommand") &&
		!containsAnySubstring(cmd, "-enc", "/enc", "downloadstring", "downloadfile", "iex(", "invoke-expression", "frombase64string", "mimikatz", "lsass", "vssadmin", "bcdedit", "procdump") {
		if strings.HasSuffix(parent, `\sshd.exe`) || strings.HasSuffix(img, `\sshd.exe`) {
			return true
		}
	}

	// 11. ConPTY headless OpenConsole.exe invocations without suspicious payload tokens (814c95cc-8192-4378-a70a-f1aafd877af1).
	if rule.ID == "814c95cc-8192-4378-a70a-f1aafd877af1" &&
		strings.Contains(cmd, "--headless") && strings.Contains(cmd, "--signal") && strings.Contains(cmd, "--server") &&
		!containsAnySubstring(cmd, "http://", "https://", "powershell", "pwsh", "cmd.exe", "mshta", "rundll32", "regsvr32", "-enc") {
		return true
	}

	// 12. Read-only /sed invocations without in-place modification or redirection (86157017-c2b1-4d4a-8c33-93b8e67e4af4).
	if rule.ID == "86157017-c2b1-4d4a-8c33-93b8e67e4af4" &&
		(strings.HasSuffix(img, `\sed`) || strings.EqualFold(strings.TrimSpace(p.Name), "sed")) &&
		!containsAnySubstring(cmd, " -i", "--in-place", ">") {
		return true
	}

	// 13. Sentinel's own Windows Firewall netsh rules (1a5fefe6-734f-452e-a07d-fc1c35bce4b2 & cd5cfd80-aa5f-44c0-9c20-108c4ae12e3c).
	if (rule.ID == "1a5fefe6-734f-452e-a07d-fc1c35bce4b2" || rule.ID == "cd5cfd80-aa5f-44c0-9c20-108c4ae12e3c") &&
		strings.Contains(cmd, "advfirewall firewall") &&
		(strings.Contains(cmd, "name=sentinel vpatch") || strings.Contains(cmd, "name=sentinel isolate")) &&
		!containsAnySubstring(cmd, "&", "|", ";") {
		return true
	}

	// 14. Benign /tmp/ backup archiving via zip/tar (30bcce26-51c5-49f2-99c8-7b59e3af36c7).
	if rule.ID == "30bcce26-51c5-49f2-99c8-7b59e3af36c7" &&
		strings.Contains(cmd, "cd /tmp/") &&
		(strings.Contains(cmd, "zip ") || strings.Contains(cmd, "tar ")) &&
		!containsAnySubstring(cmd, "chmod +x", "curl", "wget", "./", ".sh", "bash /tmp/", "sh /tmp/", "python", "perl", "nc ", "/dev/tcp/") {
		return true
	}

	// 15. Read-only PowerShell UTF-8 console helper (87e3c4e8-a6a8-4ad9-bb4f-46e7ff99a180).
	if rule.ID == "87e3c4e8-a6a8-4ad9-bb4f-46e7ff99a180" &&
		strings.Contains(cmd, "-noprofile") &&
		strings.Contains(cmd, "-noninteractive") &&
		strings.Contains(cmd, "$erroractionpreference = 'silentlycontinue'") &&
		strings.Contains(cmd, "[console]::outputencoding") &&
		!containsAnySubstring(cmd, "http://", "https://", "download", "iex", "invoke-expression", "invoke-webrequest", "frombase64string", " -enc", "set-executionpolicy", "add-mppreference", "net.webclient", "start-process", "new-object") {
		return true
	}

	// 16. Built-in Microsoft PowerShell module manifests (1139d2e2-84b1-4226-b445-354492eba8ba).
	if rule.ID == "1139d2e2-84b1-4226-b445-354492eba8ba" &&
		strings.Contains(cmd, "@{") &&
		strings.Contains(cmd, `companyname = "microsoft corporation"`) &&
		strings.Contains(cmd, `copyright = "copyright (c) microsoft corporation."`) &&
		strings.Contains(cmd, "guid =") {
		return true
	}

	// 17. pwsh/powershell -Command containing nested "node -e" (fb843269-508c-4b76-8b8d-88679db22ce7).
	if rule.ID == "fb843269-508c-4b76-8b8d-88679db22ce7" {
		cmdIdx := strings.Index(cmd, "-command ")
		eIdx := strings.Index(cmd, " -e ")
		if cmdIdx >= 0 && eIdx > cmdIdx &&
			!containsAnySubstring(cmd, " -enc ", " -en ", " -enco", " -ec ", "frombase64string") {
			return true
		}
	}

	// 18. cmd.exe /d /s /c quote escaping using ^^^" only (a77c1610-fc73-4019-8e29-0f51efc04a51).
	if rule.ID == "a77c1610-fc73-4019-8e29-0f51efc04a51" &&
		strings.HasSuffix(img, `\cmd.exe`) &&
		strings.Contains(cmd, "/d /s /c") &&
		strings.Contains(cmd, `^^^"`) &&
		!containsAnySubstring(cmd, "^|^", ",;,", ";;;;", ";; ;;", "(,(,", "%comspec:~", "c^m^d", "c^md", "cm^d", "s^et", "s^e^t", "se^t", "powershell", "mshta", "http://", "https://", "certutil") {
		return true
	}

	// 19. Sentinel's own renamed self-update binary (c09dad97-1c78-4f71-b127-7edb2b8e491a).
	if rule.ID == "c09dad97-1c78-4f71-b127-7edb2b8e491a" &&
		strings.Contains(img, `\program files\sentineledr\sentinel-agent.exe.old`) {
		return true
	}

	return false
}

func isTrustedInstalledNonLOLBin(rawPath string) bool {
	if rawPath == "" {
		return false
	}
	norm := strings.ToLower(strings.ReplaceAll(rawPath, "/", `\`))
	base := norm
	if idx := strings.LastIndexByte(norm, '\\'); idx >= 0 {
		base = norm[idx+1:]
	}
	switch base {
	case "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
		"mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe",
		"curl.exe", "curl", "wget":
		return false
	}
	if containsAnySubstring(norm, `\temp\`, `\tmp\`, `\appdata\`, `\users\public\`) {
		return false
	}
	return strings.Contains(norm, `:\program files\`) ||
		strings.Contains(norm, `:\program files (x86)\`) ||
		strings.HasPrefix(strings.ToLower(rawPath), "/usr/bin/") ||
		strings.HasPrefix(strings.ToLower(rawPath), "/usr/local/bin/")
}

func isRoutineRotatedLogCleanup(cmd string) bool {
	if !strings.Contains(cmd, "/var/log") {
		return false
	}
	fields := strings.Fields(cmd)
	foundVarLog := false
	for _, f := range fields {
		if f == "-r" || f == "-rf" || f == "-fr" || f == "--recursive" {
			return false
		}
		if !strings.Contains(f, "/var/log") {
			continue
		}
		foundVarLog = true
		trimmed := strings.Trim(f, `"'`)
		for _, ext := range []string{".gz", ".bz2", ".xz", ".zst"} {
			if strings.HasSuffix(trimmed, ext) {
				trimmed = strings.TrimSuffix(trimmed, ext)
				break
			}
		}
		dot := strings.LastIndexByte(trimmed, '.')
		if dot < 0 || dot == len(trimmed)-1 {
			return false
		}
		suffix := trimmed[dot+1:]
		for i := 0; i < len(suffix); i++ {
			if suffix[i] < '0' || suffix[i] > '9' {
				return false
			}
		}
	}
	return foundVarLog
}

func containsAnySubstring(s string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

// validateSigmaSelectors rejects rules whose modifiers this engine does not
// implement, so they are reported instead of silently producing nothing.
func validateSigmaSelectors(selectors map[string]interface{}) error {
	var walk func(selector interface{}) error
	walk = func(selector interface{}) error {
		switch s := widen(selector).(type) {
		case map[string]interface{}:
			for field, condition := range s {
				parts := strings.Split(field, "|")
				for _, modifier := range parts[1:] {
					switch strings.ToLower(modifier) {
					case "contains", "startswith", "endswith", "all", "re", "cidr",
						"gt", "gte", "lt", "lte", "case_sensitive", "casesensitive", "exists",
						"windash", "base64", "base64offset", "fieldref", "":
					default:
						return fmt.Errorf("unsupported modifier %q", modifier)
					}
				}
				if err := walk(condition); err != nil {
					return err
				}
			}
		case []interface{}:
			for _, item := range s {
				if err := walk(item); err != nil {
					return err
				}
			}
		}
		return nil
	}
	for _, selector := range selectors {
		if err := walk(selector); err != nil {
			return err
		}
	}
	return nil
}

// eventToMap flattens the event into the keys the Sigma rules address. Every
// key is lower case and uses underscores; sigmaFieldAliases maps the Sigma
// field names onto them.
func (d *DetectionEngine) eventToMap(event *pb.Event) map[string]interface{} {
	data := map[string]interface{}{
		"event_id":   event.EventId,
		"host_id":    event.HostId,
		"event_type": event.EventType.String(),
		"timestamp":  event.Timestamp,
	}

	switch e := event.EventData.(type) {
	case *pb.Event_Process:
		p := e.Process
		data["pid"] = p.Pid
		data["name"] = p.Name
		data["path"] = normalizeWindowsDevicePath(p.Path)
		data["command_line"] = p.CommandLine
		data["parent_name"] = p.ParentName
		if p.ParentPath != "" {
			data["parent_path"] = normalizeWindowsDevicePath(p.ParentPath)
		}
		data["parent_pid"] = p.ParentPid
		data["user"] = p.User
		data["session_id"] = p.SessionId
		if strings.EqualFold(p.Name, "powershell_scriptblock") {
			data["script_block_text"] = p.CommandLine
		}
		// Only a real SHA-256 digest is offered to the rules. A malformed
		// value is not a hash and must not be matched as if it were one.
		if hash := pipeline.CanonicalSHA256(p.Hash); hash != "" {
			data["hash"] = hash
			data["sha256"] = hash
			data["hashes"] = "SHA256=" + hash
		}

	case *pb.Event_Network:
		n := e.Network
		data["protocol"] = n.Protocol
		data["local_address"] = addressOrRaw(n.LocalAddress)
		data["local_port"] = n.LocalPort
		data["remote_address"] = addressOrRaw(n.RemoteAddress)
		data["remote_port"] = n.RemotePort
		data["state"] = n.State
		data["pid"] = n.Pid
		data["process_name"] = n.ProcessName
		data["path"] = n.ProcessName
		data["name"] = filepath.Base(n.ProcessName)
		data["remote"] = fmt.Sprintf("%s:%d", data["remote_address"], n.RemotePort)
		if strings.EqualFold(n.Protocol, "dns") {
			data["query_name"] = n.RemoteAddress
			data["query"] = n.RemoteAddress
		}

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
		// Each digest is offered only when it really is one, and "hashes"
		// lists exactly the valid ones, as Sigma expects ("ALGO=value").
		if md5 := pipeline.CanonicalHex(h.Md5, 16); md5 != "" {
			data["md5"] = md5
		}
		if sha1 := pipeline.CanonicalHex(h.Sha1, 20); sha1 != "" {
			data["sha1"] = sha1
		}
		if sha256 := pipeline.CanonicalSHA256(h.Sha256); sha256 != "" {
			data["sha256"] = sha256
		}
		var hashes []string
		for _, entry := range []struct{ name, key string }{{"MD5", "md5"}, {"SHA1", "sha1"}, {"SHA256", "sha256"}} {
			if value, ok := data[entry.key].(string); ok {
				hashes = append(hashes, entry.name+"="+value)
			}
		}
		if len(hashes) > 0 {
			data["hashes"] = strings.Join(hashes, ",")
		}
		data["file_size"] = h.FileSize
		data["process_name"] = h.ProcessName
		data["pid"] = h.Pid
		if strings.HasPrefix(h.ProcessName, "reg:") {
			parts := strings.SplitN(strings.TrimPrefix(h.ProcessName, "reg:"), "|", 4)
			data["target_object"] = h.FilePath
			if len(parts) >= 1 {
				data["event_type"] = parts[0]
			}
			if len(parts) >= 3 {
				data["details"] = parts[2]
			}
			if len(parts) >= 4 && strings.TrimSpace(parts[3]) != "" {
				data["process_name"] = strings.TrimSpace(parts[3])
			}
		} else if meta, ok := pb.DecodeFileDropMetadata(h.ProcessName); ok {
			data["process_name"] = meta.CreatorImage
			if meta.CreatorImage != "" {
				data["path"] = meta.CreatorImage
			}
			if meta.SigChecked {
				data["sig_checked"] = true
				data["signed_valid"] = meta.SignedValid
				data["signer"] = meta.Signer
			}
		} else if !isNonFileHashEnvelope(h.ProcessName) && h.ProcessName != "" {
			data["path"] = h.ProcessName
		}
	}

	return data
}

// addressOrRaw returns the canonical form of an IP address, so that a rule
// compares against one spelling of every address (an IPv4-mapped IPv6 value
// is the IPv4 address). A value that is not an address is passed on as it
// was reported: it can then only match a rule written for that exact text.
func addressOrRaw(ip string) string {
	if canonical := pipeline.CanonicalIP(ip); canonical != "" {
		return canonical
	}
	return ip
}

func (d *DetectionEngine) GetRuleStats() map[string]int {
	d.mu.RLock()
	rules := d.sigmaRules
	skipped := d.skippedRules
	d.mu.RUnlock()

	stats := map[string]int{
		"total_rules": len(rules),
		"skipped":     skipped,
	}

	severityCount := map[string]int{}
	evaluable := 0
	for i := range rules {
		rule := &rules[i]
		if rule.compileErr != nil {
			continue
		}
		severityCount[strings.ToLower(rule.Level)]++
		switch strings.ToLower(rule.Log.Category) {
		case "process_creation", "network_connection", "dns_query", "dns", "ps_script",
			"file_event", "file_activity", "file_change", "file_delete",
			"registry_event", "registry_set", "registry_add", "registry_delete":
			evaluable++
		case "":
			if ruleTargetsEndpoint(rule) && !ruleRequiresEventLogID(rule) {
				evaluable++
			}
		}
	}
	stats["evaluable"] = evaluable
	stats["critical"] = severityCount["critical"]
	stats["high"] = severityCount["high"]
	stats["medium"] = severityCount["medium"]
	stats["low"] = severityCount["low"]
	return stats
}

func (d *DetectionEngine) Enable() {
	d.mu.Lock()
	d.enabled = true
	d.mu.Unlock()
}
func (d *DetectionEngine) Disable() {
	d.mu.Lock()
	d.enabled = false
	d.mu.Unlock()
}
func (d *DetectionEngine) IsEnabled() bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.enabled
}

// normalizeWindowsDevicePath rewrites NT kernel device paths such as
// `\Device\HarddiskVolume2\Windows\System32\conhost.exe` to
// `C:\Windows\System32\conhost.exe` so Sigma rules expecting drive-letter paths
// do not trigger false "System File Execution Location Anomaly" alerts.
func normalizeWindowsDevicePath(p string) string {
	trimmed := strings.TrimSpace(p)
	lower := strings.ToLower(trimmed)
	const prefix = `\device\harddiskvolume`
	if !strings.HasPrefix(lower, prefix) {
		return p
	}
	rest := trimmed[len(prefix):]
	idx := strings.IndexByte(rest, '\\')
	if idx <= 0 {
		return p
	}
	vol := rest[:idx]
	for i := 0; i < len(vol); i++ {
		if vol[i] < '0' || vol[i] > '9' {
			return p
		}
	}
	sub := rest[idx+1:]
	subLower := strings.ToLower(sub)
	if strings.HasPrefix(subLower, `windows\`) ||
		strings.HasPrefix(subLower, `program files\`) ||
		strings.HasPrefix(subLower, `program files (x86)\`) ||
		strings.HasPrefix(subLower, `programdata\`) ||
		strings.HasPrefix(subLower, `users\`) {
		return `C:\` + sub
	}
	return p
}
