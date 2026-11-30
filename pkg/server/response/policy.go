package response

import (
	"os"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// PolicyMode controls whether matched actions execute automatically,
// wait for operator approval, or only log in dry-run.
type PolicyMode string

const (
	ModeDryRun  PolicyMode = "dry_run"
	ModeApprove PolicyMode = "approve"
	ModeAuto    PolicyMode = "auto"
)

// PolicyRule maps an alert pattern to containment actions.
type PolicyRule struct {
	Name        string     `yaml:"name"`
	RulePattern string     `yaml:"rule_pattern"` // prefix or exact match, e.g. "behavior/ransomware*"
	MinSeverity string     `yaml:"min_severity"` // low | medium | high | critical
	Source      string     `yaml:"source"`       // e.g. "threatfox", "sigma", "heuristic"
	Actions     []string   `yaml:"actions"`      // kill_tree, quarantine_image, isolate_host
	Mode        PolicyMode `yaml:"mode"`
	MaxPerHour  int        `yaml:"max_per_hour"`
}

// PolicyEngine evaluates alerts against declarative response policies while
// enforcing per-host rate limits.
type PolicyEngine struct {
	mu      sync.Mutex
	rules   []PolicyRule
	history map[string][]time.Time
}

// NewPolicyEngine creates a policy engine with the given rules.
func NewPolicyEngine(rules []PolicyRule) *PolicyEngine {
	return &PolicyEngine{
		rules:   rules,
		history: make(map[string][]time.Time),
	}
}

// LoadPoliciesFromFile loads YAML policy rules from disk.
func LoadPoliciesFromFile(path string) (*PolicyEngine, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rules []PolicyRule
	if err := yaml.Unmarshal(data, &rules); err != nil {
		return nil, err
	}
	return NewPolicyEngine(rules), nil
}

// Evaluate returns the first matching policy rule and its effective mode.
// If the per-host hourly rate limit is exceeded, ModeAuto is downgraded to ModeApprove.
func (e *PolicyEngine) Evaluate(hostID, ruleID, severity, source string, now time.Time) (PolicyRule, PolicyMode, bool) {
	for _, r := range e.rules {
		if !matchPattern(r.RulePattern, ruleID) {
			continue
		}
		if r.Source != "" && !strings.EqualFold(r.Source, source) {
			continue
		}
		if r.MinSeverity != "" && severityRank(severity) < severityRank(r.MinSeverity) {
			continue
		}

		mode := r.Mode
		if mode == "" {
			mode = ModeDryRun
		}
		if mode == ModeAuto && r.MaxPerHour > 0 && !e.allowAuto(hostID, r.Name, r.MaxPerHour, now) {
			mode = ModeApprove
		}
		return r, mode, true
	}
	return PolicyRule{}, "", false
}

func (e *PolicyEngine) allowAuto(hostID, ruleName string, limit int, now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()

	key := hostID + ":" + ruleName
	cutoff := now.Add(-time.Hour)
	var recent []time.Time
	for _, ts := range e.history[key] {
		if ts.After(cutoff) {
			recent = append(recent, ts)
		}
	}
	if len(recent) >= limit {
		e.history[key] = recent
		return false
	}
	e.history[key] = append(recent, now)
	return true
}

func matchPattern(pattern, value string) bool {
	if pattern == "" || pattern == "*" {
		return true
	}
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(strings.ToLower(value), strings.ToLower(strings.TrimSuffix(pattern, "*")))
	}
	return strings.EqualFold(pattern, value)
}

func severityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}
