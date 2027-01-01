package siem

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"
)

// SavedRule defines a scheduled S-KQL SIEM detection rule.
type SavedRule struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description,omitempty"`
	Query       string     `json:"query"`
	IntervalSec int        `json:"interval_sec"`
	Threshold   int        `json:"threshold"`
	Severity    string     `json:"severity"` // low | medium | high | critical
	MITRE       []string   `json:"mitre,omitempty"`
	Enabled     bool       `json:"enabled"`
	LastRunAt   *time.Time `json:"last_run_at,omitempty"`
	LastHits    int        `json:"last_hits"`
	CreatedAt   time.Time  `json:"created_at"`
}

// RuleRunResult reports the outcome of executing a saved S-KQL rule.
type RuleRunResult struct {
	RuleID    string           `json:"rule_id"`
	Triggered bool             `json:"triggered"`
	HitCount  int              `json:"hit_count"`
	Threshold int              `json:"threshold"`
	Rows      []map[string]any `json:"rows,omitempty"`
	SQL       string           `json:"sql"`
	RunAt     time.Time        `json:"run_at"`
}

// RuleManager stores and evaluates saved S-KQL scheduled rules.
type RuleManager struct {
	mu    sync.RWMutex
	rules map[string]*SavedRule
}

// NewRuleManager initializes a RuleManager with high-value built-in SIEM rules.
func NewRuleManager() *RuleManager {
	rm := &RuleManager{rules: make(map[string]*SavedRule)}
	now := time.Now().UTC()
	defaults := []SavedRule{
		{
			ID:          "siem-brute-spray",
			Name:        "Multi-Alert Burst on Single Host",
			Description: "Triggers when a single endpoint produces 3 or more high/critical alerts within 15 minutes.",
			Query:       `alerts | where severity in ("high", "critical") | since 15m | stats count() by host_id | sort value desc | limit 20`,
			IntervalSec: 300,
			Threshold:   3,
			Severity:    "high",
			MITRE:       []string{"T1078"},
			Enabled:     true,
			CreatedAt:   now,
		},
		{
			ID:          "siem-lsass-cred-access",
			Name:        "Credential Access / LSASS Hunting Rule",
			Description: "Finds alerts related to credential dumping across endpoints.",
			Query:       `alerts | where title contains "lsass" or description contains "credential" | since 1h | limit 50`,
			IntervalSec: 300,
			Threshold:   1,
			Severity:    "critical",
			MITRE:       []string{"T1003.001"},
			Enabled:     true,
			CreatedAt:   now,
		},
		{
			ID:          "siem-ransomware-activity",
			Name:        "Ransomware / Shadow Copy Tamper Rule",
			Description: "Correlates encryption bursts and VSS/backup destruction attempts.",
			Query:       `alerts | where title contains "ransomware" or title contains "shadow" | since 30m | limit 50`,
			IntervalSec: 120,
			Threshold:   1,
			Severity:    "critical",
			MITRE:       []string{"T1486", "T1490"},
			Enabled:     true,
			CreatedAt:   now,
		},
	}
	for i := range defaults {
		r := defaults[i]
		rm.rules[r.ID] = &r
	}
	return rm
}

// Upsert validates and stores a saved S-KQL rule.
func (rm *RuleManager) Upsert(r SavedRule) (SavedRule, error) {
	if strings.TrimSpace(r.Name) == "" {
		return SavedRule{}, errors.New("rule name is required")
	}
	q, err := Parse(r.Query)
	if err != nil {
		return SavedRule{}, err
	}
	if _, err := CompileToClickHouseSQL(q); err != nil {
		return SavedRule{}, err
	}
	if r.ID == "" {
		sum := sha256.Sum256([]byte(r.Name + "|" + r.Query + "|" + time.Now().Format(time.RFC3339Nano)))
		r.ID = "siem_" + hex.EncodeToString(sum[:5])
	}
	if r.IntervalSec <= 0 {
		r.IntervalSec = 300
	}
	if r.Threshold <= 0 {
		r.Threshold = 1
	}
	if r.Severity == "" {
		r.Severity = "medium"
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	}

	rm.mu.Lock()
	defer rm.mu.Unlock()
	copyRule := r
	rm.rules[r.ID] = &copyRule
	return copyRule, nil
}

// Delete removes a saved rule by ID.
func (rm *RuleManager) Delete(id string) bool {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	if _, ok := rm.rules[id]; !ok {
		return false
	}
	delete(rm.rules, id)
	return true
}

// List returns all saved S-KQL rules sorted by name.
func (rm *RuleManager) List() []SavedRule {
	rm.mu.RLock()
	defer rm.mu.RUnlock()
	out := make([]SavedRule, 0, len(rm.rules))
	for _, r := range rm.rules {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// EvaluateRule runs a saved rule against provided in-memory rows and records hits.
func (rm *RuleManager) EvaluateRule(id string, rows []map[string]any, now time.Time) (RuleRunResult, error) {
	rm.mu.Lock()
	r, ok := rm.rules[id]
	if !ok {
		rm.mu.Unlock()
		return RuleRunResult{}, errors.New("SIEM rule not found")
	}
	queryText := r.Query
	threshold := r.Threshold
	rm.mu.Unlock()

	q, err := Parse(queryText)
	if err != nil {
		return RuleRunResult{}, err
	}
	sqlText, err := CompileToClickHouseSQL(q)
	if err != nil {
		return RuleRunResult{}, err
	}
	matched, err := EvalInMemory(q, rows, now)
	if err != nil {
		return RuleRunResult{}, err
	}

	hits := len(matched)
	if q.StatsAgg == "count" && len(matched) > 0 {
		maxCount := 0
		for _, m := range matched {
			if n, ok := toFloat(m["value"]); ok && int(n) > maxCount {
				maxCount = int(n)
			}
		}
		if maxCount > hits {
			hits = maxCount
		}
	}

	ts := now.UTC()
	rm.mu.Lock()
	if cur, ok := rm.rules[id]; ok {
		cur.LastRunAt = &ts
		cur.LastHits = hits
	}
	rm.mu.Unlock()

	return RuleRunResult{
		RuleID:    id,
		Triggered: hits >= threshold,
		HitCount:  hits,
		Threshold: threshold,
		Rows:      matched,
		SQL:       sqlText,
		RunAt:     ts,
	}, nil
}
