package vpatch

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	agentvp "sentinel/pkg/agent/vpatch"
	"sentinel/pkg/common"
	"sentinel/pkg/server/pipeline"
)

const maxStoredVPatchEvents = 500

// StoredEvent records a virtual patch enforcement/detection event on the server.
type StoredEvent struct {
	ID             string `json:"id"`
	HostID         string `json:"host_id"`
	RuleID         string `json:"rule_id"`
	CVEID          string `json:"cve_id,omitempty"`
	RuleName       string `json:"rule_name,omitempty"`
	Layer          string `json:"layer"`
	ActionTaken    string `json:"action_taken"`
	Severity       string `json:"severity"`
	ClientIP       string `json:"client_ip,omitempty"`
	Method         string `json:"method,omitempty"`
	Path           string `json:"path,omitempty"`
	PatternID      string `json:"pattern_id,omitempty"`
	MatchedSnippet string `json:"matched_snippet,omitempty"`
	ProcessName    string `json:"process_name,omitempty"`
	PID            uint32 `json:"pid,omitempty"`
	Timestamp      int64  `json:"timestamp"`
}

// Stats summarizes server-side virtual patching metrics.
type Stats struct {
	TotalRules    int `json:"total_rules"`
	ActiveRules   int `json:"active_rules"`
	EnforceRules  int `json:"enforce_rules"`
	DetectRules   int `json:"detect_rules"`
	TotalEvents   int `json:"total_events"`
	BlockedEvents int `json:"blocked_events"`
}

// TestMatch reports a single rule match during payload simulation.
type TestMatch struct {
	RuleID      string `json:"rule_id"`
	RuleName    string `json:"rule_name"`
	CVEID       string `json:"cve_id,omitempty"`
	Mode        string `json:"mode"`
	Severity    string `json:"severity"`
	PatternID   string `json:"pattern_id"`
	PatternName string `json:"pattern_name"`
	Snippet     string `json:"snippet"`
	Reason      string `json:"reason"`
}

// TestResult reports the outcome of testing a simulated HTTP payload against rules.
type TestResult struct {
	Matched bool        `json:"matched"`
	Matches []TestMatch `json:"matches"`
}

// RuntimeGuardHit reports a process event that violated an active RuntimeGuard rule.
type RuntimeGuardHit struct {
	Rule        common.VirtualPatchRule
	Reason      string
	ProcessName string
	ParentName  string
	PID         uint32
	CommandLine string
	ShieldKind  string // "cve_specific" | "compensating_guard"
	Assessment  string // "cve_exploit_attempt" | "compensating_behavior_violation"
}

// Manager persists virtual patch rules and events on the server.
type Manager struct {
	mu         sync.RWMutex
	dataDir    string
	rulesPath  string
	eventsPath string
	rules      map[string]common.VirtualPatchRule
	events     []StoredEvent
	blockedCnt int
}

// NewManager creates or loads a server virtual patching manager.
func NewManager(dataDir string) *Manager {
	m := &Manager{
		dataDir: dataDir,
		rules:   make(map[string]common.VirtualPatchRule),
	}
	if strings.TrimSpace(dataDir) != "" {
		m.rulesPath = filepath.Join(dataDir, "vpatch_rules.json")
		m.eventsPath = filepath.Join(dataDir, "vpatch_events.json")
	}
	m.load()
	m.ensureBuiltins()
	return m
}

func (m *Manager) load() {
	if m.rulesPath != "" {
		if raw, err := os.ReadFile(m.rulesPath); err == nil {
			var list []common.VirtualPatchRule
			if json.Unmarshal(raw, &list) == nil {
				for _, r := range list {
					if r.ID != "" {
						m.rules[r.ID] = r
					}
				}
			}
		}
	}
	m.sanitizeLegacyAutoRulesLocked()
	if m.eventsPath != "" {
		if raw, err := os.ReadFile(m.eventsPath); err == nil {
			var evs []StoredEvent
			if json.Unmarshal(raw, &evs) == nil {
				m.events = evs
				for _, e := range evs {
					if e.ActionTaken == "blocked" || e.ActionTaken == "rate_limited" || e.ActionTaken == "contained" {
						m.blockedCnt++
					}
				}
			}
		}
	}
}

func (m *Manager) ensureBuiltins() {
	now := time.Now().Unix()
	changed := false
	for _, r := range BuiltinVirtualPatchRules() {
		if _, exists := m.rules[r.ID]; !exists {
			r.CreatedAt = now
			r.UpdatedAt = now
			m.rules[r.ID] = r
			changed = true
		}
	}
	if changed {
		m.saveRulesLocked()
	}
}

func (m *Manager) saveRulesLocked() {
	if m.rulesPath == "" {
		return
	}
	list := m.listRulesLocked()
	_ = os.MkdirAll(filepath.Dir(m.rulesPath), 0o755)
	if raw, err := json.MarshalIndent(list, "", "  "); err == nil {
		tmp := m.rulesPath + ".tmp"
		if os.WriteFile(tmp, raw, 0o644) == nil {
			_ = os.Rename(tmp, m.rulesPath)
		}
	}
}

func (m *Manager) saveEventsLocked() {
	if m.eventsPath == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(m.eventsPath), 0o755)
	if raw, err := json.MarshalIndent(m.events, "", "  "); err == nil {
		tmp := m.eventsPath + ".tmp"
		if os.WriteFile(tmp, raw, 0o644) == nil {
			_ = os.Rename(tmp, m.eventsPath)
		}
	}
}

func (m *Manager) listRulesLocked() []common.VirtualPatchRule {
	out := make([]common.VirtualPatchRule, 0, len(m.rules))
	for _, r := range m.rules {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Enabled != out[j].Enabled {
			return out[i].Enabled
		}
		if out[i].BuiltIn != out[j].BuiltIn {
			return out[i].BuiltIn
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// ListRules returns all built-in and custom virtual patch rules.
func (m *Manager) ListRules() []common.VirtualPatchRule {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.listRulesLocked()
}

// GetRule returns one rule by ID.
func (m *Manager) GetRule(id string) (common.VirtualPatchRule, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.rules[id]
	return r, ok
}

// CreateRule validates and stores a new virtual patch rule.
func (m *Manager) CreateRule(rule common.VirtualPatchRule) (common.VirtualPatchRule, error) {
	if strings.TrimSpace(rule.ID) == "" {
		rule.ID = fmt.Sprintf("vp-custom-%d", time.Now().UnixNano())
	}
	rule.Severity = strings.ToLower(strings.TrimSpace(rule.Severity))
	rule.Mode = strings.ToLower(strings.TrimSpace(rule.Mode))
	rule.Category = strings.ToLower(strings.TrimSpace(rule.Category))
	if err := common.ValidateVirtualPatchRule(rule); err != nil {
		return common.VirtualPatchRule{}, err
	}
	now := time.Now().Unix()
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.rules[rule.ID]; exists {
		return common.VirtualPatchRule{}, fmt.Errorf("rule %q already exists", rule.ID)
	}
	rule.BuiltIn = false
	rule.CreatedAt = now
	rule.UpdatedAt = now
	m.rules[rule.ID] = rule
	m.saveRulesLocked()
	return rule, nil
}

// UpdateRule validates and updates an existing virtual patch rule.
func (m *Manager) UpdateRule(id string, rule common.VirtualPatchRule) (common.VirtualPatchRule, error) {
	rule.ID = id
	rule.Severity = strings.ToLower(strings.TrimSpace(rule.Severity))
	rule.Mode = strings.ToLower(strings.TrimSpace(rule.Mode))
	rule.Category = strings.ToLower(strings.TrimSpace(rule.Category))
	if err := common.ValidateVirtualPatchRule(rule); err != nil {
		return common.VirtualPatchRule{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, exists := m.rules[id]
	if !exists {
		return common.VirtualPatchRule{}, fmt.Errorf("rule %q not found", id)
	}
	rule.BuiltIn = existing.BuiltIn
	rule.CreatedAt = existing.CreatedAt
	rule.UpdatedAt = time.Now().Unix()
	m.rules[id] = rule
	m.saveRulesLocked()
	return rule, nil
}

// DeleteRule removes a custom rule (built-in templates can be disabled instead).
func (m *Manager) DeleteRule(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, exists := m.rules[id]
	if !exists {
		return fmt.Errorf("rule %q not found", id)
	}
	if existing.BuiltIn {
		return fmt.Errorf("built-in rule %q cannot be deleted; disable it instead", id)
	}
	delete(m.rules, id)
	m.saveRulesLocked()
	return nil
}

// RulesForHost returns enabled rules targeting the specified host.
func (m *Manager) RulesForHost(hostID string) []common.VirtualPatchRule {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []common.VirtualPatchRule
	for _, r := range m.rules {
		if r.Enabled && ruleAppliesToHost(&r, hostID) {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// RecordEvent appends an enforcement/detection event to the bounded history.
func (m *Manager) RecordEvent(ev StoredEvent) StoredEvent {
	if ev.ID == "" {
		ev.ID = fmt.Sprintf("vpe_%d", time.Now().UnixNano())
	}
	if ev.Timestamp == 0 {
		ev.Timestamp = time.Now().Unix()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append([]StoredEvent{ev}, m.events...)
	if ev.ActionTaken == "blocked" || ev.ActionTaken == "rate_limited" || ev.ActionTaken == "contained" {
		m.blockedCnt++
	}
	if len(m.events) > maxStoredVPatchEvents {
		m.events = m.events[:maxStoredVPatchEvents]
	}
	m.saveEventsLocked()
	return ev
}

// ListEvents returns up to limit most recent virtual patch events.
func (m *Manager) ListEvents(limit int) []StoredEvent {
	if limit <= 0 || limit > maxStoredVPatchEvents {
		limit = 100
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.events) < limit {
		limit = len(m.events)
	}
	out := make([]StoredEvent, limit)
	copy(out, m.events[:limit])
	return out
}

// Stats returns aggregate rule and event statistics.
func (m *Manager) Stats() Stats {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var st Stats
	st.TotalRules = len(m.rules)
	for _, r := range m.rules {
		if r.Enabled {
			st.ActiveRules++
			if strings.EqualFold(r.Mode, "enforce") {
				st.EnforceRules++
			} else {
				st.DetectRules++
			}
		}
	}
	st.TotalEvents = len(m.events)
	st.BlockedEvents = m.blockedCnt
	return st
}

// TestPayload evaluates a simulated HTTP request against one rule (or all HTTP
// rules when ruleID is empty) using the exact same inspection engine as the agent.
func (m *Manager) TestPayload(ruleID string, input agentvp.HTTPInspectionInput) TestResult {
	m.mu.RLock()
	var candidates []common.VirtualPatchRule
	if strings.TrimSpace(ruleID) != "" {
		if r, ok := m.rules[ruleID]; ok {
			candidates = append(candidates, r)
		}
	} else {
		for _, r := range m.listRulesLocked() {
			if r.HTTPShield != nil {
				candidates = append(candidates, r)
			}
		}
	}
	m.mu.RUnlock()

	var result TestResult
	for _, r := range candidates {
		if r.HTTPShield == nil {
			continue
		}
		res := agentvp.EvaluateHTTPRequest(r, input)
		if res.Matched {
			result.Matched = true
			result.Matches = append(result.Matches, TestMatch{
				RuleID:      r.ID,
				RuleName:    r.Name,
				CVEID:       r.CVEID,
				Mode:        r.Mode,
				Severity:    r.Severity,
				PatternID:   res.PatternID,
				PatternName: res.PatternName,
				Snippet:     res.Snippet,
				Reason:      res.Reason,
			})
		}
	}
	return result
}

var legacyUnsafeParents = map[string]bool{
	"dash": true, "bash": true, "sh": true, "zsh": true, "fish": true,
	"ash": true, "ksh": true, "csh": true, "tcsh": true, "busybox": true,
	"anacron": true, "cron": true, "crond": true, "atd": true, "aide": true,
	"sshd": true, "python": true, "python3": true, "node": true, "nodejs": true,
	"perl": true, "ruby": true, "git": true, "curl": true, "wget": true,
	"tar": true, "7z": true, "7zz": true, "7za": true, "7zr": true, "7z.exe": true,
	"dockerd": true, "containerd": true, "systemd": true, "sudo": true,
}

// sanitizeLegacyAutoRulesLocked cleans up persisted vp-auto-* rules created before
// shell/CLI exclusions and shield_kind separation were introduced.
func (m *Manager) sanitizeLegacyAutoRulesLocked() {
	changed := false
	for id, r := range m.rules {
		if r.BuiltIn || !strings.HasPrefix(strings.ToLower(id), "vp-auto-") {
			continue
		}
		ruleChanged := false
		if r.ShieldKind == "" {
			r.ShieldKind = "compensating_guard"
			ruleChanged = true
		}
		if r.RuntimeGuard != nil && len(r.RuntimeGuard.ParentProcesses) > 0 {
			filtered := make([]string, 0, len(r.RuntimeGuard.ParentProcesses))
			for _, p := range r.RuntimeGuard.ParentProcesses {
				if legacyUnsafeParents[strings.ToLower(strings.TrimSpace(p))] {
					ruleChanged = true
					continue
				}
				filtered = append(filtered, p)
			}
			r.RuntimeGuard.ParentProcesses = filtered
			if len(filtered) == 0 {
				if r.Enabled {
					r.Enabled = false
					ruleChanged = true
				}
				if r.RuntimeGuard.AutoContain {
					r.RuntimeGuard.AutoContain = false
					ruleChanged = true
				}
				const note = " [Desactivada automáticamente: el bloqueo de procesos hijos sobre shells/herramientas CLI no es un parche virtual válido para este CVE.]"
				if !strings.Contains(r.Description, "Desactivada automáticamente:") {
					r.Description += note
					ruleChanged = true
				}
			}
		}
		if ruleChanged {
			r.UpdatedAt = time.Now().Unix()
			m.rules[id] = r
			changed = true
		}
	}
	if changed {
		m.saveRulesLocked()
	}
}

func isBenignLoopbackHealthcheck(childBase, cmdLower string) bool {
	if childBase != "curl" && childBase != "curl.exe" && childBase != "wget" && childBase != "wget.exe" {
		return false
	}
	if cmdLower == "" {
		return false
	}
	// Reject shell chaining, command substitution, output writes, temp paths, or cloud metadata SSRF.
	for _, bad := range []string{"|", ";", "&&", "$(", "`", "-o ", "--output", "/tmp/", "/dev/shm/", "169.254.169.254"} {
		if strings.Contains(cmdLower, bad) {
			return false
		}
	}
	hasLoopbackURL := false
	for _, field := range strings.Fields(cmdLower) {
		token := strings.Trim(field, `"'(),`)
		if !strings.HasPrefix(token, "http://") && !strings.HasPrefix(token, "https://") {
			continue
		}
		hostPort := token
		if strings.HasPrefix(hostPort, "http://") {
			hostPort = strings.TrimPrefix(hostPort, "http://")
		} else {
			hostPort = strings.TrimPrefix(hostPort, "https://")
		}
		if slash := strings.IndexByte(hostPort, '/'); slash >= 0 {
			hostPort = hostPort[:slash]
		}
		if q := strings.IndexByte(hostPort, '?'); q >= 0 {
			hostPort = hostPort[:q]
		}
		host := hostPort
		if strings.HasPrefix(host, "[::1]") {
			host = "[::1]"
		} else if colon := strings.IndexByte(host, ':'); colon >= 0 {
			host = host[:colon]
		}
		if host != "localhost" && host != "127.0.0.1" && host != "[::1]" {
			return false
		}
		hasLoopbackURL = true
	}
	return hasLoopbackURL
}

// EvaluateRuntimeEvent checks a normalized process event against all active
// Layer-3 RuntimeGuard virtual patches targeting hostID.
func (m *Manager) EvaluateRuntimeEvent(hostID string, ev *pipeline.NormalizedEvent) []RuntimeGuardHit {
	if ev == nil || ev.Process == nil {
		return nil
	}
	parentBase := strings.ToLower(baseFileName(ev.Process.ParentName))
	if parentBase == "" && ev.Process.ParentPath != "" {
		parentBase = strings.ToLower(baseFileName(ev.Process.ParentPath))
	}
	childBase := strings.ToLower(baseFileName(ev.Process.Name))
	cmdLower := strings.ToLower(ev.Process.CommandLine)
	benignHealthcheck := isBenignLoopbackHealthcheck(childBase, cmdLower)

	m.mu.RLock()
	defer m.mu.RUnlock()

	var hits []RuntimeGuardHit
	for _, r := range m.rules {
		if !r.Enabled || r.RuntimeGuard == nil || !ruleAppliesToHost(&r, hostID) {
			continue
		}
		rg := r.RuntimeGuard
		allowed := false
		for _, ap := range rg.AllowedCmdPatterns {
			al := strings.ToLower(strings.TrimSpace(ap))
			if al != "" && strings.Contains(cmdLower, al) {
				allowed = true
				break
			}
		}
		if allowed {
			continue
		}
		parentMatch := false
		for _, p := range rg.ParentProcesses {
			if strings.EqualFold(strings.TrimSpace(p), parentBase) {
				parentMatch = true
				break
			}
		}
		if !parentMatch {
			continue
		}
		shieldKind := strings.ToLower(strings.TrimSpace(r.ShieldKind))
		if shieldKind == "" {
			if r.BuiltIn {
				shieldKind = "cve_specific"
			} else {
				shieldKind = "compensating_guard"
			}
		}
		assessment := "compensating_behavior_violation"
		if shieldKind == "cve_specific" {
			assessment = "cve_exploit_attempt"
		}
		for _, fc := range rg.ForbiddenChildren {
			if strings.EqualFold(strings.TrimSpace(fc), childBase) {
				if benignHealthcheck {
					break
				}
				hits = append(hits, RuntimeGuardHit{
					Rule:        r,
					Reason:      fmt.Sprintf("protected service %s spawned forbidden child %s", parentBase, childBase),
					ProcessName: ev.Process.Name,
					ParentName:  parentBase,
					PID:         uint32(ev.Process.PID),
					CommandLine: ev.Process.CommandLine,
					ShieldKind:  shieldKind,
					Assessment:  assessment,
				})
				goto nextRule
			}
		}
		for _, pat := range rg.ForbiddenCmdPatterns {
			pl := strings.ToLower(strings.TrimSpace(pat))
			if pl != "" && strings.Contains(cmdLower, pl) {
				hits = append(hits, RuntimeGuardHit{
					Rule:        r,
					Reason:      fmt.Sprintf("protected service %s executed forbidden command pattern %q", parentBase, pat),
					ProcessName: ev.Process.Name,
					ParentName:  parentBase,
					PID:         uint32(ev.Process.PID),
					CommandLine: ev.Process.CommandLine,
					ShieldKind:  shieldKind,
					Assessment:  assessment,
				})
				goto nextRule
			}
		}
	nextRule:
	}
	return hits
}

func baseFileName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}
