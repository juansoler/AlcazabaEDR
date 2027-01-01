package soar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"sentinel/pkg/server/enterprise"
)

// Engine executes declarative SOAR playbooks with rate limiting, dry-run mode,
// and real four-eyes approval pausing/resuming.
type Engine struct {
	mu        sync.RWMutex
	playbooks map[string]*Playbook
	runs      []*PlaybookRun
	history   map[string][]time.Time
	executor  ActionExecutor
	approvals *enterprise.ApprovalManager
	webhook   *WebhookConnector
	maxRuns   int
}

// NewEngine initializes the SOAR engine with built-in response playbooks.
func NewEngine(exec ActionExecutor, approvals *enterprise.ApprovalManager, webhook *WebhookConnector) *Engine {
	if webhook == nil {
		webhook = NewWebhookConnector("")
	}
	e := &Engine{
		playbooks: make(map[string]*Playbook),
		history:   make(map[string][]time.Time),
		executor:  exec,
		approvals: approvals,
		webhook:   webhook,
		maxRuns:   250,
	}
	for _, pb := range BuiltInPlaybooks() {
		p := pb
		e.playbooks[p.ID] = &p
	}
	return e
}

// BuiltInPlaybooks returns the 4 default Tier-1 automated response playbooks.
func BuiltInPlaybooks() []Playbook {
	return []Playbook{
		{
			ID:          "ransomware-auto-contain-rollback",
			Name:        "Ransomware Containment & Vault Rollback",
			Description: "Terminates encrypting process, isolates host, and triggers rollback vault restoration.",
			Enabled:     true,
			MaxPerHour:  3,
			Trigger: Trigger{
				RulePatterns:    []string{"*ransom*", "*entropy*", "*shadow*"},
				MinSeverity:     "high",
				MitreTechniques: []string{"T1486", "T1490"},
			},
			Steps: []Step{
				{ID: "s1", Name: "Terminate encrypting process", Action: "terminate", ContinueOnError: true},
				{ID: "s2", Name: "Isolate compromised endpoint", Action: "isolate"},
				{ID: "s3", Name: "Restore modified files from Rollback Vault", Action: "rollback_ransomware"},
			},
		},
		{
			ID:          "credential-theft-lsass-response",
			Name:        "Credential Theft / LSASS Injection Response",
			Description: "Runs immediate memory scan, terminates suspicious process, and gates host isolation behind four-eyes approval.",
			Enabled:     true,
			MaxPerHour:  5,
			Trigger: Trigger{
				RulePatterns:    []string{"*lsass*", "*mimikatz*", "*cred*"},
				MinSeverity:     "high",
				MitreTechniques: []string{"T1003.001"},
			},
			Steps: []Step{
				{ID: "s1", Name: "Run in-memory injection scan", Action: "memory_scan", ContinueOnError: true},
				{ID: "s2", Name: "Terminate offending process", Action: "terminate", ContinueOnError: true},
				{ID: "s3", Name: "Isolate endpoint (Four-Eyes Approval)", Action: "isolate", RequireApproval: true},
			},
		},
		{
			ID:          "c2-beacon-containment",
			Name:        "C2 Beacon & Malicious IP Containment",
			Description: "Blocks remote C2 IP at host firewall and terminates active process.",
			Enabled:     true,
			MaxPerHour:  10,
			Trigger: Trigger{
				RulePatterns:    []string{"*beacon*", "*c2*", "*threatfox*"},
				MinSeverity:     "high",
				MitreTechniques: []string{"T1071"},
			},
			Steps: []Step{
				{ID: "s1", Name: "Block remote C2 IP", Action: "block_ip", ContinueOnError: true},
				{ID: "s2", Name: "Terminate beaconing process", Action: "terminate", ContinueOnError: true},
			},
		},
		{
			ID:          "identity-compromise-response",
			Name:        "Identity Compromise (ITDR) Containment",
			Description: "Revokes active user sessions and enforces MFA step-up.",
			Enabled:     true,
			MaxPerHour:  5,
			Trigger: Trigger{
				RulePatterns: []string{"itdr/*"},
				MinSeverity:  "high",
				Sources:      []string{"identity"},
			},
			Steps: []Step{
				{ID: "s1", Name: "Revoke active identity sessions", Action: "revoke_identity_session"},
				{ID: "s2", Name: "Enforce MFA re-verification", Action: "require_mfa"},
			},
		},
	}
}

// UpsertPlaybook validates and stores a custom playbook.
func (e *Engine) UpsertPlaybook(pb Playbook) (Playbook, error) {
	if strings.TrimSpace(pb.Name) == "" || len(pb.Steps) == 0 {
		return Playbook{}, errors.New("playbook name and at least one step are required")
	}
	if pb.ID == "" {
		h := sha256.Sum256([]byte(pb.Name + time.Now().Format(time.RFC3339Nano)))
		pb.ID = "pb_" + hex.EncodeToString(h[:5])
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	cp := pb
	e.playbooks[cp.ID] = &cp
	return cp, nil
}

// ListPlaybooks returns all registered playbooks sorted by ID.
func (e *Engine) ListPlaybooks() []Playbook {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]Playbook, 0, len(e.playbooks))
	for _, p := range e.playbooks {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ListRuns returns recent playbook execution records newest-first.
func (e *Engine) ListRuns(limit int) []PlaybookRun {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]PlaybookRun, 0, min(len(e.runs), limit))
	for i := len(e.runs) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, *e.runs[i])
	}
	return out
}

// MatchPlaybooks returns all enabled playbooks matching an EventContext.
func (e *Engine) MatchPlaybooks(ev EventContext) []Playbook {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var matched []Playbook
	for _, pb := range e.playbooks {
		if !pb.Enabled {
			continue
		}
		if matchesTrigger(pb.Trigger, ev) {
			matched = append(matched, *pb)
		}
	}
	return matched
}

// Execute runs a specific playbook against EventContext.
func (e *Engine) Execute(ctx context.Context, playbookID string, ev EventContext, dryRun bool) (PlaybookRun, error) {
	e.mu.RLock()
	pb, ok := e.playbooks[playbookID]
	var pbCopy Playbook
	if ok {
		pbCopy = *pb
	}
	e.mu.RUnlock()
	if !ok {
		return PlaybookRun{}, errors.New("playbook not found")
	}

	now := time.Now().UTC()
	h := sha256.Sum256([]byte(playbookID + "|" + ev.HostID + "|" + ev.AlertID + "|" + now.Format(time.RFC3339Nano)))
	run := &PlaybookRun{
		RunID:        "run_" + hex.EncodeToString(h[:6]),
		PlaybookID:   pbCopy.ID,
		PlaybookName: pbCopy.Name,
		Status:       "completed",
		DryRun:       dryRun,
		Context:      ev,
		StartedAt:    now,
	}

	// Rate-limit downgrade: exceeding MaxPerHour forces dryRun/approval instead of runaway automation.
	rateLimited := !dryRun && pbCopy.MaxPerHour > 0 && !e.allowRun(ev.HostID, pbCopy.ID, pbCopy.MaxPerHour, now)
	if rateLimited {
		run.DryRun = true
		dryRun = true
	}

	e.runFromStep(ctx, pbCopy, run, 0, dryRun, false)
	e.recordRun(run)
	return *run, nil
}

// ResumeAfterApproval continues a paused playbook run after a second operator approves it.
func (e *Engine) ResumeAfterApproval(ctx context.Context, runID string, approvalApproved bool) (PlaybookRun, error) {
	e.mu.Lock()
	var target *PlaybookRun
	for _, r := range e.runs {
		if r.RunID == runID {
			target = r
			break
		}
	}
	if target == nil {
		e.mu.Unlock()
		return PlaybookRun{}, errors.New("playbook run not found")
	}
	if target.Status != "awaiting_approval" {
		e.mu.Unlock()
		return PlaybookRun{}, errors.New("playbook run is not awaiting approval")
	}
	pb, ok := e.playbooks[target.PlaybookID]
	if !ok {
		e.mu.Unlock()
		return PlaybookRun{}, errors.New("playbook no longer exists")
	}
	pbCopy := *pb
	startIdx := target.PendingStepIndex
	e.mu.Unlock()

	if !approvalApproved {
		now := time.Now().UTC()
		target.Status = "failed"
		target.FinishedAt = &now
		target.Results = append(target.Results, StepResult{
			StepID:     pbCopy.Steps[startIdx].ID,
			Name:       pbCopy.Steps[startIdx].Name,
			Action:     pbCopy.Steps[startIdx].Action,
			Status:     "skipped",
			Message:    "four-eyes approval rejected",
			ApprovalID: target.PendingApprovalID,
			ExecutedAt: now,
		})
		return *target, nil
	}

	target.PendingApprovalID = ""
	target.Status = "completed"
	e.runFromStep(ctx, pbCopy, target, startIdx, false, true)
	return *target, nil
}

func (e *Engine) runFromStep(ctx context.Context, pb Playbook, run *PlaybookRun, startIdx int, dryRun bool, firstStepApproved bool) {
	for i := startIdx; i < len(pb.Steps); i++ {
		step := pb.Steps[i]
		now := time.Now().UTC()

		if step.RequireApproval && !dryRun && !(i == startIdx && firstStepApproved) {
			aprID := ""
			if e.approvals != nil {
				req := e.approvals.Request(step.Action, run.Context.HostID, "SOAR playbook "+pb.Name+" step "+step.Name, "soar-engine")
				aprID = req.ID
			}
			run.Status = "awaiting_approval"
			run.PendingStepIndex = i
			run.PendingApprovalID = aprID
			run.Results = append(run.Results, StepResult{
				StepID:     step.ID,
				Name:       step.Name,
				Action:     step.Action,
				Status:     "awaiting_approval",
				Message:    "Paused awaiting four-eyes approval",
				ApprovalID: aprID,
				ExecutedAt: now,
			})
			return
		}

		if dryRun {
			run.Status = "dry_run"
			run.Results = append(run.Results, StepResult{
				StepID:     step.ID,
				Name:       step.Name,
				Action:     step.Action,
				Status:     "dry_run",
				Message:    fmt.Sprintf("dry-run simulated action %s on host=%s", step.Action, run.Context.HostID),
				ExecutedAt: now,
			})
			continue
		}

		var msg string
		var err error
		if step.Action == "webhook" {
			err = e.webhook.Send(ctx, step.Params["url"], map[string]any{
				"playbook": pb.Name,
				"step":     step.Name,
				"context":  run.Context,
			})
			msg = "webhook delivered"
		} else if e.executor != nil {
			msg, err = e.executor.ExecuteAction(ctx, step.Action, step.Params, run.Context)
		} else {
			err = errors.New("no action executor configured")
		}

		if err != nil {
			run.Results = append(run.Results, StepResult{
				StepID:     step.ID,
				Name:       step.Name,
				Action:     step.Action,
				Status:     "failed",
				Message:    err.Error(),
				ExecutedAt: now,
			})
			if !step.ContinueOnError {
				run.Status = "failed"
				run.FinishedAt = &now
				return
			}
			continue
		}
		run.Results = append(run.Results, StepResult{
			StepID:     step.ID,
			Name:       step.Name,
			Action:     step.Action,
			Status:     "completed",
			Message:    msg,
			ExecutedAt: now,
		})
	}
	done := time.Now().UTC()
	run.FinishedAt = &done
}

func (e *Engine) allowRun(hostID, playbookID string, limit int, now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	key := hostID + "|" + playbookID
	cutoff := now.Add(-time.Hour)
	var kept []time.Time
	for _, ts := range e.history[key] {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= limit {
		e.history[key] = kept
		return false
	}
	e.history[key] = append(kept, now)
	return true
}

func (e *Engine) recordRun(run *PlaybookRun) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.runs = append(e.runs, run)
	if len(e.runs) > e.maxRuns {
		e.runs = e.runs[len(e.runs)-e.maxRuns:]
	}
}

func matchesTrigger(tr Trigger, ev EventContext) bool {
	if tr.MinSeverity != "" && severityRank(ev.Severity) < severityRank(tr.MinSeverity) {
		return false
	}
	if len(tr.Sources) > 0 {
		ok := false
		for _, s := range tr.Sources {
			if strings.EqualFold(s, ev.Source) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if len(tr.RulePatterns) == 0 && len(tr.MitreTechniques) == 0 {
		return true
	}
	hay := strings.ToLower(ev.RuleID + " " + ev.Title)
	for _, pat := range tr.RulePatterns {
		clean := strings.ToLower(strings.Trim(pat, "*"))
		if clean != "" && strings.Contains(hay, clean) {
			return true
		}
	}
	for _, wantM := range tr.MitreTechniques {
		for _, gotM := range ev.MitreTechniques {
			if strings.EqualFold(wantM, gotM) {
				return true
			}
		}
	}
	return false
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
