package soar

import "time"

// Trigger determines which alerts or incidents automatically launch a Playbook.
type Trigger struct {
	RulePatterns    []string `json:"rule_patterns,omitempty" yaml:"rule_patterns,omitempty"`
	MinSeverity     string   `json:"min_severity,omitempty" yaml:"min_severity,omitempty"`
	Sources         []string `json:"sources,omitempty" yaml:"sources,omitempty"`
	MitreTechniques []string `json:"mitre_techniques,omitempty" yaml:"mitre_techniques,omitempty"`
}

// Step represents a single executable action inside a SOAR playbook.
type Step struct {
	ID              string            `json:"id" yaml:"id"`
	Name            string            `json:"name" yaml:"name"`
	Action          string            `json:"action" yaml:"action"` // terminate | isolate | rollback_ransomware | memory_scan | block_ip | revoke_identity_session | require_mfa | webhook
	Params          map[string]string `json:"params,omitempty" yaml:"params,omitempty"`
	RequireApproval bool              `json:"require_approval,omitempty" yaml:"require_approval,omitempty"`
	ContinueOnError bool              `json:"continue_on_error,omitempty" yaml:"continue_on_error,omitempty"`
}

// Playbook defines an executable automated response workflow.
type Playbook struct {
	ID          string  `json:"id" yaml:"id"`
	Name        string  `json:"name" yaml:"name"`
	Description string  `json:"description,omitempty" yaml:"description,omitempty"`
	Enabled     bool    `json:"enabled" yaml:"enabled"`
	MaxPerHour  int     `json:"max_per_hour,omitempty" yaml:"max_per_hour,omitempty"`
	Trigger     Trigger `json:"trigger" yaml:"trigger"`
	Steps       []Step  `json:"steps" yaml:"steps"`
}

// EventContext carries alert/host/user facts into a playbook run.
type EventContext struct {
	AlertID         string   `json:"alert_id,omitempty"`
	RuleID          string   `json:"rule_id,omitempty"`
	Title           string   `json:"title,omitempty"`
	Severity        string   `json:"severity,omitempty"`
	Source          string   `json:"source,omitempty"`
	HostID          string   `json:"host_id,omitempty"`
	PID             string   `json:"pid,omitempty"`
	RemoteIP        string   `json:"remote_ip,omitempty"`
	User            string   `json:"user,omitempty"`
	MitreTechniques []string `json:"mitre_techniques,omitempty"`
}

// StepResult records the outcome of one executed step.
type StepResult struct {
	StepID     string    `json:"step_id"`
	Name       string    `json:"name"`
	Action     string    `json:"action"`
	Status     string    `json:"status"` // completed | failed | dry_run | awaiting_approval | skipped
	Message    string    `json:"message"`
	ApprovalID string    `json:"approval_id,omitempty"`
	ExecutedAt time.Time `json:"executed_at"`
}

// PlaybookRun tracks the lifecycle and audit trail of a single playbook execution.
type PlaybookRun struct {
	RunID             string       `json:"run_id"`
	PlaybookID        string       `json:"playbook_id"`
	PlaybookName      string       `json:"playbook_name"`
	Status            string       `json:"status"` // completed | failed | awaiting_approval | dry_run
	DryRun            bool         `json:"dry_run"`
	Context           EventContext `json:"context"`
	PendingStepIndex  int          `json:"pending_step_index,omitempty"`
	PendingApprovalID string       `json:"pending_approval_id,omitempty"`
	Results           []StepResult `json:"results"`
	StartedAt         time.Time    `json:"started_at"`
	FinishedAt        *time.Time   `json:"finished_at,omitempty"`
}
