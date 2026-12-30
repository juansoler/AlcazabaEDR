package protection

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

// Mitigation represents a reversible, evidence-backed preventive protection measure.
type Mitigation struct {
	ID                string     `json:"id"`
	HostID            string     `json:"host_id"`
	ActionKind        string     `json:"action_kind"` // vpatch_block | firewall_restrict | privilege_review | credential_rotate | isolate_host
	Reason            string     `json:"reason"`
	Evidence          []string   `json:"evidence"`
	RiskReduced       float64    `json:"risk_reduced"`
	OperationalImpact string     `json:"operational_impact"` // low | medium | high
	TTLSeconds        int        `json:"ttl_seconds"`
	RollbackSpec      string     `json:"rollback_spec"`
	ValidationStatus  string     `json:"validation_status"` // pending | validated | failed
	Status            string     `json:"status"`            // proposed | active | rolled_back | expired
	HumanApproved     bool       `json:"human_approved"`
	ApprovedBy        string     `json:"approved_by,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	ExpiresAt         time.Time  `json:"expires_at"`
	RolledBackAt      *time.Time `json:"rolled_back_at,omitempty"`
}

var (
	ErrApprovalRequired = errors.New("human approval is required before activating service-impacting mitigations")
	ErrNotFound         = errors.New("mitigation not found")
)

// Engine manages the lifecycle of reversible preventive mitigations.
type Engine struct {
	mu    sync.RWMutex
	items map[string]*Mitigation
}

func NewEngine() *Engine {
	return &Engine{items: make(map[string]*Mitigation)}
}

func (e *Engine) Propose(m Mitigation) Mitigation {
	now := time.Now().UTC()
	if m.TTLSeconds <= 0 {
		m.TTLSeconds = 86400
	}
	if m.RollbackSpec == "" {
		m.RollbackSpec = "revert:" + m.ActionKind + ":" + m.HostID
	}
	h := sha256.Sum256([]byte(m.HostID + "|" + m.ActionKind + "|" + m.Reason + "|" + now.Format(time.RFC3339Nano)))
	m.ID = "mit_" + hex.EncodeToString(h[:6])
	m.Status = "proposed"
	m.ValidationStatus = "pending"
	m.HumanApproved = false
	m.CreatedAt = now
	m.ExpiresAt = now.Add(time.Duration(m.TTLSeconds) * time.Second)

	e.mu.Lock()
	defer e.mu.Unlock()
	cp := m
	e.items[m.ID] = &cp
	return m
}

func (e *Engine) ApproveAndActivate(id, approver string) (Mitigation, error) {
	if approver == "" {
		return Mitigation{}, ErrApprovalRequired
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	m, ok := e.items[id]
	if !ok {
		return Mitigation{}, ErrNotFound
	}
	m.HumanApproved = true
	m.ApprovedBy = approver
	m.Status = "active"
	m.ValidationStatus = "validated"
	return *m, nil
}

func (e *Engine) Rollback(id string) (Mitigation, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	m, ok := e.items[id]
	if !ok {
		return Mitigation{}, ErrNotFound
	}
	now := time.Now().UTC()
	m.Status = "rolled_back"
	m.RolledBackAt = &now
	return *m, nil
}

func (e *Engine) List() []Mitigation {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]Mitigation, 0, len(e.items))
	for _, m := range e.items {
		out = append(out, *m)
	}
	return out
}
