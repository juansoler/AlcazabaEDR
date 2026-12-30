package enterprise

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

var (
	ErrSelfApproval = errors.New("four-eyes policy forbids approving your own request")
	ErrNotFound     = errors.New("approval request not found")
	ErrAlreadyDone  = errors.New("approval request already decided")
)

// ApprovalRequest enforces four-eyes separation of duties on high-impact actions.
type ApprovalRequest struct {
	ID          string     `json:"id"`
	ActionType  string     `json:"action_type"`
	TargetID    string     `json:"target_id"`
	Reason      string     `json:"reason"`
	RequestedBy string     `json:"requested_by"`
	DecidedBy   string     `json:"decided_by,omitempty"`
	Status      string     `json:"status"` // pending | approved | rejected
	CreatedAt   time.Time  `json:"created_at"`
	DecidedAt   *time.Time `json:"decided_at,omitempty"`
}

// ApprovalManager manages pending and decided four-eyes approval workflows.
type ApprovalManager struct {
	mu    sync.RWMutex
	items map[string]*ApprovalRequest
}

func NewApprovalManager() *ApprovalManager {
	return &ApprovalManager{items: make(map[string]*ApprovalRequest)}
}

func (m *ApprovalManager) Request(actionType, targetID, reason, requestedBy string) ApprovalRequest {
	now := time.Now().UTC()
	h := sha256.Sum256([]byte(actionType + "|" + targetID + "|" + requestedBy + "|" + now.Format(time.RFC3339Nano)))
	req := &ApprovalRequest{
		ID:          "apr_" + hex.EncodeToString(h[:6]),
		ActionType:  actionType,
		TargetID:    targetID,
		Reason:      reason,
		RequestedBy: strings.TrimSpace(requestedBy),
		Status:      "pending",
		CreatedAt:   now,
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items[req.ID] = req
	return *req
}

func (m *ApprovalManager) Decide(id, decidedBy string, approve bool) (ApprovalRequest, error) {
	decidedBy = strings.TrimSpace(decidedBy)
	m.mu.Lock()
	defer m.mu.Unlock()
	req, ok := m.items[id]
	if !ok {
		return ApprovalRequest{}, ErrNotFound
	}
	if req.Status != "pending" {
		return ApprovalRequest{}, ErrAlreadyDone
	}
	if strings.EqualFold(req.RequestedBy, decidedBy) {
		return ApprovalRequest{}, ErrSelfApproval
	}
	now := time.Now().UTC()
	req.DecidedBy = decidedBy
	req.DecidedAt = &now
	if approve {
		req.Status = "approved"
	} else {
		req.Status = "rejected"
	}
	return *req, nil
}

func (m *ApprovalManager) List() []ApprovalRequest {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]ApprovalRequest, 0, len(m.items))
	for _, r := range m.items {
		out = append(out, *r)
	}
	return out
}

// RenderPrometheusMetrics emits minimal OpenMetrics/Prometheus text exposition
// for enterprise observability scraping without external dependencies.
func RenderPrometheusMetrics(exposures, drifts, paths, advFindings, decoys, investigations int) string {
	var b strings.Builder
	writeGauge := func(name, help string, val int) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n%s %d\n", name, help, name, name, val)
	}
	writeGauge("alcazaba_vuln_exposures_total", "Total active host vulnerability exposures tracked", exposures)
	writeGauge("alcazaba_surface_drifts_total", "Total attack surface drift events recorded", drifts)
	writeGauge("alcazaba_attack_paths_open", "Open attack paths from entry points to crown jewels", paths)
	writeGauge("alcazaba_adversary_findings_total", "Active AI adversary behavior findings", advFindings)
	writeGauge("alcazaba_deception_decoys_total", "Registered deception Mesh decoys", decoys)
	writeGauge("alcazaba_aisoc_investigations_total", "Total AI SOC investigations completed", investigations)
	return b.String()
}
