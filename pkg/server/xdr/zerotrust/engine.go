package zerotrust

import (
	"sort"
	"sync"
	"time"
)

// PostureInput combines endpoint health, CIS posture, CVEs, and user ITDR risk.
type PostureInput struct {
	HostID              string `json:"host_id"`
	User                string `json:"user,omitempty"`
	ActiveCriticalAlert int    `json:"active_critical_alerts"`
	ActiveHighAlert     int    `json:"active_high_alerts"`
	CISPostureScore     int    `json:"cis_posture_score"` // 0..100
	CriticalCVECount    int    `json:"critical_cve_count"`
	TamperHealthy       bool   `json:"tamper_healthy"`
	RollbackReady       bool   `json:"rollback_ready"`
	IdentityRiskScore   int    `json:"identity_risk_score"` // 0..100
}

// DeviceTrustAssessment is the dynamic Zero Trust access decision for a host.
type DeviceTrustAssessment struct {
	HostID      string    `json:"host_id"`
	User        string    `json:"user,omitempty"`
	TrustScore  int       `json:"trust_score"` // 0..100
	Decision    string    `json:"decision"`    // allow | step_up_mfa | restrict_sensitive_apps | quarantine_network
	Reasons     []string  `json:"reasons"`
	EvaluatedAt time.Time `json:"evaluated_at"`
}

// Engine evaluates continuous dynamic Zero Trust posture decisions.
type Engine struct {
	mu          sync.RWMutex
	assessments map[string]DeviceTrustAssessment
}

// NewEngine initializes the Zero Trust engine.
func NewEngine() *Engine {
	return &Engine{assessments: make(map[string]DeviceTrustAssessment)}
}

// Evaluate computes a DeviceTrustAssessment from live multi-domain risk signals.
func (e *Engine) Evaluate(in PostureInput) DeviceTrustAssessment {
	score := 100
	var reasons []string

	if in.ActiveCriticalAlert > 0 {
		pen := min(in.ActiveCriticalAlert*45, 70)
		score -= pen
		reasons = append(reasons, "active critical endpoint alert(s)")
	}
	if in.ActiveHighAlert > 0 {
		pen := min(in.ActiveHighAlert*20, 40)
		score -= pen
		reasons = append(reasons, "active high-severity endpoint alert(s)")
	}
	if !in.TamperHealthy {
		score -= 35
		reasons = append(reasons, "agent anti-tamper integrity check failed")
	}
	if !in.RollbackReady {
		score -= 5
		reasons = append(reasons, "ransomware rollback vault not seeded")
	}
	if in.CISPostureScore > 0 && in.CISPostureScore < 70 {
		score -= 15
		reasons = append(reasons, "CIS posture score below 70")
	}
	if in.CriticalCVECount > 0 {
		pen := min(in.CriticalCVECount*10, 25)
		score -= pen
		reasons = append(reasons, "unpatched critical CVEs present")
	}
	if in.IdentityRiskScore >= 50 {
		score -= min(in.IdentityRiskScore/2, 40)
		reasons = append(reasons, "linked user has elevated ITDR risk score")
	}

	if score < 0 {
		score = 0
	}

	decision := "allow"
	switch {
	case score < 30:
		decision = "quarantine_network"
	case score < 55:
		decision = "restrict_sensitive_apps"
	case score < 80:
		decision = "step_up_mfa"
	}

	out := DeviceTrustAssessment{
		HostID:      in.HostID,
		User:        in.User,
		TrustScore:  score,
		Decision:    decision,
		Reasons:     reasons,
		EvaluatedAt: time.Now().UTC(),
	}
	e.mu.Lock()
	e.assessments[in.HostID] = out
	e.mu.Unlock()
	return out
}

// List returns all evaluated host assessments sorted lowest-trust first.
func (e *Engine) List() []DeviceTrustAssessment {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]DeviceTrustAssessment, 0, len(e.assessments))
	for _, a := range e.assessments {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TrustScore < out[j].TrustScore })
	return out
}
