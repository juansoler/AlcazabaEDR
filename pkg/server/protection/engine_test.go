package protection

import (
	"errors"
	"testing"
)

func TestEngine_RequiresApprovalAndSupportsRollback(t *testing.T) {
	eng := NewEngine()
	m := eng.Propose(Mitigation{
		HostID:            "web-01",
		ActionKind:        "firewall_restrict",
		Reason:            "Restrict exposed CVE-2024-4577 port",
		Evidence:          []string{"exp_123"},
		RiskReduced:       32.5,
		OperationalImpact: "medium",
		TTLSeconds:        3600,
	})
	if m.Status != "proposed" || m.HumanApproved {
		t.Fatalf("expected proposed unapproved mitigation, got %+v", m)
	}
	if _, err := eng.ApproveAndActivate(m.ID, ""); !errors.Is(err, ErrApprovalRequired) {
		t.Fatalf("expected ErrApprovalRequired, got %v", err)
	}
	act, err := eng.ApproveAndActivate(m.ID, "admin@corp")
	if err != nil || act.Status != "active" || !act.HumanApproved {
		t.Fatalf("expected active approved mitigation, got err=%v m=%+v", err, act)
	}
	rb, err := eng.Rollback(m.ID)
	if err != nil || rb.Status != "rolled_back" || rb.RolledBackAt == nil {
		t.Fatalf("expected rolled_back mitigation, got err=%v m=%+v", err, rb)
	}
}
