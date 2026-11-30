package response

import (
	"testing"
	"time"
)

func TestPolicyEngine_EvaluateAndRateLimit(t *testing.T) {
	engine := NewPolicyEngine([]PolicyRule{
		{
			Name:        "ransomware-auto",
			RulePattern: "behavior/ransomware*",
			MinSeverity: "critical",
			Actions:     []string{"kill_tree", "quarantine_image", "isolate_host"},
			Mode:        ModeAuto,
			MaxPerHour:  2,
		},
	})

	now := time.Now()
	if _, mode, ok := engine.Evaluate("h1", "behavior/ransomware_io", "critical", "behavior", now); !ok || mode != ModeAuto {
		t.Fatalf("1st match: got ok=%v mode=%s, want auto", ok, mode)
	}
	if _, mode, ok := engine.Evaluate("h1", "behavior/ransomware_io", "critical", "behavior", now); !ok || mode != ModeAuto {
		t.Fatalf("2nd match: got ok=%v mode=%s, want auto", ok, mode)
	}
	// 3rd match within 1h must downgrade to approve
	if _, mode, ok := engine.Evaluate("h1", "behavior/ransomware_io", "critical", "behavior", now); !ok || mode != ModeApprove {
		t.Fatalf("3rd match: got ok=%v mode=%s, want approve", ok, mode)
	}
}
