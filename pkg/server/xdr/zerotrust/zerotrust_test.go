package zerotrust

import "testing"

func TestZeroTrust_DynamicDecisions(t *testing.T) {
	eng := NewEngine()

	healthy := eng.Evaluate(PostureInput{
		HostID: "WS-OK", CISPostureScore: 92, TamperHealthy: true, RollbackReady: true,
	})
	if healthy.Decision != "allow" || healthy.TrustScore != 100 {
		t.Fatalf("expected allow/100 for healthy host, got %+v", healthy)
	}

	compromised := eng.Evaluate(PostureInput{
		HostID: "WS-BAD", ActiveCriticalAlert: 2, TamperHealthy: false, IdentityRiskScore: 70,
	})
	if compromised.Decision != "quarantine_network" {
		t.Fatalf("expected quarantine_network for compromised host, got %+v", compromised)
	}
}
