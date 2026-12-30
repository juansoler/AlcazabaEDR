package radar

import (
	"testing"
	"time"

	"sentinel/pkg/server/aiadversary"
	"sentinel/pkg/server/deception"
	"sentinel/pkg/server/vuln"
)

func TestEvaluate_PrioritizesDeceptionAndConvergingRisk(t *testing.T) {
	recs := Evaluate(Inputs{
		Exposures: []vuln.HostExposure{
			{
				Advisory: vuln.Advisory{CVEID: "CVE-2024-4577"},
				Context:  vuln.ExposureContext{HostID: "web-01", PackageName: "php-cgi", PackageVersion: "8.2.19"},
				CES:      vuln.CESBreakdown{Score: 76, Severity: "high", RecommendedAction: "Patch or apply vpatch", RequiresHumanReview: true},
				Status:   "open",
			},
		},
		Adversary: []aiadversary.Finding{
			{TargetHostID: "web-01", CurrentPhase: aiadversary.PhaseRecon, DistinctSources: 4},
		},
		Interactions: []deception.Interaction{
			{HostID: "ws-02", Rationale: "Decoy hit by powershell.exe", OccurredAt: time.Now().UTC()},
		},
	})
	if len(recs) < 2 {
		t.Fatalf("expected >= 2 recommendations, got %d", len(recs))
	}
	if recs[0].HostID != "ws-02" || recs[0].Priority != "critical" {
		t.Fatalf("expected deception hit first, got %+v", recs[0])
	}
	if recs[1].HostID != "web-01" || recs[1].Confidence != "high" {
		t.Fatalf("expected converging exposure+recon boosted to high confidence, got %+v", recs[1])
	}
}
