package common

import "testing"

func TestComputeCompositeRiskScore(t *testing.T) {
	// Canary hit is always critical >= 95 even if maintenance window matched
	score, sev, reasons := ComputeCompositeRiskScore(BehaviorSignals{
		CanaryHit:              true,
		MaintenanceWindowMatch: true,
	})
	if score < 95 || sev != "critical" || len(reasons) == 0 {
		t.Fatalf("canary hit score=%d sev=%s reasons=%v", score, sev, reasons)
	}

	// CPU + Disk write + Disk read anomaly suppressed when maintenance window matches
	score, sev, _ = ComputeCompositeRiskScore(BehaviorSignals{
		SustainedCPUAnomaly:    true,
		DiskWriteAnomaly:       true,
		DiskReadAnomaly:        true,
		MaintenanceWindowMatch: true,
	})
	if score != 0 || sev != "low" {
		t.Fatalf("expected 0 when maintenance window matches, got %d (%s)", score, sev)
	}

	// Disk read anomaly without maintenance window scores +25
	score, sev, reasons = ComputeCompositeRiskScore(BehaviorSignals{
		DiskReadAnomaly: true,
	})
	if score != 25 || sev != "low" || len(reasons) != 1 {
		t.Fatalf("expected 25 (low) for disk read anomaly alone, got %d (%s) reasons=%v", score, sev, reasons)
	}

	// CPU + Disk + unsigned first-seen + temp path without maintenance window
	score, sev, _ = ComputeCompositeRiskScore(BehaviorSignals{
		SustainedCPUAnomaly: true,
		DiskWriteAnomaly:    true,
		FirstSeenUnsigned:   true,
		UserOrTempPath:      true,
	})
	if score != 100 || sev != "critical" {
		t.Fatalf("expected capped 100 (critical), got %d (%s)", score, sev)
	}

	// Encode/Decode round-trip
	encoded, err := EncodeBehaviorPayload(BehaviorPayload{
		Kind:        BehaviorEntropyBurst,
		PID:         4242,
		ProcessName: "evil.exe",
		RiskScore:   85,
		Severity:    "critical",
		SamplePaths: []string{"1", "2", "3", "4", "5", "6"},
	})
	if err != nil {
		t.Fatal(err)
	}
	decoded, ok := DecodeBehaviorPayload(encoded)
	if !ok || decoded.PID != 4242 || len(decoded.SamplePaths) != 5 {
		t.Fatalf("unexpected decoded payload: ok=%v decoded=%+v", ok, decoded)
	}
}
