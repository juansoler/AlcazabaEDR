package benchmark

import "testing"

func TestBenchmark_MeetsTier1Thresholds(t *testing.T) {
	sc := RunSuite()
	t.Logf("BENCHMARK GRADE=%s TPR=%.1f%% (%d/%d) FPR=%.2f%% (%d/%d) MITRE=%d Avg=%.3fms/case",
		sc.Grade, sc.TPR*100, sc.AttackDetected, sc.AttackTotal,
		sc.FPR*100, sc.FalsePositives, sc.BenignTotal, sc.TacticsCovered, sc.AvgLatencyMS)
	if sc.TPR < 0.90 {
		t.Fatalf("TPR %.2f%% below Tier-1 threshold 90%%; cases: %+v", sc.TPR*100, sc.Cases)
	}
	if sc.FPR > 0.02 {
		t.Fatalf("FPR %.2f%% exceeds Tier-1 threshold 2%%; cases: %+v", sc.FPR*100, sc.Cases)
	}
}
