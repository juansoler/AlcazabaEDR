package pipeline

import (
	"testing"
	"time"
)

func TestUEBAEngine_HourlyBaseline3AMSpikeAndLineage(t *testing.T) {
	cfg := DefaultUEBAConfig()
	cfg.LearningMinSamples = 7
	cfg.ConsecutiveAnomalies = 3
	cfg.LineageLearningEvents = 5

	eng := NewUEBAEngine(cfg, t.TempDir(), nil)
	ts3AM := time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC) // Wednesday 3 AM

	// 1. Learning phase: normal ~5% CPU at 3 AM for 7 samples
	for i := 0; i < 7; i++ {
		findings := eng.ObserveResource("host-24x7", ts3AM.Add(time.Duration(i)*time.Minute), 4.5+float64(i%2), 1.0, 0.5)
		if len(findings) != 0 {
			t.Fatalf("did not expect findings during learning phase, got %+v", findings)
		}
	}

	// 2. Single transient spike should NOT alert
	if f := eng.ObserveResource("host-24x7", ts3AM.Add(8*time.Minute), 82.0, 1.0, 0.5); len(f) != 0 {
		t.Fatalf("single spike should not alert, got %+v", f)
	}
	// Normal sample resets streak
	_ = eng.ObserveResource("host-24x7", ts3AM.Add(9*time.Minute), 5.0, 1.0, 0.5)

	// 3. Sustained 80% CPU for 3 consecutive samples MUST alert
	for i := 0; i < 2; i++ {
		if f := eng.ObserveResource("host-24x7", ts3AM.Add(time.Duration(10+i)*time.Minute), 80.0, 1.0, 0.5); len(f) != 0 {
			t.Fatalf("expected streak of 3 before alerting, got early alert at %d", i)
		}
	}
	findings := eng.ObserveResource("host-24x7", ts3AM.Add(12*time.Minute), 81.0, 1.0, 0.5)
	if len(findings) != 1 || findings[0].MetricName != "cpu_pct" || findings[0].Value < 80 {
		t.Fatalf("expected cpu_pct anomaly at 3 AM, got %+v", findings)
	}

	// 4. Process lineage & first-seen binary after learning
	for i := 0; i < 5; i++ {
		eng.ObserveProcess("host-24x7", &ProcessInfo{
			Name:       "svchost.exe",
			ParentName: "services.exe",
			Hash:       "1111111111111111111111111111111111111111111111111111111111111111",
		}, ts3AM)
	}
	res := eng.ObserveProcess("host-24x7", &ProcessInfo{
		Name:       "unknown_crypt.exe",
		Path:       `C:\Temp\unknown_crypt.exe`,
		ParentName: "sqlservr.exe",
		Hash:       "2222222222222222222222222222222222222222222222222222222222222222",
	}, ts3AM)
	if !res.UnseenLineage || !res.SensitiveParent || !res.FirstSeenBinary {
		t.Fatalf("expected unseen sensitive lineage + first-seen binary, got %+v", res)
	}

	prof := eng.GetHostProfile("host-24x7")
	if prof.Learning || prof.ReadyBuckets == 0 || prof.KnownBinaries != 2 {
		t.Fatalf("unexpected host profile: %+v", prof)
	}
}

func TestUEBAEngine_ObserveHostDiskIO(t *testing.T) {
	cfg := DefaultUEBAConfig()
	cfg.LearningMinSamples = 5
	cfg.ConsecutiveAnomalies = 2
	cfg.MinDiskFloorMBps = 25.0

	eng := NewUEBAEngine(cfg, t.TempDir(), nil)
	ts := time.Date(2026, 12, 10, 4, 0, 0, 0, time.UTC)

	for i := 0; i < 5; i++ {
		if f := eng.ObserveHostDiskIO("host-io", ts.Add(time.Duration(i)*time.Minute), 1.0, 1.5); len(f) != 0 {
			t.Fatalf("did not expect findings during disk IO learning: %+v", f)
		}
	}
	if f := eng.ObserveHostDiskIO("host-io", ts.Add(6*time.Minute), 90.0, 1.5); len(f) != 0 {
		t.Fatalf("expected streak of 2 before alerting, got %+v", f)
	}
	findings := eng.ObserveHostDiskIO("host-io", ts.Add(7*time.Minute), 95.0, 1.5)
	if len(findings) != 1 || findings[0].MetricName != "disk_read_mbps" {
		t.Fatalf("expected disk_read_mbps anomaly, got %+v", findings)
	}
}

func TestUEBAEngine_CooldownSuppressesRepeatedBursts(t *testing.T) {
	cfg := DefaultUEBAConfig()
	cfg.LearningMinSamples = 5
	cfg.ConsecutiveAnomalies = 2
	cfg.MinDiskFloorMBps = 75.0
	cfg.AlertCooldown = 30 * time.Minute

	eng := NewUEBAEngine(cfg, t.TempDir(), nil)
	ts := time.Date(2027, 1, 1, 2, 0, 0, 0, time.UTC)

	for i := 0; i < 5; i++ {
		_ = eng.ObserveHostDiskIO("pve-1", ts.Add(time.Duration(i)*time.Minute), 2.0, 1.0)
	}
	// First burst -> alert
	_ = eng.ObserveHostDiskIO("pve-1", ts.Add(6*time.Minute), 120.0, 1.0)
	if f := eng.ObserveHostDiskIO("pve-1", ts.Add(7*time.Minute), 125.0, 1.0); len(f) != 1 {
		t.Fatalf("expected first anomaly finding, got %+v", f)
	}
	// Second burst 5 minutes later -> suppressed by cooldown
	_ = eng.ObserveHostDiskIO("pve-1", ts.Add(11*time.Minute), 120.0, 1.0)
	if f := eng.ObserveHostDiskIO("pve-1", ts.Add(12*time.Minute), 125.0, 1.0); len(f) != 0 {
		t.Fatalf("expected cooldown to suppress repeated burst, got %+v", f)
	}
	// Third burst 35 minutes after first alert -> allowed again
	_ = eng.ObserveHostDiskIO("pve-1", ts.Add(41*time.Minute), 120.0, 1.0)
	if f := eng.ObserveHostDiskIO("pve-1", ts.Add(42*time.Minute), 125.0, 1.0); len(f) != 1 {
		t.Fatalf("expected anomaly after cooldown elapsed, got %+v", f)
	}
}
