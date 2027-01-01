package collectors

import (
	"testing"
	"time"
)

func TestBehaviorMonitor_DetectsSpikeAndRespectsAllowlist(t *testing.T) {
	t0 := time.Unix(1000, 0)
	thresh := BehaviorThresholds{
		DiskWriteBytesPerSec: 10 << 20, // 10 MB/s
		NetOutBytesPerSec:    5 << 20,  // 5 MB/s
		BaselineMultiplier:   3.0,
	}
	mon := NewBehaviorMonitor(thresh, []string{"backup.exe"})

	// Normal baseline for evil.exe
	if a := mon.RecordDiskBytes(100, "evil.exe", `C:\Temp\evil.exe`, 0, t0); a != nil {
		t.Fatalf("unexpected anomaly on first sample: %+v", a)
	}
	if a := mon.RecordDiskBytes(100, "evil.exe", `C:\Temp\evil.exe`, 1<<20, t0.Add(time.Second)); a != nil {
		t.Fatalf("unexpected anomaly on normal write: %+v", a)
	}
	// Sudden ransomware-like spike: 60 MB in 1 second
	a := mon.RecordDiskBytes(100, "evil.exe", `C:\Temp\evil.exe`, 61<<20, t0.Add(2*time.Second))
	if a == nil || a.Kind != AnomalyDiskWrite {
		t.Fatalf("expected disk write anomaly, got %+v", a)
	}

	// Allowlisted process must never trigger
	mon.RecordNetOutBytes(200, "backup.exe", `C:\Program Files\backup.exe`, 0, t0)
	if a := mon.RecordNetOutBytes(200, "backup.exe", `C:\Program Files\backup.exe`, 100<<20, t0.Add(time.Second)); a != nil {
		t.Fatalf("allowlisted process should not trigger anomaly: %+v", a)
	}
}

func TestExfiltrationAndRansomwareBehavior(t *testing.T) {
	t0 := time.Unix(2000, 0)
	mon := NewBehaviorMonitor(BehaviorThresholds{
		DiskWriteBytesPerSec: 15 << 20, // 15 MB/s
		NetOutBytesPerSec:    10 << 20, // 10 MB/s
		BaselineMultiplier:   4.0,
	}, []string{"robocopy.exe"})

	// 1. Simulacro de exfiltración de datos (pico saliente repentino)
	mon.RecordNetOutBytes(301, "exfil.exe", `C:\Users\Public\exfil.exe`, 0, t0)
	mon.RecordNetOutBytes(301, "exfil.exe", `C:\Users\Public\exfil.exe`, 512<<10, t0.Add(time.Second))
	exfil := mon.RecordNetOutBytes(301, "exfil.exe", `C:\Users\Public\exfil.exe`, 40<<20, t0.Add(2*time.Second))
	if exfil == nil || exfil.Kind != AnomalyNetOut {
		t.Fatalf("expected exfiltration anomaly (%s), got %+v", AnomalyNetOut, exfil)
	}

	// 2. Simulacro de ransomware (escritura masiva repentina)
	mon.RecordDiskBytes(302, "cryptor.exe", `C:\Temp\cryptor.exe`, 0, t0)
	mon.RecordDiskBytes(302, "cryptor.exe", `C:\Temp\cryptor.exe`, 1<<20, t0.Add(time.Second))
	ransom := mon.RecordDiskBytes(302, "cryptor.exe", `C:\Temp\cryptor.exe`, 75<<20, t0.Add(2*time.Second))
	if ransom == nil || ransom.Kind != AnomalyDiskWrite {
		t.Fatalf("expected ransomware disk anomaly (%s), got %+v", AnomalyDiskWrite, ransom)
	}

	// 3. Proceso en lista blanca realizando copia masiva no debe disparar
	mon.RecordDiskBytes(303, "robocopy.exe", `C:\Windows\System32\robocopy.exe`, 0, t0)
	if got := mon.RecordDiskBytes(303, "robocopy.exe", `C:\Windows\System32\robocopy.exe`, 100<<20, t0.Add(time.Second)); got != nil {
		t.Fatalf("allowlisted process should not trigger: %+v", got)
	}
}

func TestBehaviorMonitor_SustainedCPUAndActiveWriters(t *testing.T) {
	t0 := time.Unix(3000, 0)
	mon := NewBehaviorMonitor(BehaviorThresholds{
		DiskWriteBytesPerSec: 10 << 20,
		CPUPercentFloor:      60.0,
		CPUSustainedSamples:  3,
		BaselineMultiplier:   3.0,
	}, nil)

	// 4 cores, 1s elapsed => 4s total capacity; 3.2s CPU time = 80%
	var cpuNS uint64
	mon.RecordProcessCPUTime(401, "miner.exe", `C:\Temp\miner.exe`, cpuNS, 4, t0)
	for i := 1; i <= 2; i++ {
		cpuNS += uint64(3200 * time.Millisecond)
		if a := mon.RecordProcessCPUTime(401, "miner.exe", `C:\Temp\miner.exe`, cpuNS, 4, t0.Add(time.Duration(i)*time.Second)); a != nil {
			t.Fatalf("did not expect CPU anomaly before sustained streak, got %+v", a)
		}
	}
	cpuNS += uint64(3200 * time.Millisecond)
	a := mon.RecordProcessCPUTime(401, "miner.exe", `C:\Temp\miner.exe`, cpuNS, 4, t0.Add(3*time.Second))
	if a == nil || a.Kind != AnomalyCPUHigh || a.RateBps < 79 || a.RateBps > 81 {
		t.Fatalf("expected ~80%% CPU anomaly, got %+v", a)
	}

	// RecentHighWritePIDs should return active writers sorted by rate
	now := time.Now()
	mon.RecordDiskBytes(501, "slow.exe", `C:\slow.exe`, 0, now.Add(-time.Second))
	mon.RecordDiskBytes(501, "slow.exe", `C:\slow.exe`, 2<<20, now)
	mon.RecordDiskBytes(502, "fast.exe", `C:\fast.exe`, 0, now.Add(-time.Second))
	mon.RecordDiskBytes(502, "fast.exe", `C:\fast.exe`, 20<<20, now)

	writers := mon.RecentHighWritePIDs(10 * time.Second)
	if len(writers) < 2 || writers[0].PID != 502 {
		t.Fatalf("expected PID 502 as top writer, got %+v", writers)
	}
}

func TestBehaviorMonitor_DetectsDiskReadSpikeAndRespectsAllowlist(t *testing.T) {
	t0 := time.Unix(4000, 0)
	mon := NewBehaviorMonitor(BehaviorThresholds{
		DiskReadBytesPerSec: 20 << 20, // 20 MB/s
		BaselineMultiplier:  4.0,
	}, []string{"indexer.exe"})

	mon.RecordDiskReadBytes(601, "exfil_reader.exe", `C:\Temp\exfil_reader.exe`, 0, t0)
	mon.RecordDiskReadBytes(601, "exfil_reader.exe", `C:\Temp\exfil_reader.exe`, 1<<20, t0.Add(time.Second))
	a := mon.RecordDiskReadBytes(601, "exfil_reader.exe", `C:\Temp\exfil_reader.exe`, 81<<20, t0.Add(2*time.Second))
	if a == nil || a.Kind != AnomalyDiskRead {
		t.Fatalf("expected disk read anomaly, got %+v", a)
	}

	mon.RecordDiskReadBytes(602, "indexer.exe", `C:\Program Files\indexer.exe`, 0, t0)
	if got := mon.RecordDiskReadBytes(602, "indexer.exe", `C:\Program Files\indexer.exe`, 120<<20, t0.Add(time.Second)); got != nil {
		t.Fatalf("allowlisted process should not trigger disk read anomaly: %+v", got)
	}
}

func TestBehaviorMonitor_DiskSustainedStreakAndCooldown(t *testing.T) {
	t0 := time.Unix(5000, 0)
	mon := NewBehaviorMonitor(BehaviorThresholds{
		DiskWriteBytesPerSec: 10 << 20,
		DiskSustainedSamples: 3,
		AnomalyCooldown:      5 * time.Minute,
		BaselineMultiplier:   1.5,
	}, nil)

	var total uint64
	mon.RecordDiskBytes(701, "burst.exe", `C:\Temp\burst.exe`, total, t0)
	for i := 1; i <= 2; i++ {
		total += 50 << 20
		if a := mon.RecordDiskBytes(701, "burst.exe", `C:\Temp\burst.exe`, total, t0.Add(time.Duration(i)*time.Second)); a != nil {
			t.Fatalf("expected streak of 3 before disk alert, got early alert at %d", i)
		}
	}
	total += 200 << 20
	if a := mon.RecordDiskBytes(701, "burst.exe", `C:\Temp\burst.exe`, total, t0.Add(3*time.Second)); a == nil {
		t.Fatal("expected disk anomaly on 3rd consecutive spike")
	}
	// Immediate next streak should be suppressed by cooldown
	for i := 4; i <= 6; i++ {
		total += 400 << 20
		if a := mon.RecordDiskBytes(701, "burst.exe", `C:\Temp\burst.exe`, total, t0.Add(time.Duration(i)*time.Second)); a != nil {
			t.Fatalf("expected cooldown suppression at %d, got %+v", i, a)
		}
	}
}
