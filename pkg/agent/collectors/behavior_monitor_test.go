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
