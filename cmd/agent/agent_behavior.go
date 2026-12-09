package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sentinel/pkg/agent/collectors"
)

// startBehaviorMonitorLoop periodically samples per-process disk write
// rates against a rolling baseline and logs anomalies. Destructive containment
// always requires server-side operator approval.
func startBehaviorContainmentLoop(ctx context.Context) {
	monitor := collectors.NewBehaviorMonitor(collectors.DefaultBehaviorThresholds(), loadAllowlistEntries())

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			procs, err := snapshotProcesses()
			if err != nil {
				continue
			}
			for _, p := range procs {
				if p.ProcessID < minUserPID || p.ProcessID == uint32(os.Getpid()) || isProtectedProcess(p) {
					continue
				}
				written, ok := collectors.ReadProcessWriteBytes(p.ProcessID)
				if !ok {
					continue
				}
				if anomaly := monitor.RecordDiskBytes(p.ProcessID, p.Name, p.ExePath, written, now); anomaly != nil {
					log.Printf("BEHAVIOR ANOMALY: %s pid=%d (%s) rate=%.1f MB/s baseline=%.1f MB/s",
						anomaly.Kind, anomaly.PID, anomaly.ProcessName, anomaly.RateBps/(1<<20), anomaly.BaselineBps/(1<<20))
					globalState.AddDetection(LocalDetection{
						Severity:    "high",
						Source:      "behavior",
						RuleID:      "behavior/disk-write-anomaly",
						Title:       "Anomalía de escritura en disco",
						Description: fmt.Sprintf("Tasa de escritura inusual: %.1f MB/s (baseline %.1f MB/s)", anomaly.RateBps/(1<<20), anomaly.BaselineBps/(1<<20)),
						FilePath:    p.ExePath,
						ProcessName: anomaly.ProcessName,
						PID:         fmt.Sprintf("%d", anomaly.PID),
					})
				}
			}
		}
	}
}

func loadAllowlistEntries() []string {
	data, err := os.ReadFile(filepath.Join(stateDirectory(), "allowlist", "allowlist.txt"))
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
