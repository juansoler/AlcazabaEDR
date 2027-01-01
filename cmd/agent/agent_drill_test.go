package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sentinel/pkg/common"
	pb "sentinel/pkg/common"
)

func TestDrillAgentProbe_SafeSandboxAndContainment(t *testing.T) {
	redirectState(t)

	evCh := make(chan *pb.Event, 64)
	agentEventsChan.Store(&evCh)
	t.Cleanup(func() {
		var nilCh chan *pb.Event
		agentEventsChan.Store(&nilCh)
	})

	scenarios := []struct {
		id    string
		steps int
	}{
		{"virus_eicar_yara", 3},
		{"ransomware", 5},
		{"phishing_email", 4},
		{"cryptominer", 4},
		{"benign_noise_fp", 3},
	}

	for _, tc := range scenarios {
		sessionID := "../../escape-" + tc.id
		var lastRes common.DrillProbeResult
		for step := 0; step < tc.steps; step++ {
			res := runDrillProbeAction(&common.DrillProbeRequest{
				SessionID:       sessionID,
				ScenarioID:      tc.id,
				StepIndex:       step,
				EventIDPrefix:   "drill_test_" + tc.id + "_",
				ContainmentMode: common.DrillContainmentObserveOnly,
			})
			if !res.Success {
				t.Fatalf("scenario %s step %d failed: %s", tc.id, step, res.Message)
			}
			if err := json.Unmarshal([]byte(res.Message), &lastRes); err != nil {
				t.Fatalf("scenario %s step %d invalid JSON: %v", tc.id, step, err)
			}
			baseTemp := filepath.Clean(os.TempDir())
			if !strings.EqualFold(filepath.Clean(filepath.Dir(lastRes.SandboxDir)), baseTemp) {
				t.Fatalf("sandbox escaped TempDir: %s (temp=%s)", lastRes.SandboxDir, baseTemp)
			}
			if !strings.HasPrefix(strings.ToLower(filepath.Base(lastRes.SandboxDir)), common.DrillSandboxPrefix) {
				t.Fatalf("sandbox dir missing prefix: %s", lastRes.SandboxDir)
			}
			if lastRes.EventsEmitted == 0 {
				t.Errorf("scenario %s step %d expected EventsEmitted > 0", tc.id, step)
			}
		}
		clean := cleanupDrillSandboxAction(&common.DrillProbeRequest{SessionID: sessionID}, "")
		if !clean.Success {
			t.Fatalf("cleanup %s failed: %s", tc.id, clean.Message)
		}
		if _, err := os.Stat(lastRes.SandboxDir); !os.IsNotExist(err) {
			t.Fatalf("expected sandbox dir removed: %s", lastRes.SandboxDir)
		}
	}

	// Test sandbox_containment mode creates real file + real dummy PID and allows quarantine
	sbSess := "containment-check"
	res := runDrillProbeAction(&common.DrillProbeRequest{
		SessionID:       sbSess,
		ScenarioID:      "ransomware",
		StepIndex:       4,
		EventIDPrefix:   "drill_sb_test_",
		ContainmentMode: common.DrillContainmentSandbox,
	})
	if !res.Success {
		t.Fatalf("sandbox containment probe failed: %s", res.Message)
	}
	var pr common.DrillProbeResult
	if err := json.Unmarshal([]byte(res.Message), &pr); err != nil {
		t.Fatalf("decode probe result: %v", err)
	}
	if pr.SandboxFilePath == "" || !common.IsDrillSandboxPath(pr.SandboxFilePath) {
		t.Fatalf("expected valid sandbox file path, got %q", pr.SandboxFilePath)
	}
	if pr.SandboxPID <= 0 {
		t.Fatalf("expected live sandbox dummy PID, got %d", pr.SandboxPID)
	}

	qRes := quarantineFileWithMeta(pr.SandboxFilePath, "drill sandbox test", "drill-alert")
	if !qRes.Success {
		t.Fatalf("expected quarantine of sandbox file to succeed, got: %s", qRes.Message)
	}

	cleanRes := cleanupDrillSandboxAction(&common.DrillProbeRequest{SessionID: sbSess}, "")
	if !cleanRes.Success {
		t.Fatalf("cleanup failed: %s", cleanRes.Message)
	}
}
