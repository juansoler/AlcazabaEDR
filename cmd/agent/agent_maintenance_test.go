package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"sentinel/pkg/agent/collectors"
	"sentinel/pkg/common"
	pb "sentinel/pkg/common"
)

func withTempAgentState(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	prevDir := stateDirectory
	stateDirectory = func() string { return dir }
	t.Cleanup(func() {
		stateDirectory = prevDir
		maintenanceStore.mu.Lock()
		maintenanceStore.windows = nil
		maintenanceStore.mu.Unlock()
	})
}

func TestApplyMaintenanceSync_Ed25519AndReload(t *testing.T) {
	withTempAgentState(t)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)
	privHex := hex.EncodeToString(priv)
	t.Setenv("SENTINEL_VERIFY_PUBKEY", pubHex)

	now := time.Now()
	payload := &common.MaintenanceSyncPayload{
		IssuedAt: now.Unix(),
		Windows: []common.MaintenanceWindow{
			{
				ID:          "mw-agent-1",
				HostID:      "*",
				Name:        "Backup",
				ProcessPath: `C:\Tools\backup.exe`,
				StartsAt:    now.Add(-time.Hour).Unix(),
				EndsAt:      now.Add(time.Hour).Unix(),
				Enabled:     true,
			},
		},
	}

	// Missing signature must fail when SENTINEL_VERIFY_PUBKEY is set
	if res := applyMaintenanceSync(payload); res.Success {
		t.Fatal("expected unsigned payload to be rejected")
	}

	// Valid signature must succeed and persist to disk
	if err := common.SignMaintenancePayload(privHex, payload); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(ActionParameters{TargetID: "host-sync-1", MaintenanceSync: payload})
	res := executeAction(&pb.Action{
		ActionId:   "act-sync-1",
		ActionType: "sync_maintenance_windows",
		Parameters: raw,
	})
	if !res.Success {
		t.Fatalf("expected sync_maintenance_windows to succeed, got %s", res.Message)
	}

	// Tampered payload must fail
	tampered := *payload
	tampered.Windows = append([]common.MaintenanceWindow(nil), payload.Windows...)
	tampered.Windows[0].ProcessPath = `C:\Temp\evil.exe`
	if bad := applyMaintenanceSync(&tampered); bad.Success {
		t.Fatal("expected tampered payload to be rejected")
	}

	// Clear memory and reload from disk
	maintenanceStore.mu.Lock()
	maintenanceStore.windows = nil
	maintenanceStore.mu.Unlock()
	initLocalMaintenanceWindows()

	if mw, ok := matchActiveMaintenanceWindow(common.WindowMatchInput{
		HostID:      "any-host",
		ProcessPath: `c:/tools/backup.exe`,
		Now:         now,
	}); !ok || mw.ID != "mw-agent-1" {
		t.Fatalf("expected persisted window to match after reload, got ok=%v mw=%+v", ok, mw)
	}
}

func TestHandleProcessResourceAnomaly_PreavisoExonerationAndEmission(t *testing.T) {
	withTempAgentState(t)

	ch := make(chan *pb.Event, 8)
	prevChan := agentEventsChan.Load()
	agentEventsChan.Store(&ch)
	t.Cleanup(func() { agentEventsChan.Store(prevChan) })

	initAgentState("host-beh-1")
	globalState.SetPreventionMode("detect_only")

	now := time.Now()
	t.Setenv("SENTINEL_VERIFY_PUBKEY", "")
	_ = applyMaintenanceSync(&common.MaintenanceSyncPayload{
		IssuedAt: now.Unix(),
		Windows: []common.MaintenanceWindow{
			{
				ID:            "mw-cpu-1",
				HostID:        "host-beh-1",
				Name:          "Allowed Backup",
				ProcessPath:   `C:\Backup\restic.exe`,
				MaxCPUPercent: 90,
				StartsAt:      now.Add(-time.Minute).Unix(),
				EndsAt:        now.Add(time.Hour).Unix(),
				Enabled:       true,
			},
		},
	})

	// 1. Matching active preaviso exonerates CPU anomaly (0 events emitted)
	handleProcessResourceAnomaly(&collectors.BehaviorAnomaly{
		PID:         5001,
		ProcessName: "restic.exe",
		ProcessPath: `C:\Backup\restic.exe`,
		Kind:        collectors.AnomalyCPUHigh,
		RateBps:     82,
		BaselineBps: 5,
	}, collectors.ProcessEntry{ProcessID: 5001, Name: "restic.exe", ExePath: `C:\Backup\restic.exe`}, now)

	if len(ch) != 0 {
		t.Fatalf("expected 0 events when preaviso matches, got %d", len(ch))
	}

	// 2. Unlisted process emits beh: event
	handleProcessResourceAnomaly(&collectors.BehaviorAnomaly{
		PID:         5002,
		ProcessName: "cryptor.exe",
		ProcessPath: `C:\Temp\cryptor.exe`,
		Kind:        collectors.AnomalyCPUHigh,
		RateBps:     88,
		BaselineBps: 4,
	}, collectors.ProcessEntry{ProcessID: 5002, Name: "cryptor.exe", ExePath: `C:\Temp\cryptor.exe`}, now)

	if len(ch) != 1 {
		t.Fatalf("expected 1 beh: event, got %d", len(ch))
	}
	ev := <-ch
	decoded, ok := common.DecodeBehaviorPayload(ev.GetHash().GetProcessName())
	if !ok || decoded.Kind != common.BehaviorCPUAnomaly || decoded.PID != 5002 {
		t.Fatalf("unexpected decoded payload: ok=%v decoded=%+v", ok, decoded)
	}
}

func TestBuildEvent_CanaryAndBurst_LocalAutoSuspend(t *testing.T) {
	withTempAgentState(t)

	procs := []collectors.ProcessEntry{
		{ProcessID: 6100, ParentProcessID: 1, Name: "locker.exe", ExePath: `C:\Temp\locker.exe`, CreateTime: 100},
	}
	fake := useFakeContainment(t, procs)

	// 1. detect_only mode must NOT local-suspend
	globalState.SetPreventionMode("detect_only")
	ev1, ok := buildEvent("host-1", &collectors.CanaryHitData{
		FilePath:    `C:\Users\bob\Documents\!00_test_report.docx`,
		Operation:   "modified",
		PID:         6100,
		ProcessName: "locker.exe",
		ProcessPath: `C:\Temp\locker.exe`,
		Timestamp:   time.Now().Unix(),
	})
	if !ok {
		t.Fatal("buildEvent failed for CanaryHitData")
	}
	p1, ok := common.DecodeBehaviorPayload(ev1.GetHash().GetProcessName())
	if !ok || p1.AutoSuspended {
		t.Fatalf("expected AutoSuspended=false in detect_only, got %+v", p1)
	}

	// 2. smart_quarantine mode MUST local-suspend on canary hit (score >= 95)
	globalState.SetPreventionMode("smart_quarantine")
	ev2, ok := buildEvent("host-1", &collectors.RansomwareBurstData{
		Kind:            "entropy_burst",
		PID:             6100,
		ProcessName:     "locker.exe",
		ProcessPath:     `C:\Temp\locker.exe`,
		FilesAffected:   15,
		DirsAffected:    3,
		AvgEntropyDelta: 2.6,
		Timestamp:       time.Now().Unix(),
	})
	if !ok {
		t.Fatal("buildEvent failed for RansomwareBurstData")
	}
	p2, ok := common.DecodeBehaviorPayload(ev2.GetHash().GetProcessName())
	if !ok || !p2.AutoSuspended || p2.RiskScore < 85 {
		t.Fatalf("expected AutoSuspended=true and score>=85, got %+v", p2)
	}
	if len(fake.suspended) != 1 || fake.suspended[0] != 6100 {
		t.Fatalf("expected PID 6100 to be locally suspended, got %v", fake.suspended)
	}
}
