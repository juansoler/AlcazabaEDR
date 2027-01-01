package main

import (
	"testing"
	"time"

	"sentinel/pkg/agent/collectors"
	"sentinel/pkg/common"
)

func TestAgentAppControl_SyncAndEnforceHook(t *testing.T) {
	origDir := stateDirectory
	stateDirectory = func() string { return t.TempDir() }
	defer func() { stateDirectory = origDir }()

	origKill := killPID
	var killed []uint32
	killPID = func(pid uint32) error {
		killed = append(killed, pid)
		return nil
	}
	defer func() { killPID = origKill }()

	origNotify := notifyThreatFn
	notifiedCh := make(chan struct{}, 1)
	notifyThreatFn = func(title, desc, sev, proc, pid string) {
		select {
		case notifiedCh <- struct{}{}:
		default:
		}
		// Simulate Windows WTSSendMessageW blocking for a long modal wait.
		time.Sleep(2 * time.Second)
	}
	defer func() { notifyThreatFn = origNotify }()

	// Reset dedup & active notify guard for deterministic tests.
	appCtlDedupMu.Lock()
	appCtlDedupSeen = make(map[string]time.Time)
	appCtlDedupMu.Unlock()
	appCtlNotifyActive.Store(false)

	initLocalAppControl()
	p := common.DefaultAppControlPolicy()
	p.Mode = common.AppControlModeBlockUntrusted
	p.Version = 2

	res := applyAppControlSync(&common.AppControlSyncPayload{Policy: p, UpdatedAt: 1})
	if !res.Success {
		t.Fatalf("sync failed: %s", res.Message)
	}

	start := time.Now()
	enforceAppControlOnProcess(&collectors.ProcessData{
		ID:       4444,
		Name:     "portable_app.exe",
		Path:     `C:\Users\bob\Downloads\portable_app.exe`,
		Baseline: false,
	})
	elapsed := time.Since(start)

	if len(killed) != 1 || killed[0] != 4444 {
		t.Fatalf("expected PID 4444 to be terminated immediately, got killed=%v", killed)
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("enforceAppControlOnProcess blocked for %s (must not wait on modal notify)", elapsed)
	}
	select {
	case <-notifiedCh:
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("expected async user notification when portable app blocked")
	}
}
