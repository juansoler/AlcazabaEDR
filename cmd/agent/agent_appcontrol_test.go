package main

import (
	"testing"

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

	origSnap := snapshotProcesses
	snapshotProcesses = func() ([]collectors.ProcessEntry, error) {
		return []collectors.ProcessEntry{
			{ProcessID: 4444, Name: "portable_app.exe", ExePath: `C:\Users\bob\Downloads\portable_app.exe`},
		}, nil
	}
	defer func() { snapshotProcesses = origSnap }()

	origNotify := notifyThreatFn
	notified := false
	notifyThreatFn = func(title, desc, sev, proc, pid string) {
		notified = true
	}
	defer func() { notifyThreatFn = origNotify }()

	initLocalAppControl()
	p := common.DefaultAppControlPolicy()
	p.Mode = common.AppControlModeBlockUntrusted
	p.Version = 2

	res := applyAppControlSync(&common.AppControlSyncPayload{Policy: p, UpdatedAt: 1})
	if !res.Success {
		t.Fatalf("sync failed: %s", res.Message)
	}

	enforceAppControlOnProcess(&collectors.ProcessData{
		ID:       4444,
		Name:     "portable_app.exe",
		Path:     `C:\Users\bob\Downloads\portable_app.exe`,
		Baseline: false,
	})

	if len(killed) != 1 || killed[0] != 4444 {
		t.Fatalf("expected PID 4444 to be terminated, got killed=%v", killed)
	}
	if !notified {
		t.Fatalf("expected user notification when portable app blocked")
	}
}
