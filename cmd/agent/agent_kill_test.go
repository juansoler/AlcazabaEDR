package main

import (
	"runtime"
	"strings"
	"testing"

	"sentinel/pkg/agent/collectors"
)

// fakeContainment replaces the process primitives for one test and records
// what was suspended and killed.
type fakeContainment struct {
	suspended, killed []uint32
}

func useFakeContainment(t *testing.T, procs []collectors.ProcessEntry) *fakeContainment {
	t.Helper()
	fake := &fakeContainment{}
	oldSnap, oldSuspend, oldKill := snapshotProcesses, suspendPID, killPID
	snapshotProcesses = func() ([]collectors.ProcessEntry, error) { return procs, nil }
	suspendPID = func(pid uint32) error { fake.suspended = append(fake.suspended, pid); return nil }
	killPID = func(pid uint32) error { fake.killed = append(fake.killed, pid); return nil }
	t.Cleanup(func() { snapshotProcesses, suspendPID, killPID = oldSnap, oldSuspend, oldKill })
	return fake
}

func TestTerminateTree(t *testing.T) {
	// A name the platform's protection list really contains.
	protectedName := "lsass.exe"
	if runtime.GOOS != "windows" {
		protectedName = "sshd"
	}
	procs := []collectors.ProcessEntry{
		{ProcessID: 1000, ParentProcessID: 1, Name: "explorer.exe", CreateTime: 100},
		{ProcessID: 2000, ParentProcessID: 1000, Name: "malware.exe", CreateTime: 200},
		{ProcessID: 2001, ParentProcessID: 2000, Name: "cmd.exe", CreateTime: 210},
		{ProcessID: 2002, ParentProcessID: 2001, Name: "powershell.exe", CreateTime: 220},
		// PID 2000 was recycled: this "child" is older than its supposed parent.
		{ProcessID: 3000, ParentProcessID: 2000, Name: "unrelated.exe", CreateTime: 150},
		{ProcessID: 2003, ParentProcessID: 2000, Name: protectedName, CreateTime: 230},
	}

	tests := []struct {
		name       string
		params     ActionParameters
		wantOK     bool
		wantKilled []uint32
		wantMsg    string
	}{
		{name: "kills tree children first", params: ActionParameters{TargetID: "2000", CreateTime: 200},
			wantOK: true, wantKilled: []uint32{2002, 2001, 2000}, wantMsg: protectedName + "(2003)"},
		{name: "refuses recycled PID by create time", params: ActionParameters{TargetID: "2000", CreateTime: 199},
			wantMsg: "PID reused"},
		{name: "refuses PID created after detection", params: ActionParameters{TargetID: "2000", NotAfter: 199},
			wantMsg: "PID reused"},
		{name: "accepts PID created before detection", params: ActionParameters{TargetID: "2002", NotAfter: 500},
			wantOK: true, wantKilled: []uint32{2002}},
		{name: "refuses protected root", params: ActionParameters{TargetID: "2003"}, wantMsg: "protected"},
		{name: "missing process", params: ActionParameters{TargetID: "9999"}, wantMsg: "not running"},
		{name: "kernel PID", params: ActionParameters{TargetID: "4"}, wantMsg: "not a valid PID"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := useFakeContainment(t, procs)
			got := terminateTree(tt.params)
			if got.Success != tt.wantOK {
				t.Fatalf("Success = %v, want %v (%s)", got.Success, tt.wantOK, got.Message)
			}
			if tt.wantMsg != "" && !strings.Contains(got.Message, tt.wantMsg) {
				t.Fatalf("message %q does not contain %q", got.Message, tt.wantMsg)
			}
			if len(fake.killed) != len(tt.wantKilled) {
				t.Fatalf("killed = %v, want %v", fake.killed, tt.wantKilled)
			}
			for i := range tt.wantKilled {
				if fake.killed[i] != tt.wantKilled[i] {
					t.Fatalf("killed = %v, want %v", fake.killed, tt.wantKilled)
				}
			}
			if tt.wantOK && len(fake.suspended) != len(fake.killed) {
				t.Fatalf("suspended = %v, want every killed process suspended first", fake.suspended)
			}
		})
	}
}
