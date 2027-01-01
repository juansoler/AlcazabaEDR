package ebpf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProbeCapabilitiesAndController(t *testing.T) {
	caps := ProbeCapabilities()
	if caps.Platform == "" || caps.RecommendedMode == "" {
		t.Fatalf("unexpected empty capabilities: %+v", caps)
	}

	ctrl := NewController(EnforcementPolicy{
		EnforceMode:       true,
		AntiTamperEnabled: true,
		ProtectedPID:      1234,
		ProtectedPaths:    []ProtectedTarget{{Path: "/var/lib/sentinel"}},
	})
	ctrl.BlockExecPath("/tmp/bad.elf")
	ctrl.BlockExecPath("/tmp/bad.elf")

	st := ctrl.Status()
	if st.BlockedExecCount != 1 {
		t.Fatalf("expected deduped BlockedExecCount=1, got %d", st.BlockedExecCount)
	}
	if st.ProtectedCount != 1 || st.ProtectedPID != 1234 {
		t.Fatalf("unexpected protected status: %+v", st)
	}
	if st.Mode == "" {
		t.Fatalf("expected non-empty mode")
	}
}

func TestBPFLSMSourceExists(t *testing.T) {
	srcPath := filepath.Join("bpf", "sentinel_lsm.bpf.c")
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		t.Fatalf("failed to read %s: %v", srcPath, err)
	}
	src := string(raw)
	for _, hook := range []string{
		`SEC("tp/sched/sched_process_exec")`,
		`SEC("lsm/bprm_check_security")`,
		`SEC("lsm/task_kill")`,
		`SEC("lsm/file_open")`,
	} {
		if !strings.Contains(src, hook) {
			t.Fatalf("missing expected eBPF hook %s in %s", hook, srcPath)
		}
	}
}
