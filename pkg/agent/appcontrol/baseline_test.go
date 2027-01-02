package appcontrol

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"sentinel/pkg/common"
)

func TestBaseline_CaptureAutoRefreshAndTamperBlock(t *testing.T) {
	dir := t.TempDir()
	installDir := filepath.Join(dir, "apps")
	if err := os.MkdirAll(installDir, 0755); err != nil {
		t.Fatal(err)
	}
	appPath := filepath.Join(installDir, "mytool.exe")
	if err := os.WriteFile(appPath, []byte("v1-binary"), 0755); err != nil {
		t.Fatal(err)
	}

	hashByVer := "sha_v1_111"
	resolver := func(path string) (string, bool, string) {
		return hashByVer, true, "Acme Corp"
	}

	report := CaptureBaselineDirs("WKSTN-01", "windows", nil, []string{installDir}, 100, resolver)
	if report.TotalInstalled != 1 || report.TotalUniqueHashes != 1 {
		t.Fatalf("expected 1 installed executable in baseline, got %+v", report)
	}

	eng := NewEngine(filepath.Join(dir, "state"), 9999)
	p := common.DefaultAppControlPolicy()
	p.Mode = common.AppControlModeStrictAllowlist
	p.AutoUpdateBaselineHashes = true
	if err := eng.SetPolicy(p); err != nil {
		t.Fatal(err)
	}
	eng.MergeBaseline(report.Entries)

	// 1. Original v1 hash is allowed.
	dec1 := eng.Evaluate(ProcessCandidate{
		PID: 10, ProcessName: "mytool.exe", FilePath: appPath,
		SHA256: "sha_v1_111", SignedValid: true, Signer: "Acme Corp",
	})
	if !dec1.Allowed {
		t.Fatalf("expected original baseline binary allowed, got %+v", dec1)
	}

	// 2. Updated v2 binary at SAME path with SAME valid signer auto-updates hash!
	dec2 := eng.Evaluate(ProcessCandidate{
		PID: 11, ProcessName: "mytool.exe", FilePath: appPath,
		SHA256: "sha_v2_222", SignedValid: true, Signer: "Acme Corp",
	})
	if !dec2.Allowed || !dec2.HashUpdated || dec2.OldSHA256 != "sha_v1_111" || dec2.NewSHA256 != "sha_v2_222" {
		t.Fatalf("expected automatic hash update for same signer, got %+v", dec2)
	}

	// 3. Replaced binary at SAME path with DIFFERENT signer or UNSIGNED is BLOCKED (tampered_baseline)!
	dec3 := eng.Evaluate(ProcessCandidate{
		PID: 12, ProcessName: "mytool.exe", FilePath: appPath,
		SHA256: "sha_evil_999", SignedValid: false, Signer: "",
	})
	if dec3.Allowed || dec3.Category != "tampered_baseline" {
		t.Fatalf("expected tampered_baseline block for unsigned replacement, got %+v", dec3)
	}

	// 4. Managed Sentinel software update refreshes modified baseline paths.
	hashByVer = "sha_v3_333"
	evs := eng.RefreshModifiedBaselinePaths("WKSTN-01", resolver)
	if len(evs) != 1 || evs[0].Action != "hash_updated" || evs[0].SHA256 != "sha_v3_333" {
		t.Fatalf("expected RefreshModifiedBaselinePaths event for sha_v3_333, got %+v", evs)
	}
}

func TestCapturePostInstallDelta_CapturesNewDirWithOldMtimeAndNewSubdir(t *testing.T) {
	root := t.TempDir()
	existingDir := filepath.Join(root, "existing")
	newAppDir := filepath.Join(root, "newapp")
	newSubdir := filepath.Join(existingDir, "fresh-subdir")
	if err := os.MkdirAll(existingDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(newAppDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(newSubdir, 0755); err != nil {
		t.Fatal(err)
	}

	startedAt := time.Now()
	oldMtime := startedAt.Add(-365 * 24 * time.Hour)

	// Old executable inside existing watched dir (should NOT be recaptured).
	oldExe := filepath.Join(existingDir, "old.exe")
	if err := os.WriteFile(oldExe, []byte("old"), 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(oldExe, oldMtime, oldMtime)
	_ = os.Chtimes(existingDir, oldMtime, oldMtime)

	// Brand-new app dir with an executable whose build mtime is 1 year old (MSI behavior).
	newAppExe := filepath.Join(newAppDir, "mesh.exe")
	if err := os.WriteFile(newAppExe, []byte("mesh-v1"), 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(newAppExe, oldMtime, oldMtime)

	// Newly created subdir inside existing watched dir with an old-mtime executable.
	subdirExe := filepath.Join(newSubdir, "helper.exe")
	if err := os.WriteFile(subdirExe, []byte("helper-v1"), 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(subdirExe, oldMtime, oldMtime)

	resolver := func(path string) (string, bool, string) {
		switch filepath.Base(path) {
		case "mesh.exe":
			return "sha_mesh_001", false, ""
		case "helper.exe":
			return "sha_helper_001", false, ""
		default:
			return "sha_old_000", false, ""
		}
	}

	entries := CapturePostInstallDeltaDirs("WKSTN-01", "windows", []string{existingDir}, []string{existingDir, newAppDir}, []string{existingDir, newAppDir}, startedAt, 100, resolver)
	if len(entries) != 2 {
		t.Fatalf("expected 2 delta entries (mesh.exe + helper.exe), got %d: %+v", len(entries), entries)
	}

	eng := NewEngine(filepath.Join(root, "state"), 9999)
	p := common.DefaultAppControlPolicy()
	p.Mode = common.AppControlModeStrictAllowlist
	if err := eng.SetPolicy(p); err != nil {
		t.Fatal(err)
	}
	eng.MergeBaseline(entries)

	dec := eng.Evaluate(ProcessCandidate{
		PID: 42, ProcessName: "mesh.exe", FilePath: newAppExe, SHA256: "sha_mesh_001",
	})
	if !dec.Allowed {
		t.Fatalf("expected newly installed mesh.exe allowed in strict_allowlist after delta merge, got %+v", dec)
	}
}
