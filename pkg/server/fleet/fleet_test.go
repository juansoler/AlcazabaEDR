package fleet

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"

	"sentinel/pkg/agent/posture"
)

func TestGroupsAndTargetResolution(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(dir)

	g, err := mgr.CreateGroup(HostGroup{
		Name:    "Finanzas",
		Color:   "#3b82f6",
		HostIDs: []string{"host-1", "host-2", "host-1"},
	})
	if err != nil {
		t.Fatalf("CreateGroup failed: %v", err)
	}
	if len(g.HostIDs) != 2 {
		t.Fatalf("expected deduplicated hosts, got %v", g.HostIDs)
	}

	if _, err := mgr.AddHostsToGroup(g.ID, []string{"host-3", "host-2"}); err != nil {
		t.Fatalf("AddHostsToGroup failed: %v", err)
	}
	resolved := mgr.ResolveTargetHosts([]string{g.ID}, []string{"host-4", "host-1"})
	if len(resolved) != 4 {
		t.Fatalf("expected 4 resolved hosts, got %v", resolved)
	}

	// Reload from disk
	mgr2 := NewManager(dir)
	groups := mgr2.ListGroups()
	if len(groups) != 1 || len(groups[0].HostIDs) != 3 {
		t.Fatalf("reload failed: %+v", groups)
	}
}

func TestCatalogUploadAndDelete(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(dir)

	content := []byte("fake-msi-binary-payload")
	sum := sha256.Sum256(content)
	wantSHA := hex.EncodeToString(sum[:])

	pkg, err := mgr.SaveUploadedInstaller(SoftwarePackage{Name: "CorpApp", Version: "2.1.0"}, "corpapp.msi", bytes.NewReader(content))
	if err != nil {
		t.Fatalf("SaveUploadedInstaller failed: %v", err)
	}
	if pkg.SHA256 != wantSHA || pkg.Provider != "custom" || pkg.OS != "windows" {
		t.Fatalf("unexpected pkg metadata: %+v", pkg)
	}

	localPath, _, ok := mgr.PackageFilePath(pkg.ID)
	if !ok {
		t.Fatalf("PackageFilePath missing")
	}
	if _, err := os.Stat(localPath); err != nil {
		t.Fatalf("file missing on disk: %v", err)
	}

	if err := mgr.DeletePackage(pkg.ID); err != nil {
		t.Fatalf("DeletePackage failed: %v", err)
	}
	if _, err := os.Stat(localPath); !os.IsNotExist(err) {
		t.Fatalf("expected file to be deleted from disk")
	}

	// Reject unsupported extension
	if _, err := mgr.SaveUploadedInstaller(SoftwarePackage{Name: "Bad"}, "bad.sh", bytes.NewReader(content)); err == nil {
		t.Fatalf("expected error for .sh extension")
	}
}

func TestDeploymentJobLifecycleAndOfflineQueue(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(dir)

	job, err := mgr.CreateJob(DeploymentJob{
		Operation:   "install",
		PackageName: "7-Zip",
		Provider:    "winget",
		HostIDs:     []string{"online-1", "offline-1"},
	})
	if err != nil {
		t.Fatalf("CreateJob failed: %v", err)
	}
	if job.Status != "pending" {
		t.Fatalf("expected pending, got %q", job.Status)
	}

	if err := mgr.MarkTargetDispatched(job.ID, "online-1", "act-1"); err != nil {
		t.Fatalf("MarkTargetDispatched failed: %v", err)
	}
	pending := mgr.PendingTargetsForHost("offline-1")
	if len(pending) != 1 || pending[0].ID != job.ID {
		t.Fatalf("expected offline-1 to have 1 pending job, got %+v", pending)
	}

	updated, ok := mgr.RecordActionResult("act-1", true, "Installed 7-Zip")
	if !ok || updated.Targets["online-1"].Status != "completed" {
		t.Fatalf("unexpected job after result: %+v", updated)
	}

	// Simulate offline-1 reconnecting and failing, then retrying
	_ = mgr.MarkTargetDispatched(job.ID, "offline-1", "act-2")
	updated, ok = mgr.RecordActionResult("act-2", false, "winget failed")
	if !ok || updated.Status != "partial" {
		t.Fatalf("expected partial status, got %q", updated.Status)
	}

	retried, resetHosts, err := mgr.ResetFailedTargets(job.ID)
	if err != nil || len(resetHosts) != 1 || resetHosts[0] != "offline-1" || retried.Targets["offline-1"].Status != "queued" {
		t.Fatalf("ResetFailedTargets unexpected: %+v, hosts=%v, err=%v", retried, resetHosts, err)
	}
}

func TestPoliciesAndVersionComparison(t *testing.T) {
	if CompareVersions("125.0.6422.100", "126.0.0.0") >= 0 {
		t.Fatalf("expected 125 < 126")
	}
	if CompareVersions("2.10.0", "2.2.0") <= 0 {
		t.Fatalf("expected 2.10.0 > 2.2.0")
	}

	dir := t.TempDir()
	mgr := NewManager(dir)
	grp, _ := mgr.CreateGroup(HostGroup{Name: "Workstations", HostIDs: []string{"host-a"}})

	_ = mgr.SetInventory(CachedInventory{
		HostID:   "host-a",
		Hostname: "PC-A",
		OS:       "windows",
		Packages: []posture.PackageInfo{
			{Name: "uTorrent", Version: "3.5.5", Ecosystem: "Windows"},
			{Name: "Google Chrome", Version: "120.0.1", Ecosystem: "Windows"},
		},
	})
	_ = mgr.SetInventory(CachedInventory{
		HostID:   "host-b",
		Hostname: "SRV-B",
		OS:       "linux",
		Packages: []posture.PackageInfo{
			{Name: "uTorrent", Version: "3.5.5", Ecosystem: "Debian"},
		},
	})

	_, err := mgr.CreatePolicy(SoftwarePolicy{
		Name:         "No Torrents",
		Enabled:      true,
		Type:         "prohibited",
		MatchPattern: "utorrent",
		Severity:     "high",
		GroupIDs:     []string{grp.ID},
	})
	if err != nil {
		t.Fatalf("CreatePolicy failed: %v", err)
	}
	_, err = mgr.CreatePolicy(SoftwarePolicy{
		Name:         "Chrome Min Version",
		Enabled:      true,
		Type:         "min_version",
		MatchPattern: "chrome",
		MinVersion:   "125.0.0",
		Severity:     "medium",
	})
	if err != nil {
		t.Fatalf("CreatePolicy min_version failed: %v", err)
	}

	violations := mgr.EvaluatePolicies()
	// host-a violates both (utorrent in group Workstations + chrome < 125.0.0); host-b is NOT in Workstations
	if len(violations) != 2 {
		t.Fatalf("expected 2 violations, got %d: %+v", len(violations), violations)
	}
}

func TestResourceHistoryRingBuffer(t *testing.T) {
	mgr := NewManager(t.TempDir())
	for i := 0; i < 70; i++ {
		mgr.RecordResourceSample("host-1", map[string]string{
			"cpu_percent":     "12.5",
			"mem_percent":     "50.0",
			"mem_used_mb":     "4096",
			"mem_total_mb":    "8192",
			"disk_percent":    "40.0",
			"disk_used_gb":    "100.0",
			"disk_total_gb":   "250.0",
			"disk_io_percent": "18.4",
			"disk_read_mbps":  "12.2",
			"disk_write_mbps": "4.8",
			"proc_count":      "120",
		})
	}
	hist := mgr.GetResourceHistory("host-1")
	if len(hist) != 60 {
		t.Fatalf("expected ring buffer capped at 60, got %d", len(hist))
	}
	last := hist[len(hist)-1]
	if last.DiskIOPercent != 18.4 || last.DiskReadMBps != 12.2 || last.DiskWriteMBps != 4.8 {
		t.Fatalf("unexpected disk IO sample: %+v", last)
	}
}
