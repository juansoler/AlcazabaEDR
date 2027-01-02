package appcontrol

import (
	"testing"

	"sentinel/pkg/common"
)

func TestManager_PolicyApproveBlockAndPersistence(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir)

	p := common.DefaultAppControlPolicy()
	p.Mode = common.AppControlModeBlockUntrusted
	saved, err := m.SetPolicy(p)
	if err != nil || saved.Mode != common.AppControlModeBlockUntrusted {
		t.Fatalf("SetPolicy failed: %v %+v", err, saved)
	}

	if _, err := m.Approve("sha256", "AABBCC"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Block("name", "utorrent.exe"); err != nil {
		t.Fatal(err)
	}

	m.RecordEvent(common.AppControlEventPayload{
		EventID:     "e1",
		HostID:      "WKSTN-01",
		Action:      "blocked",
		Category:    "portable",
		ProcessName: "bad.exe",
	})

	// Reload from disk.
	reloaded := NewManager(dir)
	rp := reloaded.GetPolicy()
	if rp.Mode != common.AppControlModeBlockUntrusted || len(rp.AllowedHashes) != 1 || len(rp.BlockedNames) != 1 {
		t.Fatalf("unexpected reloaded policy: %+v", rp)
	}
	if len(reloaded.ListEvents("WKSTN-01", 10)) != 1 {
		t.Fatalf("expected 1 persisted event")
	}
}

func TestManager_ExportLearnBaselineAndHashUpdate(t *testing.T) {
	m := NewManager(t.TempDir())
	now := m.GetPolicy().UpdatedAt
	if now == 0 {
		now = 1700000000
	}
	m.RecordEvent(common.AppControlEventPayload{
		EventID: "ev1", HostID: "WS-1", Action: "audited", Category: "portable",
		ProcessName: "tool.exe", FilePath: `C:\Apps\tool.exe`, SHA256: "sha_tool_1",
		SignedValid: true, Signer: "Good Vendor", Timestamp: now,
	})
	m.RecordEvent(common.AppControlEventPayload{
		EventID: "ev2", HostID: "WS-2", Action: "audited", Category: "portable",
		ProcessName: "tool.exe", FilePath: `C:\Apps\tool.exe`, SHA256: "sha_tool_1",
		SignedValid: true, Signer: "Good Vendor", Timestamp: now,
	})

	exp := m.ExportAudit(24, "", m.GetPolicyTimeForTest())
	if exp.TotalEvents != 2 || exp.UniqueApps != 1 || len(exp.SuggestedAllowedHashes) != 1 || len(exp.SuggestedPublishers) != 1 {
		t.Fatalf("unexpected audit export: %+v", exp)
	}

	p, added := m.ApplyLearned(exp, true, true, false)
	if added != 2 || len(p.AllowedHashes) != 1 {
		t.Fatalf("expected 2 learned rules (1 hash + 1 publisher), got added=%d policy=%+v", added, p)
	}

	// Merge baseline & auto-refresh hash.
	_, baseAdded := m.MergeBaselineReport(common.AppControlBaselineReport{
		HostID: "WS-1",
		Entries: []common.AppControlBaselineEntry{
			{Path: `C:\Apps\app.exe`, Name: "app.exe", SHA256: "old_sha", SignedValid: true, Signer: "Acme", Source: "installed"},
		},
	})
	if baseAdded != 1 {
		t.Fatalf("expected 1 baseline entry added, got %d", baseAdded)
	}
	updatedPolicy, changed := m.ApplyHashUpdate("WS-1", `C:\Apps\app.exe`, "old_sha", "new_sha", "Acme")
	if !changed {
		t.Fatalf("expected hash update to modify policy")
	}
	foundNew := false
	for _, h := range updatedPolicy.AllowedHashes {
		if h == "new_sha" {
			foundNew = true
		}
		if h == "old_sha" {
			t.Fatalf("expected old_sha replaced by new_sha")
		}
	}
	if !foundNew {
		t.Fatalf("expected new_sha in AllowedHashes: %+v", updatedPolicy.AllowedHashes)
	}
}

func TestManager_RejectsCAsAndEphemeralBuildPaths(t *testing.T) {
	m := NewManager(t.TempDir())
	now := m.GetPolicyTimeForTest().Unix()
	m.RecordEvent(common.AppControlEventPayload{
		EventID: "ca1", HostID: "WS-1", Action: "blocked", Category: "portable",
		ProcessName: "tcmd.exe", FilePath: `C:\Users\Admin\Downloads\tcmd.exe`,
		SHA256: "sha_tcmd", SignedValid: true, Signer: "Sectigo Public Code Signing CA E36", Timestamp: now,
	})
	m.RecordEvent(common.AppControlEventPayload{
		EventID: "tmp1", HostID: "WS-1", Action: "blocked", Category: "portable",
		ProcessName: "agent.test.exe", FilePath: `C:\Users\Admin\AppData\Local\Temp\go-build123\b001\agent.test.exe`,
		Timestamp: now,
	})

	exp := m.ExportAudit(24, "", m.GetPolicyTimeForTest())
	if len(exp.SuggestedPublishers) != 0 {
		t.Fatalf("expected CA signer rejected from SuggestedPublishers, got %v", exp.SuggestedPublishers)
	}
	if len(exp.SuggestedPaths) != 0 {
		t.Fatalf("expected ephemeral go-build path rejected from SuggestedPaths, got %v", exp.SuggestedPaths)
	}
}
