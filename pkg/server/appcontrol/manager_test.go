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

func TestManager_PreauthorizeHashAndUpsertManagedDeploy(t *testing.T) {
	m := NewManager(t.TempDir())

	// Seed a host override that explicitly blocks the installer hash.
	hp := common.DefaultAppControlPolicy()
	hp.Mode = common.AppControlModeStrictAllowlist
	hp.BlockedHashes = []string{"b805bf2eb7ca"}
	if _, err := m.SetHostPolicy("WS-1", hp); err != nil {
		t.Fatal(err)
	}

	gp := common.DefaultAppControlPolicy()
	gp.Mode = common.AppControlModeStrictAllowlist
	gp.BlockedHashes = []string{"b805bf2eb7ca"}
	if _, err := m.SetPolicy(gp); err != nil {
		t.Fatal(err)
	}

	// PreauthorizeHash must allow on global + host override and clear BlockedHashes.
	updated, added := m.PreauthorizeHash("B805BF2EB7CA")
	if !added {
		t.Fatalf("expected PreauthorizeHash to report added=true")
	}
	if len(updated.BlockedHashes) != 0 || !containsFold(updated.AllowedHashes, "b805bf2eb7ca") {
		t.Fatalf("expected global policy updated, got %+v", updated)
	}
	eff := m.EffectivePolicy("WS-1")
	if len(eff.BlockedHashes) != 0 || !containsFold(eff.AllowedHashes, "b805bf2eb7ca") {
		t.Fatalf("expected host override updated, got %+v", eff)
	}

	// Second call is idempotent (no version bump).
	verBefore := m.GetPolicy().Version
	if _, addedAgain := m.PreauthorizeHash("b805bf2eb7ca"); addedAgain {
		t.Fatalf("expected idempotent PreauthorizeHash to return added=false")
	}
	if m.GetPolicy().Version != verBefore {
		t.Fatalf("expected policy version unchanged on idempotent preauthorize")
	}

	// UpsertHashUpdate for a brand-new managed_deploy executable creates a BaselineEntry.
	p, changed := m.UpsertHashUpdate("WS-1", `C:\Program Files\Mesh\mesh.exe`, "mesh.exe", "", "mesh_sha_v1", "Mesh Corp", true, "managed_deploy")
	if !changed {
		t.Fatalf("expected UpsertHashUpdate to insert new entry")
	}
	if len(p.BaselineEntries) != 1 || p.BaselineEntries[0].Source != "managed_deploy" || p.BaselineEntries[0].SHA256 != "mesh_sha_v1" {
		t.Fatalf("unexpected BaselineEntries: %+v", p.BaselineEntries)
	}
	if !containsFold(p.AllowedHashes, "mesh_sha_v1") {
		t.Fatalf("expected mesh_sha_v1 in AllowedHashes: %+v", p.AllowedHashes)
	}

	// Subsequent update refreshes the existing BaselineEntry in place.
	p2, changed2 := m.UpsertHashUpdate("WS-1", `C:\Program Files\Mesh\mesh.exe`, "mesh.exe", "mesh_sha_v1", "mesh_sha_v2", "Mesh Corp", true, "baseline_update")
	if !changed2 || len(p2.BaselineEntries) != 1 || p2.BaselineEntries[0].SHA256 != "mesh_sha_v2" {
		t.Fatalf("expected in-place update to mesh_sha_v2, got %+v", p2.BaselineEntries)
	}
}

func TestManager_BlockAppAndApproveUnblocks(t *testing.T) {
	m := NewManager(t.TempDir())
	gp := common.DefaultAppControlPolicy()
	gp.Mode = common.AppControlModeBlockUntrusted
	gp.AllowedNames = []string{"steam.exe"}
	gp.AllowedHashes = []string{"sha_steam_1"}
	gp.BaselineEntries = []common.AppControlBaselineEntry{
		{Path: `C:\Program Files (x86)\Steam\steam.exe`, Name: "steam.exe", SHA256: "sha_steam_1"},
		{Path: `C:\Apps\good.exe`, Name: "good.exe", SHA256: "sha_good_1"},
	}
	if _, err := m.SetPolicy(gp); err != nil {
		t.Fatal(err)
	}

	hp := common.DefaultAppControlPolicy()
	hp.Mode = common.AppControlModeStrictAllowlist
	hp.AllowedNames = []string{"steam.exe"}
	if _, err := m.SetHostPolicy("WS-1", hp); err != nil {
		t.Fatal(err)
	}

	saved, added := m.BlockApp([]string{"Steam.exe"}, []string{"SHA_STEAM_1"})
	if added != 2 {
		t.Fatalf("expected 2 rules added, got %d", added)
	}
	if !containsFold(saved.BlockedNames, "steam.exe") || !containsFold(saved.BlockedHashes, "sha_steam_1") {
		t.Fatalf("expected steam.exe and sha_steam_1 blocked: %+v", saved)
	}
	if containsFold(saved.AllowedNames, "steam.exe") || containsFold(saved.AllowedHashes, "sha_steam_1") {
		t.Fatalf("expected steam.exe removed from allowlists: %+v", saved)
	}
	if len(saved.BaselineEntries) != 1 || saved.BaselineEntries[0].Name != "good.exe" {
		t.Fatalf("expected steam.exe removed from BaselineEntries, got %+v", saved.BaselineEntries)
	}
	if !containsFold(m.EffectivePolicy("WS-1").BlockedNames, "steam.exe") {
		t.Fatalf("expected host override updated with blocked steam.exe")
	}

	// Approve cleanly unblocks.
	unblocked, err := m.Approve("name", "steam.exe")
	if err != nil {
		t.Fatal(err)
	}
	if containsFold(unblocked.BlockedNames, "steam.exe") || !containsFold(unblocked.AllowedNames, "steam.exe") {
		t.Fatalf("expected Approve to unblock steam.exe, got %+v", unblocked)
	}
}
