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
