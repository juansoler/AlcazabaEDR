package maintenance

import (
	"context"
	"testing"
	"time"

	"sentinel/pkg/common"
)

func TestManager_CreateListRevoke_FileFallback(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(nil, dir)
	now := time.Now()

	created, err := mgr.Create(context.Background(), common.MaintenanceWindow{
		HostID:      "host-1",
		Name:        "Nightly Backup",
		ProcessPath: `C:\Backup\run.exe`,
		StartsAt:    now.Add(-time.Minute).Unix(),
		EndsAt:      now.Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if created.ID == "" || !created.Enabled {
		t.Fatalf("unexpected created window: %+v", created)
	}

	// Reload from disk to verify persistence
	mgr2 := NewManager(nil, dir)
	list := mgr2.List("host-1", true)
	if len(list) != 1 || list[0].ID != created.ID {
		t.Fatalf("expected 1 persisted window, got %+v", list)
	}

	if _, ok := mgr2.MatchForHost(common.WindowMatchInput{
		HostID:      "host-1",
		ProcessPath: `c:/backup/run.exe`,
		Now:         now,
	}); !ok {
		t.Fatal("expected MatchForHost to succeed")
	}

	if _, err := mgr2.Revoke(context.Background(), created.ID); err != nil {
		t.Fatalf("Revoke failed: %v", err)
	}
	if len(mgr2.List("host-1", true)) != 0 {
		t.Fatal("expected 0 active windows after revoke")
	}
}
