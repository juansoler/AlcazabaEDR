package collectors

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCanaryCollector_DeployReadModifyDelete(t *testing.T) {
	dir := t.TempDir()
	col := NewCanaryCollector("host-test-1", []string{dir}, func(time.Duration) []ActiveWriter {
		return []ActiveWriter{{PID: 777, ProcessName: "cryptor.exe", ProcessPath: `C:\Temp\cryptor.exe`, RateBps: 10 << 20}}
	})
	col.EnsureDeployed()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 canary files, got %d", len(entries))
	}

	// Idempotent on restart
	col2 := NewCanaryCollector("host-test-1", []string{dir}, nil)
	col2.EnsureDeployed()
	entries2, _ := os.ReadDir(dir)
	if len(entries2) != 2 {
		t.Fatalf("expected idempotent 2 canary files on restart, got %d", len(entries2))
	}

	// Pure read must NOT alert
	evCh := make(chan interface{}, 8)
	firstPath := filepath.Join(dir, entries[0].Name())
	if _, err := os.ReadFile(firstPath); err != nil {
		t.Fatal(err)
	}
	col.CheckOnce(context.Background(), evCh)
	if len(evCh) != 0 {
		t.Fatalf("pure read should not trigger canary hit, got %d events", len(evCh))
	}

	// Modifying canary MUST alert with attributed PID
	if err := os.WriteFile(firstPath, []byte("ENCRYPTED_GARBAGE_BYTES"), 0o644); err != nil {
		t.Fatal(err)
	}
	col.CheckOnce(context.Background(), evCh)
	if len(evCh) != 1 {
		t.Fatalf("expected 1 canary hit on modify, got %d", len(evCh))
	}
	hit := (<-evCh).(*CanaryHitData)
	if hit.Operation != "modified" || hit.PID != 777 || hit.ProcessName != "cryptor.exe" {
		t.Fatalf("unexpected canary hit: %+v", hit)
	}

	// Deleting/renaming second canary MUST alert
	secondPath := filepath.Join(dir, entries[1].Name())
	if err := os.Rename(secondPath, secondPath+".locked"); err != nil {
		t.Fatal(err)
	}
	col.CheckOnce(context.Background(), evCh)
	if len(evCh) != 1 {
		t.Fatalf("expected 1 canary hit on rename/delete, got %d", len(evCh))
	}
	hit2 := (<-evCh).(*CanaryHitData)
	if hit2.Operation != "deleted" {
		t.Fatalf("expected deleted operation, got %+v", hit2)
	}
}
