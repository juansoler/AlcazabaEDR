package spool

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	pb "sentinel/pkg/common"
)

func TestDiskSpool_EncryptsPersistsAndDrains(t *testing.T) {
	dir := t.TempDir()
	sp, err := Open(dir, 1<<20)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	for _, id := range []string{"ev-1", "ev-2", "ev-3"} {
		ev := &pb.Event{
			EventId:   id,
			HostId:    "host-wal",
			EventType: pb.EventType_EVENT_TYPE_PROCESS,
			EventData: &pb.Event_Process{
				Process: &pb.ProcessEvent{
					Pid:         1234,
					Name:        "secret_marker_proc.exe",
					CommandLine: "super-sensitive-cmd-value",
				},
			},
		}
		if err := sp.Enqueue(ev); err != nil {
			t.Fatalf("Enqueue(%s): %v", id, err)
		}
	}
	if err := sp.Close(); err != nil {
		t.Fatal(err)
	}

	// Verify WAL on disk is encrypted (plaintext marker must not appear).
	rawWAL, err := os.ReadFile(filepath.Join(dir, walFileName))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawWAL, []byte("secret_marker_proc.exe")) || bytes.Contains(rawWAL, []byte("super-sensitive-cmd-value")) {
		t.Fatal("SECURITY: DiskSpool stored plaintext event data on disk!")
	}

	// Re-open simulating agent restart and drain in two batches.
	sp2, err := Open(dir, 1<<20)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	defer sp2.Close()

	if got := sp2.Count(); got != 3 {
		t.Fatalf("Count after reopen = %d, want 3", got)
	}
	batch1, err := sp2.DrainBatch(2)
	if err != nil || len(batch1) != 2 || batch1[0].EventId != "ev-1" || batch1[1].EventId != "ev-2" {
		t.Fatalf("batch1 = %v, err = %v", batch1, err)
	}
	batch2, err := sp2.DrainBatch(10)
	if err != nil || len(batch2) != 1 || batch2[0].EventId != "ev-3" {
		t.Fatalf("batch2 = %v, err = %v", batch2, err)
	}
	if got := sp2.Count(); got != 0 {
		t.Fatalf("Count after full drain = %d, want 0", got)
	}
}
