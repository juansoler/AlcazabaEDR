package collectors

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFIMCollector_CreateModifyDelete(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "hosts")
	if err := os.WriteFile(existing, []byte("127.0.0.1 localhost\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	fim := NewFIMCollector([]string{dir})
	ch := make(chan interface{}, 16)
	ctx := context.Background()

	// Baseline should emit nothing.
	fim.ScanOnce(ctx, ch, true)
	if len(ch) != 0 {
		t.Fatalf("baseline emitted %d events, want 0", len(ch))
	}

	// Modify existing file and create a new file.
	if err := os.WriteFile(existing, []byte("127.0.0.1 localhost\n10.0.0.5 evil.local\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	added := filepath.Join(dir, "backdoor.ps1")
	if err := os.WriteFile(added, []byte("whoami\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	fim.ScanOnce(ctx, ch, false)
	ops := map[string]*FIMEventData{}
	for len(ch) > 0 {
		ev := (<-ch).(*FIMEventData)
		ops[ev.FilePath+":"+ev.Operation] = ev
	}

	mod := ops[existing+":modified"]
	if mod == nil || mod.OldSHA256 == "" || mod.NewSHA256 == "" || mod.OldSHA256 == mod.NewSHA256 {
		t.Fatalf("expected modified event with distinct hashes, got %+v", mod)
	}
	cre := ops[added+":created"]
	if cre == nil || cre.NewSHA256 == "" {
		t.Fatalf("expected created event with hash, got %+v", cre)
	}

	// Delete the added file.
	if err := os.Remove(added); err != nil {
		t.Fatal(err)
	}
	fim.ScanOnce(ctx, ch, false)
	select {
	case raw := <-ch:
		del := raw.(*FIMEventData)
		if del.Operation != "deleted" || del.FilePath != added || del.OldSHA256 != cre.NewSHA256 {
			t.Fatalf("unexpected delete event: %+v", del)
		}
	case <-time.After(time.Second):
		t.Fatal("expected delete event")
	}
}
