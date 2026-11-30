package detection

import (
	"os"
	"path/filepath"
	"testing"
)

func TestKnownHashStore_LoadAndLookup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nsrl.txt")
	valid := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	content := "# comment\n" + valid + ",empty_file\ninvalid_hash\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	store := NewKnownHashStore()
	n, err := store.LoadFromFile(path)
	if err != nil {
		t.Fatalf("LoadFromFile failed: %v", err)
	}
	if n != 1 || store.Count() != 1 {
		t.Fatalf("got count=%d added=%d, want 1", store.Count(), n)
	}
	if !store.IsKnownGood(valid) {
		t.Fatal("expected valid hash to be known good")
	}
	if store.IsKnownGood("0000000000000000000000000000000000000000000000000000000000000000") {
		t.Fatal("unexpected match for unknown hash")
	}
}
