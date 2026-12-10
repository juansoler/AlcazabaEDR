package collectors

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestShannonEntropy_Table(t *testing.T) {
	randBuf := make([]byte, 8192)
	_, _ = rand.Read(randBuf)

	binaryBuf := make([]byte, 1024)
	for i := range binaryBuf {
		binaryBuf[i] = byte(i % 2)
	}

	plain := []byte(strings.Repeat("The quick brown fox jumps over the lazy dog.\n", 40))

	tests := []struct {
		name    string
		data    []byte
		minWant float64
		maxWant float64
	}{
		{"empty", nil, 0, 0},
		{"constant bytes", []byte(strings.Repeat("A", 512)), 0, 0.001},
		{"balanced 2-symbol", binaryBuf, 0.99, 1.01},
		{"english plaintext", plain, 3.5, 5.0},
		{"cryptographic random", randBuf, 7.85, 8.0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ShannonEntropy(tc.data)
			if got < tc.minWant || got > tc.maxWant {
				t.Fatalf("ShannonEntropy = %.4f, want [%.4f, %.4f]", got, tc.minWant, tc.maxWant)
			}
		})
	}
}

func TestHasValidMagicForExt_Table(t *testing.T) {
	tests := []struct {
		ext       string
		magic     []byte
		wantKnown bool
		wantValid bool
	}{
		{".docx", []byte{0x50, 0x4B, 0x03, 0x04, 0, 0, 0, 0}, true, true},
		{".xlsx", []byte{0x50, 0x4B, 0x03, 0x04, 0, 0, 0, 0}, true, true},
		{".pptx", []byte{0x50, 0x4B, 0x05, 0x06, 0, 0, 0, 0}, true, true},
		{".zip", []byte{0x50, 0x4B, 0x03, 0x04, 0, 0, 0, 0}, true, true},
		{".jar", []byte{0x50, 0x4B, 0x03, 0x04, 0, 0, 0, 0}, true, true},
		{".pdf", []byte("%PDF-1.7"), true, true},
		{".png", []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}, true, true},
		{".jpg", []byte{0xFF, 0xD8, 0xFF, 0xE0, 0, 0, 0, 0}, true, true},
		{".jpeg", []byte{0xFF, 0xD8, 0xFF, 0xE1, 0, 0, 0, 0}, true, true},
		{".gif", []byte("GIF89a.."), true, true},
		{".gz", []byte{0x1F, 0x8B, 0x08, 0x00}, true, true},
		{".7z", []byte{0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C}, true, true},
		{".rar", []byte("Rar!\x1a\x07\x00"), true, true},
		{".sqlite", []byte("SQLite format 3"), true, true},
		{".db", []byte("SQLite format 3"), true, true},
		{".docx", []byte{0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 0}, true, false},
		{".pdf", []byte{0x99, 0x88, 0x77, 0x66, 0, 0, 0, 0}, true, false},
		{".pdf", []byte("%PD"), false, false},
		{".txt", []byte("hello world"), false, false},
	}

	for _, tc := range tests {
		known, valid := HasValidMagicForExt(tc.ext, tc.magic)
		if known != tc.wantKnown || valid != tc.wantValid {
			t.Fatalf("ext=%s magic=%x -> (%v,%v), want (%v,%v)", tc.ext, tc.magic, known, valid, tc.wantKnown, tc.wantValid)
		}
	}
}

func TestIsRansomNoteFilename_Table(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"README_DECRYPT.txt", true},
		{"HOW_TO_RECOVER_FILES.html", true},
		{"RESTORE_FILES.hta", true},
		{"RANSOM_NOTE.TXT", true},
		{"all_your_files_info.txt", true},
		{"readme.txt", false},
		{"notes.txt", false},
		{"README_DECRYPT.pdf", false},
		{"restore_files.exe", false},
	}
	for _, tc := range tests {
		if got := IsRansomNoteFilename(tc.name); got != tc.want {
			t.Fatalf("IsRansomNoteFilename(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestRansomwareEntropyMonitor_BurstScenariosAndCooldown(t *testing.T) {
	now := time.Now()

	t.Run("multi-directory ransom notes trigger only at >=2 dirs", func(t *testing.T) {
		dir := t.TempDir()
		mon := NewRansomwareEntropyMonitor([]string{dir}, nil)

		if b := mon.ProcessChange(DirChangeEvent{Path: filepath.Join(dir, "d1", "README_DECRYPT.txt"), Op: "create"}, now); b != nil {
			t.Fatalf("1 dir should not trigger ransom_note, got %+v", b)
		}
		b := mon.ProcessChange(DirChangeEvent{Path: filepath.Join(dir, "d2", "README_DECRYPT.txt"), Op: "create"}, now.Add(time.Second))
		if b == nil || b.Kind != "ransom_note" || b.DirsAffected != 2 {
			t.Fatalf("expected ransom_note across 2 dirs, got %+v", b)
		}
	})

	t.Run("mass rename triggers at 10 new-extension renames, ignores same-ext", func(t *testing.T) {
		dir := t.TempDir()
		mon := NewRansomwareEntropyMonitor([]string{dir}, nil)

		// Same extension rename must not count
		for i := 0; i < 12; i++ {
			b := mon.ProcessChange(DirChangeEvent{
				Path:    filepath.Join(dir, fmt.Sprintf("new_%d.txt", i)),
				OldPath: filepath.Join(dir, fmt.Sprintf("old_%d.txt", i)),
				Op:      "rename",
			}, now)
			if b != nil {
				t.Fatalf("same-ext rename should not trigger, got %+v", b)
			}
		}

		var got *RansomwareBurstData
		for i := 0; i < 10; i++ {
			b := mon.ProcessChange(DirChangeEvent{
				Path:    filepath.Join(dir, fmt.Sprintf("doc_%d.txt.enc", i)),
				OldPath: filepath.Join(dir, fmt.Sprintf("doc_%d.txt", i)),
				Op:      "rename",
			}, now.Add(time.Duration(i)*20*time.Millisecond))
			if b != nil {
				got = b
			}
		}
		if got == nil || got.Kind != "mass_rename" || got.FilesAffected < 10 {
			t.Fatalf("expected mass_rename burst, got %+v", got)
		}

		// Cooldown suppresses immediate second burst
		if b := mon.ProcessChange(DirChangeEvent{
			Path:    filepath.Join(dir, "extra.enc"),
			OldPath: filepath.Join(dir, "extra.txt"),
			Op:      "rename",
		}, now.Add(2*time.Second)); b != nil {
			t.Fatalf("expected cooldown to suppress immediate repeat, got %+v", b)
		}
	})

	t.Run("combined 5 encrypted + 5 renames triggers entropy_burst", func(t *testing.T) {
		dir := t.TempDir()
		mon := NewRansomwareEntropyMonitor([]string{dir}, nil)
		for i := 0; i < 5; i++ {
			p := filepath.Join(dir, fmt.Sprintf("plain_%d.txt", i))
			_ = os.WriteFile(p, []byte(strings.Repeat("baseline text line\n", 100)), 0o644)
		}
		mon.SeedBaselineDir(dir, 50)

		var got *RansomwareBurstData
		for i := 0; i < 5; i++ {
			p := filepath.Join(dir, fmt.Sprintf("plain_%d.txt", i))
			enc := make([]byte, 4096)
			_, _ = rand.Read(enc)
			_ = os.WriteFile(p, enc, 0o644)
			if b := mon.ProcessChange(DirChangeEvent{Path: p, Op: "write"}, now.Add(time.Duration(i)*10*time.Millisecond)); b != nil {
				got = b
			}
		}
		for i := 0; i < 5; i++ {
			if b := mon.ProcessChange(DirChangeEvent{
				Path:    filepath.Join(dir, fmt.Sprintf("f_%d.locked", i)),
				OldPath: filepath.Join(dir, fmt.Sprintf("f_%d.doc", i)),
				Op:      "rename",
			}, now.Add(time.Duration(5+i)*10*time.Millisecond)); b != nil {
				got = b
			}
		}
		if got == nil || got.Kind != "entropy_burst" {
			t.Fatalf("expected combined entropy_burst, got %+v", got)
		}
	})
}

func TestRealtimeWatchers_CanaryAndEntropyIntegration(t *testing.T) {
	dir := t.TempDir()
	// Pre-populate 12 plaintext files before starting monitors
	var targets []string
	for i := 0; i < 12; i++ {
		p := filepath.Join(dir, fmt.Sprintf("ledger_%02d.txt", i))
		if err := os.WriteFile(p, []byte(strings.Repeat("Normal accounting ledger entry.\n", 80)), 0o644); err != nil {
			t.Fatal(err)
		}
		targets = append(targets, p)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	evCh := make(chan interface{}, 64)
	canary := NewCanaryCollector("host-rt-1", []string{dir}, nil)
	entropy := NewRansomwareEntropyMonitor([]string{dir}, nil)

	go canary.Start(ctx, evCh)
	go entropy.Start(ctx, evCh)

	// Give watchers a brief moment to initialize OS directory handles and seed baselines
	time.Sleep(350 * time.Millisecond)

	// Modify a deployed canary file
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "!00_") {
			_ = os.WriteFile(filepath.Join(dir, e.Name()), []byte("TAMPERED_CANARY"), 0o644)
			break
		}
	}

	// Encrypt and rename the 12 ledger files on disk
	for _, p := range targets {
		enc := make([]byte, 4096)
		_, _ = rand.Read(enc)
		_ = os.WriteFile(p, enc, 0o644)
		_ = os.Rename(p, p+".crypted")
	}

	var gotCanary, gotBurst bool
	deadline := time.After(4 * time.Second)
	for !(gotCanary && gotBurst) {
		select {
		case item := <-evCh:
			switch item.(type) {
			case *CanaryHitData:
				gotCanary = true
			case *RansomwareBurstData:
				gotBurst = true
			}
		case <-deadline:
			t.Fatalf("timed out waiting for real-time watcher events: gotCanary=%v gotBurst=%v", gotCanary, gotBurst)
		}
	}
}
