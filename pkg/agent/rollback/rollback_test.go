package rollback

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestVault_RansomwareRollbackRestoresExactBytes(t *testing.T) {
	vaultDir := t.TempDir()
	docsDir := t.TempDir()

	v, err := OpenVault(vaultDir, 10<<20)
	if err != nil {
		t.Fatal(err)
	}

	originals := make(map[string][32]byte)
	var files []string
	for i := 0; i < 10; i++ {
		p := filepath.Join(docsDir, fmt.Sprintf("invoice_%d.docx", i))
		content := []byte(fmt.Sprintf("Important financial document #%d — confidential", i))
		if err := os.WriteFile(p, content, 0644); err != nil {
			t.Fatal(err)
		}
		originals[p] = sha256.Sum256(content)
		files = append(files, p)
	}

	seeded := v.SeedDirectories([]string{docsDir}, 100)
	if seeded != 10 {
		t.Fatalf("expected 10 seeded snapshots, got %d", seeded)
	}

	attackStart := time.Now().Add(-1 * time.Second)
	// Simulate ransomware encrypting 8 files and deleting 2.
	for i, p := range files {
		if i < 2 {
			_ = os.Remove(p)
		} else {
			_ = os.WriteFile(p, []byte("ENCRYPTED_BY_RANSOMWARE_XXXX"), 0644)
		}
	}

	report := v.RestoreModifiedSince(attackStart)
	if report.Restored != 10 || report.Failed != 0 {
		t.Fatalf("expected 10/10 restored with 0 failures, got %+v", report)
	}
	for p, wantHash := range originals {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("file %s missing after restore: %v", p, err)
		}
		if gotHash := sha256.Sum256(raw); gotHash != wantHash {
			t.Fatalf("file %s SHA-256 mismatch after restore", p)
		}
	}
}

func TestDetectShadowCopyTamper(t *testing.T) {
	if ok, reason := DetectShadowCopyTamper("vssadmin delete shadows /all /quiet"); !ok || reason == "" {
		t.Fatalf("expected detection for vssadmin delete shadows")
	}
	if ok, _ := DetectShadowCopyTamper("zfs destroy pool/data@snap1"); !ok {
		t.Fatalf("expected detection for zfs destroy")
	}
	if ok, _ := DetectShadowCopyTamper("git status"); ok {
		t.Fatalf("unexpected FP on benign command")
	}
}
