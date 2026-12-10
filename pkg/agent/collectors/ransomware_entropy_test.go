package collectors

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRansomwareEntropyMonitor_BenignZipCopyDoesNotTrigger(t *testing.T) {
	dir := t.TempDir()
	mon := NewRansomwareEntropyMonitor([]string{dir}, nil)
	now := time.Now()

	// Create 15 valid .docx / .zip files (high entropy payload but valid PK\x03\x04 magic bytes)
	for i := 0; i < 15; i++ {
		p := filepath.Join(dir, fmt.Sprintf("report_%02d.docx", i))
		payload := make([]byte, 4096)
		_, _ = rand.Read(payload)
		copy(payload[:4], []byte{0x50, 0x4B, 0x03, 0x04})
		if err := os.WriteFile(p, payload, 0o644); err != nil {
			t.Fatal(err)
		}
		if burst := mon.ProcessChange(DirChangeEvent{Path: p, Op: "create"}, now.Add(time.Duration(i)*50*time.Millisecond)); burst != nil {
			t.Fatalf("benign valid docx/zip copy should not trigger burst, got %+v", burst)
		}
	}
}

func TestRansomwareEntropyMonitor_DetectsSimulatedEncryptionAndRename(t *testing.T) {
	dir := t.TempDir()
	mon := NewRansomwareEntropyMonitor([]string{dir}, func(time.Duration) []ActiveWriter {
		return []ActiveWriter{{PID: 9001, ProcessName: "ransom_sim.exe", ProcessPath: `C:\Temp\ransom_sim.exe`, RateBps: 40 << 20}}
	})

	// Seed 12 plaintext .txt files and 4 valid .docx files
	var txtPaths, docxPaths []string
	for i := 0; i < 12; i++ {
		p := filepath.Join(dir, fmt.Sprintf("notes_%02d.txt", i))
		content := []byte(strings.Repeat("Quarterly financial forecast and customer ledger entry.\n", 80))
		if err := os.WriteFile(p, content, 0o644); err != nil {
			t.Fatal(err)
		}
		txtPaths = append(txtPaths, p)
	}
	for i := 0; i < 4; i++ {
		p := filepath.Join(dir, fmt.Sprintf("contract_%02d.docx", i))
		payload := make([]byte, 4096)
		_, _ = rand.Read(payload)
		copy(payload[:4], []byte{0x50, 0x4B, 0x03, 0x04})
		if err := os.WriteFile(p, payload, 0o644); err != nil {
			t.Fatal(err)
		}
		docxPaths = append(docxPaths, p)
	}
	mon.SeedBaselineDir(dir, 100)

	// Simulate ransomware encrypting them in <1s and renaming to .locked
	now := time.Now()
	var triggered *RansomwareBurstData
	for i, p := range txtPaths {
		enc := make([]byte, 4096)
		_, _ = rand.Read(enc)
		if err := os.WriteFile(p, enc, 0o644); err != nil {
			t.Fatal(err)
		}
		locked := p + ".locked"
		_ = os.Rename(p, locked)
		if b := mon.ProcessChange(DirChangeEvent{Path: locked, OldPath: p, Op: "rename"}, now.Add(time.Duration(i)*40*time.Millisecond)); b != nil {
			triggered = b
		}
	}
	if triggered == nil {
		for i, p := range docxPaths {
			enc := make([]byte, 4096)
			_, _ = rand.Read(enc)
			if err := os.WriteFile(p, enc, 0o644); err != nil {
				t.Fatal(err)
			}
			if b := mon.ProcessChange(DirChangeEvent{Path: p, Op: "write"}, now.Add(time.Duration(12+i)*40*time.Millisecond)); b != nil {
				triggered = b
			}
		}
	}
	if triggered == nil {
		t.Fatal("expected RansomwareEntropyMonitor to detect simulated encryption burst")
	}
	if triggered.PID != 9001 || triggered.ProcessName != "ransom_sim.exe" {
		t.Fatalf("expected PID 9001 attribution, got %+v", triggered)
	}
	if triggered.AvgEntropyDelta < 1.8 {
		t.Fatalf("expected avg entropy delta >= 1.8, got %.2f", triggered.AvgEntropyDelta)
	}
}
