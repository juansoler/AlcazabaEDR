package scanner

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestRuleScanner_EICAR(t *testing.T) {
	s := NewRuleScanner(0)
	rulePath := filepath.Join("..", "..", "..", "rules", "yara", "Multi_EICAR.yar")
	data, err := os.ReadFile(rulePath)
	if err != nil {
		t.Fatalf("read EICAR rule: %v", err)
	}
	loaded, skipped := s.LoadRuleBytes("Multi_EICAR.yar", data)
	if loaded != 1 || skipped != 0 {
		t.Fatalf("loaded=%d skipped=%d, want 1, 0", loaded, skipped)
	}

	eicar := []byte(`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`)
	matches, err := s.ScanBytes(context.Background(), eicar)
	if err != nil {
		t.Fatalf("ScanBytes: %v", err)
	}
	if len(matches) != 1 || matches[0].Rule != "Multi_EICAR_ac8f42d6" {
		t.Fatalf("matches = %+v, want Multi_EICAR_ac8f42d6", matches)
	}
	if matches[0].Meta["threat_name"] != "Multi.EICAR.Not-a-virus" {
		t.Fatalf("meta threat_name = %q", matches[0].Meta["threat_name"])
	}

	// Fullword check: embedded inside another word must not match.
	benign := []byte(`prefixX5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*suffix`)
	matches, err = s.ScanBytes(context.Background(), benign)
	if err != nil {
		t.Fatalf("ScanBytes benign: %v", err)
	}
	if len(matches) != 0 {
		t.Fatalf("expected 0 matches for fullword mismatch, got %+v", matches)
	}
}

func TestRuleScanner_HexPatternAndModifiers(t *testing.T) {
	s := NewRuleScanner(0)
	rule := `
rule Test_Complex : malware trojan {
	meta:
		threat_name = "Test.Trojan"
		severity = "critical"
	strings:
		$a1 = "Mimikatz" nocase wide
		$a2 = { 4D 5A ?? ?? [1-3] 50 45 00 00 }
	condition:
		uint16(0) == 0x5A4D and filesize < 1MB and all of ($a*)
}
`
	loaded, skipped := s.LoadRuleBytes("test.yar", []byte(rule))
	if loaded != 1 || skipped != 0 {
		t.Fatalf("loaded=%d skipped=%d, want 1, 0", loaded, skipped)
	}

	// Construct MZ header + jump + PE\0\0 + UTF-16LE "MIMIKATZ"
	payload := []byte{0x4D, 0x5A, 0x90, 0x00, 0x11, 0x22, 0x50, 0x45, 0x00, 0x00}
	payload = append(payload, encodeUTF16LE("MIMIKATZ")...)

	matches, err := s.ScanBytes(context.Background(), payload)
	if err != nil {
		t.Fatalf("ScanBytes: %v", err)
	}
	if len(matches) != 1 || matches[0].Rule != "Test_Complex" {
		t.Fatalf("matches = %+v, want Test_Complex", matches)
	}
}

func TestRuleScanner_SkipsUnsupportedModulesGracefully(t *testing.T) {
	s := NewRuleScanner(0)
	rules := `
import "pe"
rule Unsupported_PE {
	strings:
		$a = "evil"
	condition:
		pe.is_pe and $a
}
rule Supported_Simple {
	strings:
		$a = "evil-payload"
	condition:
		$a
}
`
	loaded, skipped := s.LoadRuleBytes("mixed.yar", []byte(rules))
	if loaded != 1 || skipped != 1 {
		t.Fatalf("loaded=%d skipped=%d, want 1, 1", loaded, skipped)
	}
	matches, err := s.ScanBytes(context.Background(), []byte("this has evil-payload inside"))
	if err != nil {
		t.Fatalf("ScanBytes: %v", err)
	}
	if len(matches) != 1 || matches[0].Rule != "Supported_Simple" {
		t.Fatalf("matches = %+v", matches)
	}
}

func TestRuleScanner_LoadRepoYaraDir(t *testing.T) {
	s := NewRuleScanner(0)
	dir := filepath.Join("..", "..", "..", "rules", "yara")
	loaded, _, err := s.LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	if loaded == 0 || s.RuleCount() == 0 {
		t.Fatalf("expected >0 loaded rules from %s, got %d", dir, loaded)
	}
}

func TestRuleScanner_ScansEICARInsideZipAndNestedZip(t *testing.T) {
	s := NewRuleScanner(0)
	rulePath := filepath.Join("..", "..", "..", "rules", "yara", "Multi_EICAR.yar")
	data, err := os.ReadFile(rulePath)
	if err != nil {
		t.Fatalf("read EICAR rule: %v", err)
	}
	s.LoadRuleBytes("Multi_EICAR.yar", data)

	eicar := []byte(`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`)

	// Build inner zip (Deflate-compressed)
	var innerBuf bytes.Buffer
	zw := zip.NewWriter(&innerBuf)
	fw, err := zw.CreateHeader(&zip.FileHeader{Name: "eicar.com", Method: zip.Deflate})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(eicar)
	_ = zw.Close()

	zipPath := filepath.Join(t.TempDir(), "eicar_com.zip")
	if err := os.WriteFile(zipPath, innerBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	matches, err := s.ScanFile(context.Background(), zipPath)
	if err != nil {
		t.Fatalf("ScanFile zip: %v", err)
	}
	if len(matches) != 1 || matches[0].Rule != "Multi_EICAR_ac8f42d6" {
		t.Fatalf("zip matches = %+v, want Multi_EICAR_ac8f42d6", matches)
	}
	if matches[0].Meta["archive_entry"] != "eicar.com" {
		t.Errorf("archive_entry = %q, want eicar.com", matches[0].Meta["archive_entry"])
	}

	// Build outer nested zip (eicar_com2.zip)
	var outerBuf bytes.Buffer
	zw2 := zip.NewWriter(&outerBuf)
	fw2, _ := zw2.CreateHeader(&zip.FileHeader{Name: "eicar_com.zip", Method: zip.Deflate})
	_, _ = fw2.Write(innerBuf.Bytes())
	_ = zw2.Close()

	nestedPath := filepath.Join(t.TempDir(), "eicar_com2.zip")
	_ = os.WriteFile(nestedPath, outerBuf.Bytes(), 0o600)
	matches, err = s.ScanFile(context.Background(), nestedPath)
	if err != nil || len(matches) != 1 {
		t.Fatalf("nested zip matches = %+v, err=%v", matches, err)
	}
}
