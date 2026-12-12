//go:build windows

package scanner

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestYaraX_AvailableAndEngineSelection(t *testing.T) {
	if findYaraXDLL() != "" {
		eng := NewEngine(0)
		defer eng.Close()
		if eng.EngineName() != "yara-x" {
			t.Fatalf("EngineName() = %q, want yara-x", eng.EngineName())
		}
	} else {
		t.Log("yara_x_capi.dll not present; skipping yara-x availability assertion")
	}

	t.Setenv("SENTINEL_YARA_ENGINE", "purego")
	fallback := NewEngine(0)
	defer fallback.Close()
	if fallback.EngineName() != "pure-go" {
		t.Fatalf("EngineName() with SENTINEL_YARA_ENGINE=purego = %q, want pure-go", fallback.EngineName())
	}
}

func TestYaraX_EICARAndMetadata(t *testing.T) {
	eng := NewEngine(0)
	defer eng.Close()
	if eng.EngineName() != "yara-x" {
		t.Skip("yara_x_capi.dll not available")
	}

	rulePath := filepath.Join("..", "..", "..", "rules", "yara", "Multi_EICAR.yar")
	data, err := os.ReadFile(rulePath)
	if err != nil {
		t.Fatalf("read EICAR rule: %v", err)
	}
	loaded, skipped := eng.LoadRuleBytes("Multi_EICAR.yar", data)
	if loaded != 1 || skipped != 0 {
		t.Fatalf("loaded=%d skipped=%d, want 1, 0", loaded, skipped)
	}

	eicar := []byte(`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`)
	matches, err := eng.ScanBytes(context.Background(), eicar)
	if err != nil {
		t.Fatalf("ScanBytes: %v", err)
	}
	if len(matches) != 1 || matches[0].Rule != "Multi_EICAR_ac8f42d6" {
		t.Fatalf("matches = %+v, want Multi_EICAR_ac8f42d6", matches)
	}
	if matches[0].Meta["threat_name"] != "Multi.EICAR.Not-a-virus" {
		t.Fatalf("threat_name = %q, want Multi.EICAR.Not-a-virus", matches[0].Meta["threat_name"])
	}
	if matches[0].Meta["severity"] == "" {
		t.Fatalf("expected numeric severity metadata to be decoded, got %+v", matches[0].Meta)
	}
}

func TestYaraX_AdvancedFeaturesAndModules(t *testing.T) {
	eng := NewEngine(0)
	defer eng.Close()
	if eng.EngineName() != "yara-x" {
		t.Skip("yara_x_capi.dll not available")
	}

	// Uses regex, xor modifier, and arithmetic in condition (unsupported by pure-Go).
	rule := `
import "pe"
rule Test_YaraX_Advanced : apt test_tag {
	meta:
		author = "sentinel-test"
		score = 90
		verified = true
	strings:
		$rx = /beacon_[0-9]{3}_cfg/
		$x  = "secret_c2_payload" xor
	condition:
		uint16(0) == 0x5A4D and int16(uint32(0x3C) + 0x5c) == 0x0001 and $rx and $x and not pe.is_dll()
}
`
	loaded, skipped := eng.LoadRuleBytes("advanced.yar", []byte(rule))
	if loaded != 1 || skipped != 0 {
		t.Fatalf("loaded=%d skipped=%d, want 1, 0", loaded, skipped)
	}

	// Build minimal PE buffer with MZ at 0, e_lfanew = 0x40 at 0x3C, PE\0\0 at 0x40,
	// COFF Machine=0x014c, OptionalHeader Magic=0x010b, and Subsystem=0x0001 at 0x40+0x5c=0x9c.
	payload := make([]byte, 0x120)
	payload[0] = 'M'
	payload[1] = 'Z'
	payload[0x3C] = 0x40
	payload[0x40] = 'P'
	payload[0x41] = 'E'
	payload[0x44] = 0x4C
	payload[0x45] = 0x01
	payload[0x56] = 0x02
	payload[0x58] = 0x0B
	payload[0x59] = 0x01
	payload[0x9C] = 0x01
	payload[0x9D] = 0x00
	payload = append(payload, []byte("beacon_123_cfg ")...)
	// XOR-encoded "secret_c2_payload" with key 0x2A
	secret := []byte("secret_c2_payload")
	for _, b := range secret {
		payload = append(payload, b^0x2A)
	}

	matches, err := eng.ScanBytes(context.Background(), payload)
	if err != nil {
		t.Fatalf("ScanBytes: %v", err)
	}
	if len(matches) != 1 || matches[0].Rule != "Test_YaraX_Advanced" {
		t.Fatalf("matches = %+v, want Test_YaraX_Advanced", matches)
	}
	if matches[0].Meta["score"] != "90" || matches[0].Meta["verified"] != "true" || matches[0].Meta["author"] != "sentinel-test" {
		t.Fatalf("unexpected meta: %+v", matches[0].Meta)
	}
	if len(matches[0].Tags) != 2 || matches[0].Tags[0] != "apt" || matches[0].Tags[1] != "test_tag" {
		t.Fatalf("unexpected tags: %+v", matches[0].Tags)
	}
}

func TestYaraX_BrokenRuleResilience(t *testing.T) {
	eng := NewEngine(0)
	defer eng.Close()
	if eng.EngineName() != "yara-x" {
		t.Skip("yara_x_capi.dll not available")
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "01_good.yar"), []byte(`rule Good_Rule { strings: $a = "good-marker" condition: $a }`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "02_bad.yar"), []byte(`rule Broken_Rule { condition: unknown_ident_xyz }`), 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, skipped, err := eng.LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	if loaded != 1 || skipped != 1 {
		t.Fatalf("loaded=%d skipped=%d, want 1, 1", loaded, skipped)
	}

	matches, err := eng.ScanBytes(context.Background(), []byte("contains good-marker here"))
	if err != nil || len(matches) != 1 || matches[0].Rule != "Good_Rule" {
		t.Fatalf("matches=%+v err=%v", matches, err)
	}
}

func TestYaraX_ScansZipAndNestedZip(t *testing.T) {
	eng := NewEngine(0)
	defer eng.Close()
	if eng.EngineName() != "yara-x" {
		t.Skip("yara_x_capi.dll not available")
	}

	rulePath := filepath.Join("..", "..", "..", "rules", "yara", "Multi_EICAR.yar")
	data, err := os.ReadFile(rulePath)
	if err != nil {
		t.Fatal(err)
	}
	eng.LoadRuleBytes("Multi_EICAR.yar", data)

	eicar := []byte(`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`)
	var innerBuf bytes.Buffer
	zw := zip.NewWriter(&innerBuf)
	fw, _ := zw.CreateHeader(&zip.FileHeader{Name: "eicar.com", Method: zip.Deflate})
	_, _ = fw.Write(eicar)
	_ = zw.Close()

	var outerBuf bytes.Buffer
	zw2 := zip.NewWriter(&outerBuf)
	fw2, _ := zw2.CreateHeader(&zip.FileHeader{Name: "inner.zip", Method: zip.Deflate})
	_, _ = fw2.Write(innerBuf.Bytes())
	_ = zw2.Close()

	nestedPath := filepath.Join(t.TempDir(), "nested.zip")
	if err := os.WriteFile(nestedPath, outerBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	matches, err := eng.ScanFile(context.Background(), nestedPath)
	if err != nil {
		t.Fatalf("ScanFile nested zip: %v", err)
	}
	if len(matches) != 1 || matches[0].Rule != "Multi_EICAR_ac8f42d6" || matches[0].Meta["archive_entry"] != "eicar.com" {
		t.Fatalf("matches = %+v", matches)
	}
}

func TestYaraX_LoadRepoWindowsAndMultiCorpus(t *testing.T) {
	eng := NewEngine(0)
	defer eng.Close()
	if eng.EngineName() != "yara-x" {
		t.Skip("yara_x_capi.dll not available")
	}

	start := time.Now()
	loadedMulti, skippedMulti, err := eng.LoadDir(filepath.Join("..", "..", "..", "rules", "yara"))
	if err != nil {
		t.Fatalf("LoadDir rules/yara: %v", err)
	}
	loadedWin, skippedWin, err := eng.LoadDir(filepath.Join("..", "..", "..", "rules", "windows"))
	if err != nil {
		t.Fatalf("LoadDir rules/windows: %v", err)
	}

	total := eng.RuleCount()
	t.Logf("YARA-X loaded %d rules in %s (multi=%d skipped=%d, windows=%d skipped=%d)", total, time.Since(start).Round(time.Millisecond), loadedMulti, skippedMulti, loadedWin, skippedWin)
	if skippedMulti != 0 || skippedWin != 0 {
		t.Fatalf("expected 0 skipped rules, got multi=%d windows=%d", skippedMulti, skippedWin)
	}
	if total < 6000 {
		t.Fatalf("expected >= 6000 compiled rules from repo corpus (Elastic + YARA Forge Core), got %d", total)
	}

	// Verify concurrent scans across goroutines work safely.
	eicar := []byte(`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ms, scanErr := eng.ScanBytes(context.Background(), eicar)
			if scanErr != nil {
				errs <- scanErr
				return
			}
			if len(ms) == 0 {
				errs <- os.ErrNotExist
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("concurrent scan error: %v", e)
	}
}
