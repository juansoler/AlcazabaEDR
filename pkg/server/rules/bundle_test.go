package rules

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"path/filepath"
	"testing"
)

func TestBuildYaraBundle_IncludesYaraForgeAndCountsRules(t *testing.T) {
	rulesRoot := filepath.Join("..", "..", "..", "rules")

	winData, winSHA, winCount, err := BuildYaraBundle(rulesRoot, "windows")
	if err != nil {
		t.Fatalf("BuildYaraBundle windows: %v", err)
	}
	if winCount < 6000 {
		t.Fatalf("windows rule count = %d, want >= 6000", winCount)
	}

	_, winSHA2, winCount2, err := BuildYaraBundle(rulesRoot, "windows")
	if err != nil {
		t.Fatalf("BuildYaraBundle windows (2nd): %v", err)
	}
	if winSHA != winSHA2 || winCount != winCount2 {
		t.Fatalf("non-deterministic bundle: sha1=%s sha2=%s count1=%d count2=%d", winSHA, winSHA2, winCount, winCount2)
	}

	// Verify archive contains yara/yaraforge/yara-rules-core.yar
	gr, err := gzip.NewReader(bytes.NewReader(winData))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	foundForge := false
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar.Next: %v", err)
		}
		if hdr.Name == "yara/yaraforge/yara-rules-core.yar" {
			foundForge = true
			break
		}
	}
	if !foundForge {
		t.Fatal("windows bundle missing yara/yaraforge/yara-rules-core.yar")
	}

	_, _, linuxCount, err := BuildYaraBundle(rulesRoot, "linux")
	if err != nil {
		t.Fatalf("BuildYaraBundle linux: %v", err)
	}
	if linuxCount < 5900 {
		t.Fatalf("linux rule count = %d, want >= 5900", linuxCount)
	}
}
