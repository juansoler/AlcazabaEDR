package memscan

import (
	"crypto/rand"
	"encoding/binary"
	"testing"
)

func buildSyntheticPE(size int) []byte {
	buf := make([]byte, size)
	buf[0] = 'M'
	buf[1] = 'Z'
	binary.LittleEndian.PutUint32(buf[60:64], 0x80)
	buf[0x80] = 'P'
	buf[0x81] = 'E'
	buf[0x82] = 0
	buf[0x83] = 0
	return buf
}

func TestInspectRegionBytes(t *testing.T) {
	pe := buildSyntheticPE(4096)
	res := InspectRegionBytes(pe)
	if !res.HasPEHeader {
		t.Fatalf("expected HasPEHeader=true for synthetic PE")
	}

	shellcode := make([]byte, 512)
	copy(shellcode[100:], []byte{0xFC, 0x48, 0x83, 0xE4, 0xF0})
	resSC := InspectRegionBytes(shellcode)
	if !resSC.HasShellcodePattern {
		t.Fatalf("expected HasShellcodePattern=true for CobaltStrike prologue")
	}

	highEnt := make([]byte, 4096)
	_, _ = rand.Read(highEnt)
	resEnt := InspectRegionBytes(highEnt)
	if resEnt.Entropy < 7.0 {
		t.Fatalf("expected high entropy >7.0 for random bytes, got %.2f", resEnt.Entropy)
	}

	benign := make([]byte, 1024)
	copy(benign, "hello world benign text buffer")
	resBenign := InspectRegionBytes(benign)
	if resBenign.HasPEHeader || resBenign.HasELFHeader || resBenign.HasShellcodePattern {
		t.Fatalf("unexpected threat flag on benign buffer: %+v", resBenign)
	}
}

func TestParseProcMaps(t *testing.T) {
	sample := `
00400000-00450000 r-xp 00000000 08:01 1234 /usr/bin/python3
7f100000-7f104000 r-xp 00000000 00:01 9999 /memfd:beacon (deleted)
7f200000-7f208000 r-xp 00000000 08:01 5555 /tmp/dropper (deleted)
7f300000-7f310000 rwxp 00000000 00:00 0
`
	cfg := DefaultConfig()
	findings := ParseProcMaps(4242, "python3", "/usr/bin/python3", sample, cfg)
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings, got %d: %+v", len(findings), findings)
	}
	if findings[0].Kind != KindMemfdExec || findings[0].Severity != "critical" {
		t.Fatalf("expected memfd_exec critical, got %+v", findings[0])
	}
	if findings[1].Kind != KindDeletedExecMapping {
		t.Fatalf("expected deleted_exec_mapping, got %+v", findings[1])
	}
	if findings[2].Kind != KindUnbackedRWX {
		t.Fatalf("expected unbacked_rwx, got %+v", findings[2])
	}

	// JIT process allowlist should suppress anonymous RWX false positives.
	jitMaps := "7f300000-7f310000 rwxp 00000000 00:00 0\n"
	jitFindings := ParseProcMaps(9001, "chrome", "/usr/bin/chrome", jitMaps, cfg)
	if len(jitFindings) != 0 {
		t.Fatalf("expected JIT allowlist to suppress anonymous RWX, got %+v", jitFindings)
	}
}
