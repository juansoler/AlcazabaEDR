package memscan

import (
	"bytes"
	"encoding/binary"
	"math"
	"strings"
)

// BufferAnalysis summarizes static indicators found in a memory region buffer.
type BufferAnalysis struct {
	HasPEHeader         bool    `json:"has_pe_header"`
	HasELFHeader        bool    `json:"has_elf_header"`
	HasShellcodePattern bool    `json:"has_shellcode_pattern"`
	Entropy             float64 `json:"entropy"`
}

var (
	elfMagic        = []byte{0x7F, 'E', 'L', 'F'}
	nopSledPattern  = bytes.Repeat([]byte{0x90}, 24)
	commonPrologues = [][]byte{
		{0xFC, 0x48, 0x83, 0xE4, 0xF0},       // x64 Cobalt Strike / Metasploit cld; and rsp, -16
		{0xFC, 0xE8, 0x82, 0x00, 0x00, 0x00}, // classic Metasploit x86/x64 reflective stub
		{0xFC, 0xE8, 0x89, 0x00, 0x00, 0x00},
		{0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC}, // reflective loader stub pattern
		{0x55, 0x8B, 0xEC, 0x64, 0xA1, 0x30, 0x00, 0x00, 0x00}, // x86 PEB walk
		{0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00}, // x64 gs:[0x60] PEB walk
	}
)

// IsJITProcess reports whether procName matches the configured JIT allowlist.
func IsJITProcess(procName string, cfg Config) bool {
	if !cfg.SkipJITProcesses {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(procName))
	if lower == "" {
		return false
	}
	for _, allowed := range cfg.JITAllowlist {
		a := strings.ToLower(strings.TrimSpace(allowed))
		if a == "" {
			continue
		}
		if lower == a || strings.TrimSuffix(lower, ".exe") == strings.TrimSuffix(a, ".exe") {
			return true
		}
	}
	return false
}

// ComputeEntropy computes Shannon entropy in bits/byte [0, 8].
func ComputeEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	total := float64(len(data))
	entropy := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// HasEmbeddedPE validates whether data begins with or contains a valid DOS+PE header.
func HasEmbeddedPE(data []byte) bool {
	if len(data) < 64 {
		return false
	}
	if data[0] == 'M' && data[1] == 'Z' {
		lfanew := int(binary.LittleEndian.Uint32(data[60:64]))
		if lfanew >= 64 && lfanew+4 <= len(data) {
			if data[lfanew] == 'P' && data[lfanew+1] == 'E' && data[lfanew+2] == 0 && data[lfanew+3] == 0 {
				return true
			}
		}
	}
	return false
}

// InspectRegionBytes checks raw memory bytes for reflective headers, shellcode
// stubs, and Shannon entropy.
func InspectRegionBytes(data []byte) BufferAnalysis {
	res := BufferAnalysis{
		Entropy: ComputeEntropy(data),
	}
	if len(data) == 0 {
		return res
	}
	res.HasPEHeader = HasEmbeddedPE(data)
	if len(data) >= 4 && bytes.Equal(data[:4], elfMagic) {
		res.HasELFHeader = true
	}
	if bytes.Contains(data, nopSledPattern) {
		res.HasShellcodePattern = true
		return res
	}
	for _, pat := range commonPrologues {
		if bytes.Contains(data, pat) {
			res.HasShellcodePattern = true
			return res
		}
	}
	return res
}
