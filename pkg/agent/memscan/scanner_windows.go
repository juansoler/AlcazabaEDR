//go:build windows

package memscan

import (
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	memPrivate            = 0x20000
	pageExecuteRead       = 0x20
	pageExecuteReadWrite  = 0x40
	processQueryInfo      = 0x0400
	processVMRead         = 0x0010
	maxSampleReadBytes    = 4096
	maxRegionInspectBytes = 64 * 1024 * 1024
)

type windowsScanner struct {
	cfg Config
}

func newPlatformScanner(cfg Config) Scanner {
	return &windowsScanner{cfg: cfg}
}

func (s *windowsScanner) ScanProcess(pid uint32, procName, procPath string) ([]Finding, error) {
	if pid == 0 {
		return nil, nil
	}
	handle, err := windows.OpenProcess(processQueryInfo|processVMRead, false, pid)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(handle)

	isJIT := IsJITProcess(procName, s.cfg)
	var findings []Finding
	var addr uintptr
	now := time.Now().Unix()
	inspected := 0

	for inspected < s.cfg.MaxRegionsPerProc {
		var mbi windows.MemoryBasicInformation
		err := windows.VirtualQueryEx(handle, addr, &mbi, unsafe.Sizeof(mbi))
		if err != nil {
			break
		}
		if mbi.RegionSize == 0 {
			break
		}
		next := mbi.BaseAddress + mbi.RegionSize
		if next <= addr {
			break
		}
		addr = next

		isExec := mbi.Protect == pageExecuteReadWrite || mbi.Protect == pageExecuteRead
		if mbi.State != windows.MEM_COMMIT || mbi.Type != memPrivate || !isExec {
			continue
		}
		size := uint64(mbi.RegionSize)
		if size < s.cfg.MinRWXSizeBytes || size > maxRegionInspectBytes {
			continue
		}
		inspected++

		readLen := uint32(maxSampleReadBytes)
		if size < uint64(readLen) {
			readLen = uint32(size)
		}
		buf := make([]byte, readLen)
		var bytesRead uintptr
		if err := windows.ReadProcessMemory(handle, mbi.BaseAddress, &buf[0], uintptr(readLen), &bytesRead); err != nil || bytesRead == 0 {
			continue
		}
		sample := buf[:bytesRead]
		analysis := InspectRegionBytes(sample)

		if analysis.HasPEHeader {
			findings = append(findings, Finding{
				PID:         pid,
				ProcessName: procName,
				ProcessPath: procPath,
				Kind:        KindReflectivePE,
				BaseAddress: uint64(mbi.BaseAddress),
				RegionSize:  size,
				Entropy:     analysis.Entropy,
				Severity:    "critical",
				Description: fmt.Sprintf("Reflective PE header found in private executable memory at 0x%x (size=%d, entropy=%.2f)", mbi.BaseAddress, size, analysis.Entropy),
				MITRE:       "T1055.001",
				Timestamp:   now,
			})
			continue
		}

		if isJIT {
			continue
		}

		if mbi.Protect == pageExecuteReadWrite && (analysis.HasShellcodePattern || analysis.Entropy >= s.cfg.MinBeaconEntropy) {
			desc := fmt.Sprintf("Unbacked private RWX memory region at 0x%x (size=%d, entropy=%.2f)", mbi.BaseAddress, size, analysis.Entropy)
			if analysis.HasShellcodePattern {
				desc = "Shellcode/beacon prologue detected in " + desc
			}
			findings = append(findings, Finding{
				PID:         pid,
				ProcessName: procName,
				ProcessPath: procPath,
				Kind:        KindUnbackedRWX,
				BaseAddress: uint64(mbi.BaseAddress),
				RegionSize:  size,
				Entropy:     analysis.Entropy,
				Severity:    "high",
				Description: desc,
				MITRE:       "T1055",
				Timestamp:   now,
			})
		}
	}

	return findings, nil
}
