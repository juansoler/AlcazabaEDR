package memscan

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ParseProcMaps parses Linux /proc/<pid>/maps content and reports suspicious
// executable mappings (memfd_exec, deleted_exec_mapping, anonymous unbacked RWX).
// Kept cross-platform so unit tests execute on all OSes.
func ParseProcMaps(pid uint32, procName, procPath, content string, cfg Config) []Finding {
	var findings []Finding
	isJIT := IsJITProcess(procName, cfg)
	now := time.Now().Unix()
	maxRegions := cfg.MaxRegionsPerProc
	if maxRegions <= 0 {
		maxRegions = 256
	}
	minRWX := cfg.MinRWXSizeBytes
	if minRWX == 0 {
		minRWX = 4096
	}

	lines := strings.Split(content, "\n")
	for _, rawLine := range lines {
		if len(findings) >= maxRegions {
			break
		}
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		addrRange := strings.SplitN(fields[0], "-", 2)
		if len(addrRange) != 2 {
			continue
		}
		start, err1 := strconv.ParseUint(addrRange[0], 16, 64)
		end, err2 := strconv.ParseUint(addrRange[1], 16, 64)
		if err1 != nil || err2 != nil || end <= start {
			continue
		}
		size := end - start
		perms := fields[1]
		if !strings.ContainsRune(perms, 'x') {
			continue
		}
		pathname := ""
		if len(fields) >= 6 {
			pathname = strings.Join(fields[5:], " ")
		}

		lowerPath := strings.ToLower(pathname)
		switch {
		case strings.Contains(lowerPath, "memfd:"):
			findings = append(findings, Finding{
				PID:         pid,
				ProcessName: procName,
				ProcessPath: procPath,
				Kind:        KindMemfdExec,
				BaseAddress: start,
				RegionSize:  size,
				Severity:    "critical",
				Description: fmt.Sprintf("Executable memfd mapping detected (%s, perms=%s, size=%d)", pathname, perms, size),
				MITRE:       "T1620",
				Timestamp:   now,
			})
		case strings.Contains(lowerPath, "(deleted)"):
			// Ignore benign ephemeral JIT/cache deletions only when not executable rwxp.
			if isJIT && !strings.ContainsRune(perms, 'w') {
				continue
			}
			findings = append(findings, Finding{
				PID:         pid,
				ProcessName: procName,
				ProcessPath: procPath,
				Kind:        KindDeletedExecMapping,
				BaseAddress: start,
				RegionSize:  size,
				Severity:    "high",
				Description: fmt.Sprintf("Executable mapping backed by deleted file (%s, perms=%s, size=%d)", pathname, perms, size),
				MITRE:       "T1055",
				Timestamp:   now,
			})
		case perms == "rwxp" && pathname == "" && size >= minRWX && !isJIT:
			findings = append(findings, Finding{
				PID:         pid,
				ProcessName: procName,
				ProcessPath: procPath,
				Kind:        KindUnbackedRWX,
				BaseAddress: start,
				RegionSize:  size,
				Severity:    "high",
				Description: fmt.Sprintf("Anonymous unbacked RWX memory region detected (size=%d)", size),
				MITRE:       "T1055",
				Timestamp:   now,
			})
		}
	}
	return findings
}
