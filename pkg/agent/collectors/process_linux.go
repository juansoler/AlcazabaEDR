//go:build linux

package collectors

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"
)

// getProcessesNative enumerates processes by reading /proc.
func (c *ProcessCollector) getProcessesNative() ([]ProcessEntry, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, fmt.Errorf("failed to read /proc: %w", err)
	}

	var processes []ProcessEntry
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.ParseUint(entry.Name(), 10, 32)
		if err != nil {
			continue // not a PID directory
		}

		proc := ProcessEntry{ProcessID: uint32(pid)}
		proc.Name = readProcComm(int(pid))
		proc.ParentProcessID = readProcPPID(int(pid))
		proc.ExePath = readProcExePath(int(pid))
		proc.CommandLine = readProcCmdline(int(pid))

		processes = append(processes, proc)
	}

	return processes, nil
}

func readProcComm(pid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(data))
}

func readProcPPID(pid int) uint32 {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "PPid:") {
			ppid, _ := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "PPid:")), 10, 32)
			return uint32(ppid)
		}
	}
	return 0
}

func readProcExePath(pid int) string {
	path, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return ""
	}
	return path
}

func readProcCmdline(pid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return ""
	}
	// cmdline is NUL-separated
	return strings.TrimSpace(strings.ReplaceAll(string(data), "\x00", " "))
}

func (c *ProcessCollector) getParentProcessName(ppid int) string {
	name := readProcComm(ppid)
	if name == "" {
		return "unknown"
	}
	return name
}

func (c *ProcessCollector) getProcessUser(pid uint32) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return "unknown"
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if u, err := user.LookupId(fields[1]); err == nil {
					return u.Username
				}
				return fields[1]
			}
		}
	}
	return "unknown"
}

// getProcessResources returns CPU time (ms), RSS memory (bytes) and thread count.
func (c *ProcessCollector) getProcessResources(pid uint32) (cpuTime int64, memoryUsage int64, threadCount uint32) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, 0, 0
	}

	// Fields after the comm field (which may contain spaces inside parens)
	s := string(data)
	if idx := strings.LastIndex(s, ")"); idx >= 0 {
		fields := strings.Fields(s[idx+1:])
		// fields[0] is state; utime=11, stime=12, num_threads=17, priority=15 (0-based after state)
		if len(fields) > 17 {
			utime, _ := strconv.ParseInt(fields[11], 10, 64)
			stime, _ := strconv.ParseInt(fields[12], 10, 64)
			threads, _ := strconv.ParseUint(fields[17], 10, 32)
			// Assume USER_HZ=100 → ticks to milliseconds
			cpuTime = (utime + stime) * 10
			threadCount = uint32(threads)
		}
	}

	// RSS from /proc/<pid>/status (VmRSS in kB)
	if status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid)); err == nil {
		for _, line := range strings.Split(string(status), "\n") {
			if strings.HasPrefix(line, "VmRSS:") {
				kb, _ := strconv.ParseInt(strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "VmRSS:"), " kB")), 10, 64)
				memoryUsage = kb * 1024
				break
			}
		}
	}

	return cpuTime, memoryUsage, threadCount
}

func (c *ProcessCollector) getProcessPriority(pid uint32) int {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 8
	}
	s := string(data)
	if idx := strings.LastIndex(s, ")"); idx >= 0 {
		fields := strings.Fields(s[idx+1:])
		if len(fields) > 15 {
			prio, err := strconv.Atoi(fields[15])
			if err == nil {
				return prio
			}
		}
	}
	return 8
}

func (c *ProcessCollector) GetProcesses() []*ProcessData {
	processes, err := c.getProcessesNative()
	if err != nil {
		return []*ProcessData{}
	}

	result := make([]*ProcessData, 0, len(processes))
	for _, proc := range processes {
		username := c.getProcessUser(proc.ProcessID)
		cpuTime, memoryUsage, threadCount := c.getProcessResources(proc.ProcessID)
		result = append(result, &ProcessData{
			ID:              int(proc.ProcessID),
			PPID:            int(proc.ParentProcessID),
			Name:            proc.Name,
			Path:            proc.ExePath,
			Cmdline:         proc.CommandLine,
			Username:        username,
			CommandLine:     proc.CommandLine,
			ParentName:      c.getParentProcessName(int(proc.ParentProcessID)),
			ParentID:        int(proc.ParentProcessID),
			SessionID:       1,
			CPUTime:         cpuTime,
			MemoryUsage:     memoryUsage,
			ThreadCount:     int(threadCount),
			WorkingSet:      memoryUsage,
			Priority:        c.getProcessPriority(proc.ProcessID),
			IsSystemProcess: c.IsSystemProcess(int(proc.ProcessID)),
			IntegrityLevel:  c.getIntegrityLevel(int(proc.ProcessID)),
			Signature:       "Unknown",
		})
	}

	return result
}

func (c *ProcessCollector) IsSystemProcess(pid int) bool {
	// On Linux, processes owned by root with no controlling terminal or
	// kernel threads ([brackets]) are considered system processes.
	name := c.getProcessNameByPID(pid)
	if strings.HasPrefix(name, "[") && strings.HasSuffix(name, "]") {
		return true
	}
	systemNames := map[string]bool{
		"systemd":     true,
		"kthreadd":    true,
		"sshd":        true,
		"init":        true,
		"dbus-daemon": true,
		"cron":        true,
		"rsyslogd":    true,
	}
	return systemNames[name]
}

func (c *ProcessCollector) getProcessNameByPID(pid int) string {
	return readProcComm(pid)
}
