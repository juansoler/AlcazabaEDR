//go:build windows

package collectors

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func (c *ProcessCollector) getProcessesNative() ([]ProcessEntry, error) {
	var processes []ProcessEntry

	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("CreateToolhelp32Snapshot failed: %w", err)
	}
	defer windows.CloseHandle(snapshot)

	var pe32 windows.ProcessEntry32
	pe32.Size = uint32(unsafe.Sizeof(pe32))

	err = windows.Process32First(snapshot, &pe32)
	if err != nil {
		return nil, fmt.Errorf("Process32First failed: %w", err)
	}

	for {
		proc := ProcessEntry{
			Name:            windows.UTF16ToString(pe32.ExeFile[:]),
			ProcessID:       pe32.ProcessID,
			ParentProcessID: pe32.ParentProcessID,
			CreateTime:      0,
		}

		proc.ExePath = c.getProcessPath(pe32.ProcessID)

		processes = append(processes, proc)

		err = windows.Process32Next(snapshot, &pe32)
		if err != nil {
			if err == windows.ERROR_NO_MORE_FILES {
				break
			}
			return nil, fmt.Errorf("Process32Next failed: %w", err)
		}
	}

	return processes, nil
}

func (c *ProcessCollector) getProcessPath(pid uint32) string {
	hProcess, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(hProcess)

	var pathBuf [windows.MAX_PATH]uint16
	size := uint32(windows.MAX_PATH)

	err = windows.QueryFullProcessImageName(hProcess, 0, &pathBuf[0], &size)
	if err != nil {
		return ""
	}

	return windows.UTF16ToString(pathBuf[:size])
}

func (c *ProcessCollector) getParentProcessName(ppid int) string {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return "unknown"
	}
	defer windows.CloseHandle(snapshot)

	var pe32 windows.ProcessEntry32
	pe32.Size = uint32(unsafe.Sizeof(pe32))

	err = windows.Process32First(snapshot, &pe32)
	if err != nil {
		return "unknown"
	}

	for {
		if pe32.ProcessID == uint32(ppid) {
			return windows.UTF16ToString(pe32.ExeFile[:])
		}

		err = windows.Process32Next(snapshot, &pe32)
		if err != nil {
			break
		}
	}

	return "unknown"
}

func (c *ProcessCollector) getProcessUser(pid uint32) string {
	hProcess, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "SYSTEM"
	}
	defer windows.CloseHandle(hProcess)

	var token windows.Token
	err = windows.OpenProcessToken(hProcess, windows.TOKEN_QUERY, &token)
	if err != nil {
		return "SYSTEM"
	}
	defer token.Close()

	user, err := token.GetTokenUser()
	if err != nil {
		return "SYSTEM"
	}

	name, _, _, err := user.User.Sid.LookupAccount("")
	if err != nil {
		return "SYSTEM"
	}

	return name
}

func (c *ProcessCollector) getProcessResources(pid uint32) (cpuTime int64, memoryUsage int64, threadCount uint32) {
	hProcess, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION, false, pid)
	if err != nil {
		return 0, 0, 0
	}
	defer windows.CloseHandle(hProcess)

	var creationTime, exitTime, kernelTime, userTime windows.Filetime
	err = windows.GetProcessTimes(hProcess, &creationTime, &exitTime, &kernelTime, &userTime)
	if err == nil {
		cpuTime = int64(kernelTime.Nanoseconds()/10000 + userTime.Nanoseconds()/10000)
	}

	snapshot, _ := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, pid)
	if snapshot != 0 {
		defer windows.CloseHandle(snapshot)

		var te32 windows.ThreadEntry32
		te32.Size = uint32(unsafe.Sizeof(te32))

		err = windows.Thread32First(snapshot, &te32)
		for err == nil {
			if te32.OwnerProcessID == pid {
				threadCount++
			}
			err = windows.Thread32Next(snapshot, &te32)
		}
	}

	memoryUsage = 0

	return cpuTime, memoryUsage, threadCount
}

func (c *ProcessCollector) getProcessPriority(pid uint32) int {
	hProcess, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION, false, pid)
	if err != nil {
		return 8
	}
	defer windows.CloseHandle(hProcess)

	priorityClass, err := windows.GetPriorityClass(hProcess)
	if err != nil {
		return 8
	}

	switch priorityClass {
	case windows.IDLE_PRIORITY_CLASS:
		return 4
	case windows.BELOW_NORMAL_PRIORITY_CLASS:
		return 6
	case windows.NORMAL_PRIORITY_CLASS:
		return 8
	case windows.ABOVE_NORMAL_PRIORITY_CLASS:
		return 10
	case windows.HIGH_PRIORITY_CLASS:
		return 13
	case windows.REALTIME_PRIORITY_CLASS:
		return 24
	default:
		return 8
	}
}

func (c *ProcessCollector) GetProcesses() []*ProcessData {
	processes, err := c.getProcessesNative()
	if err != nil {
		// Fallback simple si falla
		return c.getProcessesSimple()
	}

	result := make([]*ProcessData, 0, len(processes))

	for _, proc := range processes {
		result = append(result, &ProcessData{
			ID:              int(proc.ProcessID),
			PPID:            int(proc.ParentProcessID),
			Name:            proc.Name,
			Path:            proc.ExePath,
			Cmdline:         proc.ExePath,
			Username:        "SYSTEM",
			CommandLine:     proc.ExePath,
			ParentName:      "",
			ParentID:        int(proc.ParentProcessID),
			SessionID:       1,
			CreateTime:      0,
			CPUTime:         0,
			MemoryUsage:     0,
			ThreadCount:     0,
			HandleCount:     0,
			WorkingSet:      0,
			Priority:        8,
			IsSystemProcess: c.IsSystemProcess(int(proc.ProcessID)),
			IntegrityLevel:  "Medium",
			Description:     "",
			Company:         "",
			Version:         "",
			MD5Hash:         "",
			Signature:       "Unknown",
		})
	}

	return result
}

func (c *ProcessCollector) getProcessesSimple() []*ProcessData {
	cmd := exec.Command("tasklist", "/NH", "/FO", "csv")
	output, err := cmd.Output()
	if err != nil {
		return []*ProcessData{}
	}

	result := make([]*ProcessData, 0, 50)
	lines := strings.Split(string(output), "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "\"Image Name\"") {
			continue
		}

		fields := strings.Split(line, "\",\"")
		if len(fields) < 2 {
			continue
		}

		name := strings.Trim(fields[0], "\"")
		pidStr := strings.Trim(fields[1], "\"")

		pid, _ := strconv.Atoi(pidStr)
		if pid <= 0 {
			continue
		}

		result = append(result, &ProcessData{
			ID:              pid,
			Name:            name,
			Path:            name,
			Cmdline:         name,
			Username:        "",
			CommandLine:     name,
			ParentName:      "",
			ParentID:        0,
			SessionID:       1,
			IsSystemProcess: c.IsSystemProcess(pid),
			Signature:       "Unknown",
		})

		if len(result) >= 50 {
			break
		}
	}

	return result
}

func (c *ProcessCollector) IsSystemProcess(pid int) bool {
	systemNames := map[string]bool{
		"system":       true,
		"svchost.exe":  true,
		"csrss.exe":    true,
		"wininit.exe":  true,
		"winlogon.exe": true,
		"smss.exe":     true,
		"lsass.exe":    true,
		"services.exe": true,
		"explorer.exe": false,
		"conhost.exe":  true,
		"dwm.exe":      true,
	}

	procName := c.getProcessNameByPID(pid)
	return systemNames[strings.ToLower(procName)]
}

func (c *ProcessCollector) getProcessNameByPID(pid int) string {
	processes, _ := c.getProcessesNative()
	for _, proc := range processes {
		if int(proc.ProcessID) == pid {
			return proc.Name
		}
	}
	return ""
}
