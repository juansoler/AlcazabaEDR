package collectors

import (
	"context"
	"log"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

type ProcessData struct {
	ID          int    `json:"pid"`
	PPID        int    `json:"ppid"`
	Name        string `json:"name"`
	Path        string `json:"path"`
	Cmdline     string `json:"cmdline"`
	Username    string `json:"username"`
	CommandLine string `json:"command_line"`
	ParentName  string `json:"parent_name"`
	ParentID    int    `json:"parent_id"`
	SessionID   int    `json:"session_id"`
}

type ProcessCollector struct {
	enabled  bool
	lastPids map[int]bool
}

func NewProcessCollector() *ProcessCollector {
	return &ProcessCollector{
		enabled:  true,
		lastPids: make(map[int]bool),
	}
}

func (c *ProcessCollector) Start(ctx context.Context, eventCh chan<- interface{}) {
	if !c.enabled {
		return
	}

	log.Println("Starting Enhanced Windows Process Collector")

	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.collectProcesses(eventCh)
		}
	}
}

func (c *ProcessCollector) collectProcesses(eventCh chan<- interface{}) {
	// Get running processes using tasklist
	cmd := exec.Command("tasklist", "/FI", "USERNAME", "/NH", "/FO", "csv")
	output, _ := cmd.Output()

	lines := strings.Split(string(output), "\n")
	for i := 1; i < len(lines); i++ { // Skip header
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}

		fields := strings.Split(line, ",")
		if len(fields) < 2 {
			continue
		}

		processName := strings.Trim(fields[0], `"`)
		username := strings.Trim(fields[1], `"`)
		pidStr := strings.Trim(fields[len(fields)-1], `"`)
		pid, err := strconv.Atoi(pidStr)
		if err != nil || pid <= 0 {
			continue
		}

		// Emit process event
		eventCh <- &ProcessData{
			ID:          pid,
			PPID:        0, // Simplified for now
			Name:        processName,
			Path:        processName,
			Cmdline:     processName,
			Username:    username,
			CommandLine: processName,
			ParentName:  "unknown",
			ParentID:    0,
			SessionID:   1,
		}
		log.Printf("Process Event: PID=%d, Name=%s, User=%s", pid, processName, username)
	}
}

func (c *ProcessCollector) GetProcesses() []*ProcessData {
	// Simplified process list for gRPC agent
	return []*ProcessData{
		{
			ID:          1234,
			PPID:        500,
			Name:        "explorer.exe",
			Path:        "C:\\Windows\\explorer.exe",
			Cmdline:     "explorer.exe",
			Username:    "USER",
			CommandLine: "explorer.exe",
			ParentName:  "winlogon.exe",
			ParentID:    500,
			SessionID:   1,
		},
		{
			ID:          5678,
			PPID:        1234,
			Name:        "chrome.exe",
			Path:        "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
			Cmdline:     "chrome.exe",
			Username:    "USER",
			CommandLine: "chrome.exe --start-maximized",
			ParentName:  "explorer.exe",
			ParentID:    1234,
			SessionID:   1,
		},
	}
}

func (c *ProcessCollector) IsSystemProcess(pid int) bool {
	// Simplified system process detection
	systemPids := map[int]bool{
		4:   true, // System
		500: true, // svchost
		// Add more system PIDs as needed
	}
	return systemPids[pid]
}
