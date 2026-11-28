package collectors

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"io"
	"log"
	"os"
	"time"
)

// ProcessData describes a process event. It is platform-independent; the
// platform-specific collectors (process_windows.go, process_linux.go)
// fill it from their native sources.
type ProcessData struct {
	ID              int           `json:"pid"`
	PPID            int           `json:"ppid"`
	Name            string        `json:"name"`
	Path            string        `json:"path"`
	Cmdline         string        `json:"cmdline"`
	Username        string        `json:"username"`
	CommandLine     string        `json:"command_line"`
	ParentName      string        `json:"parent_name"`
	ParentID        int           `json:"parent_id"`
	SessionID       int           `json:"session_id"`
	CreateTime      int64         `json:"create_time"`
	CPUTime         int64         `json:"cpu_time"`
	MemoryUsage     int64         `json:"memory_usage"`
	ThreadCount     int           `json:"thread_count"`
	HandleCount     int           `json:"handle_count"`
	WorkingSet      int64         `json:"working_set"`
	Priority        int           `json:"priority"`
	IsSystemProcess bool          `json:"is_system_process"`
	IntegrityLevel  string        `json:"integrity_level"`
	Description     string        `json:"description"`
	Company         string        `json:"company"`
	Version         string        `json:"version"`
	MD5Hash         string        `json:"md5_hash"`
	Signature       string        `json:"signature"`
	NetworkActivity []NetworkData `json:"network_activity,omitempty"`
}

type ProcessEntry struct {
	Name            string
	ProcessID       uint32
	ParentProcessID uint32
	ExePath         string
	CommandLine     string
	CreateTime      uint64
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

	log.Println("Starting Process Collector")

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

// diffPids compares two PID sets and returns the PIDs that are new
// (present in current but not in last) and the PIDs that exited
// (present in last but not in current).
func diffPids(lastPids, currentPids map[int]bool) (newPids, exitedPids []int) {
	for pid := range currentPids {
		if !lastPids[pid] {
			newPids = append(newPids, pid)
		}
	}
	for pid := range lastPids {
		if !currentPids[pid] {
			exitedPids = append(exitedPids, pid)
		}
	}
	return newPids, exitedPids
}

func (c *ProcessCollector) collectProcesses(eventCh chan<- interface{}) {
	processes, err := c.getProcessesNative()
	if err != nil {
		log.Printf("Failed to enumerate processes: %v", err)
		return
	}

	currentPids := make(map[int]bool, len(processes))
	for _, proc := range processes {
		currentPids[int(proc.ProcessID)] = true
	}

	newPids, _ := diffPids(c.lastPids, currentPids)
	newPidSet := make(map[int]bool, len(newPids))
	for _, pid := range newPids {
		newPidSet[pid] = true
	}

	for _, proc := range processes {
		pid := int(proc.ProcessID)

		isNew := newPidSet[pid]
		if isNew || eventCh == nil {
			parentName := c.getParentProcessName(int(proc.ParentProcessID))
			isSystem := c.IsSystemProcess(pid)
			integrityLevel := c.getIntegrityLevel(pid)
			md5Hash := c.calculateFileHash(proc.ExePath)
			signature := c.checkSignature(proc.ExePath)
			username := c.getProcessUser(proc.ProcessID)
			cpuTime, memoryUsage, threadCount := c.getProcessResources(proc.ProcessID)

			processData := &ProcessData{
				ID:              pid,
				PPID:            int(proc.ParentProcessID),
				Name:            proc.Name,
				Path:            proc.ExePath,
				Cmdline:         proc.CommandLine,
				Username:        username,
				CommandLine:     proc.CommandLine,
				ParentName:      parentName,
				ParentID:        int(proc.ParentProcessID),
				SessionID:       1,
				CreateTime:      int64(proc.CreateTime),
				CPUTime:         cpuTime,
				MemoryUsage:     memoryUsage,
				ThreadCount:     int(threadCount),
				HandleCount:     0,
				WorkingSet:      memoryUsage,
				Priority:        c.getProcessPriority(proc.ProcessID),
				IsSystemProcess: isSystem,
				IntegrityLevel:  integrityLevel,
				Description:     "",
				Company:         "",
				Version:         "",
				MD5Hash:         md5Hash,
				Signature:       signature,
			}

			if eventCh != nil {
				eventCh <- processData
			}
			log.Printf("Process Event: PID=%d, Name=%s, PPID=%d, Path=%s",
				pid, proc.Name, proc.ParentProcessID, proc.ExePath)
		}
	}

	c.lastPids = currentPids
}

func (c *ProcessCollector) getIntegrityLevel(pid int) string {
	if c.IsSystemProcess(pid) {
		return "System"
	}
	return "Medium"
}

func (c *ProcessCollector) calculateFileHash(filePath string) string {
	if filePath == "" {
		return ""
	}

	file, err := os.Open(filePath)
	if err != nil {
		return ""
	}
	defer file.Close()

	hash := md5.New()
	if _, err := io.Copy(hash, file); err != nil {
		return ""
	}

	return hex.EncodeToString(hash.Sum(nil))
}

func (c *ProcessCollector) checkSignature(filePath string) string {
	return "Unknown"
}
