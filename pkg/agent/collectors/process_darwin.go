//go:build darwin

package collectors

import (
	"os/exec"
)

// ListDarwinProcesses collects running macOS processes using pure-Go `ps`.
func ListDarwinProcesses() ([]*ProcessData, error) {
	out, err := exec.Command("ps", "-axo", "pid=,ppid=,uid=,user=,comm=,args=").Output()
	if err != nil {
		return nil, err
	}
	procs := ParseDarwinPSOutput(string(out))
	byPID := make(map[int]*ProcessData, len(procs))
	for _, p := range procs {
		byPID[p.ID] = p
	}
	for _, p := range procs {
		if parent, ok := byPID[p.ParentID]; ok {
			p.ParentName = parent.Name
			p.ParentPath = parent.Path
		}
	}
	return procs, nil
}

func (c *ProcessCollector) getProcessesNative() ([]ProcessEntry, error) {
	procs, err := ListDarwinProcesses()
	if err != nil {
		return nil, err
	}
	out := make([]ProcessEntry, 0, len(procs))
	for _, p := range procs {
		out = append(out, ProcessEntry{
			ProcessID:       uint32(p.ID),
			ParentProcessID: uint32(p.ParentID),
			Name:            p.Name,
			ExePath:         p.Path,
			CommandLine:     p.CommandLine,
		})
	}
	return out, nil
}

func (c *ProcessCollector) describePlatform(p ProcessEntry, byPID map[uint32]ProcessEntry, baseline bool) *ProcessData {
	data := newProcessData(p, byPID, baseline)
	if !baseline && p.ExePath != "" {
		data.Hash = c.hasher.SHA256(p.ExePath)
	}
	return data
}
