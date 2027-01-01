//go:build linux

package memscan

import (
	"fmt"
	"os"
)

type linuxScanner struct {
	cfg Config
}

func newPlatformScanner(cfg Config) Scanner {
	return &linuxScanner{cfg: cfg}
}

func (s *linuxScanner) ScanProcess(pid uint32, procName, procPath string) ([]Finding, error) {
	if pid == 0 {
		return nil, nil
	}
	mapsPath := fmt.Sprintf("/proc/%d/maps", pid)
	data, err := os.ReadFile(mapsPath)
	if err != nil {
		return nil, err
	}
	return ParseProcMaps(pid, procName, procPath, string(data), s.cfg), nil
}
