//go:build linux

package collectors

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"sentinel/pkg/common"
)

func (m *URLMonitor) pollOnce(ctx context.Context, eventCh chan<- interface{}) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	now := time.Now()
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		rawCmd, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil || len(rawCmd) == 0 {
			continue
		}
		cmd := strings.ReplaceAll(string(rawCmd), "\x00", " ")
		urls := common.ExtractURLsFromText(cmd)
		if len(urls) == 0 {
			continue
		}
		procName := ""
		if b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "comm")); err == nil {
			procName = strings.TrimSpace(string(b))
		}
		procPath, _ := os.Readlink(filepath.Join("/proc", e.Name(), "exe"))
		for _, u := range urls {
			norm, host, ok := common.NormalizeURL(u)
			if !ok || !m.shouldEmit("url:"+norm, now) {
				continue
			}
			select {
			case eventCh <- &URLAccessData{
				URL:         norm,
				Domain:      host,
				PID:         pid,
				ProcessName: procName,
				ProcessPath: procPath,
				Source:      "proc_cmdline",
				Timestamp:   now.Unix(),
			}:
			case <-ctx.Done():
				return
			}
		}
	}
}
