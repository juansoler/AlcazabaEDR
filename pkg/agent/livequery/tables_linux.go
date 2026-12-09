//go:build linux

package livequery

import (
	"os"
	"path/filepath"
	"strings"
)

func collectUsers() []map[string]interface{} {
	var rows []map[string]interface{}
	raw, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return rows
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 7 {
			continue
		}
		rows = append(rows, map[string]interface{}{
			"username":  parts[0],
			"uid":       parts[2],
			"gid":       parts[3],
			"directory": parts[5],
			"shell":     parts[6],
		})
	}
	return rows
}

func collectStartupItems() []map[string]interface{} {
	var rows []map[string]interface{}
	for _, dir := range []string{"/etc/cron.d", "/etc/systemd/system"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			rows = append(rows, map[string]interface{}{
				"name":   e.Name(),
				"path":   filepath.Join(dir, e.Name()),
				"source": dir,
			})
		}
	}
	return rows
}
