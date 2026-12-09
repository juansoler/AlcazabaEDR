//go:build windows

package livequery

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"
)

func collectUsers() []map[string]interface{} {
	var rows []map[string]interface{}
	sysDrive := os.Getenv("SystemDrive")
	if sysDrive == "" {
		sysDrive = "C:"
	}
	usersDir := filepath.Join(sysDrive+`\`, "Users")
	entries, err := os.ReadDir(usersDir)
	if err != nil {
		return rows
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		lower := strings.ToLower(e.Name())
		if lower == "all users" || lower == "default" || lower == "default user" || lower == "public" {
			continue
		}
		rows = append(rows, map[string]interface{}{
			"username":  e.Name(),
			"directory": filepath.Join(usersDir, e.Name()),
		})
	}
	return rows
}

func collectStartupItems() []map[string]interface{} {
	var rows []map[string]interface{}
	runKeys := []struct {
		root registry.Key
		hive string
		path string
	}{
		{registry.LOCAL_MACHINE, "HKLM", `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`},
		{registry.LOCAL_MACHINE, "HKLM", `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`},
		{registry.CURRENT_USER, "HKCU", `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`},
	}
	for _, rk := range runKeys {
		k, err := registry.OpenKey(rk.root, rk.path, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		names, err := k.ReadValueNames(-1)
		if err == nil {
			for _, name := range names {
				val, _, _ := k.GetStringValue(name)
				rows = append(rows, map[string]interface{}{
					"name":   name,
					"path":   val,
					"source": rk.hive + `\` + rk.path,
				})
			}
		}
		k.Close()
	}
	return rows
}
