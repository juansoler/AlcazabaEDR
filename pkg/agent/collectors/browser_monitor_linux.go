//go:build linux

package collectors

import (
	"os"
	"path/filepath"
	"strings"
)

func openFileSharedRead(path string) (*os.File, error) {
	return os.Open(path)
}

func discoverBrowserHistoryDBs() []browserDBTarget {
	var targets []browserDBTarget
	seen := make(map[string]bool)
	add := func(path, browser string, isFirefox bool) {
		clean := filepath.Clean(path)
		if seen[clean] {
			return
		}
		if info, err := os.Stat(clean); err == nil && info.Mode().IsRegular() {
			seen[clean] = true
			targets = append(targets, browserDBTarget{
				Path:        clean,
				BrowserName: browser,
				IsFirefox:   isFirefox,
			})
		}
	}

	var homes []string
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		homes = append(homes, home)
	}
	if entries, err := os.ReadDir("/home"); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				homes = append(homes, filepath.Join("/home", e.Name()))
			}
		}
	}

	chromiumRoots := []struct {
		rel     string
		browser string
	}{
		{filepath.Join(".config", "google-chrome"), "chrome"},
		{filepath.Join(".config", "chromium"), "chromium"},
		{filepath.Join(".config", "BraveSoftware", "Brave-Browser"), "brave"},
		{filepath.Join(".config", "microsoft-edge"), "msedge"},
	}

	for _, home := range homes {
		for _, cr := range chromiumRoots {
			udDir := filepath.Join(home, cr.rel)
			entries, err := os.ReadDir(udDir)
			if err != nil {
				continue
			}
			for _, e := range entries {
				if !e.IsDir() {
					continue
				}
				name := e.Name()
				if name == "Default" || strings.HasPrefix(name, "Profile ") {
					add(filepath.Join(udDir, name, "History"), cr.browser, false)
				}
			}
		}
		ffDir := filepath.Join(home, ".mozilla", "firefox")
		if entries, err := os.ReadDir(ffDir); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					add(filepath.Join(ffDir, e.Name(), "places.sqlite"), "firefox", true)
				}
			}
		}
	}
	return targets
}
