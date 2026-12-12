//go:build windows

package collectors

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// openFileSharedRead opens a file with full sharing flags so SQLite databases
// currently locked by Chrome/Edge/Firefox can be read safely without conflict.
func openFileSharedRead(path string) (*os.File, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		p16,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

func discoverBrowserHistoryDBs() []browserDBTarget {
	var targets []browserDBTarget
	seen := make(map[string]bool)
	add := func(path, browser string, isFirefox bool) {
		norm := strings.ToLower(filepath.Clean(path))
		if seen[norm] {
			return
		}
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			seen[norm] = true
			targets = append(targets, browserDBTarget{
				Path:        path,
				BrowserName: browser,
				IsFirefox:   isFirefox,
			})
		}
	}

	var profiles []string
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		profiles = append(profiles, home)
	}
	sysDrive := os.Getenv("SystemDrive")
	if sysDrive == "" {
		sysDrive = "C:"
	}
	if entries, err := os.ReadDir(filepath.Join(sysDrive+`\`, "Users")); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			lower := strings.ToLower(e.Name())
			if lower == "all users" || lower == "default" || lower == "default user" || lower == "public" {
				continue
			}
			profiles = append(profiles, filepath.Join(sysDrive+`\`, "Users", e.Name()))
		}
	}

	chromiumRoots := []struct {
		rel     string
		browser string
	}{
		{filepath.Join("AppData", "Local", "Google", "Chrome", "User Data"), "chrome.exe"},
		{filepath.Join("AppData", "Local", "Microsoft", "Edge", "User Data"), "msedge.exe"},
		{filepath.Join("AppData", "Local", "BraveSoftware", "Brave-Browser", "User Data"), "brave.exe"},
	}

	for _, prof := range profiles {
		for _, cr := range chromiumRoots {
			udDir := filepath.Join(prof, cr.rel)
			entries, err := os.ReadDir(udDir)
			if err != nil {
				continue
			}
			for _, e := range entries {
				if !e.IsDir() {
					continue
				}
				name := e.Name()
				if name == "Default" || name == "Guest Profile" || strings.HasPrefix(name, "Profile ") {
					add(filepath.Join(udDir, name, "History"), cr.browser, false)
				}
			}
		}
		// Opera Stable
		add(filepath.Join(prof, "AppData", "Roaming", "Opera Software", "Opera Stable", "History"), "opera.exe", false)

		// Firefox Profiles
		ffProfiles := filepath.Join(prof, "AppData", "Roaming", "Mozilla", "Firefox", "Profiles")
		if entries, err := os.ReadDir(ffProfiles); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					add(filepath.Join(ffProfiles, e.Name(), "places.sqlite"), "firefox.exe", true)
				}
			}
		}
	}
	return targets
}
