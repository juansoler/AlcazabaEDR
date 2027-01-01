//go:build darwin

package collectors

import (
	"os"
	"path/filepath"
)

// DefaultDarwinFIMPaths returns high-value macOS persistence and system paths.
func DefaultDarwinFIMPaths() []string {
	paths := []string{
		"/Library/LaunchDaemons",
		"/Library/LaunchAgents",
		"/etc/sudoers",
		"/etc/hosts",
		"/etc/crontab",
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		paths = append(paths, filepath.Join(home, "Library", "LaunchAgents"))
	}
	return paths
}
