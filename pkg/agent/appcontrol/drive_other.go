//go:build !windows

package appcontrol

import "strings"

// ResolveExecutablePath returns the path unchanged on non-Windows platforms.
func ResolveExecutablePath(path string) string {
	return path
}

// IsRemovableOrNetworkPath reports whether path resides on typical removable or
// external mount directories on Linux and macOS.
func IsRemovableOrNetworkPath(path string) bool {
	lower := strings.ToLower(strings.TrimSpace(path))
	if lower == "" {
		return false
	}
	for _, prefix := range []string{"/media/", "/mnt/", "/run/media/", "/volumes/"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}
