package posture

import (
	"strconv"
	"strings"
)

// ParseSSHDConfig extracts key->value directives from sshd_config text.
func ParseSSHDConfig(content string) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			out[strings.ToLower(fields[0])] = strings.ToLower(fields[1])
		}
	}
	return out
}

// FindUIDZeroUsers returns usernames with UID 0 from /etc/passwd content.
func FindUIDZeroUsers(passwdContent string) []string {
	var users []string
	for _, line := range strings.Split(passwdContent, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) >= 3 && parts[2] == "0" {
			users = append(users, parts[0])
		}
	}
	return users
}

// ParseSysctlInt parses an integer from a /proc/sys/* file.
func ParseSysctlInt(content string) (int, bool) {
	v, err := strconv.Atoi(strings.TrimSpace(content))
	if err != nil {
		return 0, false
	}
	return v, true
}
