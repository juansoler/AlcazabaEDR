package collectors

import (
	"strconv"
	"strings"
)

// ParseDarwinPSOutput parses `ps -axo pid=,ppid=,uid=,user=,comm=,args=` output
// into ProcessData records. Kept cross-platform so tests run on all OSes.
func ParseDarwinPSOutput(output string) []*ProcessData {
	var out []*ProcessData
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid <= 0 {
			continue
		}
		ppid, _ := strconv.Atoi(fields[1])
		user := fields[3]
		comm := fields[4]
		cmdLine := comm
		if len(fields) >= 6 {
			cmdLine = strings.Join(fields[5:], " ")
		}
		name := comm
		if idx := strings.LastIndex(comm, "/"); idx >= 0 && idx+1 < len(comm) {
			name = comm[idx+1:]
		}
		out = append(out, &ProcessData{
			ID:          pid,
			ParentID:    ppid,
			Name:        name,
			Path:        comm,
			CommandLine: cmdLine,
			Username:    user,
		})
	}
	return out
}

// IsSuspiciousLaunchAgentPlist checks a macOS LaunchAgent/LaunchDaemon plist
// XML payload for common persistence indicators (temp/hidden binaries, curl/sh,
// osascript, python reverse shells).
func IsSuspiciousLaunchAgentPlist(plistXML string) (bool, string) {
	lower := strings.ToLower(plistXML)
	checks := []struct {
		substr string
		reason string
	}{
		{"/tmp/", "executes payload from /tmp"},
		{"/users/shared/", "executes payload from /Users/Shared"},
		{"/var/tmp/", "executes payload from /var/tmp"},
		{"curl ", "contains curl download cradle"},
		{"osascript", "invokes osascript persistence"},
		{"base64 -d", "decodes base64 payload in LaunchAgent"},
		{"/dev/tcp/", "contains bash reverse shell"},
	}
	for _, chk := range checks {
		if strings.Contains(lower, chk.substr) {
			return true, chk.reason
		}
	}
	return false, ""
}
