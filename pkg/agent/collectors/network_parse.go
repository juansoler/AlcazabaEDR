package collectors

import (
	"strconv"
	"strings"
)

// Parsers for the text output of the Linux tools `ss` and `netstat`. They live
// in a platform-neutral file so they can be unit-tested on any OS.

// parseSSOutput parses `ss -tanp` lines such as
//
//	ESTAB 0 0 192.168.1.10:443 142.250.191.14:443 users:(("chrome",pid=5678,fd=12))
func parseSSOutput(output string) []*NetworkData {
	var out []*NetworkData

	for _, line := range strings.Split(output, "\n") {
		fields, ends := splitFields(line)
		// state recv-q send-q local peer [users:(...)]
		if len(fields) < 5 || fields[0] == "State" {
			continue
		}

		local, okLocal := splitHostPort(fields[3])
		remote, okRemote := splitHostPort(fields[4])
		if !okLocal || !okRemote {
			continue
		}

		conn := &NetworkData{
			Protocol:      "tcp",
			LocalAddress:  local.host,
			LocalPort:     local.port,
			RemoteAddress: remote.host,
			RemotePort:    remote.port,
			State:         canonicalState(fields[0]),
		}
		conn.PID, conn.ProcessName = parseSSUsers(line[ends[4]:])
		if isReportable(conn) {
			out = append(out, conn)
		}
	}

	return out
}

// parseNetstatOutput parses `netstat -tanp` lines such as
//
//	tcp  0  0 192.168.1.10:443 142.250.191.14:443 ESTABLISHED 5678/chrome
func parseNetstatOutput(output string) []*NetworkData {
	var out []*NetworkData

	for _, line := range strings.Split(output, "\n") {
		fields, ends := splitFields(line)
		// proto recv-q send-q local remote state [pid/program]
		if len(fields) < 6 || !strings.HasPrefix(fields[0], "tcp") {
			continue
		}

		local, okLocal := splitHostPort(fields[3])
		remote, okRemote := splitHostPort(fields[4])
		if !okLocal || !okRemote {
			continue
		}

		conn := &NetworkData{
			Protocol:      "tcp",
			LocalAddress:  local.host,
			LocalPort:     local.port,
			RemoteAddress: remote.host,
			RemotePort:    remote.port,
			State:         canonicalState(fields[5]),
			ProcessName:   "unknown",
		}
		if len(fields) >= 7 {
			conn.PID, conn.ProcessName = parseNetstatProgram(line[ends[5]:])
		}
		if isReportable(conn) {
			out = append(out, conn)
		}
	}

	return out
}

type hostPort struct {
	host string
	port int
}

// splitHostPort splits "1.2.3.4:443", "[::1]:443", "[::ffff:1.2.3.4]:443" or
// "*:*" into its parts. IPv4-mapped IPv6 addresses are unwrapped.
func splitHostPort(s string) (hostPort, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return hostPort{}, false
	}

	if strings.HasPrefix(s, "[") {
		end := strings.LastIndex(s, "]:")
		if end < 0 {
			return hostPort{}, false
		}
		return hostPort{host: normalizeHost(s[1:end]), port: parsePort(s[end+2:])}, true
	}

	idx := strings.LastIndex(s, ":")
	if idx < 0 {
		return hostPort{}, false
	}
	return hostPort{host: normalizeHost(s[:idx]), port: parsePort(s[idx+1:])}, true
}

func parsePort(s string) int {
	port, err := strconv.Atoi(s)
	if err != nil || port < 0 || port > 65535 {
		return 0
	}
	return port
}

func normalizeHost(host string) string {
	if strings.HasPrefix(host, "::ffff:") && strings.Count(host, ".") == 3 {
		return strings.TrimPrefix(host, "::ffff:")
	}
	return host
}

// parseSSUsers extracts the first pid and process name from the trailing
// `users:(("chrome",pid=5678,fd=12),("app",pid=9,fd=3))` column. The name of a
// process may contain spaces, quotes or parentheses, and several processes may
// share the socket.
func parseSSUsers(rest string) (pid int, name string) {
	name = "unknown"

	start := strings.Index(rest, `(("`)
	if start < 0 {
		return 0, name // no process information attached to this socket
	}
	rest = rest[start+3:]

	end := strings.Index(rest, `",pid=`)
	if end < 0 {
		return 0, name
	}
	name = rest[:end]

	digits := rest[end+len(`",pid=`):]
	n := 0
	for n < len(digits) && digits[n] >= '0' && digits[n] <= '9' {
		n++
	}
	pid, _ = strconv.Atoi(digits[:n])
	return pid, name
}

// parseNetstatProgram parses the trailing "PID/Program name" column.
func parseNetstatProgram(rest string) (pid int, name string) {
	name = "unknown"
	rest = strings.TrimSpace(rest)
	if rest == "" || rest == "-" {
		return 0, name
	}
	slash := strings.Index(rest, "/")
	if slash <= 0 {
		return 0, name
	}
	pid, err := strconv.Atoi(rest[:slash])
	if err != nil {
		return 0, name
	}
	if n := strings.TrimSpace(rest[slash+1:]); n != "" {
		name = n
	}
	return pid, name
}

// splitFields splits a line on whitespace and also returns the end offset of
// every field, so callers can access the free-form remainder of a line.
func splitFields(line string) (fields []string, ends []int) {
	i := 0
	for i < len(line) {
		for i < len(line) && isSpaceByte(line[i]) {
			i++
		}
		if i >= len(line) {
			break
		}
		start := i
		for i < len(line) && !isSpaceByte(line[i]) {
			i++
		}
		fields = append(fields, line[start:i])
		ends = append(ends, i)
	}
	return fields, ends
}

func isSpaceByte(b byte) bool {
	return b == ' ' || b == '\t'
}
