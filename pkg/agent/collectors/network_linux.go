//go:build linux

package collectors

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// collectNetworkConnections enumerates TCP connections using `ss` with a
// netstat fallback. Both tools report the owning process with -p.
func (c *NetworkCollector) collectNetworkConnections(eventCh chan<- interface{}) {
	connections := c.listConnections()
	if len(connections) == 0 {
		log.Println("No network connections found (or ss/netstat unavailable)")
		return
	}

	for _, conn := range connections {
		if eventCh != nil {
			eventCh <- conn
		}
		log.Printf("Network Event: %s %s:%d -> %s:%d (PID: %d, Process: %s)",
			conn.Protocol, conn.LocalAddress, conn.LocalPort,
			conn.RemoteAddress, conn.RemotePort, conn.PID, conn.ProcessName)
	}
}

// listConnections returns the current TCP connections with process info.
func (c *NetworkCollector) listConnections() []*NetworkData {
	// Prefer `ss` (iproute2, present on most modern distros)
	if output, err := exec.Command("ss", "-tanp").Output(); err == nil {
		return c.parseSSOutput(string(output))
	}
	// Fallback to netstat (net-tools)
	if output, err := exec.Command("netstat", "-tanp").Output(); err == nil {
		return c.parseNetstatOutput(string(output))
	}
	return nil
}

// GetConnections returns a snapshot of current connections (used by the
// agent's periodic sender).
func (c *NetworkCollector) GetConnections() []*NetworkData {
	return c.listConnections()
}

// parseSSOutput parses lines like:
// ESTAB 0 0 192.168.1.10:443 142.250.191.14:443 users:(("chrome",pid=5678,fd=12))
func (c *NetworkCollector) parseSSOutput(output string) []*NetworkData {
	var connections []*NetworkData

	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		state := fields[0]
		if state == "State" { // header
			continue
		}

		local := splitHostPort(fields[3])
		remote := splitHostPort(fields[4])
		if local == nil || remote == nil {
			continue
		}

		// Skip loopback peers
		if remote.host == "127.0.0.1" || remote.host == "::1" || remote.host == "*" {
			continue
		}

		pid, procName := 0, "unknown"
		if len(fields) >= 6 {
			pid, procName = parseSSUsersField(fields[5])
		}

		conn := &NetworkData{
			Protocol:      "tcp",
			LocalAddress:  local.host,
			LocalPort:     local.port,
			RemoteAddress: remote.host,
			RemotePort:    remote.port,
			State:         state,
			PID:           pid,
			ProcessName:   procName,
			ProcessPath:   c.getProcessPathForPID(pid),
		}
		c.enrichConnection(conn)
		connections = append(connections, conn)
	}

	return connections
}

// parseNetstatOutput parses lines like:
// tcp  0  0 192.168.1.10:443  142.250.191.14:443  ESTABLISHED  5678/chrome
func (c *NetworkCollector) parseNetstatOutput(output string) []*NetworkData {
	var connections []*NetworkData

	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 || !strings.HasPrefix(fields[0], "tcp") {
			continue
		}

		local := splitHostPort(fields[3])
		remote := splitHostPort(fields[4])
		if local == nil || remote == nil {
			continue
		}

		if remote.host == "127.0.0.1" || remote.host == "::1" || remote.host == "*" {
			continue
		}

		pid, procName := 0, "unknown"
		if fields[6] != "-" {
			parts := strings.SplitN(fields[6], "/", 2)
			pid, _ = strconv.Atoi(parts[0])
			if len(parts) > 1 {
				procName = parts[1]
			}
		}

		conn := &NetworkData{
			Protocol:      "tcp",
			LocalAddress:  local.host,
			LocalPort:     local.port,
			RemoteAddress: remote.host,
			RemotePort:    remote.port,
			State:         fields[5],
			PID:           pid,
			ProcessName:   procName,
			ProcessPath:   c.getProcessPathForPID(pid),
		}
		c.enrichConnection(conn)
		connections = append(connections, conn)
	}

	return connections
}

type hostPort struct {
	host string
	port int
}

// splitHostPort splits "1.2.3.4:443", "[::1]:443" or "*:*" forms.
func splitHostPort(s string) *hostPort {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}

	// IPv6 bracket form
	if strings.HasPrefix(s, "[") {
		end := strings.LastIndex(s, "]:")
		if end < 0 {
			return nil
		}
		port, err := strconv.Atoi(s[end+2:])
		if err != nil {
			return nil
		}
		return &hostPort{host: s[1:end], port: port}
	}

	idx := strings.LastIndex(s, ":")
	if idx < 0 {
		return nil
	}
	port, err := strconv.Atoi(s[idx+1:])
	if err != nil {
		return nil
	}
	return &hostPort{host: s[:idx], port: port}
}

// parseSSUsersField extracts pid and process name from
// users:(("chrome",pid=5678,fd=12))
func parseSSUsersField(field string) (int, string) {
	pid, name := 0, "unknown"

	if idx := strings.Index(field, `pid=`); idx >= 0 {
		rest := field[idx+4:]
		if end := strings.IndexAny(rest, ",)"); end > 0 {
			pid, _ = strconv.Atoi(rest[:end])
		}
	}
	if idx := strings.Index(field, `(("`); idx >= 0 {
		rest := field[idx+3:]
		if end := strings.Index(rest, `"`); end > 0 {
			name = rest[:end]
		}
	}

	return pid, name
}

func (c *NetworkCollector) getProcessNameForPID(pid int) string {
	if pid <= 0 {
		return "unknown"
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(data))
}

func (c *NetworkCollector) getProcessPathForPID(pid int) string {
	if pid <= 0 {
		return ""
	}
	path, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return ""
	}
	return path
}
