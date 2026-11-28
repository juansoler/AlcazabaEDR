//go:build linux

package collectors

import (
	"fmt"
	"os/exec"
)

// listConnections returns the current TCP connections with their owning
// process, using `ss` (iproute2) and falling back to `netstat` (net-tools).
// Neither tool reports the owning process unless the agent runs as root; in
// that case the PID is 0 and the process name "unknown".
func (c *NetworkCollector) listConnections() ([]*NetworkData, error) {
	if out, err := exec.Command("ss", "-tanp").Output(); err == nil {
		return parseSSOutput(string(out)), nil
	}
	if out, err := exec.Command("netstat", "-tanp").Output(); err == nil {
		return parseNetstatOutput(string(out)), nil
	}
	return nil, fmt.Errorf("neither ss nor netstat is available")
}
