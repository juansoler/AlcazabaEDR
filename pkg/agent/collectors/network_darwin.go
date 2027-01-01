//go:build darwin

package collectors

import (
	"os/exec"
	"strconv"
	"strings"
)

// listConnections collects TCP connections on macOS via pure-Go `lsof`.
func (c *NetworkCollector) listConnections() ([]*NetworkData, error) {
	out, err := exec.Command("lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED,LISTEN", "-F", "pn").Output()
	if err != nil {
		return nil, nil
	}
	var conns []*NetworkData
	var curPID uint32
	for _, line := range strings.Split(string(out), "\n") {
		if len(line) < 2 {
			continue
		}
		switch line[0] {
		case 'p':
			if pid, err := strconv.ParseUint(strings.TrimSpace(line[1:]), 10, 32); err == nil {
				curPID = uint32(pid)
			}
		case 'n':
			raw := strings.TrimSpace(line[1:])
			state := "LISTEN"
			local, remote := raw, ""
			if idx := strings.Index(raw, "->"); idx >= 0 {
				state = "ESTABLISHED"
				local = raw[:idx]
				remote = raw[idx+2:]
			}
			lAddr, lPort := splitDarwinHostPort(local)
			rAddr, rPort := splitDarwinHostPort(remote)
			conns = append(conns, &NetworkData{
				Protocol:      "tcp",
				LocalAddress:  lAddr,
				LocalPort:     int(lPort),
				RemoteAddress: rAddr,
				RemotePort:    int(rPort),
				State:         state,
				PID:           int(curPID),
			})
		}
	}
	return conns, nil
}

func splitDarwinHostPort(hp string) (string, uint16) {
	hp = strings.TrimSpace(hp)
	if hp == "" {
		return "", 0
	}
	idx := strings.LastIndex(hp, ":")
	if idx < 0 {
		return hp, 0
	}
	host := strings.Trim(hp[:idx], "[]")
	port, _ := strconv.Atoi(hp[idx+1:])
	return host, uint16(port)
}
