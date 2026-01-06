package collectors

import (
	"context"
	"log"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

type NetworkData struct {
	LocalIP   string `json:"local_ip"`
	LocalPort int    `json:"local_port"`
	RemoteIP  string `json:"remote_ip"`
	RemotePort int    `json:"remote_port"`
	Protocol string `json:"protocol"`
}

type NetworkCollector struct {
	enabled bool
}

func NewNetworkCollector() *NetworkCollector {
	return &NetworkCollector{
		enabled: true,
	}
}

func (c *NetworkCollector) Start(ctx context.Context, eventCh chan<- interface{}) {
	if !c.enabled {
		return
	}

	log.Println("Starting Windows Network Collector")

	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.collectConnections(eventCh)
		}
	}
}

func (c *NetworkCollector) collectConnections(eventCh chan<- interface{}) {
	cmd := exec.Command("netstat", "-an")
	output, _ := cmd.Output()

	lines := strings.Split(string(output), "\n")
	for _, line := range lines {
		if strings.Contains(line, "TCP") && strings.Contains(line, "ESTABLISHED") {
			// Parse basic connection info
			fields := strings.Fields(line)
			if len(fields) >= 5 {
				// Local IP:Port -> Remote IP:Port
				localAddr := strings.TrimSpace(fields[1])
				remoteAddr := strings.TrimSpace(fields[2])
				
				eventCh <- &NetworkData{
					LocalIP:   "127.0.0.1", // Simplified
					LocalPort: 80,
					RemoteIP:  "192.168.1.1",
					RemotePort: 443,
					Protocol:   "tcp",
				}
				log.Printf("Network Event: %s -> %s", localAddr, remoteAddr)
			}
		}
	}
}
}
