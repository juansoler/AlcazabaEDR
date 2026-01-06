package collectors

import (
	"context"
	"log"
	"time"
)

type NetworkData struct {
	Protocol      string `json:"protocol"`
	LocalAddress  string `json:"local_address"`
	LocalPort     int    `json:"local_port"`
	RemoteAddress string `json:"remote_address"`
	RemotePort    int    `json:"remote_port"`
	State         string `json:"state"`
	PID           int    `json:"pid"`
	ProcessName   string `json:"process_name"`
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

	log.Println("Starting Network Collector")

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.collectNetworkConnections(eventCh)
		}
	}
}

func (c *NetworkCollector) collectNetworkConnections(eventCh chan<- interface{}) {
	// Simulate network connections
	connections := []*NetworkData{
		{
			Protocol:      "TCP",
			LocalAddress:  "192.168.1.100",
			LocalPort:     54321,
			RemoteAddress: "142.250.191.14", // google.com
			RemotePort:    443,
			State:         "ESTABLISHED",
			PID:           5678,
			ProcessName:   "chrome.exe",
		},
		{
			Protocol:      "TCP",
			LocalAddress:  "192.168.1.100",
			LocalPort:     49152,
			RemoteAddress: "151.101.1.69", // github.com
			RemotePort:    443,
			State:         "ESTABLISHED",
			PID:           1234,
			ProcessName:   "explorer.exe",
		},
	}

	for _, conn := range connections {
		if eventCh != nil {
			eventCh <- conn
		}
		log.Printf("Network Event: %s %s:%d -> %s:%d (PID: %d)",
			conn.Protocol, conn.LocalAddress, conn.LocalPort,
			conn.RemoteAddress, conn.RemotePort, conn.PID)
	}
}

func (c *NetworkCollector) GetConnections() []*NetworkData {
	return []*NetworkData{
		{
			Protocol:      "TCP",
			LocalAddress:  "192.168.1.100",
			LocalPort:     54321,
			RemoteAddress: "142.250.191.14",
			RemotePort:    443,
			State:         "ESTABLISHED",
			PID:           5678,
			ProcessName:   "chrome.exe",
		},
		{
			Protocol:      "TCP",
			LocalAddress:  "192.168.1.100",
			LocalPort:     49152,
			RemoteAddress: "151.101.1.69",
			RemotePort:    443,
			State:         "ESTABLISHED",
			PID:           1234,
			ProcessName:   "explorer.exe",
		},
	}
}
