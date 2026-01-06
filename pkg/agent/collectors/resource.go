package collectors

import (
	"context"
	"log"
	"time"
)

type ResourceData struct {
	PID         int     `json:"pid"`
	Name        string  `json:"name"`
	CPUPercent  float64 `json:"cpu_percent"`
	MemoryBytes int64   `json:"memory_bytes"`
	ThreadCount int     `json:"thread_count"`
	HandleCount int     `json:"handle_count"`
}

type ResourceCollector struct {
	enabled bool
}

func NewResourceCollector() *ResourceCollector {
	return &ResourceCollector{
		enabled: true,
	}
}

func (c *ResourceCollector) Start(ctx context.Context, eventCh chan<- interface{}) {
	if !c.enabled {
		return
	}

	log.Println("Starting Resource Collector")

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.collectResourceUsage(eventCh)
		}
	}
}

func (c *ResourceCollector) collectResourceUsage(eventCh chan<- interface{}) {
	// Simulate resource usage data
	resources := []*ResourceData{
		{
			PID:         1234,
			Name:        "explorer.exe",
			CPUPercent:  2.5,
			MemoryBytes: 256 * 1024 * 1024, // 256MB
			ThreadCount: 15,
			HandleCount: 320,
		},
		{
			PID:         5678,
			Name:        "chrome.exe",
			CPUPercent:  8.7,
			MemoryBytes: 512 * 1024 * 1024, // 512MB
			ThreadCount: 25,
			HandleCount: 850,
		},
	}

	for _, res := range resources {
		if eventCh != nil {
			eventCh <- res
		}
		log.Printf("Resource Event: PID=%d, CPU=%.1f%%, Memory=%dMB",
			res.PID, res.CPUPercent, res.MemoryBytes/(1024*1024))
	}
}

func (c *ResourceCollector) GetResources() []*ResourceData {
	return []*ResourceData{
		{
			PID:         1234,
			Name:        "explorer.exe",
			CPUPercent:  2.5,
			MemoryBytes: 256 * 1024 * 1024,
			ThreadCount: 15,
			HandleCount: 320,
		},
		{
			PID:         5678,
			Name:        "chrome.exe",
			CPUPercent:  8.7,
			MemoryBytes: 512 * 1024 * 1024,
			ThreadCount: 25,
			HandleCount: 850,
		},
	}
}
