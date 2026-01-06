package collectors

import (
	"context"
	"log"
	"time"
)

type ResourceData struct {
	ID           int    `json:"pid"`
	ProcessName  string  `json:"process_name"`
	CPUPercent   float64 `json:"cpu_percent"`
	MemoryMB     int64   `json:"memory_mb"`
	Timestamp    string `json:"timestamp"`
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

	log.Println("Starting Windows Resource Collector")

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.collectResources(eventCh)
		}
	}
}

func (c *ResourceCollector) collectResources(eventCh chan<- interface{}) {
	// Simulated resource data
	eventCh <- &ResourceData{
		ID:          1234,
		ProcessName:  "explorer.exe",
		CPUPercent: 2.5,
		MemoryMB:     150,
		Timestamp:    time.Now().Format(time.RFC3339),
	}
	log.Printf("Resource sample: PID=1234, CPU=2.5%%, Memory=150MB")
}
}
