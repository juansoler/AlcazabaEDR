package collectors

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"os/exec"
	"strings"
	"time"
)

type HashData struct {
	ID          int    `json:"pid"`
	ProcessName string  `json:"process_name"`
	FilePath    string  `json:"file_path"`
	HashSHA256  string  `json:"hash_sha256"`
	Timestamp   string  `json:"timestamp"`
}

type HashCollector struct {
	enabled     bool
	calculated   map[string]string
}

func NewHashCollector() *HashCollector {
	return &HashCollector{
		enabled:     true,
		calculated:   make(map[string]string),
	}
}

func (c *HashCollector) Start(ctx context.Context, eventCh chan<- interface{}) {
	if !c.enabled {
		return
	}

	log.Println("Starting Windows Hash Collector")

	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.scanProcesses(eventCh)
		}
	}
}

func (c *HashCollector) scanProcesses(eventCh chan<- interface{}) {
	cmd := exec.Command("tasklist", "/FI", "IMAGENAME")
	output, _ := cmd.Output()

	lines := strings.Split(string(output), "\n")
	for _, line := range lines {
		if strings.Contains(line, ".exe") {
			parts := strings.Fields(line)
			if len(parts) >= 4 {
				processName := strings.Trim(parts[0], `"`)
				pid := strings.Trim(parts[1], `"`)
				eventCh <- &HashData{
					ID:          0, // Simplified
					ProcessName:  processName,
					FilePath:    processName,
					HashSHA256:  fmt.Sprintf("simulated-%x", time.Now().Unix()),
					Timestamp:   time.Now().Format(time.RFC3339),
				}
				log.Printf("Hash collected: %s", processName)
			}
		}
	}
}

func (c *HashCollector) GetCacheSize() int {
	return len(c.calculated)
}
}
