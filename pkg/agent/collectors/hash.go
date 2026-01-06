package collectors

import (
	"context"
	"log"
	"time"
)

type HashData struct {
	Path        string `json:"path"`
	MD5         string `json:"md5"`
	SHA1        string `json:"sha1"`
	SHA256      string `json:"sha256"`
	Size        int64  `json:"size"`
	ProcessName string `json:"process_name"`
	PID         int    `json:"pid"`
}

type HashCollector struct {
	enabled          bool
	calculatedHashes map[string]bool
}

func NewHashCollector() *HashCollector {
	return &HashCollector{
		enabled:          true,
		calculatedHashes: make(map[string]bool),
	}
}

func (c *HashCollector) Start(ctx context.Context, eventCh chan<- interface{}) {
	if !c.enabled {
		return
	}

	log.Println("Starting Hash Collector")

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.calculateFileHashes(eventCh)
		}
	}
}

func (c *HashCollector) calculateFileHashes(eventCh chan<- interface{}) {
	// Simulate file hash calculation for important executables
	files := []*HashData{
		{
			Path:        "C:\\Windows\\System32\\notepad.exe",
			MD5:         "d41d8cd98f00b204e9800998ecf8427e",
			SHA1:        "da39a3ee5e6b4b0d3255bfef95601890afd80709",
			SHA256:      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			Size:        204800,
			ProcessName: "notepad.exe",
			PID:         9999,
		},
		{
			Path:        "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
			MD5:         "a1b2c3d4e5f6789012345678901234567890abcd",
			SHA1:        "1234567890abcdef1234567890abcdef12345678",
			SHA256:      "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
			Size:        1024000,
			ProcessName: "chrome.exe",
			PID:         5678,
		},
	}

	for _, hashData := range files {
		// Skip if already calculated
		if c.calculatedHashes[hashData.Path] {
			continue
		}

		c.calculatedHashes[hashData.Path] = true

		if eventCh != nil {
			eventCh <- hashData
		}
		log.Printf("Hash Event: File=%s, MD5=%s, SHA256=%s",
			hashData.Path, hashData.MD5, hashData.SHA256)
	}
}

func (c *HashCollector) GetHashes() []*HashData {
	return []*HashData{
		{
			Path:        "C:\\Windows\\System32\\notepad.exe",
			MD5:         "d41d8cd98f00b204e9800998ecf8427e",
			SHA1:        "da39a3ee5e6b4b0d3255bfef95601890afd80709",
			SHA256:      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			Size:        204800,
			ProcessName: "notepad.exe",
			PID:         9999,
		},
		{
			Path:        "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
			MD5:         "a1b2c3d4e5f6789012345678901234567890abcd",
			SHA1:        "1234567890abcdef1234567890abcdef12345678",
			SHA256:      "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
			Size:        1024000,
			ProcessName: "chrome.exe",
			PID:         5678,
		},
	}
}
