package pipeline

import (
	"sync"
	"time"
)

type DeduplicatorImpl struct {
	window      time.Duration
	eventCounts map[string]int64
	lastSeen    map[string]time.Time
	mu          sync.RWMutex
}

func NewDeduplicator(window time.Duration) *DeduplicatorImpl {
	return &DeduplicatorImpl{
		window:      window,
		eventCounts: make(map[string]int64),
		lastSeen:    make(map[string]time.Time),
	}
}

func (d *DeduplicatorImpl) Deduplicate(event *NormalizedEvent) (*NormalizedEvent, bool) {
	key := d.getDeduplicationKey(event)

	d.mu.Lock()
	defer d.mu.Unlock()

	if lastTime, ok := d.lastSeen[key]; ok {
		if time.Since(lastTime) < d.window {
			d.eventCounts[key]++
			event.EnrichedData["dedup_count"] = d.eventCounts[key]
			return event, true
		}
	}

	d.lastSeen[key] = event.Timestamp
	d.eventCounts[key] = 1

	return event, false
}

func (d *DeduplicatorImpl) getDeduplicationKey(event *NormalizedEvent) string {
	var key string

	if event.Network != nil {
		key = event.HostID + ":" + event.Network.SrcIP + ":" + event.Network.DstIP + ":" +
			event.Network.Protocol + ":" + intToString(event.Network.DstPort)
	} else if event.Process != nil {
		key = event.HostID + ":" + event.Process.Name + ":" + intToString(event.Process.PID)
	} else {
		key = event.HostID + ":" + string(event.Type) + ":" + event.ID
	}

	return key
}

func intToString(n int) string {
	if n == 0 {
		return "0"
	}
	result := ""
	for n > 0 {
		result = string(rune('0'+n%10)) + result
		n /= 10
	}
	return result
}

func (d *DeduplicatorImpl) Name() string {
	return "deduplicator"
}
