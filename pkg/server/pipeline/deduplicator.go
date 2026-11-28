package pipeline

import (
	"fmt"
	"log"
	"sync"
	"time"
)

// DeduplicatorImpl drops events that repeat the same key within a time window.
// It is safe for concurrent use: every agent stream calls it from its own
// goroutine.
type DeduplicatorImpl struct {
	window  time.Duration
	maxKeys int

	mu          sync.Mutex
	eventCounts map[string]int64
	lastSeen    map[string]time.Time // server clock
}

func NewDeduplicator(window time.Duration) *DeduplicatorImpl {
	return &DeduplicatorImpl{
		window:      window,
		maxKeys:     100_000,
		eventCounts: make(map[string]int64),
		lastSeen:    make(map[string]time.Time),
	}
}

// Deduplicate reports whether event repeats a key already seen inside the
// window. The window is measured on the server clock: agent clocks cannot be
// trusted to agree with it.
func (d *DeduplicatorImpl) Deduplicate(event *NormalizedEvent) (*NormalizedEvent, bool) {
	if event == nil || event.EnrichedData == nil {
		return event, false
	}
	key := d.key(event)
	d.mu.Lock()
	defer d.mu.Unlock()

	now := time.Now()
	d.prune(now)

	if last, seen := d.lastSeen[key]; seen && now.Sub(last) < d.window {
		d.eventCounts[key]++
		event.EnrichedData["dedup_count"] = d.eventCounts[key]
		return event, true
	}

	d.lastSeen[key] = now
	d.eventCounts[key] = 1
	return event, false
}

// prune forgets expired keys once the tables grow too large, so memory stays
// bounded no matter how many distinct events the agents produce.
func (d *DeduplicatorImpl) prune(now time.Time) {
	if len(d.lastSeen) <= d.maxKeys {
		return
	}
	for key, last := range d.lastSeen {
		if now.Sub(last) >= d.window {
			d.forget(key)
		}
	}
	if len(d.lastSeen) > d.maxKeys {
		log.Printf("deduplicator: %d keys within the window exceeds the limit of %d; resetting", len(d.lastSeen), d.maxKeys)
		d.eventCounts = make(map[string]int64)
		d.lastSeen = make(map[string]time.Time)
	}
}

func (d *DeduplicatorImpl) forget(key string) {
	delete(d.lastSeen, key)
	delete(d.eventCounts, key)
}

func (d *DeduplicatorImpl) key(event *NormalizedEvent) string {
	switch {
	case event.Network != nil:
		return fmt.Sprintf("%s:%s:%s:%s:%d", event.HostID, event.Network.SrcIP, event.Network.DstIP, event.Network.Protocol, event.Network.DstPort)
	case event.Process != nil:
		return fmt.Sprintf("%s:%s:%d", event.HostID, event.Process.Name, event.Process.PID)
	default:
		return fmt.Sprintf("%s:%s:%s", event.HostID, event.Type, event.ID)
	}
}

func (d *DeduplicatorImpl) Name() string { return "deduplicator" }
