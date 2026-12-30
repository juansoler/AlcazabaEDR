package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
	"time"
)

const (
	correlationWindow  = 5 * time.Minute
	correlationMaxHits = 512 // events remembered per host
)

// CorrelatorImpl groups the events of a host that share a destination or a
// process within a time window under a common correlation ID. It is safe for
// concurrent use and keeps bounded state.
type CorrelatorImpl struct {
	mu           sync.Mutex
	eventsByHost map[string][]*NormalizedEvent
	lastSeen     map[string]time.Time // server clock
}

func NewCorrelator() *CorrelatorImpl {
	return &CorrelatorImpl{
		eventsByHost: make(map[string][]*NormalizedEvent),
		lastSeen:     make(map[string]time.Time),
	}
}

// Correlate returns the correlation ID of the event: the hash of the group of
// related events when it matches an earlier one, or its own hash otherwise.
func (c *CorrelatorImpl) Correlate(ctx context.Context, event *NormalizedEvent) (string, error) {
	if event == nil {
		return "", fmt.Errorf("nil event")
	}
	hostID := event.HostID

	c.mu.Lock()
	defer c.mu.Unlock()

	events := c.prune(hostID, event.Timestamp)

	var recentEvents []*NormalizedEvent
	for _, e := range events {
		if event.Timestamp.Sub(e.Timestamp) < correlationWindow {
			recentEvents = append(recentEvents, e)
		}
	}
	c.eventsByHost[hostID] = recentEvents
	c.lastSeen[hostID] = time.Now()

	if len(recentEvents) == 0 {
		c.remember(hostID, event)
		return hashEvent(event), nil
	}

	var matched []*NormalizedEvent
	for _, e := range recentEvents {
		if c.eventsMatch(event, e) {
			matched = append(matched, e)
		}
	}
	c.remember(hostID, event)
	if len(matched) > 0 {
		return c.buildCorrelationKey(event, matched), nil
	}

	return hashEvent(event), nil
}

// remember keeps an event for future correlations, bounded per host.
func (c *CorrelatorImpl) remember(hostID string, event *NormalizedEvent) {
	events := append(c.eventsByHost[hostID], event)
	if len(events) > correlationMaxHits {
		events = events[len(events)-correlationMaxHits:]
	}
	c.eventsByHost[hostID] = events
}

// prune drops the groups of hosts that have been silent for longer than the
// window; without it a host that goes away would be kept forever.
func (c *CorrelatorImpl) prune(hostID string, now time.Time) []*NormalizedEvent {
	if len(c.eventsByHost) <= 64 {
		return c.eventsByHost[hostID]
	}
	current := time.Now()
	for host, seen := range c.lastSeen {
		if current.Sub(seen) > 2*correlationWindow {
			delete(c.eventsByHost, host)
			delete(c.lastSeen, host)
		}
	}
	return c.eventsByHost[hostID]
}

func (c *CorrelatorImpl) buildCorrelationKey(event *NormalizedEvent, events []*NormalizedEvent) string {
	seen := make(map[string]bool)
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
		}
	}
	if event.Network != nil {
		add(event.Network.DstIP)
	}
	if event.Process != nil {
		add(event.Process.Name)
	}
	for _, e := range events {
		if e.Network != nil {
			add(e.Network.DstIP)
		}
		if e.Process != nil {
			add(e.Process.Name)
		}
	}
	elements := make([]string, 0, len(seen))
	for k := range seen {
		elements = append(elements, k)
	}
	sort.Strings(elements)
	hash := sha256.Sum256([]byte(fmt.Sprintf("%v", elements)))
	return hex.EncodeToString(hash[:])[:16]
}

func (c *CorrelatorImpl) hasCorrelation(event *NormalizedEvent, events []*NormalizedEvent) bool {
	for _, e := range events {
		if c.eventsMatch(event, e) {
			return true
		}
	}
	return false
}

func (c *CorrelatorImpl) eventsMatch(a, b *NormalizedEvent) bool {
	if aPID, bPID := eventPrimaryPID(a), eventPrimaryPID(b); aPID > 0 && bPID > 0 {
		if aPID == bPID {
			return true
		}
		if a.Process != nil && a.Process.PPID > 4 && a.Process.PPID == bPID {
			return true
		}
		if b.Process != nil && b.Process.PPID > 4 && b.Process.PPID == aPID {
			return true
		}
	}
	if a.Network != nil && b.Network != nil {
		if a.Network.DstIP != "" && a.Network.DstIP == b.Network.DstIP && a.Network.DstPort == b.Network.DstPort {
			return true
		}
	}
	if a.Process != nil && b.Process != nil {
		if a.Process.PID == 0 && b.Process.PID == 0 && a.Process.Name != "" && a.Process.Name == b.Process.Name {
			return true
		}
		if a.Process.PPID > 4 && a.Process.PPID == b.Process.PPID && !isRootDispatcher(a.Process.ParentName) {
			return true
		}
	}
	return false
}

func eventPrimaryPID(e *NormalizedEvent) int {
	if e == nil {
		return 0
	}
	switch {
	case e.Process != nil && e.Process.PID > 0:
		return e.Process.PID
	case e.Network != nil && e.Network.PID > 0:
		return e.Network.PID
	case e.Hash != nil && e.Hash.PID > 0:
		return e.Hash.PID
	default:
		return 0
	}
}

func hashEvent(event *NormalizedEvent) string {
	data := fmt.Sprintf("%s-%s-%d", event.HostID, event.Type, event.Timestamp.UnixNano())
	hash := sha256.Sum256([]byte(data))
	return hex.EncodeToString(hash[:])[:16]
}

// stored returns the number of events remembered for a host (used by tests).
func (c *CorrelatorImpl) stored(hostID string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.eventsByHost[hostID])
}
