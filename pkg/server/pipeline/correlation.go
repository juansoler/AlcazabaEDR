package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

type CorrelatorImpl struct {
	eventsByHost map[string][]*NormalizedEvent
	window       time.Duration
}

func NewCorrelator() *CorrelatorImpl {
	return &CorrelatorImpl{
		eventsByHost: make(map[string][]*NormalizedEvent),
		window:       5 * time.Minute,
	}
}

func (c *CorrelatorImpl) Correlate(ctx context.Context, event *NormalizedEvent) (string, error) {
	hostID := event.HostID
	now := event.Timestamp

	events := c.eventsByHost[hostID]

	var recentEvents []*NormalizedEvent
	for _, e := range events {
		if now.Sub(e.Timestamp) < c.window {
			recentEvents = append(recentEvents, e)
		}
	}

	c.eventsByHost[hostID] = recentEvents

	if len(recentEvents) == 0 {
		hash := c.hashEvent(event)
		recentEvents = append(recentEvents, event)
		c.eventsByHost[hostID] = recentEvents
		return hash, nil
	}

	correlationKey := c.buildCorrelationKey(event, recentEvents)

	if c.hasCorrelation(event, recentEvents) {
		return correlationKey, nil
	}

	recentEvents = append(recentEvents, event)
	c.eventsByHost[hostID] = recentEvents

	return c.hashEvent(event), nil
}

func (c *CorrelatorImpl) buildCorrelationKey(event *NormalizedEvent, events []*NormalizedEvent) string {
	var elements []string

	if event.Network != nil {
		elements = append(elements, event.Network.DstIP)
	}

	if event.Process != nil {
		elements = append(elements, event.Process.Name)
	}

	for _, e := range events {
		if e.Network != nil {
			elements = append(elements, e.Network.DstIP)
		}
		if e.Process != nil {
			elements = append(elements, e.Process.Name)
		}
	}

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
	if a.Network != nil && b.Network != nil {
		if a.Network.DstIP == b.Network.DstIP && a.Network.DstPort == b.Network.DstPort {
			return true
		}
	}

	if a.Process != nil && b.Process != nil {
		if a.Process.Name == b.Process.Name {
			return true
		}
	}

	return false
}

func (c *CorrelatorImpl) hashEvent(event *NormalizedEvent) string {
	data := fmt.Sprintf("%s-%s-%d", event.HostID, event.Type, event.Timestamp.UnixNano())
	hash := sha256.Sum256([]byte(data))
	return hex.EncodeToString(hash[:])[:16]
}

func (c *CorrelatorImpl) Name() string {
	return "correlator"
}
