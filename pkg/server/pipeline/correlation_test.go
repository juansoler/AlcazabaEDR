package pipeline

import (
	"context"
	"testing"
	"time"
)

func netEventForCorrelation(hostID, dstIP string, dstPort int, ts time.Time) *NormalizedEvent {
	return &NormalizedEvent{
		ID:        "corr-test",
		Type:      EventTypeNetwork,
		Timestamp: ts,
		HostID:    hostID,
		Network: &NetworkInfo{
			Protocol: "TCP",
			DstIP:    dstIP,
			DstPort:  dstPort,
		},
		EnrichedData: make(map[string]interface{}),
	}
}

func TestCorrelator_FirstEventGetsOwnHash(t *testing.T) {
	c := NewCorrelator()
	ctx := context.Background()

	id, err := c.Correlate(ctx, netEventForCorrelation("host1", "8.8.8.8", 443, time.Now()))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if id == "" {
		t.Error("first event should get a correlation hash")
	}
}

func TestCorrelator_MatchingEventsShareCorrelation(t *testing.T) {
	c := NewCorrelator()
	ctx := context.Background()
	now := time.Now()

	c.Correlate(ctx, netEventForCorrelation("host1", "8.8.8.8", 443, now))
	id2, _ := c.Correlate(ctx, netEventForCorrelation("host1", "8.8.8.8", 443, now.Add(time.Minute)))

	// A matching event (same DstIP:DstPort within window) returns the
	// correlation key built from related events.
	id3, _ := c.Correlate(ctx, netEventForCorrelation("host1", "8.8.8.8", 443, now.Add(2*time.Minute)))

	if id2 != id3 {
		t.Errorf("correlated events should share correlation key: %q vs %q", id2, id3)
	}
}

func TestCorrelator_CorrelationKeyIsStableWhileSetUnchanged(t *testing.T) {
	c := NewCorrelator()
	ctx := context.Background()
	now := time.Now()

	// First event gets its own hash
	ownHash, _ := c.Correlate(ctx, netEventForCorrelation("host1", "1.1.1.1", 53, now))

	// Second matching event returns a correlation key (not the own hash)
	key1, _ := c.Correlate(ctx, netEventForCorrelation("host1", "1.1.1.1", 53, now.Add(time.Minute)))
	if key1 == ownHash {
		t.Error("correlated event should return a correlation key, not the event's own hash")
	}

	// Third matching event: the stored set did not change (correlated
	// events are not re-appended), so the key must be identical.
	key2, _ := c.Correlate(ctx, netEventForCorrelation("host1", "1.1.1.1", 53, now.Add(2*time.Minute)))
	if key1 != key2 {
		t.Errorf("correlation key should be stable while the event set is unchanged: %q vs %q", key1, key2)
	}
}

func TestCorrelator_EventsOutsideWindowArePruned(t *testing.T) {
	c := NewCorrelator()
	ctx := context.Background()
	now := time.Now()

	c.Correlate(ctx, netEventForCorrelation("host1", "8.8.8.8", 443, now))

	// Event 10 minutes later (window is 5 min): old event pruned,
	// so this is treated as a fresh chain.
	id, err := c.Correlate(ctx, netEventForCorrelation("host1", "8.8.8.8", 443, now.Add(10*time.Minute)))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if id == "" {
		t.Error("expected a correlation id")
	}

	stored := len(c.eventsByHost["host1"])
	if stored != 1 {
		t.Errorf("expected 1 event retained after pruning, got %d", stored)
	}
}

func TestCorrelator_HostsTrackedSeparately(t *testing.T) {
	c := NewCorrelator()
	ctx := context.Background()
	now := time.Now()

	c.Correlate(ctx, netEventForCorrelation("host1", "8.8.8.8", 443, now))
	c.Correlate(ctx, netEventForCorrelation("host2", "8.8.8.8", 443, now))

	if len(c.eventsByHost["host1"]) != 1 || len(c.eventsByHost["host2"]) != 1 {
		t.Error("each host should track its own events")
	}
}
