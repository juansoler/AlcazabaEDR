package pipeline

import (
	"context"
	"fmt"
	"sync"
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

	stored := c.stored("host1")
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

	if c.stored("host1") != 1 || c.stored("host2") != 1 {
		t.Error("each host should track its own events")
	}
}

// Hosts that stop sending events must not be kept forever.
func TestCorrelator_IdleHostsAreForgotten(t *testing.T) {
	c := NewCorrelator()
	ctx := context.Background()
	now := time.Now()

	for i := 0; i < 70; i++ {
		c.Correlate(ctx, netEventForCorrelation(fmt.Sprintf("host%d", i), "8.8.8.8", 443, now))
	}
	c.mu.Lock()
	for host := range c.lastSeen {
		c.lastSeen[host] = time.Now().Add(-time.Hour)
	}
	c.mu.Unlock()

	c.Correlate(ctx, netEventForCorrelation("fresh", "8.8.8.8", 443, now))
	if c.stored("host1") != 0 {
		t.Errorf("idle host still remembered")
	}
	if c.stored("fresh") != 1 {
		t.Errorf("the fresh host must be tracked")
	}
}

// Correlate is called from every agent stream at once.
func TestCorrelator_ConcurrentUse(t *testing.T) {
	c := NewCorrelator()
	ctx := context.Background()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			host := fmt.Sprintf("host%d", g)
			for i := 0; i < 200; i++ {
				c.Correlate(ctx, netEventForCorrelation(host, "8.8.8.8", 443, time.Now()))
			}
		}(g)
	}
	wg.Wait()

	if c.stored("host3") > correlationMaxHits {
		t.Errorf("host history not bounded: %d", c.stored("host3"))
	}
}
