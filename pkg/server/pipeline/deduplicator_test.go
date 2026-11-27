package pipeline

import (
	"testing"
	"time"
)

func networkEvent(hostID, dstIP string, dstPort int, ts time.Time) *NormalizedEvent {
	return &NormalizedEvent{
		ID:        "test-" + dstIP,
		Type:      EventTypeNetwork,
		Timestamp: ts,
		HostID:    hostID,
		Network: &NetworkInfo{
			Protocol: "TCP",
			SrcIP:    "10.0.0.5",
			DstIP:    dstIP,
			DstPort:  dstPort,
		},
		EnrichedData: make(map[string]interface{}),
	}
}

func TestDeduplicator_FirstEventIsNotDuplicate(t *testing.T) {
	d := NewDeduplicator(30 * time.Second)

	event := networkEvent("host1", "8.8.8.8", 443, time.Now())
	_, isDup := d.Deduplicate(event)

	if isDup {
		t.Error("first event should not be a duplicate")
	}
}

func TestDeduplicator_SameEventWithinWindowIsDuplicate(t *testing.T) {
	d := NewDeduplicator(30 * time.Second)
	now := time.Now()

	d.Deduplicate(networkEvent("host1", "8.8.8.8", 443, now))
	_, isDup := d.Deduplicate(networkEvent("host1", "8.8.8.8", 443, now.Add(time.Second)))

	if !isDup {
		t.Error("same event within window should be a duplicate")
	}
}

func TestDeduplicator_DuplicateIncrementsCount(t *testing.T) {
	d := NewDeduplicator(30 * time.Second)
	now := time.Now()

	d.Deduplicate(networkEvent("host1", "8.8.8.8", 443, now))
	dup, isDup := d.Deduplicate(networkEvent("host1", "8.8.8.8", 443, now.Add(time.Second)))

	if !isDup {
		t.Fatal("expected duplicate")
	}
	if count, ok := dup.EnrichedData["dedup_count"].(int64); !ok || count != 2 {
		t.Errorf("dedup_count = %v, want 2", dup.EnrichedData["dedup_count"])
	}
}

func TestDeduplicator_DifferentKeysAreNotDuplicates(t *testing.T) {
	d := NewDeduplicator(30 * time.Second)
	now := time.Now()

	d.Deduplicate(networkEvent("host1", "8.8.8.8", 443, now))

	tests := []struct {
		name  string
		event *NormalizedEvent
	}{
		{"different dst ip", networkEvent("host1", "1.1.1.1", 443, now)},
		{"different dst port", networkEvent("host1", "8.8.8.8", 80, now)},
		{"different host", networkEvent("host2", "8.8.8.8", 443, now)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, isDup := d.Deduplicate(tt.event); isDup {
				t.Error("event with different key should not be a duplicate")
			}
		})
	}
}

func TestDeduplicator_EventAfterWindowIsNotDuplicate(t *testing.T) {
	window := 100 * time.Millisecond
	d := NewDeduplicator(window)

	d.Deduplicate(networkEvent("host1", "8.8.8.8", 443, time.Now()))
	time.Sleep(window + 50*time.Millisecond)

	_, isDup := d.Deduplicate(networkEvent("host1", "8.8.8.8", 443, time.Now()))
	if isDup {
		t.Error("event after window expired should not be a duplicate")
	}
}

func TestDeduplicator_ProcessEventKey(t *testing.T) {
	d := NewDeduplicator(30 * time.Second)
	now := time.Now()

	procEvent := func(pid int) *NormalizedEvent {
		return &NormalizedEvent{
			ID:           "proc",
			Type:         EventTypeProcess,
			Timestamp:    now,
			HostID:       "host1",
			Process:      &ProcessInfo{PID: pid, Name: "cmd.exe"},
			EnrichedData: make(map[string]interface{}),
		}
	}

	d.Deduplicate(procEvent(100))

	if _, isDup := d.Deduplicate(procEvent(100)); !isDup {
		t.Error("same process event should be duplicate")
	}
	if _, isDup := d.Deduplicate(procEvent(200)); isDup {
		t.Error("different PID should not be duplicate")
	}
}
