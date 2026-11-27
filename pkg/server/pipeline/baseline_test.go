package pipeline

import (
	"context"
	"testing"
	"time"
)

func processEvent(name string, ts time.Time) *NormalizedEvent {
	return &NormalizedEvent{
		ID:           "test",
		Type:         EventTypeProcess,
		Timestamp:    ts,
		HostID:       "host1",
		Process:      &ProcessInfo{Name: name, PID: 100},
		EnrichedData: make(map[string]interface{}),
	}
}

func TestBaseline_FewSamplesIsAlwaysBaseline(t *testing.T) {
	b := NewBaselineChecker()
	ctx := context.Background()
	now := time.Now()

	// Fewer than 5 samples: always considered baseline (learning mode)
	for i := 0; i < 4; i++ {
		isBaseline, deviation, err := b.CheckBaseline(ctx, processEvent("chrome.exe", now.Add(time.Duration(i)*time.Second)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !isBaseline {
			t.Errorf("sample %d: expected baseline during learning, got deviation %f", i, deviation)
		}
	}
}

func TestBaseline_RegularIntervalsStayBaseline(t *testing.T) {
	b := NewBaselineChecker()
	ctx := context.Background()
	now := time.Now()

	// 10 events at perfectly regular 1-second intervals
	for i := 0; i < 10; i++ {
		isBaseline, deviation, err := b.CheckBaseline(ctx, processEvent("regular.exe", now.Add(time.Duration(i)*time.Second)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if i >= 5 && !isBaseline {
			t.Errorf("sample %d: regular intervals should be baseline, got deviation %f", i, deviation)
		}
	}
}

func TestBaseline_IrregularIntervalsDeviate(t *testing.T) {
	b := NewBaselineChecker()
	ctx := context.Background()
	now := time.Now()

	// Regular baseline first
	regular := []time.Duration{0, 1 * time.Second, 2 * time.Second, 3 * time.Second, 4 * time.Second, 5 * time.Second}
	for _, d := range regular {
		b.CheckBaseline(ctx, processEvent("erratic.exe", now.Add(d)))
	}

	// Then highly irregular intervals
	var lastIsBaseline bool
	var lastDeviation float64
	for _, d := range []time.Duration{6 * time.Second, 30 * time.Second, 31 * time.Second, 90 * time.Second} {
		isBaseline, deviation, _ := b.CheckBaseline(ctx, processEvent("erratic.exe", now.Add(d)))
		lastIsBaseline = isBaseline
		lastDeviation = deviation
	}

	if lastIsBaseline {
		t.Errorf("irregular intervals should deviate from baseline, got deviation %f", lastDeviation)
	}
}

func TestBaseline_DifferentProcessesTrackedSeparately(t *testing.T) {
	b := NewBaselineChecker()
	ctx := context.Background()
	now := time.Now()

	// Build baseline for process A
	for i := 0; i < 6; i++ {
		b.CheckBaseline(ctx, processEvent("procA.exe", now.Add(time.Duration(i)*time.Second)))
	}

	// Process B with only 1 sample should still be in learning mode
	isBaseline, _, err := b.CheckBaseline(ctx, processEvent("procB.exe", now))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !isBaseline {
		t.Error("new process should be in learning mode (baseline)")
	}
}
