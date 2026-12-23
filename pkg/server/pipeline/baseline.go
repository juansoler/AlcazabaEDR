package pipeline

import (
	"context"
	"log"
	"math"
	"sync"
	"time"
)

const (
	baselineMinSamples = 5
	baselineThreshold  = 0.3
	// baselineMaxSamples bounds the history kept per key: the deviation is
	// computed over the most recent intervals, which is what matters.
	baselineMaxSamples = 128
	baselineMaxKeys    = 10_000
	baselineIdleAfter  = time.Hour
)

// BaselineCheckerImpl measures how regular the arrivals of an event are for
// a key (a process name or a destination) and reports whether the latest
// arrival fits that rhythm. It is safe for concurrent use and keeps bounded
// state.
type BaselineCheckerImpl struct {
	mu       sync.Mutex
	history  map[string][]time.Time
	lastSeen map[string]time.Time // server clock
}

func NewBaselineChecker() *BaselineCheckerImpl {
	return &BaselineCheckerImpl{
		history:  make(map[string][]time.Time),
		lastSeen: make(map[string]time.Time),
	}
}

// CheckBaseline returns whether the event fits the learned rhythm, together
// with the coefficient of variation of the recent intervals (0 = perfectly
// regular). With fewer than baselineMinSamples nothing has been learned yet
// and the event is considered baseline.
func (b *BaselineCheckerImpl) CheckBaseline(ctx context.Context, event *NormalizedEvent) (bool, float64, error) {
	if event == nil {
		return true, 0, nil
	}
	key := b.key(event)

	b.mu.Lock()
	defer b.mu.Unlock()

	b.history[key] = append(b.history[key], event.Timestamp)
	if len(b.history[key]) > baselineMaxSamples {
		b.history[key] = b.history[key][len(b.history[key])-baselineMaxSamples:]
	}

	now := time.Now()
	b.lastSeen[key] = now
	b.prune(now)

	if len(b.history[key]) < baselineMinSamples {
		return true, 0, nil
	}

	deviation := b.deviation(key)
	return deviation < baselineThreshold, deviation, nil
}

func (b *BaselineCheckerImpl) key(event *NormalizedEvent) string {
	hostPrefix := ""
	if event.HostID != "" {
		hostPrefix = event.HostID + "|"
	}
	switch {
	case event.Network != nil:
		return hostPrefix + event.Network.DstIP + ":" + event.Network.Protocol
	case event.Process != nil:
		return hostPrefix + event.Process.Name
	default:
		return hostPrefix + string(event.Type)
	}
}

// deviation returns the standard deviation of the intervals between arrivals
// divided by their mean.
func (b *BaselineCheckerImpl) deviation(key string) float64 {
	events := b.history[key]
	if len(events) < 2 {
		return 0
	}

	var total time.Duration
	intervals := make([]time.Duration, 0, len(events)-1)
	for i := 1; i < len(events); i++ {
		interval := events[i].Sub(events[i-1])
		intervals = append(intervals, interval)
		total += interval
	}
	mean := total / time.Duration(len(intervals))
	if mean <= 0 {
		return 0
	}

	variance := 0.0
	for _, interval := range intervals {
		diff := float64(interval - mean)
		variance += diff * diff
	}
	variance /= float64(len(intervals))

	return math.Sqrt(variance) / float64(mean)
}

// prune forgets keys that have been idle for a while once there are too many.
func (b *BaselineCheckerImpl) prune(now time.Time) {
	if len(b.history) <= baselineMaxKeys {
		return
	}
	for key, seen := range b.lastSeen {
		if now.Sub(seen) > baselineIdleAfter {
			delete(b.history, key)
			delete(b.lastSeen, key)
		}
	}
	if len(b.history) > baselineMaxKeys {
		log.Printf("baseline: %d keys exceeds the limit of %d; resetting", len(b.history), baselineMaxKeys)
		b.history = make(map[string][]time.Time)
		b.lastSeen = make(map[string]time.Time)
	}
}

func (b *BaselineCheckerImpl) Name() string { return "baseline_checker" }
