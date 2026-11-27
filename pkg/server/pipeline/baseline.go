package pipeline

import (
	"context"
	"math"
	"time"
)

type BaselineCheckerImpl struct {
	baselineData map[string][]time.Time
}

func NewBaselineChecker() *BaselineCheckerImpl {
	return &BaselineCheckerImpl{
		baselineData: make(map[string][]time.Time),
	}
}

func (b *BaselineCheckerImpl) CheckBaseline(ctx context.Context, event *NormalizedEvent) (bool, float64, error) {
	key := b.getBaselineKey(event)
	b.baselineData[key] = append(b.baselineData[key], event.Timestamp)

	if len(b.baselineData[key]) < 5 {
		return true, 0.0, nil
	}

	deviation := b.calculateDeviation(key)

	if deviation < 0.3 {
		return true, deviation, nil
	}

	return false, deviation, nil
}

func (b *BaselineCheckerImpl) getBaselineKey(event *NormalizedEvent) string {
	if event.Network != nil {
		return event.Network.DstIP + ":" + event.Network.Protocol
	}
	if event.Process != nil {
		return event.Process.Name
	}
	return string(event.Type)
}

func (b *BaselineCheckerImpl) calculateDeviation(key string) float64 {
	events := b.baselineData[key]
	if len(events) < 2 {
		return 0.0
	}

	var intervals []time.Duration
	for i := 1; i < len(events); i++ {
		intervals = append(intervals, events[i].Sub(events[i-1]))
	}

	if len(intervals) == 0 {
		return 0.0
	}

	var mean time.Duration
	for _, d := range intervals {
		mean += d
	}
	mean = mean / time.Duration(len(intervals))

	var variance float64
	for _, d := range intervals {
		diff := float64(d - mean)
		variance += diff * diff
	}
	variance = variance / float64(len(intervals))

	stdDev := math.Sqrt(variance)
	meanFloat := float64(mean)

	if meanFloat == 0 {
		return 0.0
	}

	return stdDev / meanFloat
}

func (b *BaselineCheckerImpl) Name() string {
	return "baseline_checker"
}
