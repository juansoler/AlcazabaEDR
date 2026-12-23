package pipeline

import (
	"context"
	"fmt"
	"net/netip"
	"sync/atomic"
	"time"
)

// EventType is the canonical name of the kind of an event. It is always one
// of the constants below, never the name of the wire enum.
type EventType string

const (
	EventTypeProcess  EventType = "process"
	EventTypeNetwork  EventType = "network"
	EventTypeResource EventType = "resource"
	EventTypeHash     EventType = "hash"
)

// NormalizedEvent is an event after normalization. It is produced by the
// ingest normalizer from the wire event and carries only values that were
// really reported by the agent: nothing here is guessed or enriched with
// data from outside the event.
type NormalizedEvent struct {
	// ID is the event ID assigned by the agent.
	ID        string
	Type      EventType
	Timestamp time.Time
	HostID    string
	Process   *ProcessInfo
	Network   *NetworkInfo
	Hash      *HashInfo
	Resource  *ResourceInfo
	// EnrichedData holds facts derived from the event itself (baseline
	// deviation, deduplication count, validation warnings).
	EnrichedData  map[string]interface{}
	Score         int
	Factors       []ScoreFactor // one entry per fact that added or removed points
	CorrelationID string
}

type ProcessInfo struct {
	PID         int
	PPID        int
	Name        string
	Path        string
	CommandLine string
	User        string
	ParentName  string
	// ParentPath is the full path of the parent image, or empty when the
	// agent could not resolve it. ParentName may hold a path or a bare name
	// depending on what the agent could read; ParentPath is only ever a path.
	ParentPath string
	// Hash is the canonical (lower-case) SHA-256 of the image, or empty when
	// the agent reported no hash or a value that is not a valid SHA-256.
	Hash      string
	SessionID int
}

type NetworkInfo struct {
	Protocol    string
	SrcIP       string
	DstIP       string
	SrcPort     int
	DstPort     int
	State       string
	ProcessName string
	PID         int
	// SrcAddr and DstAddr are the parsed forms of SrcIP and DstIP in the
	// canonical (unmapped) representation. They are invalid (IsValid reports
	// false) when the agent sent something that is not an IP address, so
	// that an unparsable value can never produce a match.
	SrcAddr netip.Addr
	DstAddr netip.Addr
}

// HashInfo is a file identity reported by an agent as a hash event.
type HashInfo struct {
	FilePath    string
	SHA256      string // canonical lower-case hex, empty when invalid
	SHA1        string
	MD5         string
	FileSize    int64
	ProcessName string
	PID         int
}

// ResourceInfo carries a host or process resource telemetry sample.
type ResourceInfo struct {
	PID         int
	ProcessName string
	CPUPercent  float64
	MemoryBytes int64
	ThreadCount int
	HandleCount int64
}

// Config holds the pipeline tunables.
type Config struct {
	// DedupWindow is how long an identical event is treated as a duplicate.
	DedupWindow time.Duration
	// AlertScore is the heuristic score from which an event becomes an alert,
	// and HighScore the score from which the alert is "high".
	AlertScore int
	HighScore  int
}

func DefaultConfig() *Config {
	return &Config{
		DedupWindow: 30 * time.Second,
		AlertScore:  50,
		HighScore:   80,
	}
}

// Stats are the pipeline counters exposed by the API.
type Stats struct {
	Processed   int64 `json:"processed"`
	Duplicates  int64 `json:"duplicates"`
	ScoredAlert int64 `json:"scored_above_threshold"`
}

// Pipeline removes duplicate events, tracks behavior baselines and computes
// a heuristic score from the facts in the event. It performs no network I/O:
// every value it produces is derived from the event.
type Pipeline struct {
	config     *Config
	dedup      *DeduplicatorImpl
	baseline   *BaselineCheckerImpl
	correlator *CorrelatorImpl
	tree       *ProcessTreeTracker
	scorer     *DefaultScorer

	processed   atomic.Int64
	duplicates  atomic.Int64
	scoredAlert atomic.Int64
}

func NewPipeline(config *Config) *Pipeline {
	if config == nil {
		config = DefaultConfig()
	}
	return &Pipeline{
		config:     config,
		dedup:      NewDeduplicator(config.DedupWindow),
		baseline:   NewBaselineChecker(),
		correlator: NewCorrelator(),
		tree:       NewProcessTreeTracker(),
		scorer:     &DefaultScorer{},
	}
}

// ProcessEvent runs an already normalized event through the pipeline:
// deduplication, baseline tracking, scoring and correlation. It reports
// whether the event repeats one seen inside the deduplication window.
// Building the normalized event from the wire event is the job of the
// ingest normalizer, so that every entry path shares one definition.
func (p *Pipeline) ProcessEvent(ctx context.Context, event *NormalizedEvent) (bool, error) {
	if event == nil {
		return false, fmt.Errorf("nil event")
	}
	if event.EnrichedData == nil {
		event.EnrichedData = map[string]interface{}{}
	}
	p.processed.Add(1)

	if _, duplicate := p.dedup.Deduplicate(event); duplicate {
		p.duplicates.Add(1)
		return true, nil
	}

	if isBaseline, deviation, err := p.baseline.CheckBaseline(ctx, event); err == nil && !isBaseline {
		event.EnrichedData["baseline_deviation"] = deviation
	}

	treeID := p.tree.Observe(event)

	event.Score, event.Factors = p.scorer.CalculateScore(event)
	event.EnrichedData["activity_class"] = ActivityClassification(event.Score)
	if p.ShouldAlert(event) {
		p.scoredAlert.Add(1)
	}

	correlationID, err := p.correlator.Correlate(ctx, event)
	if err != nil {
		return false, fmt.Errorf("correlation failed: %w", err)
	}
	if treeID != "" {
		event.CorrelationID = treeID
	} else {
		event.CorrelationID = correlationID
	}

	return false, nil
}

// SeverityFor maps a score to the alert severities used across the server.
func (p *Pipeline) SeverityFor(score int) string {
	switch {
	case score >= 95:
		return "critical"
	case score >= p.config.HighScore:
		return "high"
	case score >= p.config.AlertScore:
		return "medium"
	default:
		return "low"
	}
}

// ShouldAlert reports whether the heuristic score alone justifies an alert.
func (p *Pipeline) ShouldAlert(event *NormalizedEvent) bool {
	return event.Score >= p.config.AlertScore
}

func (p *Pipeline) Config() Config { return *p.config }

// DedupWindow is how long a repeated event is treated as a duplicate. It is
// also the window used to suppress repeated benign alerts.
func (p *Pipeline) DedupWindow() time.Duration { return p.config.DedupWindow }

func (p *Pipeline) GetStats() Stats {
	return Stats{
		Processed:   p.processed.Load(),
		Duplicates:  p.duplicates.Load(),
		ScoredAlert: p.scoredAlert.Load(),
	}
}
