package pipeline

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	pb "sentinel/pkg/common"
)

type EventType string

const (
	EventTypeProcess EventType = "process"
	EventTypeNetwork EventType = "network"
)

// RawEvent carries the fields of one agent event in the server's own types.
type RawEvent struct {
	Type        EventType
	Timestamp   time.Time
	HostID      string
	ProcessID   int
	ProcessName string
	ProcessPath string
	CommandLine string
	User        string
	ParentName  string
	ParentPID   int
	Hash        string
	SessionID   int
	SrcIP       string
	DstIP       string
	SrcPort     int
	DstPort     int
	Protocol    string
	State       string
}

// NormalizedEvent is an event after normalization and scoring.
type NormalizedEvent struct {
	ID            string
	Type          EventType
	Timestamp     time.Time
	HostID        string
	Process       *ProcessInfo
	Network       *NetworkInfo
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
	Hash        string
	SessionID   int
}

type NetworkInfo struct {
	Protocol    string
	SrcIP       string
	SrcPort     int
	DstIP       string
	DstPort     int
	State       string
	ProcessName string
	PID         int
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

// Pipeline normalizes agent events, removes duplicates, tracks behavior
// baselines and computes a heuristic score from the facts in the event. It
// performs no network I/O: every value it produces is derived from the event.
type Pipeline struct {
	config     *Config
	dedup      *DeduplicatorImpl
	baseline   *BaselineCheckerImpl
	correlator *CorrelatorImpl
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
		scorer:     &DefaultScorer{},
	}
}

// EventFromProto converts a wire event into a RawEvent without losing the
// fields the pipeline scores on.
func EventFromProto(event *pb.Event) *RawEvent {
	raw := &RawEvent{
		Timestamp: time.Unix(event.Timestamp, 0),
		HostID:    event.HostId,
	}
	if raw.Timestamp.IsZero() {
		raw.Timestamp = time.Now()
	}

	switch data := event.EventData.(type) {
	case *pb.Event_Process:
		p := data.Process
		raw.Type = EventTypeProcess
		raw.ProcessID, raw.ProcessName, raw.ProcessPath = int(p.Pid), p.Name, p.Path
		raw.CommandLine, raw.User, raw.ParentName = p.CommandLine, p.User, p.ParentName
		raw.ParentPID, raw.Hash, raw.SessionID = int(p.ParentPid), p.Hash, int(p.SessionId)
	case *pb.Event_Network:
		n := data.Network
		raw.Type = EventTypeNetwork
		raw.SrcIP, raw.DstIP = n.LocalAddress, n.RemoteAddress
		raw.SrcPort, raw.DstPort = int(n.LocalPort), int(n.RemotePort)
		raw.Protocol, raw.State = n.Protocol, n.State
		raw.ProcessID, raw.ProcessName = int(n.Pid), n.ProcessName
	default:
		// Resource and hash events have no scoring model yet; they keep
		// their wire name so they remain distinguishable downstream.
		raw.Type = EventType(event.EventType.String())
	}
	return raw
}

// ProcessEvent runs one event through the pipeline. The second return value
// reports whether the event is a duplicate of one seen within the window.
func (p *Pipeline) ProcessEvent(ctx context.Context, raw *RawEvent) (*NormalizedEvent, bool, error) {
	p.processed.Add(1)

	normalized, err := p.normalize(raw)
	if err != nil {
		return nil, false, err
	}

	if _, duplicate := p.dedup.Deduplicate(normalized); duplicate {
		p.duplicates.Add(1)
		return normalized, true, nil
	}

	if isBaseline, deviation, err := p.baseline.CheckBaseline(ctx, normalized); err == nil && !isBaseline {
		normalized.EnrichedData["baseline_deviation"] = deviation
	}

	normalized.Score, normalized.Factors = p.scorer.CalculateScore(normalized)
	if p.ShouldAlert(normalized) {
		p.scoredAlert.Add(1)
	}

	correlationID, err := p.correlator.Correlate(ctx, normalized)
	if err != nil {
		return normalized, false, fmt.Errorf("correlation failed: %w", err)
	}
	normalized.CorrelationID = correlationID

	return normalized, false, nil
}

// normalize copies every field of the raw event into the normalized shape.
func (p *Pipeline) normalize(raw *RawEvent) (*NormalizedEvent, error) {
	if raw == nil {
		return nil, fmt.Errorf("nil event")
	}
	event := &NormalizedEvent{
		ID:           fmt.Sprintf("%d-%d", raw.Timestamp.UnixNano(), raw.ProcessID),
		Type:         raw.Type,
		Timestamp:    raw.Timestamp,
		HostID:       raw.HostID,
		EnrichedData: map[string]interface{}{},
	}

	switch raw.Type {
	case EventTypeProcess:
		event.Process = &ProcessInfo{
			PID:         raw.ProcessID,
			PPID:        raw.ParentPID,
			Name:        raw.ProcessName,
			Path:        raw.ProcessPath,
			CommandLine: raw.CommandLine,
			User:        raw.User,
			ParentName:  raw.ParentName,
			Hash:        raw.Hash,
			SessionID:   raw.SessionID,
		}
	case EventTypeNetwork:
		event.Network = &NetworkInfo{
			Protocol:    raw.Protocol,
			SrcIP:       raw.SrcIP,
			SrcPort:     raw.SrcPort,
			DstIP:       raw.DstIP,
			DstPort:     raw.DstPort,
			State:       raw.State,
			ProcessName: raw.ProcessName,
			PID:         raw.ProcessID,
		}
	}

	return event, nil
}

// ShouldAlert reports whether the heuristic score alone justifies an alert.
func (p *Pipeline) ShouldAlert(event *NormalizedEvent) bool {
	return event.Score >= p.config.AlertScore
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

func (p *Pipeline) Config() Config { return *p.config }

func (p *Pipeline) GetStats() Stats {
	return Stats{
		Processed:   p.processed.Load(),
		Duplicates:  p.duplicates.Load(),
		ScoredAlert: p.scoredAlert.Load(),
	}
}
