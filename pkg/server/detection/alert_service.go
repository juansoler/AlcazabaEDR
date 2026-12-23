package detection

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"
)

// Engine names and versions recorded on every alert, so that an analyst can
// tell which code produced it. A version is bumped whenever the matching
// logic of an engine changes in a way that alters its results.
const (
	SigmaEngineName    = "sigma"
	SigmaEngineVersion = "1"

	PipelineEngineName    = "pipeline"
	PipelineEngineVersion = "1"
)

// AlertSink persists an alert. PersistAlert must return an error when the
// alert was not stored: the service only publishes what was persisted.
type AlertSink interface {
	PersistAlert(ctx context.Context, alert *Alert) error
}

// AlertBroadcaster delivers an alert to the connected clients in real time.
type AlertBroadcaster interface {
	BroadcastAlert(alert interface{})
}

// AlertServiceOptions bounds the work of the service.
type AlertServiceOptions struct {
	// PersistTimeout bounds one persist attempt.
	PersistTimeout time.Duration
	// DedupWindow is how long an alert for the same rule, host and event is
	// treated as a repeat of one already published.
	DedupWindow time.Duration
	// MaxTracked bounds the memory used by the deduplication.
	MaxTracked int
}

func DefaultAlertServiceOptions() AlertServiceOptions {
	return AlertServiceOptions{
		PersistTimeout: 5 * time.Second,
		DedupWindow:    10 * time.Minute,
		MaxTracked:     100_000,
	}
}

// AlertServiceStats are the counters of the service exposed by the API.
type AlertServiceStats struct {
	Published int64 `json:"published"`
	// Suppressed counts alerts that repeated one already published for the
	// same rule, host and event inside the window.
	Suppressed int64 `json:"suppressed_duplicates"`
	// PersistFailed counts alerts that could not be stored and were
	// therefore never published.
	PersistFailed int64 `json:"persist_failed"`
}

// alertKey identifies the alert an event produces for one rule.
type alertKey struct {
	ruleID  string
	hostID  string
	eventID string
}

// AlertService is the only path from a detection to the operator: it
// removes repeated alerts, persists each alert and only then broadcasts it.
// An alert that could not be stored is never shown as if it had been.
type AlertService struct {
	sink      AlertSink
	broadcast AlertBroadcaster
	options   AlertServiceOptions
	log       func(format string, args ...interface{})

	published  atomic.Int64
	suppressed atomic.Int64
	failed     atomic.Int64

	mu      sync.Mutex
	tracked map[alertKey]time.Time // server clock
}

func NewAlertService(sink AlertSink, broadcast AlertBroadcaster, options AlertServiceOptions) *AlertService {
	if options.PersistTimeout <= 0 || options.DedupWindow <= 0 || options.MaxTracked <= 0 {
		options = DefaultAlertServiceOptions()
	}
	return &AlertService{
		sink:      sink,
		broadcast: broadcast,
		options:   options,
		log:       log.Printf,
		tracked:   make(map[alertKey]time.Time),
	}
}

// Publish persists the alert and, once it is stored, broadcasts it. It
// returns whether the alert was published; a repeated alert is not an error.
func (s *AlertService) Publish(ctx context.Context, alert *Alert) (bool, error) {
	if alert == nil {
		return false, errors.New("nil alert")
	}
	if s.sink == nil {
		return false, errors.New("alert service has no sink")
	}
	if alert.Status == "" {
		alert.Status = "new"
	}
	// Every alert carries the techniques its tags name: this is the single
	// choke point of publication, so an engine that only sets the Sigma tags
	// still fills the field the UI reads.
	if len(alert.MitreTechniques) == 0 {
		alert.MitreTechniques = ExtractMitreTechniques(alert.Tags)
	}
	EnsureAlertJEV(alert)

	// The key is reserved before persisting so that two events delivered
	// twice at the same time cannot both be published.
	key := alertKey{ruleID: alert.RuleID, hostID: alert.HostID, eventID: alert.EventID}
	if !s.reserve(key) {
		s.suppressed.Add(1)
		return false, nil
	}

	ctx, cancel := context.WithTimeout(ctx, s.options.PersistTimeout)
	defer cancel()
	if err := s.sink.PersistAlert(ctx, alert); err != nil {
		s.forget(key) // a later delivery of the same event may still be stored
		s.failed.Add(1)
		return false, fmt.Errorf("persisting alert %s: %w", alert.ID, err)
	}

	s.published.Add(1)
	s.log("ALERT [%s] %s on %s (rule %s, event %s)", alert.Severity, alert.RuleTitle, alert.HostID, alert.RuleID, alert.EventID)
	if s.broadcast != nil {
		s.broadcast.BroadcastAlert(alert)
	}
	return true, nil
}

// PublishAll publishes every alert and returns the ones that were published.
// An alert that fails does not stop the others.
func (s *AlertService) PublishAll(ctx context.Context, alerts []Alert) []Alert {
	if len(alerts) == 0 {
		return nil
	}
	published := make([]Alert, 0, len(alerts))
	for i := range alerts {
		ok, err := s.Publish(ctx, &alerts[i])
		if err != nil {
			s.log("alert service: %v", err)
			continue
		}
		if ok {
			published = append(published, alerts[i])
		}
	}
	return published
}

// reserve reports whether no alert for the key was published inside the
// window, and records this one.
func (s *AlertService) reserve(key alertKey) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	if last, seen := s.tracked[key]; seen && now.Sub(last) < s.options.DedupWindow {
		return false
	}
	if len(s.tracked) >= s.options.MaxTracked {
		s.prune(now)
	}
	s.tracked[key] = now
	return true
}

// prune forgets the keys older than the window; if the table is still full
// (every key is recent) it is reset rather than allowed to grow.
func (s *AlertService) prune(now time.Time) {
	for key, last := range s.tracked {
		if now.Sub(last) >= s.options.DedupWindow {
			delete(s.tracked, key)
		}
	}
	if len(s.tracked) >= s.options.MaxTracked {
		s.log("alert service: %d alerts tracked within %s exceeds the limit of %d; resetting the deduplication",
			len(s.tracked), s.options.DedupWindow, s.options.MaxTracked)
		s.tracked = make(map[alertKey]time.Time)
	}
}

func (s *AlertService) forget(key alertKey) {
	s.mu.Lock()
	delete(s.tracked, key)
	s.mu.Unlock()
}

// Stats returns a copy of the counters.
func (s *AlertService) Stats() AlertServiceStats {
	return AlertServiceStats{
		Published:     s.published.Load(),
		Suppressed:    s.suppressed.Load(),
		PersistFailed: s.failed.Load(),
	}
}
