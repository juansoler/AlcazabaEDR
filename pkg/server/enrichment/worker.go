package enrichment

import (
	"context"
	"log"
	"sync"
	"sync/atomic"
)

// ReputationQuerier resolves the reputation of a single IP. It is an interface
// so tests can inject a fake and the worker stays decoupled from the HTTP client.
type ReputationQuerier interface {
	GetReputation(ctx context.Context, ip string) (*IPReputation, error)
}

// Lookup is one address to check, with the context needed to report a finding
// back to the operator.
type Lookup struct {
	IP      string
	HostID  string
	EventID string
	AlertID string
}

// FindingHandler is invoked when reputation intelligence flags an address as
// malicious. It runs on the worker goroutine and must not block for long.
type FindingHandler func(lookup Lookup, reputation *IPReputation)

// ResultHandler is invoked for every completed lookup (malicious or clean),
// allowing the server to enrich the originating alert with ASN/reputation data.
type ResultHandler func(lookup Lookup, reputation *IPReputation)

// ThreatIntelWorkerStats aggregates the worker counters.
type ThreatIntelWorkerStats struct {
	Lookups  int64 // addresses taken from the queue
	Findings int64 // lookups that confirmed a malicious address
	Errors   int64 // lookups that returned no answer
	Dropped  int64 // lookups the queue had no room for
}

// ThreatIntelWorker consumes addresses from a bounded queue and looks up their
// reputation. It runs fully async: callers only enqueue, the worker paces the
// lookups and reports malicious addresses through a handler.
type ThreatIntelWorker struct {
	mu            sync.RWMutex
	querier       ReputationQuerier
	queue         chan Lookup
	handler       FindingHandler
	resultHandler ResultHandler
	lookups       atomic.Int64
	findings      atomic.Int64
	errors        atomic.Int64
	dropped       atomic.Int64
}

func NewThreatIntelWorker(querier ReputationQuerier) *ThreatIntelWorker {
	return &ThreatIntelWorker{
		querier: querier,
		queue:   make(chan Lookup, 10_000),
	}
}

// SetQuerier hot-swaps the underlying reputation querier (for live settings reload).
func (w *ThreatIntelWorker) SetQuerier(querier ReputationQuerier) {
	w.mu.Lock()
	w.querier = querier
	w.mu.Unlock()
}

// SetFindingHandler registers the callback for confirmed malicious addresses.
func (w *ThreatIntelWorker) SetFindingHandler(handler FindingHandler) {
	w.mu.Lock()
	w.handler = handler
	w.mu.Unlock()
}

// SetResultHandler registers the callback invoked for every completed lookup.
func (w *ThreatIntelWorker) SetResultHandler(handler ResultHandler) {
	w.mu.Lock()
	w.resultHandler = handler
	w.mu.Unlock()
}

// Queue adds a lookup. It never blocks: when the queue is full the lookup is
// dropped and counted.
func (w *ThreatIntelWorker) Queue(lookup Lookup) bool {
	if lookup.IP == "" {
		return false
	}
	select {
	case w.queue <- lookup:
		return true
	default:
		w.dropped.Add(1)
		return false
	}
}

// Start processes queued lookups until the context is cancelled.
func (w *ThreatIntelWorker) Start(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case lookup := <-w.queue:
			w.process(ctx, lookup)
		}
	}
}

func (w *ThreatIntelWorker) process(ctx context.Context, lookup Lookup) {
	w.mu.RLock()
	querier := w.querier
	w.mu.RUnlock()
	if querier == nil {
		return
	}

	w.lookups.Add(1)

	reputation, err := querier.GetReputation(ctx, lookup.IP)
	if err != nil {
		w.errors.Add(1)
		return
	}
	if reputation == nil {
		return
	}

	w.reportResult(lookup, reputation)

	if reputation.Score < MaliciousScore {
		return
	}

	w.findings.Add(1)
	w.report(lookup, reputation)
}

func (w *ThreatIntelWorker) reportResult(lookup Lookup, reputation *IPReputation) {
	defer func() {
		if recovered := recover(); recovered != nil {
			log.Printf("threat intel: result handler panicked for %s: %v", lookup.IP, recovered)
		}
	}()
	w.mu.RLock()
	handler := w.resultHandler
	w.mu.RUnlock()
	if handler != nil {
		handler(lookup, reputation)
	}
}

// report invokes the handler. A panic in the enrichment path is logged instead
// of taking the server down: it must never stop event ingestion.
func (w *ThreatIntelWorker) report(lookup Lookup, reputation *IPReputation) {
	defer func() {
		if recovered := recover(); recovered != nil {
			log.Printf("threat intel: finding handler panicked for %s: %v", lookup.IP, recovered)
		}
	}()
	w.mu.RLock()
	handler := w.handler
	w.mu.RUnlock()
	if handler != nil {
		handler(lookup, reputation)
	}
}

// Stats returns a snapshot of the worker counters.
func (w *ThreatIntelWorker) Stats() ThreatIntelWorkerStats {
	return ThreatIntelWorkerStats{
		Lookups:  w.lookups.Load(),
		Findings: w.findings.Load(),
		Errors:   w.errors.Load(),
		Dropped:  w.dropped.Load(),
	}
}

// compile-time check that the concrete client satisfies the querier interface.
var _ ReputationQuerier = (*ThreatIntelClient)(nil)
