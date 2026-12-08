package reputation

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"
)

// LookupRequest queues a file hash observed on an endpoint for async reputation checking.
type LookupRequest struct {
	HostID   string
	EventID  string
	FilePath string
	SHA256   string
}

// FindingHandler is called when a queued hash is confirmed malicious.
type FindingHandler func(req LookupRequest, verdict Verdict)

type cacheEntry struct {
	verdict   Verdict
	expiresAt time.Time
}

// Service performs non-blocking file hash reputation lookups across configured
// providers with in-memory TTL caching and, when a store is attached, verdicts
// that survive a restart.
type Service struct {
	providers []Provider
	cacheTTL  time.Duration
	queue     chan LookupRequest
	onFinding FindingHandler
	// store keeps the verdicts across restarts. It is attached before Start
	// and afterwards only the worker goroutine reads it, so it needs no lock.
	store VerdictStore

	mu    sync.RWMutex
	cache map[string]cacheEntry
}

// VerdictStore keeps verdicts across restarts. A hash that already has a
// valid verdict is not asked to the providers again, so their quota is spent
// once per hash and validity period.
type VerdictStore interface {
	// GetVerdict returns the verdict stored for a hash, or an error that
	// wraps ErrVerdictNotFound when it has none.
	GetVerdict(ctx context.Context, sha256 string) (StoredVerdict, error)
	// PutVerdict stores a verdict until ExpiresAt.
	PutVerdict(ctx context.Context, verdict StoredVerdict) error
}

// StoredVerdict is a verdict and the moment it stops being valid.
type StoredVerdict struct {
	Verdict
	ExpiresAt time.Time
}

// ErrVerdictNotFound is what a VerdictStore returns for a hash it knows
// nothing valid about.
var ErrVerdictNotFound = errors.New("reputation: no valid verdict stored for this hash")

// storeTimeout bounds one access to the store. Only the worker goroutine
// talks to the store, never the ingestion path, so a slow database delays a
// lookup and nothing else.
const storeTimeout = 3 * time.Second

// NewService creates a reputation service with the given providers.
func NewService(providers []Provider, cacheTTL time.Duration, onFinding FindingHandler) *Service {
	if cacheTTL <= 0 {
		cacheTTL = 6 * time.Hour
	}
	return &Service{
		providers: providers,
		cacheTTL:  cacheTTL,
		queue:     make(chan LookupRequest, 512),
		onFinding: onFinding,
		cache:     make(map[string]cacheEntry),
	}
}

// SetStore attaches a persistent verdict store. Call it before Start.
func (s *Service) SetStore(store VerdictStore) {
	if s != nil {
		s.store = store
	}
}

// Enqueue schedules a hash lookup without blocking the ingestion path.
func (s *Service) Enqueue(req LookupRequest) {
	if s == nil || len(s.providers) == 0 {
		return
	}
	sha := normalizeSHA256(req.SHA256)
	if sha == "" {
		return
	}
	req.SHA256 = sha

	if v, ok := s.getCached(sha); ok {
		if v.Kind == VerdictMalicious && s.onFinding != nil {
			s.onFinding(req, v)
		}
		return
	}

	select {
	case s.queue <- req:
	default:
		// Drop when queue is saturated so ingestion never stalls.
	}
}

// Start runs the background lookup loop until ctx is cancelled.
func (s *Service) Start(ctx context.Context) {
	if s == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case req := <-s.queue:
			// Both cases can be ready at once while shutting down.
			if ctx.Err() != nil {
				return
			}
			if v := s.resolve(ctx, req.SHA256); v.Kind == VerdictMalicious && s.onFinding != nil {
				s.onFinding(req, v)
			}
		}
	}
}

// resolve returns the valid verdict of a hash: from memory, then from the
// store, and only then from the providers. A verdict learned from the
// providers is remembered in both. An unknown hash is not remembered, so it
// is asked again later: a file that is unknown today may be flagged tomorrow.
func (s *Service) resolve(ctx context.Context, sha256 string) Verdict {
	if v, ok := s.getCached(sha256); ok {
		return v
	}
	if v, ok := s.fromStore(ctx, sha256); ok {
		return v
	}
	v := s.lookupProviders(ctx, sha256)
	if v.Kind != VerdictUnknown {
		s.remember(ctx, sha256, v, time.Now().Add(s.cacheTTL))
	}
	return v
}

// fromStore returns a verdict the store still holds as valid, and keeps it
// in memory until the earlier of the cache lifetime and its own expiry. A
// store that fails is treated as one that knows nothing.
func (s *Service) fromStore(ctx context.Context, sha256 string) (Verdict, bool) {
	if s.store == nil || ctx.Err() != nil {
		return Verdict{}, false
	}
	storeCtx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	stored, err := s.store.GetVerdict(storeCtx, sha256)
	if err != nil {
		if !errors.Is(err, ErrVerdictNotFound) {
			log.Printf("reputation: reading the stored verdict of %s: %v", sha256[:12], err)
		}
		return Verdict{}, false
	}
	v := stored.Verdict
	// The store is an older copy of the world: only a verdict about this
	// hash, of a known kind and still valid, is used.
	if v.SHA256 != sha256 || (v.Kind != VerdictMalicious && v.Kind != VerdictKnownGood) ||
		!time.Now().Before(stored.ExpiresAt) {
		return Verdict{}, false
	}
	expiresAt := time.Now().Add(s.cacheTTL)
	if stored.ExpiresAt.Before(expiresAt) {
		expiresAt = stored.ExpiresAt
	}
	s.putCachedUntil(sha256, v, expiresAt)
	return v, true
}

// remember caches a verdict in memory and, when a store is attached, in it
// too, with the same expiry. A store failure is logged: the lookup was
// already answered and must not be lost.
func (s *Service) remember(ctx context.Context, sha256 string, v Verdict, expiresAt time.Time) {
	s.putCachedUntil(sha256, v, expiresAt)
	if s.store == nil {
		return
	}
	// The answer was paid for: store it even while the server shuts down.
	storeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeTimeout)
	defer cancel()
	if err := s.store.PutVerdict(storeCtx, StoredVerdict{Verdict: v, ExpiresAt: expiresAt}); err != nil {
		log.Printf("reputation: storing the verdict of %s: %v", sha256[:12], err)
	}
}

func (s *Service) lookupProviders(ctx context.Context, sha256 string) Verdict {
	for _, p := range s.providers {
		lookupCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		v, err := p.Lookup(lookupCtx, sha256)
		cancel()
		if err != nil {
			log.Printf("reputation: %s lookup failed for %s: %v", p.Name(), sha256[:12], err)
			continue
		}
		if v.Kind == VerdictMalicious || v.Kind == VerdictKnownGood {
			return v
		}
	}
	return Verdict{SHA256: sha256, Kind: VerdictUnknown, CheckedAt: time.Now()}
}

func (s *Service) getCached(sha256 string) (Verdict, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.cache[sha256]
	if !ok || time.Now().After(e.expiresAt) {
		return Verdict{}, false
	}
	return e.verdict, true
}

func (s *Service) putCachedUntil(sha256 string, v Verdict, expiresAt time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cache) > 20000 {
		now := time.Now()
		for k, e := range s.cache {
			if now.After(e.expiresAt) {
				delete(s.cache, k)
			}
		}
	}
	s.cache[sha256] = cacheEntry{verdict: v, expiresAt: expiresAt}
}
