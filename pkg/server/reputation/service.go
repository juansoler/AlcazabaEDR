package reputation

import (
	"context"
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
// providers with in-memory TTL caching.
type Service struct {
	providers []Provider
	cacheTTL  time.Duration
	queue     chan LookupRequest
	onFinding FindingHandler

	mu    sync.RWMutex
	cache map[string]cacheEntry
}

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
			v := s.lookupProviders(ctx, req.SHA256)
			if v.Kind != VerdictUnknown {
				s.putCached(req.SHA256, v)
			}
			if v.Kind == VerdictMalicious && s.onFinding != nil {
				s.onFinding(req, v)
			}
		}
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

func (s *Service) putCached(sha256 string, v Verdict) {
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
	s.cache[sha256] = cacheEntry{verdict: v, expiresAt: time.Now().Add(s.cacheTTL)}
}
