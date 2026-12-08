package reputation

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// Distinct, well-formed SHA-256 values. They stand for hashes, not files.
const (
	maliciousSHA = "9f86d081884c7d659a2feaa0c55ad015a3bf4f8a58f6f8d0a3b1f6a9e5d0c7f2"
	knownGoodSHA = "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"
	unknownSHA   = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	markerSHA    = "2457e8deaa419d3a16cf50f5e1d1a7c5e3d1b6b9c1d2e8c1b0a99f8e7d6c5b4a"
	marker2SHA   = "4fc82b26aecb47d28f8497d86cfa8bad1b1d5fadb1a2c3d4e5f60718293a4b5c"
)

// The fixtures are hashes: a typo in one would make Enqueue drop the request
// and the tests would wait forever.
func TestHashFixturesAreWellFormed(t *testing.T) {
	for name, sha := range map[string]string{
		"maliciousSHA": maliciousSHA, "knownGoodSHA": knownGoodSHA, "unknownSHA": unknownSHA,
		"markerSHA": markerSHA, "marker2SHA": marker2SHA,
	} {
		if normalizeSHA256(sha) != sha {
			t.Errorf("%s = %q is not a canonical SHA-256", name, sha)
		}
	}
}

// hashProvider answers each hash with a fixed verdict and counts its calls.
type hashProvider struct {
	mu       sync.Mutex
	verdicts map[string]Verdict
	calls    map[string]int
}

func (p *hashProvider) Name() string { return "test" }

func (p *hashProvider) Lookup(_ context.Context, sha256 string) (Verdict, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.calls == nil {
		p.calls = map[string]int{}
	}
	p.calls[sha256]++
	v, ok := p.verdicts[sha256]
	if !ok {
		v = Verdict{Kind: VerdictUnknown}
	}
	v.SHA256 = sha256
	v.Source = p.Name()
	v.CheckedAt = time.Now()
	return v, nil
}

func (p *hashProvider) called(sha256 string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls[sha256]
}

// memoryStore is a VerdictStore in memory. Its errors simulate a database
// that does not answer.
type memoryStore struct {
	mu       sync.Mutex
	verdicts map[string]StoredVerdict
	gets     map[string]int
	puts     int
	getErr   error
	putErr   error
}

func newMemoryStore() *memoryStore {
	return &memoryStore{verdicts: map[string]StoredVerdict{}, gets: map[string]int{}}
}

func (m *memoryStore) GetVerdict(_ context.Context, sha256 string) (StoredVerdict, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.gets[sha256]++
	if m.getErr != nil {
		return StoredVerdict{}, m.getErr
	}
	v, ok := m.verdicts[sha256]
	if !ok {
		return StoredVerdict{}, errors.Join(ErrVerdictNotFound, errors.New(sha256))
	}
	return v, nil
}

func (m *memoryStore) PutVerdict(_ context.Context, v StoredVerdict) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.puts++
	if m.putErr != nil {
		return m.putErr
	}
	m.verdicts[v.SHA256] = v
	return nil
}

// stored returns what the store holds for a hash, how often it was asked
// about it and how many stores were attempted in total.
func (m *memoryStore) stored(sha256 string) (StoredVerdict, int, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.verdicts[sha256], m.gets[sha256], m.puts
}

// run starts a service attached to the store and returns it with the channel
// of its malicious findings.
func run(t *testing.T, store VerdictStore, provider Provider) (*Service, <-chan Verdict) {
	t.Helper()
	findings := make(chan Verdict, 16)
	svc := NewService([]Provider{provider}, time.Hour, func(_ LookupRequest, v Verdict) {
		findings <- v
	})
	svc.SetStore(store)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go svc.Start(ctx)
	return svc, findings
}

func request(sha256 string) LookupRequest {
	return LookupRequest{HostID: "host-1", EventID: "evt-" + sha256[:6], SHA256: sha256}
}

func awaitFinding(t *testing.T, findings <-chan Verdict) Verdict {
	t.Helper()
	select {
	case v := <-findings:
		return v
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for a finding")
		return Verdict{}
	}
}

// The worker handles one request at a time, in order: once the finding of a
// request queued behind another one arrives, that other one is finished.
// A marker only works while it is not cached yet, because a cached finding
// is raised by Enqueue itself, before the worker gets to the queue; hence
// two markers, one per round.
// markerProvider flags both marker hashes as malicious.
func markerProvider() *hashProvider {
	return &hashProvider{verdicts: map[string]Verdict{
		markerSHA:  {Kind: VerdictMalicious},
		marker2SHA: {Kind: VerdictMalicious},
	}}
}

func awaitMarker(t *testing.T, findings <-chan Verdict, want string) {
	t.Helper()
	if v := awaitFinding(t, findings); v.SHA256 != want {
		t.Fatalf("another finding arrived before the marker's: %+v", v)
	}
}

func TestService_RemembersProviderVerdictsInTheStore(t *testing.T) {
	store := newMemoryStore()
	provider := &hashProvider{verdicts: map[string]Verdict{
		maliciousSHA: {Kind: VerdictMalicious, Detections: 12, Family: "Stealer"},
	}}
	svc, findings := run(t, store, provider)

	svc.Enqueue(request(maliciousSHA))
	if got := awaitFinding(t, findings); got.Kind != VerdictMalicious || got.Source != "test" {
		t.Fatalf("finding = %+v", got)
	}

	// The finding is raised after the verdict is remembered, so the store
	// already holds it.
	stored, _, puts := store.stored(maliciousSHA)
	if puts != 1 || stored.Kind != VerdictMalicious || stored.Source != "test" ||
		stored.Detections != 12 || stored.Family != "Stealer" {
		t.Fatalf("stored verdict = %+v after %d stores", stored, puts)
	}
	// The store keeps the verdict for as long as the memory cache does.
	if ttl := time.Until(stored.ExpiresAt); ttl < 50*time.Minute || ttl > 70*time.Minute {
		t.Fatalf("the stored verdict is valid for %s, want about the cache TTL of 1h", ttl)
	}
}

// After a restart the memory cache is empty: the verdicts come from the
// store and the providers are not asked again.
func TestService_RestartReusesStoredVerdicts(t *testing.T) {
	store := newMemoryStore()
	store.verdicts[maliciousSHA] = StoredVerdict{Verdict: Verdict{
		SHA256: maliciousSHA, Kind: VerdictMalicious, Source: "virustotal", Detections: 7, Total: 70, Family: "Trojan.X",
	}, ExpiresAt: time.Now().Add(30 * time.Minute)}
	store.verdicts[knownGoodSHA] = StoredVerdict{Verdict: Verdict{
		SHA256: knownGoodSHA, Kind: VerdictKnownGood, Source: "circl_hashlookup", Family: "explorer.exe",
	}, ExpiresAt: time.Now().Add(time.Hour)}

	// The provider knows nothing: a call to it would be a wasted lookup.
	provider := markerProvider()
	svc, findings := run(t, store, provider)

	svc.Enqueue(request(knownGoodSHA))
	svc.Enqueue(request(maliciousSHA))
	got := awaitFinding(t, findings)
	if got.SHA256 != maliciousSHA || got.Source != "virustotal" || got.Detections != 7 || got.Family != "Trojan.X" {
		t.Fatalf("finding after the restart = %+v, want the stored verdict", got)
	}
	if provider.called(knownGoodSHA) != 0 || provider.called(maliciousSHA) != 0 {
		t.Fatal("the providers were asked although the store had the verdicts")
	}
	if _, gets, _ := store.stored(knownGoodSHA); gets != 1 {
		t.Fatalf("the store was read %d times for the known-good hash, want 1", gets)
	}

	// From then on the verdict is in memory: the store is not read again.
	svc.Enqueue(request(maliciousSHA))
	awaitFinding(t, findings)
	if _, gets, _ := store.stored(maliciousSHA); gets != 1 {
		t.Fatalf("the store was read %d times for the malicious hash, want 1", gets)
	}
}

// A stored verdict that expired says nothing about the file anymore: the
// providers are asked again and their answer replaces the old one.
func TestService_ExpiredStoredVerdictIsAskedAgain(t *testing.T) {
	store := newMemoryStore()
	store.verdicts[maliciousSHA] = StoredVerdict{Verdict: Verdict{
		SHA256: maliciousSHA, Kind: VerdictMalicious, Source: "virustotal", Detections: 7,
	}, ExpiresAt: time.Now().Add(-time.Minute)}
	provider := &hashProvider{verdicts: map[string]Verdict{
		maliciousSHA: {Kind: VerdictMalicious, Detections: 3},
	}}
	svc, findings := run(t, store, provider)

	svc.Enqueue(request(maliciousSHA))
	if got := awaitFinding(t, findings); got.Source != "test" || got.Detections != 3 {
		t.Fatalf("finding = %+v, want the fresh provider verdict", got)
	}
	stored, _, _ := store.stored(maliciousSHA)
	if stored.Source != "test" || stored.Detections != 3 || !stored.ExpiresAt.After(time.Now()) {
		t.Fatalf("stored verdict = %+v, want the fresh one with a future expiry", stored)
	}
}

// A store that does not answer must not cost a lookup that was already made.
func TestService_StoreFailuresDoNotLoseALookup(t *testing.T) {
	store := newMemoryStore()
	store.getErr = errors.New("database is down")
	store.putErr = errors.New("database is down")
	provider := &hashProvider{verdicts: map[string]Verdict{
		maliciousSHA: {Kind: VerdictMalicious},
	}}
	svc, findings := run(t, store, provider)

	svc.Enqueue(request(maliciousSHA))
	if got := awaitFinding(t, findings); got.Kind != VerdictMalicious {
		t.Fatalf("finding = %+v, want the provider verdict", got)
	}
	// The verdict is in memory even though the store refused it.
	svc.Enqueue(request(maliciousSHA))
	awaitFinding(t, findings)
	if provider.called(maliciousSHA) != 1 {
		t.Fatalf("the provider was called %d times, want 1", provider.called(maliciousSHA))
	}
}

// An unknown hash is asked again later: what is unknown today may be flagged
// tomorrow. It is therefore never stored.
func TestService_UnknownHashIsNotStored(t *testing.T) {
	store := newMemoryStore()
	provider := markerProvider()
	svc, findings := run(t, store, provider)

	svc.Enqueue(request(unknownSHA))
	svc.Enqueue(request(markerSHA))
	awaitMarker(t, findings, markerSHA)

	if _, _, puts := store.stored(markerSHA); puts != 1 {
		t.Fatalf("%d verdicts were stored, want only the marker's", puts)
	}
	if stored, _, _ := store.stored(unknownSHA); stored.Kind != "" {
		t.Fatalf("an unknown hash was stored: %+v", stored)
	}
	// The second time it is asked to the providers again.
	svc.Enqueue(request(unknownSHA))
	svc.Enqueue(request(marker2SHA))
	awaitMarker(t, findings, marker2SHA)
	if provider.called(unknownSHA) != 2 {
		t.Fatalf("the provider was called %d times for the unknown hash, want 2", provider.called(unknownSHA))
	}
	if stored, _, _ := store.stored(unknownSHA); stored.Kind != "" {
		t.Fatalf("an unknown hash was stored after the second lookup: %+v", stored)
	}
}

// A stored verdict only counts when it is about the hash that was asked for,
// is of a known kind and has not expired.
func TestService_IgnoresAStoredVerdictThatDoesNotApply(t *testing.T) {
	tests := map[string]StoredVerdict{
		"another hash": {Verdict: Verdict{SHA256: markerSHA, Kind: VerdictKnownGood}, ExpiresAt: time.Now().Add(time.Hour)},
		"no hash":      {Verdict: Verdict{Kind: VerdictKnownGood}, ExpiresAt: time.Now().Add(time.Hour)},
		"unknown kind": {Verdict: Verdict{SHA256: maliciousSHA, Kind: VerdictUnknown}, ExpiresAt: time.Now().Add(time.Hour)},
		"no kind":      {Verdict: Verdict{SHA256: maliciousSHA}, ExpiresAt: time.Now().Add(time.Hour)},
	}
	for name, stored := range tests {
		store := newMemoryStore()
		store.verdicts[maliciousSHA] = stored
		provider := &hashProvider{verdicts: map[string]Verdict{
			maliciousSHA: {Kind: VerdictMalicious},
		}}
		svc, findings := run(t, store, provider)

		svc.Enqueue(request(maliciousSHA))
		if got := awaitFinding(t, findings); got.Source != "test" {
			t.Errorf("%s: finding = %+v, want the provider verdict", name, got)
		}
	}
}
