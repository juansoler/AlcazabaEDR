package reputation

import (
	"context"
	"testing"
	"time"
)

type mockProvider struct {
	name    string
	verdict Verdict
	calls   int
}

func (m *mockProvider) Name() string { return m.name }
func (m *mockProvider) Lookup(_ context.Context, sha256 string) (Verdict, error) {
	m.calls++
	v := m.verdict
	v.SHA256 = sha256
	v.Source = m.name
	v.CheckedAt = time.Now()
	return v, nil
}

func TestService_EnqueueAndCache(t *testing.T) {
	p := &mockProvider{
		name:    "malwarebazaar",
		verdict: Verdict{Kind: VerdictMalicious, Detections: 1, Family: "AgentTesla"},
	}

	findings := make(chan Verdict, 2)
	svc := NewService([]Provider{p}, time.Hour, func(_ LookupRequest, v Verdict) {
		findings <- v
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go svc.Start(ctx)

	sha := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	svc.Enqueue(LookupRequest{HostID: "h1", EventID: "e1", SHA256: sha})

	select {
	case got := <-findings:
		if got.Kind != VerdictMalicious || got.Family != "AgentTesla" {
			t.Fatalf("unexpected verdict: %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for finding")
	}

	// Second enqueue should hit cache without calling provider again.
	svc.Enqueue(LookupRequest{HostID: "h1", EventID: "e2", SHA256: sha})
	select {
	case <-findings:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for cached finding")
	}

	if p.calls != 1 {
		t.Fatalf("expected 1 provider call due to cache, got %d", p.calls)
	}
}
