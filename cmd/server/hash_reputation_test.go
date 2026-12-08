package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"sentinel/pkg/server/reputation"
	"sentinel/pkg/server/storage/postgres"
)

func TestVerdictStoreTranslation(t *testing.T) {
	checkedAt := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	expiry := checkedAt.Add(6 * time.Hour)
	for _, tc := range []struct {
		name string
		kind string
		want reputation.VerdictKind
	}{
		{name: "malicious", kind: "malicious", want: reputation.VerdictMalicious},
		{name: "known good", kind: "known_good", want: reputation.VerdictKnownGood},
	} {
		row := postgres.HashVerdict{
			SHA256:  "9f86d081884c7d659a2feaa0c55ad015a3bf4f8a58f6f8d0a3b1f6a9e5d0c7f2",
			Verdict: tc.kind, Source: "virustotal", Detections: 12, Total: 70, Family: "Trojan.X",
			CheckedAt: checkedAt, ExpiresAt: expiry,
		}
		stored, err := toStoredVerdict(row)
		if err != nil {
			t.Fatalf("%s: toStoredVerdict: %v", tc.name, err)
		}
		if stored.Kind != tc.want || stored.SHA256 != row.SHA256 || stored.Source != "virustotal" ||
			stored.Detections != 12 || stored.Total != 70 || stored.Family != "Trojan.X" ||
			!stored.CheckedAt.Equal(checkedAt) || !stored.ExpiresAt.Equal(expiry) {
			t.Fatalf("%s: stored verdict = %+v, want the row %+v", tc.name, stored, row)
		}
		// The way back loses nothing.
		if back := fromStoredVerdict(stored); back.SHA256 != row.SHA256 || back.Verdict != row.Verdict ||
			back.Source != row.Source || back.Detections != row.Detections || back.Total != row.Total ||
			back.Family != row.Family || !back.CheckedAt.Equal(row.CheckedAt) || !back.ExpiresAt.Equal(row.ExpiresAt) {
			t.Fatalf("%s: the verdict does not survive the way back: %+v", tc.name, back)
		}
	}
}

// A row with a verdict the service does not act on is as good as none.
func TestVerdictStoreTranslationRejectsUnknownVerdicts(t *testing.T) {
	for _, kind := range []string{"unknown", "", "suspicious"} {
		_, err := toStoredVerdict(postgres.HashVerdict{Verdict: kind})
		if !errors.Is(err, reputation.ErrVerdictNotFound) {
			t.Errorf("verdict %q: err = %v, want one that wraps ErrVerdictNotFound", kind, err)
		}
	}
}

// Without a metadata store nothing is stored and nothing is found: the
// service then simply asks the providers every time.
func TestVerdictStoreWithoutDatabase(t *testing.T) {
	store := postgresVerdictStore{}
	if _, err := store.GetVerdict(context.Background(), "9f86d081884c7d659a2feaa0c55ad015a3bf4f8a58f6f8d0a3b1f6a9e5d0c7f2"); !errors.Is(err, reputation.ErrVerdictNotFound) {
		t.Fatalf("GetVerdict without a database = %v, want ErrVerdictNotFound", err)
	}
	if err := store.PutVerdict(context.Background(), reputation.StoredVerdict{}); err == nil {
		t.Fatal("PutVerdict without a database must fail")
	}
}

// It prunes at once, then on every tick, and stops when cancelled.
func TestPruneHashVerdicts(t *testing.T) {
	pruned := make(chan struct{}, 8)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		pruneHashVerdicts(ctx, 5*time.Millisecond, func(context.Context) (int64, error) {
			pruned <- struct{}{}
			return 1, nil
		})
	}()

	for i := 0; i < 3; i++ {
		select {
		case <-pruned:
		case <-time.After(2 * time.Second):
			t.Fatal("the prune did not run")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the prune loop did not stop when the context was cancelled")
	}
}
