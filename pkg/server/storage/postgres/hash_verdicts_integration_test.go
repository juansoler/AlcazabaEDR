package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestHashVerdicts(t *testing.T) {
	client, pool := testClient(t)
	ctx := context.Background()
	if err := client.Migrate(ctx); err != nil {
		t.Fatal(err)
	}

	// A hash the providers were never asked about.
	sha := fmt.Sprintf("%064x", time.Now().UnixNano())
	t.Cleanup(func() {
		pool.Exec(context.Background(), `DELETE FROM hash_verdicts WHERE sha256 = $1`, sha)
	})
	if _, err := client.GetHashVerdict(ctx, sha); !errors.Is(err, ErrHashVerdictNotFound) {
		t.Fatalf("GetHashVerdict of an unknown hash = %v, want ErrHashVerdictNotFound", err)
	}

	// A stored verdict is returned as it was stored.
	first := HashVerdict{
		SHA256: sha, Verdict: "malicious", Source: "malwarebazaar",
		Detections: 1, Total: 70, Family: "AgentTesla",
		CheckedAt: time.Now().Add(-time.Minute).Truncate(time.Microsecond),
		ExpiresAt: time.Now().Add(time.Hour).Truncate(time.Microsecond),
	}
	if err := client.PutHashVerdict(ctx, first); err != nil {
		t.Fatal(err)
	}
	got, err := client.GetHashVerdict(ctx, sha)
	if err != nil {
		t.Fatalf("GetHashVerdict after PutHashVerdict: %v", err)
	}
	if got.SHA256 != sha || got.Verdict != "malicious" || got.Source != "malwarebazaar" ||
		got.Detections != 1 || got.Total != 70 || got.Family != "AgentTesla" ||
		!got.CheckedAt.Equal(first.CheckedAt) || !got.ExpiresAt.Equal(first.ExpiresAt) {
		t.Fatalf("stored verdict = %+v, want %+v", got, first)
	}

	// A later verdict replaces the previous one instead of accumulating.
	second := HashVerdict{
		SHA256: sha, Verdict: "known_good", Source: "circl_hashlookup", Family: "explorer.exe",
		CheckedAt: time.Now().Truncate(time.Microsecond),
		ExpiresAt: time.Now().Add(2 * time.Hour).Truncate(time.Microsecond),
	}
	if err := client.PutHashVerdict(ctx, second); err != nil {
		t.Fatal(err)
	}
	got, err = client.GetHashVerdict(ctx, sha)
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != "known_good" || got.Source != "circl_hashlookup" || got.Family != "explorer.exe" {
		t.Fatalf("verdict after the second store = %+v, want %+v", got, second)
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM hash_verdicts WHERE sha256 = $1`, sha).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("the hash has %d rows, want 1", count)
	}

	// An expired verdict is as good as none until the prune removes it.
	expired := second
	expired.ExpiresAt = time.Now().Add(-time.Minute)
	if err := client.PutHashVerdict(ctx, expired); err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetHashVerdict(ctx, sha); !errors.Is(err, ErrHashVerdictNotFound) {
		t.Fatalf("GetHashVerdict of an expired verdict = %v, want ErrHashVerdictNotFound", err)
	}
	deleted, err := client.DeleteExpiredHashVerdicts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if deleted < 1 {
		t.Fatalf("DeleteExpiredHashVerdicts removed %d rows, want at least the expired one", deleted)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM hash_verdicts WHERE sha256 = $1`, sha).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("the expired verdict is still stored (%d rows)", count)
	}
}

func TestPutHashVerdict_RejectsAMalformedHash(t *testing.T) {
	client, _ := testClient(t)
	err := client.PutHashVerdict(context.Background(), HashVerdict{SHA256: "not-a-sha256", Verdict: "malicious"})
	if err == nil {
		t.Fatal("PutHashVerdict accepted a value that is not a SHA-256")
	}
}
