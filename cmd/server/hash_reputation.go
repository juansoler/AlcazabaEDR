package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"sentinel/pkg/server/reputation"
	"sentinel/pkg/server/storage/postgres"
)

// hashVerdictPruneInterval is how often the expired file hash verdicts are
// removed from the metadata store.
const hashVerdictPruneInterval = 6 * time.Hour

// postgresVerdictStore keeps the file hash verdicts of the reputation
// service in PostgreSQL, so a hash is not asked to its providers again after
// a restart while its verdict is still valid.
type postgresVerdictStore struct {
	db *postgres.Client
}

var _ reputation.VerdictStore = postgresVerdictStore{}

func (s postgresVerdictStore) GetVerdict(ctx context.Context, sha256 string) (reputation.StoredVerdict, error) {
	if s.db == nil {
		return reputation.StoredVerdict{}, reputation.ErrVerdictNotFound
	}
	row, err := s.db.GetHashVerdict(ctx, sha256)
	if err != nil {
		if errors.Is(err, postgres.ErrHashVerdictNotFound) {
			return reputation.StoredVerdict{}, fmt.Errorf("%w: %s", reputation.ErrVerdictNotFound, sha256)
		}
		return reputation.StoredVerdict{}, err
	}
	return toStoredVerdict(*row)
}

func (s postgresVerdictStore) PutVerdict(ctx context.Context, verdict reputation.StoredVerdict) error {
	if s.db == nil {
		return errors.New("the metadata store is not configured")
	}
	return s.db.PutHashVerdict(ctx, fromStoredVerdict(verdict))
}

// toStoredVerdict translates a stored row. A row whose verdict is not one of
// the kinds the service acts on counts as no verdict at all.
func toStoredVerdict(row postgres.HashVerdict) (reputation.StoredVerdict, error) {
	kind := reputation.VerdictKind(row.Verdict)
	if kind != reputation.VerdictMalicious && kind != reputation.VerdictKnownGood {
		return reputation.StoredVerdict{}, fmt.Errorf("%w: %q is not a known verdict",
			reputation.ErrVerdictNotFound, row.Verdict)
	}
	return reputation.StoredVerdict{
		Verdict: reputation.Verdict{
			SHA256:     row.SHA256,
			Kind:       kind,
			Source:     row.Source,
			Detections: row.Detections,
			Total:      row.Total,
			Family:     row.Family,
			CheckedAt:  row.CheckedAt,
		},
		ExpiresAt: row.ExpiresAt,
	}, nil
}

func fromStoredVerdict(verdict reputation.StoredVerdict) postgres.HashVerdict {
	return postgres.HashVerdict{
		SHA256:     verdict.SHA256,
		Verdict:    string(verdict.Kind),
		Source:     verdict.Source,
		Detections: verdict.Detections,
		Total:      verdict.Total,
		Family:     verdict.Family,
		CheckedAt:  verdict.CheckedAt,
		ExpiresAt:  verdict.ExpiresAt,
	}
}

// pruneHashVerdicts removes the expired verdicts from the metadata store:
// once at start and then on every interval. A failure is logged and retried
// on the next tick.
func pruneHashVerdicts(ctx context.Context, interval time.Duration, prune func(context.Context) (int64, error)) {
	if interval <= 0 {
		interval = time.Hour
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			// Both cases can be ready at once while shutting down.
			if ctx.Err() != nil {
				return
			}
			pruneCtx, cancel := context.WithTimeout(ctx, time.Minute)
			removed, err := prune(pruneCtx)
			cancel()
			switch {
			case err != nil:
				log.Printf("hash verdicts: prune failed: %v", err)
			case removed > 0:
				log.Printf("hash verdicts: removed %d expired verdicts", removed)
			}
			timer.Reset(interval)
		}
	}
}
