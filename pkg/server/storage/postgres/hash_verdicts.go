package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrHashVerdictNotFound is returned for a hash that has no verdict which is
// still valid: it has to be looked up again.
var ErrHashVerdictNotFound = errors.New("postgres: no valid verdict for this hash")

// HashVerdict is the last conclusion of the reputation providers about a
// file hash. It is kept until ExpiresAt so the providers are not asked, and
// their quota not spent, twice for the same answer.
type HashVerdict struct {
	SHA256     string    `json:"sha256"`
	Verdict    string    `json:"verdict"` // "known_good" or "malicious"
	Source     string    `json:"source"`
	Detections int       `json:"detections"`
	Total      int       `json:"total"`
	Family     string    `json:"family"`
	CheckedAt  time.Time `json:"checked_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// GetHashVerdict returns the verdict stored for a hash. A verdict that
// expired is not returned.
func (c *Client) GetHashVerdict(ctx context.Context, sha256 string) (*HashVerdict, error) {
	const query = `
		SELECT sha256, verdict, source, detections, total, family, checked_at, expires_at
		FROM hash_verdicts
		WHERE sha256 = $1 AND expires_at > now()`
	var verdict HashVerdict
	err := c.pool.QueryRow(ctx, query, sha256).Scan(
		&verdict.SHA256, &verdict.Verdict, &verdict.Source, &verdict.Detections,
		&verdict.Total, &verdict.Family, &verdict.CheckedAt, &verdict.ExpiresAt)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, ErrHashVerdictNotFound
	case err != nil:
		return nil, fmt.Errorf("postgres: reading the verdict of %s: %w", sha256, err)
	}
	return &verdict, nil
}

// PutHashVerdict stores the verdict of a hash, replacing the previous one.
func (c *Client) PutHashVerdict(ctx context.Context, verdict HashVerdict) error {
	if len(verdict.SHA256) != 64 {
		return fmt.Errorf("postgres: a verdict needs the SHA-256 of the file")
	}
	const query = `
		INSERT INTO hash_verdicts (sha256, verdict, source, detections, total, family, checked_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (sha256) DO UPDATE SET
			verdict    = EXCLUDED.verdict,
			source     = EXCLUDED.source,
			detections = EXCLUDED.detections,
			total      = EXCLUDED.total,
			family     = EXCLUDED.family,
			checked_at = EXCLUDED.checked_at,
			expires_at = EXCLUDED.expires_at`
	if _, err := c.pool.Exec(ctx, query,
		verdict.SHA256, verdict.Verdict, verdict.Source, verdict.Detections,
		verdict.Total, verdict.Family, verdict.CheckedAt, verdict.ExpiresAt); err != nil {
		return fmt.Errorf("postgres: storing the verdict of %s: %w", verdict.SHA256, err)
	}
	return nil
}

// DeleteExpiredHashVerdicts removes the verdicts that are no longer valid
// and reports how many there were.
func (c *Client) DeleteExpiredHashVerdicts(ctx context.Context) (int64, error) {
	tag, err := c.pool.Exec(ctx, `DELETE FROM hash_verdicts WHERE expires_at <= now()`)
	if err != nil {
		return 0, fmt.Errorf("postgres: deleting the expired verdicts: %w", err)
	}
	return tag.RowsAffected(), nil
}
