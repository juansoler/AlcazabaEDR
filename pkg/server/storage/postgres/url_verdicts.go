package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrURLVerdictNotFound is returned for a URL hash with no valid cached verdict.
var ErrURLVerdictNotFound = errors.New("postgres: no valid verdict for this URL")

// URLVerdict stores a cached URL reputation evaluation in PostgreSQL.
type URLVerdict struct {
	URLHash       string    `json:"url_hash"`
	NormalizedURL string    `json:"normalized_url"`
	Domain        string    `json:"domain"`
	Score         int       `json:"score"`
	RiskLevel     string    `json:"risk_level"`
	Verdict       string    `json:"verdict"`
	Confidence    float64   `json:"confidence"`
	SourcesJSON   string    `json:"sources_json"`
	FactorsJSON   string    `json:"factors_json"`
	CheckedAt     time.Time `json:"checked_at"`
	ExpiresAt     time.Time `json:"expires_at"`
}

// GetURLVerdict returns a valid (non-expired) URL verdict by its SHA-256 hash.
func (c *Client) GetURLVerdict(ctx context.Context, urlHash string) (*URLVerdict, error) {
	const query = `
		SELECT url_hash, normalized_url, domain, score, risk_level, verdict, confidence, sources_json, factors_json, checked_at, expires_at
		FROM url_verdicts
		WHERE url_hash = $1 AND expires_at > now()`
	var v URLVerdict
	err := c.pool.QueryRow(ctx, query, urlHash).Scan(
		&v.URLHash, &v.NormalizedURL, &v.Domain, &v.Score, &v.RiskLevel,
		&v.Verdict, &v.Confidence, &v.SourcesJSON, &v.FactorsJSON, &v.CheckedAt, &v.ExpiresAt)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, ErrURLVerdictNotFound
	case err != nil:
		return nil, fmt.Errorf("postgres: reading URL verdict %s: %w", urlHash, err)
	}
	return &v, nil
}

// PutURLVerdict stores or updates a URL reputation verdict.
func (c *Client) PutURLVerdict(ctx context.Context, v URLVerdict) error {
	if len(v.URLHash) != 64 {
		return fmt.Errorf("postgres: URL verdict requires a 64-char SHA-256 url_hash")
	}
	const query = `
		INSERT INTO url_verdicts (url_hash, normalized_url, domain, score, risk_level, verdict, confidence, sources_json, factors_json, checked_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		ON CONFLICT (url_hash) DO UPDATE SET
			normalized_url = EXCLUDED.normalized_url,
			domain         = EXCLUDED.domain,
			score          = EXCLUDED.score,
			risk_level     = EXCLUDED.risk_level,
			verdict        = EXCLUDED.verdict,
			confidence     = EXCLUDED.confidence,
			sources_json   = EXCLUDED.sources_json,
			factors_json   = EXCLUDED.factors_json,
			checked_at     = EXCLUDED.checked_at,
			expires_at     = EXCLUDED.expires_at`
	if _, err := c.pool.Exec(ctx, query,
		v.URLHash, v.NormalizedURL, v.Domain, v.Score, v.RiskLevel,
		v.Verdict, v.Confidence, v.SourcesJSON, v.FactorsJSON, v.CheckedAt, v.ExpiresAt); err != nil {
		return fmt.Errorf("postgres: storing URL verdict %s: %w", v.URLHash, err)
	}
	return nil
}

// DeleteExpiredURLVerdicts removes expired URL verdicts.
func (c *Client) DeleteExpiredURLVerdicts(ctx context.Context) (int64, error) {
	tag, err := c.pool.Exec(ctx, `DELETE FROM url_verdicts WHERE expires_at <= now()`)
	if err != nil {
		return 0, fmt.Errorf("postgres: deleting expired URL verdicts: %w", err)
	}
	return tag.RowsAffected(), nil
}
