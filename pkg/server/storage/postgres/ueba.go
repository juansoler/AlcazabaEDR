package postgres

import (
	"context"
	"fmt"
)

// HourlyBaselineRow mirrors host_hourly_baselines.
type HourlyBaselineRow struct {
	HostID       string  `json:"host_id"`
	IsWeekend    bool    `json:"is_weekend"`
	HourOfDay    int     `json:"hour_of_day"`
	MetricName   string  `json:"metric_name"`
	SampleCount  int     `json:"sample_count"`
	EWMAMean     float64 `json:"ewma_mean"`
	EWMAVariance float64 `json:"ewma_variance"`
	P95Estimate  float64 `json:"p95_estimate"`
	UpdatedAt    int64   `json:"updated_at"`
}

// ProcessLineageRow mirrors host_process_lineage.
type ProcessLineageRow struct {
	HostID      string `json:"host_id"`
	ParentImage string `json:"parent_image"`
	ChildImage  string `json:"child_image"`
	SeenCount   int    `json:"seen_count"`
	FirstSeen   int64  `json:"first_seen"`
	LastSeen    int64  `json:"last_seen"`
}

// KnownBinaryRow mirrors host_known_binaries.
type KnownBinaryRow struct {
	HostID      string `json:"host_id"`
	SHA256      string `json:"sha256"`
	FirstPath   string `json:"first_path"`
	Signer      string `json:"signer"`
	SignedValid bool   `json:"signed_valid"`
	SeenCount   int    `json:"seen_count"`
	FirstSeen   int64  `json:"first_seen"`
	LastSeen    int64  `json:"last_seen"`
}

func (c *Client) UpsertHourlyBaseline(ctx context.Context, r HourlyBaselineRow) error {
	const q = `
		INSERT INTO host_hourly_baselines (
			host_id, is_weekend, hour_of_day, metric_name,
			sample_count, ewma_mean, ewma_variance, p95_estimate, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (host_id, is_weekend, hour_of_day, metric_name) DO UPDATE SET
			sample_count  = EXCLUDED.sample_count,
			ewma_mean     = EXCLUDED.ewma_mean,
			ewma_variance = EXCLUDED.ewma_variance,
			p95_estimate  = EXCLUDED.p95_estimate,
			updated_at    = EXCLUDED.updated_at`
	if _, err := c.pool.Exec(ctx, q,
		r.HostID, r.IsWeekend, r.HourOfDay, r.MetricName,
		r.SampleCount, r.EWMAMean, r.EWMAVariance, r.P95Estimate, r.UpdatedAt,
	); err != nil {
		return fmt.Errorf("postgres: upserting hourly baseline: %w", err)
	}
	return nil
}

func (c *Client) UpsertProcessLineage(ctx context.Context, r ProcessLineageRow) error {
	const q = `
		INSERT INTO host_process_lineage (host_id, parent_image, child_image, seen_count, first_seen, last_seen)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (host_id, parent_image, child_image) DO UPDATE SET
			seen_count = EXCLUDED.seen_count,
			last_seen  = EXCLUDED.last_seen`
	if _, err := c.pool.Exec(ctx, q, r.HostID, r.ParentImage, r.ChildImage, r.SeenCount, r.FirstSeen, r.LastSeen); err != nil {
		return fmt.Errorf("postgres: upserting process lineage: %w", err)
	}
	return nil
}

func (c *Client) UpsertKnownBinary(ctx context.Context, r KnownBinaryRow) error {
	const q = `
		INSERT INTO host_known_binaries (host_id, sha256, first_path, signer, signed_valid, seen_count, first_seen, last_seen)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (host_id, sha256) DO UPDATE SET
			seen_count = EXCLUDED.seen_count,
			last_seen  = EXCLUDED.last_seen`
	if _, err := c.pool.Exec(ctx, q, r.HostID, r.SHA256, r.FirstPath, r.Signer, r.SignedValid, r.SeenCount, r.FirstSeen, r.LastSeen); err != nil {
		return fmt.Errorf("postgres: upserting known binary: %w", err)
	}
	return nil
}

func (c *Client) LoadHourlyBaselines(ctx context.Context) ([]HourlyBaselineRow, error) {
	rows, err := c.pool.Query(ctx, `
		SELECT host_id, is_weekend, hour_of_day, metric_name, sample_count, ewma_mean, ewma_variance, p95_estimate, updated_at
		FROM host_hourly_baselines`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HourlyBaselineRow
	for rows.Next() {
		var r HourlyBaselineRow
		if err := rows.Scan(&r.HostID, &r.IsWeekend, &r.HourOfDay, &r.MetricName, &r.SampleCount, &r.EWMAMean, &r.EWMAVariance, &r.P95Estimate, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (c *Client) LoadProcessLineage(ctx context.Context) ([]ProcessLineageRow, error) {
	rows, err := c.pool.Query(ctx, `
		SELECT host_id, parent_image, child_image, seen_count, first_seen, last_seen
		FROM host_process_lineage`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ProcessLineageRow
	for rows.Next() {
		var r ProcessLineageRow
		if err := rows.Scan(&r.HostID, &r.ParentImage, &r.ChildImage, &r.SeenCount, &r.FirstSeen, &r.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (c *Client) LoadKnownBinaries(ctx context.Context) ([]KnownBinaryRow, error) {
	rows, err := c.pool.Query(ctx, `
		SELECT host_id, sha256, first_path, signer, signed_valid, seen_count, first_seen, last_seen
		FROM host_known_binaries`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KnownBinaryRow
	for rows.Next() {
		var r KnownBinaryRow
		if err := rows.Scan(&r.HostID, &r.SHA256, &r.FirstPath, &r.Signer, &r.SignedValid, &r.SeenCount, &r.FirstSeen, &r.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
