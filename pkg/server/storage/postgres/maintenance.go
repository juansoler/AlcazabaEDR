package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"sentinel/pkg/common"
)

// UpsertMaintenanceWindow persists or updates a maintenance window.
func (c *Client) UpsertMaintenanceWindow(ctx context.Context, w common.MaintenanceWindow) error {
	if w.ID == "" || w.HostID == "" || w.ProcessPath == "" {
		return fmt.Errorf("postgres: maintenance window requires id, host_id, and process_path")
	}
	allowedJSON, err := json.Marshal(w.AllowedPaths)
	if err != nil {
		allowedJSON = []byte("[]")
	}
	const query = `
		INSERT INTO maintenance_windows (
			id, host_id, name, process_path, expected_sha256, expected_signer,
			user_account, allowed_paths, max_cpu_percent, max_disk_mbps,
			starts_at, ends_at, cron_expr, duration_minutes, created_by,
			enabled, created_at, revoked_at
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			$7, $8::jsonb, $9, $10,
			$11, $12, $13, $14, $15,
			$16, $17, $18
		)
		ON CONFLICT (id) DO UPDATE SET
			host_id          = EXCLUDED.host_id,
			name             = EXCLUDED.name,
			process_path     = EXCLUDED.process_path,
			expected_sha256  = EXCLUDED.expected_sha256,
			expected_signer  = EXCLUDED.expected_signer,
			user_account     = EXCLUDED.user_account,
			allowed_paths    = EXCLUDED.allowed_paths,
			max_cpu_percent  = EXCLUDED.max_cpu_percent,
			max_disk_mbps    = EXCLUDED.max_disk_mbps,
			starts_at        = EXCLUDED.starts_at,
			ends_at          = EXCLUDED.ends_at,
			cron_expr        = EXCLUDED.cron_expr,
			duration_minutes = EXCLUDED.duration_minutes,
			enabled          = EXCLUDED.enabled,
			revoked_at       = EXCLUDED.revoked_at`
	if _, err := c.pool.Exec(ctx, query,
		w.ID, w.HostID, w.Name, w.ProcessPath, w.ExpectedSHA256, w.ExpectedSigner,
		w.UserAccount, string(allowedJSON), w.MaxCPUPercent, w.MaxDiskMBps,
		w.StartsAt, w.EndsAt, w.CronExpr, w.DurationMinutes, w.CreatedBy,
		w.Enabled, w.CreatedAt, w.RevokedAt,
	); err != nil {
		return fmt.Errorf("postgres: upserting maintenance window %s: %w", w.ID, err)
	}
	return nil
}

// ListMaintenanceWindows returns maintenance windows, optionally filtered by hostID and active state.
func (c *Client) ListMaintenanceWindows(ctx context.Context, hostID string, activeOnly bool) ([]common.MaintenanceWindow, error) {
	query := `
		SELECT id, host_id, name, process_path, expected_sha256, expected_signer,
			user_account, allowed_paths, max_cpu_percent, max_disk_mbps,
			starts_at, ends_at, cron_expr, duration_minutes, created_by,
			enabled, created_at, revoked_at
		FROM maintenance_windows
		WHERE 1=1`
	var args []interface{}
	idx := 1
	if hostID != "" {
		query += fmt.Sprintf(" AND (host_id = $%d OR host_id = '*')", idx)
		args = append(args, hostID)
		idx++
	}
	if activeOnly {
		query += fmt.Sprintf(" AND enabled = TRUE AND revoked_at = 0 AND (cron_expr <> '' OR ends_at >= $%d)", idx)
		args = append(args, time.Now().Unix())
		idx++
	}
	query += " ORDER BY created_at DESC"

	rows, err := c.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("postgres: listing maintenance windows: %w", err)
	}
	defer rows.Close()

	var out []common.MaintenanceWindow
	for rows.Next() {
		var w common.MaintenanceWindow
		var allowedRaw []byte
		if err := rows.Scan(
			&w.ID, &w.HostID, &w.Name, &w.ProcessPath, &w.ExpectedSHA256, &w.ExpectedSigner,
			&w.UserAccount, &allowedRaw, &w.MaxCPUPercent, &w.MaxDiskMBps,
			&w.StartsAt, &w.EndsAt, &w.CronExpr, &w.DurationMinutes, &w.CreatedBy,
			&w.Enabled, &w.CreatedAt, &w.RevokedAt,
		); err != nil {
			return nil, fmt.Errorf("postgres: scanning maintenance window: %w", err)
		}
		if len(allowedRaw) > 0 {
			_ = json.Unmarshal(allowedRaw, &w.AllowedPaths)
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// RevokeMaintenanceWindow marks a maintenance window as revoked and disabled.
func (c *Client) RevokeMaintenanceWindow(ctx context.Context, id string) error {
	const query = `
		UPDATE maintenance_windows
		SET enabled = FALSE, revoked_at = $2
		WHERE id = $1`
	if _, err := c.pool.Exec(ctx, query, id, time.Now().Unix()); err != nil {
		return fmt.Errorf("postgres: revoking maintenance window %s: %w", id, err)
	}
	return nil
}
