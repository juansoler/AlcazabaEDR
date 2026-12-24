package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// GetSetting loads a JSON-encoded setting value by key.
// It returns found=false when the key does not exist yet.
func (c *Client) GetSetting(ctx context.Context, key string) (valueJSON string, found bool, err error) {
	if c == nil || c.pool == nil {
		return "", false, errors.New("postgres: not configured")
	}
	err = c.pool.QueryRow(ctx, `SELECT value_json FROM app_settings WHERE key = $1`, key).Scan(&valueJSON)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("postgres: get setting %q: %w", key, err)
	}
	return valueJSON, true, nil
}

// UpsertSetting stores or replaces a JSON-encoded setting value.
func (c *Client) UpsertSetting(ctx context.Context, key, valueJSON string) error {
	if c == nil || c.pool == nil {
		return errors.New("postgres: not configured")
	}
	_, err := c.pool.Exec(ctx, `
		INSERT INTO app_settings (key, value_json, updated_at)
		VALUES ($1, $2, NOW())
		ON CONFLICT (key) DO UPDATE SET
			value_json = EXCLUDED.value_json,
			updated_at = NOW()
	`, key, valueJSON)
	if err != nil {
		return fmt.Errorf("postgres: upsert setting %q: %w", key, err)
	}
	return nil
}
