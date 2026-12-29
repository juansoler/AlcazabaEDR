package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// UserRecord represents a user row in the PostgreSQL users table.
type UserRecord struct {
	ID           string     `json:"id"`
	Username     string     `json:"username"`
	DisplayName  string     `json:"display_name"`
	Email        string     `json:"email"`
	Role         string     `json:"role"`
	PasswordHash string     `json:"password_hash"`
	Enabled      bool       `json:"enabled"`
	TokenVersion int        `json:"token_version"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	LastLoginAt  *time.Time `json:"last_login_at,omitempty"`
}

// ListUsers returns all users ordered by creation time and username.
func (c *Client) ListUsers(ctx context.Context) ([]UserRecord, error) {
	if c == nil || c.pool == nil {
		return nil, errors.New("postgres: not configured")
	}
	rows, err := c.pool.Query(ctx, `
		SELECT id, username, display_name, email, role, password_hash, enabled, token_version, created_at, updated_at, last_login_at
		FROM users
		ORDER BY created_at ASC, username ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("postgres: list users: %w", err)
	}
	defer rows.Close()

	var users []UserRecord
	for rows.Next() {
		var u UserRecord
		if err := rows.Scan(
			&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.Role,
			&u.PasswordHash, &u.Enabled, &u.TokenVersion, &u.CreatedAt, &u.UpdatedAt, &u.LastLoginAt,
		); err != nil {
			return nil, fmt.Errorf("postgres: scan user: %w", err)
		}
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: list users rows: %w", err)
	}
	return users, nil
}

// GetUserByID fetches a single user by primary key.
func (c *Client) GetUserByID(ctx context.Context, id string) (*UserRecord, bool, error) {
	if c == nil || c.pool == nil {
		return nil, false, errors.New("postgres: not configured")
	}
	var u UserRecord
	err := c.pool.QueryRow(ctx, `
		SELECT id, username, display_name, email, role, password_hash, enabled, token_version, created_at, updated_at, last_login_at
		FROM users
		WHERE id = $1
	`, id).Scan(
		&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.Role,
		&u.PasswordHash, &u.Enabled, &u.TokenVersion, &u.CreatedAt, &u.UpdatedAt, &u.LastLoginAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("postgres: get user by id %q: %w", id, err)
	}
	return &u, true, nil
}

// GetUserByUsername fetches a single user case-insensitively by username.
func (c *Client) GetUserByUsername(ctx context.Context, username string) (*UserRecord, bool, error) {
	if c == nil || c.pool == nil {
		return nil, false, errors.New("postgres: not configured")
	}
	var u UserRecord
	err := c.pool.QueryRow(ctx, `
		SELECT id, username, display_name, email, role, password_hash, enabled, token_version, created_at, updated_at, last_login_at
		FROM users
		WHERE LOWER(username) = LOWER($1)
	`, username).Scan(
		&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.Role,
		&u.PasswordHash, &u.Enabled, &u.TokenVersion, &u.CreatedAt, &u.UpdatedAt, &u.LastLoginAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("postgres: get user by username %q: %w", username, err)
	}
	return &u, true, nil
}

// CountUsers returns the total number of users in the database.
func (c *Client) CountUsers(ctx context.Context) (int, error) {
	if c == nil || c.pool == nil {
		return 0, errors.New("postgres: not configured")
	}
	var count int
	if err := c.pool.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return 0, fmt.Errorf("postgres: count users: %w", err)
	}
	return count, nil
}

// CreateUser inserts a new user record.
func (c *Client) CreateUser(ctx context.Context, u UserRecord) error {
	if c == nil || c.pool == nil {
		return errors.New("postgres: not configured")
	}
	_, err := c.pool.Exec(ctx, `
		INSERT INTO users (id, username, display_name, email, role, password_hash, enabled, token_version, created_at, updated_at, last_login_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`, u.ID, u.Username, u.DisplayName, u.Email, u.Role, u.PasswordHash, u.Enabled, u.TokenVersion, u.CreatedAt, u.UpdatedAt, u.LastLoginAt)
	if err != nil {
		return fmt.Errorf("postgres: create user %q: %w", u.Username, err)
	}
	return nil
}

// UpdateUser updates mutable profile/permission fields for an existing user.
func (c *Client) UpdateUser(ctx context.Context, u UserRecord) error {
	if c == nil || c.pool == nil {
		return errors.New("postgres: not configured")
	}
	_, err := c.pool.Exec(ctx, `
		UPDATE users
		SET display_name = $2,
		    email = $3,
		    role = $4,
		    enabled = $5,
		    token_version = $6,
		    updated_at = $7
		WHERE id = $1
	`, u.ID, u.DisplayName, u.Email, u.Role, u.Enabled, u.TokenVersion, u.UpdatedAt)
	if err != nil {
		return fmt.Errorf("postgres: update user %q: %w", u.ID, err)
	}
	return nil
}

// UpdateUserPassword sets a new password hash and token version for a user.
func (c *Client) UpdateUserPassword(ctx context.Context, id, passwordHash string, newTokenVersion int) error {
	if c == nil || c.pool == nil {
		return errors.New("postgres: not configured")
	}
	_, err := c.pool.Exec(ctx, `
		UPDATE users
		SET password_hash = $2,
		    token_version = $3,
		    updated_at = NOW()
		WHERE id = $1
	`, id, passwordHash, newTokenVersion)
	if err != nil {
		return fmt.Errorf("postgres: update user password %q: %w", id, err)
	}
	return nil
}

// UpdateUserLastLogin records the latest successful login timestamp.
func (c *Client) UpdateUserLastLogin(ctx context.Context, id string, at time.Time) error {
	if c == nil || c.pool == nil {
		return errors.New("postgres: not configured")
	}
	_, err := c.pool.Exec(ctx, `
		UPDATE users
		SET last_login_at = $2
		WHERE id = $1
	`, id, at)
	if err != nil {
		return fmt.Errorf("postgres: update user last login %q: %w", id, err)
	}
	return nil
}

// DeleteUser removes a user by primary key.
func (c *Client) DeleteUser(ctx context.Context, id string) error {
	if c == nil || c.pool == nil {
		return errors.New("postgres: not configured")
	}
	_, err := c.pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("postgres: delete user %q: %w", id, err)
	}
	return nil
}
