// Package postgres is the metadata store of the server: the agent registry
// today, threat intelligence and rule bundles in later phases. Events and
// alerts stay in ClickHouse.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	defaultMaxConns       = 10
	defaultConnectTimeout = 10 * time.Second
)

// Config bounds the pool. It never contains credentials: those live in the
// DSN, which is a secret and is never stored in this struct.
type Config struct {
	MaxConns       int32
	ConnectTimeout time.Duration
}

func DefaultConfig() Config {
	return Config{MaxConns: defaultMaxConns, ConnectTimeout: defaultConnectTimeout}
}

// Client wraps a connection pool. The DSN is never kept after construction,
// so it cannot leak through a log line or an error.
type Client struct {
	pool *pgxpool.Pool
}

// NewClient opens the pool and verifies the connection with a Ping. A
// database that does not answer is an error: the caller decides whether the
// server may start without it.
func NewClient(ctx context.Context, dsn string, cfg Config) (*Client, error) {
	if dsn == "" {
		return nil, errors.New("postgres: empty DSN")
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = defaultMaxConns
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = defaultConnectTimeout
	}

	poolConfig, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("postgres: invalid DSN: %w", err)
	}
	poolConfig.MaxConns = cfg.MaxConns

	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return nil, fmt.Errorf("postgres: cannot create the connection pool: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(ctx, cfg.ConnectTimeout)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("postgres: cannot reach the database: %w", err)
	}
	return &Client{pool: pool}, nil
}

// Close releases the pool. It is safe on a nil client.
func (c *Client) Close() {
	if c != nil && c.pool != nil {
		c.pool.Close()
	}
}

// Health reports whether the database answers right now.
func (c *Client) Health(ctx context.Context) error {
	if c == nil || c.pool == nil {
		return errors.New("postgres: not configured")
	}
	return c.pool.Ping(ctx)
}
