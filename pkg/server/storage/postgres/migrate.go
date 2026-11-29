package postgres

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// migrationLockKey serializes migrations across server instances. It is an
// arbitrary constant; only its uniqueness within this database matters.
const migrationLockKey = 0x53454E54494E45 // "SENTINE"

// Migration is one embedded migration file.
type Migration struct {
	Version  int
	Name     string
	SQL      string
	Checksum string
}

// loadMigrations reads and validates the embedded migrations: names must be
// NNN_name.sql, versions unique, and the order is the version order.
func loadMigrations(fsys fs.FS) ([]Migration, error) {
	entries, err := fs.ReadDir(fsys, "migrations")
	if err != nil {
		return nil, fmt.Errorf("postgres: reading embedded migrations: %w", err)
	}

	var migrations []Migration
	seen := map[int]string{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		version, name, err := parseMigrationName(entry.Name())
		if err != nil {
			return nil, err
		}
		if previous, duplicate := seen[version]; duplicate {
			return nil, fmt.Errorf("postgres: migrations %q and %q share version %d", previous, entry.Name(), version)
		}
		seen[version] = entry.Name()

		content, err := fs.ReadFile(fsys, "migrations/"+entry.Name())
		if err != nil {
			return nil, fmt.Errorf("postgres: reading migration %s: %w", entry.Name(), err)
		}
		sum := sha256.Sum256(content)
		migrations = append(migrations, Migration{
			Version:  version,
			Name:     name,
			SQL:      string(content),
			Checksum: hex.EncodeToString(sum[:]),
		})
	}
	if len(migrations) == 0 {
		return nil, fmt.Errorf("postgres: no embedded migrations found")
	}
	sort.Slice(migrations, func(i, j int) bool { return migrations[i].Version < migrations[j].Version })
	return migrations, nil
}

// parseMigrationName splits "001_core.sql" into version 1 and name "core".
func parseMigrationName(fileName string) (int, string, error) {
	base := strings.TrimSuffix(fileName, ".sql")
	parts := strings.SplitN(base, "_", 2)
	if len(parts) != 2 || parts[1] == "" {
		return 0, "", fmt.Errorf("postgres: migration %q must be named NNN_name.sql", fileName)
	}
	version, err := strconv.Atoi(parts[0])
	if err != nil || version <= 0 {
		return 0, "", fmt.Errorf("postgres: migration %q must start with a positive number", fileName)
	}
	return version, parts[1], nil
}

// Migrate applies the pending migrations. The whole run is one transaction
// guarded by a PostgreSQL advisory lock: two servers starting at the same
// time cannot apply the same migration twice, and a failure leaves the
// database exactly as it was.
func (c *Client) Migrate(ctx context.Context) error {
	migrations, err := loadMigrations(migrationsFS)
	if err != nil {
		return err
	}

	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("postgres: beginning the migration transaction: %w", err)
	}
	defer tx.Rollback(ctx) // no-op after a successful Commit

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, migrationLockKey); err != nil {
		return fmt.Errorf("postgres: acquiring the migration lock: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version    INTEGER PRIMARY KEY,
			name       TEXT NOT NULL,
			checksum   TEXT NOT NULL,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
		)`); err != nil {
		return fmt.Errorf("postgres: creating schema_migrations: %w", err)
	}

	rows, err := tx.Query(ctx, `SELECT version, name, checksum FROM schema_migrations ORDER BY version`)
	if err != nil {
		return fmt.Errorf("postgres: reading applied migrations: %w", err)
	}
	applied := map[int]Migration{}
	for rows.Next() {
		var m Migration
		if err := rows.Scan(&m.Version, &m.Name, &m.Checksum); err != nil {
			rows.Close()
			return fmt.Errorf("postgres: reading applied migrations: %w", err)
		}
		applied[m.Version] = m
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("postgres: reading applied migrations: %w", err)
	}

	embedded := map[int]bool{}
	for _, m := range migrations {
		embedded[m.Version] = true
		if previous, ok := applied[m.Version]; ok {
			// An applied migration that changed on disk would make the
			// schema depend on the order of deployments: refuse to start.
			if previous.Checksum != m.Checksum || previous.Name != m.Name {
				return fmt.Errorf("postgres: migration %d (%s) was modified after it was applied; "+
					"migrations are immutable, add a new one instead", m.Version, m.Name)
			}
			continue
		}
		if _, err := tx.Exec(ctx, m.SQL); err != nil {
			return fmt.Errorf("postgres: applying migration %d (%s): %w", m.Version, m.Name, err)
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO schema_migrations (version, name, checksum) VALUES ($1, $2, $3)`,
			m.Version, m.Name, m.Checksum); err != nil {
			return fmt.Errorf("postgres: recording migration %d (%s): %w", m.Version, m.Name, err)
		}
	}

	// A version the binary does not know means the database was migrated by
	// a newer server: starting this one would run against an unknown schema.
	for version := range applied {
		if !embedded[version] {
			return fmt.Errorf("postgres: the database has migration %d applied, which this server does not know", version)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("postgres: committing the migrations: %w", err)
	}
	return nil
}

// AppliedMigrations returns the migrations recorded as applied, in version
// order. It is how the operational status answers "which schema is this".
func (c *Client) AppliedMigrations(ctx context.Context) ([]Migration, error) {
	rows, err := c.pool.Query(ctx, `
		SELECT version, name, checksum FROM schema_migrations ORDER BY version`)
	if err != nil {
		return nil, fmt.Errorf("postgres: reading applied migrations: %w", err)
	}
	defer rows.Close()

	var applied []Migration
	for rows.Next() {
		var m Migration
		if err := rows.Scan(&m.Version, &m.Name, &m.Checksum); err != nil {
			return nil, fmt.Errorf("postgres: reading applied migrations: %w", err)
		}
		applied = append(applied, m)
	}
	return applied, rows.Err()
}
