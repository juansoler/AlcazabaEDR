package postgres

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// testClient connects to the database named by SENTINEL_TEST_POSTGRES_DSN.
// Without it the integration tests are skipped, so `go test ./...` stays
// green on a machine with no database.
func testClient(t *testing.T) (*Client, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv("SENTINEL_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SENTINEL_TEST_POSTGRES_DSN is not set; skipping the PostgreSQL integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	client, err := NewClient(ctx, dsn, DefaultConfig())
	if err != nil {
		t.Fatalf("connecting: %v", err)
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		client.Close()
		t.Fatalf("connecting: %v", err)
	}
	t.Cleanup(func() {
		pool.Close()
		client.Close()
	})
	return client, pool
}

// Migrations are reproducible: applying them twice changes nothing and
// duplicates no object.
func TestMigrate_AppliesTwiceWithoutDuplicating(t *testing.T) {
	client, pool := testClient(t)
	ctx := context.Background()

	if err := client.Migrate(ctx); err != nil {
		t.Fatalf("first Migrate: %v", err)
	}
	first, err := client.AppliedMigrations(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) == 0 {
		t.Fatal("no migration was recorded")
	}

	if err := client.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	second, err := client.AppliedMigrations(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(second) != len(first) {
		t.Fatalf("the second run changed the applied set: %v then %v", first, second)
	}

	// The objects of 001_core exist exactly once.
	var tableCount int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM information_schema.tables WHERE table_name = 'agents'`).Scan(&tableCount); err != nil {
		t.Fatal(err)
	}
	if tableCount != 1 {
		t.Fatalf("agents table count = %d, want 1", tableCount)
	}
}

// Two servers starting at the same time must not apply the same migration
// twice: the advisory lock serializes them.
func TestMigrate_ConcurrentRunners(t *testing.T) {
	client, _ := testClient(t)
	ctx := context.Background()

	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = client.Migrate(ctx)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("runner %d: %v", i, err)
		}
	}
}

func TestAgentRegistry(t *testing.T) {
	client, pool := testClient(t)
	ctx := context.Background()
	if err := client.Migrate(ctx); err != nil {
		t.Fatal(err)
	}

	hostID := fmt.Sprintf("test-agent-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		pool.Exec(context.Background(), `DELETE FROM agents WHERE host_id = $1`, hostID)
	})

	if err := client.UpsertAgent(ctx, Agent{
		HostID: hostID, Hostname: "web-01", OS: "linux", Arch: "amd64", Version: "1.0.0",
		IP: "10.0.0.5", Metadata: map[string]string{"site": "lab"},
	}); err != nil {
		t.Fatal(err)
	}

	agents, err := client.ListAgents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var agent *Agent
	for i := range agents {
		if agents[i].HostID == hostID {
			agent = &agents[i]
		}
	}
	if agent == nil {
		t.Fatalf("the registered agent is not listed: %+v", agents)
	}
	if agent.Hostname != "web-01" || agent.OS != "linux" || agent.Metadata["site"] != "lab" ||
		agent.FirstSeenAt.IsZero() || agent.LastHeartbeatAt == nil {
		t.Fatalf("agent = %+v", agent)
	}
	firstSeen := agent.FirstSeenAt

	// A new registration refreshes what may change and keeps first_seen_at.
	if err := client.UpsertAgent(ctx, Agent{HostID: hostID, Hostname: "web-01-renamed", OS: "linux"}); err != nil {
		t.Fatal(err)
	}
	// A heartbeat updates the time and the metadata.
	if err := client.TouchAgent(ctx, hostID, map[string]string{"status": "running"}); err != nil {
		t.Fatal(err)
	}

	agents, err = client.ListAgents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i := range agents {
		if agents[i].HostID != hostID {
			continue
		}
		agent = &agents[i]
	}
	if agent.Hostname != "web-01-renamed" || agent.Metadata["status"] != "running" {
		t.Fatalf("agent after update = %+v", agent)
	}
	if !agent.FirstSeenAt.Equal(firstSeen) {
		t.Fatalf("first_seen_at changed: %v then %v", firstSeen, agent.FirstSeenAt)
	}

	// A heartbeat never creates an agent.
	ghost := hostID + "-ghost"
	if err := client.TouchAgent(ctx, ghost, nil); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM agents WHERE host_id = $1`, ghost).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatal("a heartbeat created an agent that never registered")
	}
}

// An applied migration that was modified is refused: the schema must not
// depend on the order of deployments.
func TestMigrate_RejectsAModifiedMigration(t *testing.T) {
	client, pool := testClient(t)
	ctx := context.Background()
	if err := client.Migrate(ctx); err != nil {
		t.Fatal(err)
	}

	migrations, err := loadMigrations(migrationsFS)
	if err != nil {
		t.Fatal(err)
	}
	original := migrations[0]

	if _, err := pool.Exec(ctx,
		`UPDATE schema_migrations SET checksum = 'tampered' WHERE version = $1`, original.Version); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Exec(context.Background(),
			`UPDATE schema_migrations SET checksum = $1 WHERE version = $2`, original.Checksum, original.Version)
	})

	err = client.Migrate(ctx)
	if err == nil || !strings.Contains(err.Error(), "modified after it was applied") {
		t.Fatalf("Migrate with a tampered migration = %v, want a refusal", err)
	}

	// Restored, it applies cleanly again.
	if _, err := pool.Exec(ctx,
		`UPDATE schema_migrations SET checksum = $1 WHERE version = $2`, original.Checksum, original.Version); err != nil {
		t.Fatal(err)
	}
	if err := client.Migrate(ctx); err != nil {
		t.Fatalf("Migrate after restoring the checksum: %v", err)
	}
}
