package postgres

import (
	"testing"
	"testing/fstest"
)

func TestLoadMigrations_Embedded(t *testing.T) {
	migrations, err := loadMigrations(migrationsFS)
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) == 0 {
		t.Fatal("no embedded migrations")
	}
	for i, m := range migrations {
		if m.Version <= 0 || m.Name == "" || m.SQL == "" {
			t.Errorf("migration %d is incomplete: %+v", i, m)
		}
		if len(m.Checksum) != 64 {
			t.Errorf("migration %d has no checksum: %+v", i, m)
		}
		if i > 0 && migrations[i-1].Version >= m.Version {
			t.Errorf("migrations are not in version order: %+v", migrations)
		}
	}
	if migrations[0].Version != 1 || migrations[0].Name != "core" {
		t.Errorf("first migration = %+v, want 001_core", migrations[0])
	}
}

func TestLoadMigrations_Validation(t *testing.T) {
	valid := fstest.MapFS{
		"migrations/001_core.sql":  {Data: []byte("CREATE TABLE a (x int);")},
		"migrations/002_intel.sql": {Data: []byte("CREATE TABLE b (x int);")},
		"migrations/README.md":     {Data: []byte("not a migration")},
	}
	migrations, err := loadMigrations(valid)
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) != 2 || migrations[0].Version != 1 || migrations[1].Version != 2 {
		t.Fatalf("migrations = %+v", migrations)
	}

	tests := map[string]fstest.MapFS{
		"duplicate version": {
			"migrations/001_core.sql":  {Data: []byte("x")},
			"migrations/001_other.sql": {Data: []byte("y")},
		},
		"no version": {
			"migrations/core.sql": {Data: []byte("x")},
		},
		"no name": {
			"migrations/001_.sql": {Data: []byte("x")},
		},
		"empty": {},
	}
	for name, fsys := range tests {
		if _, err := loadMigrations(fsys); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestParseMigrationName(t *testing.T) {
	version, name, err := parseMigrationName("001_core.sql")
	if err != nil || version != 1 || name != "core" {
		t.Fatalf("parseMigrationName = %d %q %v", version, name, err)
	}
	for _, fileName := range []string{"core.sql", "001.sql", "001_.sql", "x_core.sql", "000_zero.sql"} {
		if _, _, err := parseMigrationName(fileName); err == nil {
			t.Errorf("parseMigrationName(%q) must fail", fileName)
		}
	}
}
