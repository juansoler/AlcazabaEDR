package livequery

import (
	"context"
	"testing"
)

func TestValidateQuery(t *testing.T) {
	valid := []string{
		"SELECT * FROM processes",
		"select name, pid from processes where name LIKE '%cmd%' limit 10",
		"SELECT * FROM system_info",
	}
	for _, q := range valid {
		if err := ValidateQuery(q); err != nil {
			t.Errorf("ValidateQuery(%q) unexpected error: %v", q, err)
		}
	}

	invalid := []string{
		"",
		"DROP TABLE processes",
		"SELECT * FROM processes; DROP TABLE users",
		"SELECT * FROM processes -- comment",
		"DELETE FROM users WHERE username = 'bob'",
		"SELECT * FROM /* comment */ processes",
		"PRAGMA table_info(processes)",
	}
	for _, q := range invalid {
		if err := ValidateQuery(q); err == nil {
			t.Errorf("ValidateQuery(%q) expected error, got nil", q)
		}
	}
}

func TestExecuteNative(t *testing.T) {
	ctx := context.Background()

	res, err := Execute(ctx, "SELECT os, arch FROM system_info", "native")
	if err != nil {
		t.Fatalf("system_info query failed: %v", err)
	}
	if res.Engine != "native" || res.RowCount != 1 || len(res.Columns) != 2 {
		t.Fatalf("unexpected system_info result: %+v", res)
	}

	procRes, err := Execute(ctx, "SELECT pid, name FROM processes LIMIT 5", "native")
	if err != nil {
		t.Fatalf("processes query failed: %v", err)
	}
	if procRes.RowCount == 0 || procRes.RowCount > 5 {
		t.Fatalf("unexpected processes row count: %d", procRes.RowCount)
	}

	if _, err := Execute(ctx, "SELECT * FROM nonexistent_table", "native"); err == nil {
		t.Fatal("expected error for unknown table")
	}
}
