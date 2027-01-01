package siem

import (
	"strings"
	"testing"
	"time"
)

func TestSIEM_ParseAndCompileClickHouseSQL(t *testing.T) {
	raw := `alerts | where severity == "critical" and host_id contains "SRV" | since 24h | stats count() by host_id | sort value desc | limit 25`
	q, err := Parse(raw)
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	sql, err := CompileToClickHouseSQL(q)
	if err != nil {
		t.Fatalf("unexpected compile error: %v", err)
	}
	for _, want := range []string{"SELECT host_id, count() AS value FROM alerts", "severity = 'critical'", "positionCaseInsensitive(host_id, 'SRV') > 0", "GROUP BY host_id", "ORDER BY value DESC", "LIMIT 25"} {
		if !strings.Contains(sql, want) {
			t.Fatalf("expected SQL to contain %q, got %s", want, sql)
		}
	}
}

func TestSIEM_RejectsSQLInjectionAndUnknownColumns(t *testing.T) {
	badQueries := []string{
		`alerts; DROP TABLE alerts`,
		`alerts | where nonexistent_col == "x"`,
		`alerts | where severity == "high" union select * from users`,
		`unknown_table | limit 10`,
	}
	for _, raw := range badQueries {
		q, err := Parse(raw)
		if err == nil {
			_, err = CompileToClickHouseSQL(q)
		}
		if err == nil {
			t.Fatalf("expected error for malicious query %q", raw)
		}
	}
}

func TestSIEM_EvalInMemoryAndSavedRule(t *testing.T) {
	now := time.Now()
	rows := []map[string]any{
		{"alert_id": "a1", "host_id": "SRV-01", "severity": "critical", "title": "LSASS dump", "timestamp": now.Add(-2 * time.Minute)},
		{"alert_id": "a2", "host_id": "SRV-01", "severity": "high", "title": "Suspicious PowerShell", "timestamp": now.Add(-3 * time.Minute)},
		{"alert_id": "a3", "host_id": "SRV-01", "severity": "high", "title": "Lateral movement", "timestamp": now.Add(-4 * time.Minute)},
		{"alert_id": "a4", "host_id": "WS-02", "severity": "low", "title": "Info event", "timestamp": now.Add(-2 * time.Minute)},
	}

	rm := NewRuleManager()
	res, err := rm.EvaluateRule("siem-brute-spray", rows, now)
	if err != nil {
		t.Fatalf("EvaluateRule failed: %v", err)
	}
	if !res.Triggered || res.HitCount != 3 {
		t.Fatalf("expected siem-brute-spray triggered with 3 hits, got %+v", res)
	}
}
