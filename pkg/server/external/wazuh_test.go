package external

import (
	"testing"
)

func TestParseWazuhPayload_V4AndV5Fixtures(t *testing.T) {
	v4FIM := `{
		"timestamp": "2026-12-31T18:00:00.000+0000",
		"id": "1767204000.10001",
		"rule": {
			"id": "550",
			"level": 9,
			"description": "Integrity checksum changed.",
			"groups": ["ossec", "syscheck", "syscheck_entry_modified"],
			"mitre": {"id": ["T1565.001"]}
		},
		"agent": {"id": "001", "name": "win-ws-01", "ip": "10.0.1.25"},
		"manager": {"name": "wazuh-mgr-01"},
		"syscheck": {
			"path": "C:\\Users\\Public\\payload.exe",
			"sha256_after": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		}
	}`

	res, err := ParseWazuhPayload([]byte(v4FIM), WazuhParseOptions{MinLevel: 3})
	if err != nil {
		t.Fatalf("ParseWazuhPayload v4 failed: %v", err)
	}
	if res.Parsed != 1 || len(res.Alerts) != 1 || len(res.Evidence) != 1 {
		t.Fatalf("unexpected result: %+v", res)
	}
	ev := res.Evidence[0]
	if ev.SchemaVersion != "4.x" {
		t.Fatalf("expected 4.x schema, got %q", ev.SchemaVersion)
	}
	if ev.Category != "fim" {
		t.Fatalf("expected fim category, got %q", ev.Category)
	}
	if ev.Severity != "high" {
		t.Fatalf("expected high severity for level 9, got %q", ev.Severity)
	}
	alert := res.Alerts[0]
	if alert.Source != "wazuh" || alert.DetectionMethod != "siem" || alert.RuleID != "wazuh/550" {
		t.Fatalf("unexpected alert metadata: source=%q method=%q rule=%q", alert.Source, alert.DetectionMethod, alert.RuleID)
	}
	if alert.EventID != "wazuh:1767204000.10001" {
		t.Fatalf("expected deterministic EventID, got %q", alert.EventID)
	}

	v5Event := `{
		"@timestamp": "2026-12-31T18:05:00Z",
		"event": {
			"id": "v5-evt-99",
			"kind": "alert",
			"severity_name": "critical",
			"reason": "Critical CVE vulnerability detected"
		},
		"wazuh": {
			"agent": {"id": "007", "name": "linux-app-01", "ip": "10.0.2.10"},
			"rule": {"id": "23505", "level": 12, "description": "OpenSSL RCE CVE-2026-9999", "groups": ["vulnerability-detector"]},
			"cluster": {"node": "wazuh-v5-node1"}
		},
		"vulnerability": {"id": "CVE-2026-9999", "severity": "Critical"}
	}`

	resV5, err := ParseWazuhPayload([]byte(v5Event), WazuhParseOptions{MinLevel: 3})
	if err != nil {
		t.Fatalf("ParseWazuhPayload v5 failed: %v", err)
	}
	if len(resV5.Alerts) != 1 {
		t.Fatalf("expected 1 alert, got %d", len(resV5.Alerts))
	}
	if resV5.Evidence[0].SchemaVersion != "5.x" {
		t.Fatalf("expected 5.x schema, got %q", resV5.Evidence[0].SchemaVersion)
	}
	if resV5.Evidence[0].Category != "vulnerability" || resV5.Evidence[0].CVE != "CVE-2026-9999" {
		t.Fatalf("unexpected v5 vulnerability evidence: %+v", resV5.Evidence[0])
	}
}

func TestParseWazuhPayload_LoopPreventionAndBatch(t *testing.T) {
	batch := `[
		{"id":"a1","rule":{"id":"100503","level":13,"description":"Alcazaba critical","groups":["alcazaba_edr"]},"agent":{"id":"001","name":"h1"}},
		{"id":"a2","rule":{"id":"5710","level":5,"description":"SSH fail"},"data":{"integration":"alcazaba_edr","alcazaba_origin":true},"agent":{"id":"001","name":"h1"}},
		{"id":"a3","decoder":{"name":"alcazaba-edr-json"},"rule":{"id":"9999","level":10,"description":"Decoded"},"agent":{"id":"001","name":"h1"}},
		{"id":"a4","rule":{"id":"5710","level":2,"description":"Filtered low"},"agent":{"id":"001","name":"h1"}},
		{"id":"a5","rule":{"id":"5712","level":10,"description":"SSH brute force","groups":["sshd","authentication_failures"]},"agent":{"id":"001","name":"h1"}}
	]`

	res, err := ParseWazuhPayload([]byte(batch), WazuhParseOptions{
		MinLevel:          3,
		AlcazabaRuleIDMin: 100500,
		AlcazabaRuleIDMax: 100599,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.LoopPrevented != 3 {
		t.Fatalf("expected 3 loop-prevented alerts, got %d", res.LoopPrevented)
	}
	if res.Filtered != 1 {
		t.Fatalf("expected 1 filtered alert, got %d", res.Filtered)
	}
	if len(res.Alerts) != 1 || res.Alerts[0].RuleID != "wazuh/5712" {
		t.Fatalf("expected only wazuh/5712, got %+v", res.Alerts)
	}
}
