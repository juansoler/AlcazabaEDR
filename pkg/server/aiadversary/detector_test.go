package aiadversary

import (
	"testing"
	"time"
)

func TestDetector_DetectsDistributedAdaptiveAndKillChain(t *testing.T) {
	det := NewDetector(time.Hour)
	if err := det.AllowScannerCIDR("198.51.100.0/24"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()

	// Authorized scanner must be suppressed.
	if f, ok := det.Observe(Signal{EventID: "e0", TargetHostID: "web-01", SourceIP: "198.51.100.10", TargetPath: "/admin", Technique: "enum", Phase: PhaseRecon, StatusCode: 404, Timestamp: now}); ok || f != nil {
		t.Fatalf("expected authorized scanner to be ignored, got %+v", f)
	}

	det.Observe(Signal{EventID: "e1", TargetHostID: "web-01", SourceIP: "203.0.113.1", TargetPath: "/api/v1", Technique: "port_scan", Phase: PhaseRecon, StatusCode: 404, Timestamp: now})
	det.Observe(Signal{EventID: "e2", TargetHostID: "web-01", SourceIP: "203.0.113.2", TargetPath: "/admin", Technique: "dir_enum", Phase: PhaseRecon, StatusCode: 403, Timestamp: now.Add(time.Minute)})
	det.Observe(Signal{EventID: "e3", TargetHostID: "web-01", SourceIP: "203.0.113.1", TargetPath: "/.env", Technique: "secret_probe", Phase: PhaseVulnProbe, StatusCode: 404, Timestamp: now.Add(2 * time.Minute)})
	det.Observe(Signal{EventID: "e4", TargetHostID: "web-01", SourceIP: "203.0.113.2", TargetPath: "/login", Technique: "auth_spray", Phase: PhaseExploitAttempt, StatusCode: 401, Timestamp: now.Add(3 * time.Minute)})
	f, ok := det.Observe(Signal{EventID: "e5", TargetHostID: "web-01", SourceIP: "203.0.113.3", TargetPath: "/cgi-bin", Technique: "rce_probe", Phase: PhaseExploitAttempt, StatusCode: 200, Timestamp: now.Add(4 * time.Minute)})
	if !ok || f == nil {
		t.Fatal("expected adversary finding for distributed adaptive kill-chain")
	}
	if f.Severity != "critical" && f.Severity != "high" {
		t.Fatalf("expected high/critical severity, got %s (%.1f)", f.Severity, f.RiskScore)
	}
	if f.AdaptivePivots < 2 {
		t.Fatalf("expected adaptive pivots >= 2, got %d", f.AdaptivePivots)
	}
}
