package main

import (
	"testing"
)

func TestBuildAlertsExportSummary(t *testing.T) {
	alerts := []AlertResponse{
		{
			ID:        "a1",
			RuleID:    "registry/create",
			RuleTitle: "Registry Persistence Modification (create)",
			Severity:  "high",
			Status:    "new",
			Source:    "agent_registry",
			HostID:    "host-1",
			Timestamp: 1000,
			EventData: map[string]interface{}{
				"target_object": `REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\SharedAccess\Epoch`,
				"process_name":  "svchost.exe",
			},
		},
		{
			ID:        "a2",
			RuleID:    "registry/create",
			RuleTitle: "Registry Persistence Modification (create)",
			Severity:  "high",
			Status:    "new",
			Source:    "agent_registry",
			HostID:    "host-2",
			Timestamp: 2000,
			EventData: map[string]interface{}{
				"target_object": `REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\SharedAccess\Epoch`,
				"process_name":  "svchost.exe",
			},
		},
		{
			ID:        "a3",
			RuleID:    "edr-001",
			RuleTitle: "Suspicious PowerShell",
			Severity:  "critical",
			Status:    "dismissed",
			Source:    "sigma",
			HostID:    "host-1",
			Timestamp: 3000,
			EventData: map[string]interface{}{
				"process_name": "powershell.exe",
				"command_line": "powershell -enc AAA",
			},
		},
	}

	summary := buildAlertsExportSummary(alerts)
	if summary.Total != 3 {
		t.Fatalf("Total = %d, want 3", summary.Total)
	}
	if len(summary.Groups) != 2 {
		t.Fatalf("len(Groups) = %d, want 2", len(summary.Groups))
	}
	// Highest-count group comes first.
	if summary.Groups[0].RuleID != "registry/create" || summary.Groups[0].Count != 2 {
		t.Fatalf("top group = %+v, want registry/create count=2", summary.Groups[0])
	}
	if len(summary.Groups[0].Hosts) != 2 {
		t.Fatalf("top group hosts = %v, want 2 hosts", summary.Groups[0].Hosts)
	}
	if summary.BySeverity["high"] != 2 || summary.BySeverity["critical"] != 1 {
		t.Fatalf("BySeverity = %+v", summary.BySeverity)
	}
	if summary.ByStatus["dismissed"] != 1 {
		t.Fatalf("ByStatus = %+v", summary.ByStatus)
	}
}
