package storyline

import (
	"testing"
	"time"

	"sentinel/pkg/server/storage"
)

func TestStoryline_CollapsesMultiDomainKillChain(t *testing.T) {
	base := time.Now().Add(-5 * time.Minute)
	alerts := []storage.AlertRecord{
		{
			AlertID: "a1", HostID: "WKSTN-01", Severity: "high", Title: "Suspicious PowerShell Encoded Command",
			Source: "sigma", Timestamp: base,
			EventData: map[string]interface{}{"name": "powershell.exe", "parent_name": "winword.exe", "user": "CORP\\alice"},
		},
		{
			AlertID: "a2", HostID: "WKSTN-01", Severity: "critical", Title: "LSASS Credential Access",
			Source: "sigma", Timestamp: base.Add(90 * time.Second),
			EventData: map[string]interface{}{"name": "rundll32.exe", "user": "CORP\\alice"},
		},
		{
			AlertID: "a3", HostID: "SRV-DC01", Severity: "high", Title: "C2 Beacon Detected",
			Source: "suricata", Timestamp: base.Add(3 * time.Minute),
			EventData: map[string]interface{}{"remote_address": "198.51.100.77", "user": "CORP\\alice"},
		},
		{
			AlertID: "a4", HostID: "OTHER-HOST", Severity: "low", Title: "Unrelated info event",
			Source: "sigma", Timestamp: base.Add(2 * time.Minute),
			EventData: map[string]interface{}{"name": "notepad.exe", "user": "CORP\\bob"},
		},
	}

	extra := []ExternalSignal{
		{ID: "id1", Domain: "identity", User: "CORP\\alice", RemoteIP: "198.51.100.77", Title: "Kerberoasting RC4 Burst", Severity: "critical", Timestamp: base.Add(4 * time.Minute)},
	}

	b := NewBuilder()
	lines := b.BuildFromAlerts(alerts, extra)
	if len(lines) != 2 {
		t.Fatalf("expected 2 storylines (1 correlated kill-chain + 1 unrelated), got %d", len(lines))
	}
	top := lines[0]
	if len(top.AlertIDs) != 3 {
		t.Fatalf("expected 3 correlated alerts in top storyline, got %d (%+v)", len(top.AlertIDs), top)
	}
	if top.BlastRadius.Hosts != 2 || len(top.Domains) < 3 {
		t.Fatalf("expected multi-host multi-domain storyline, got %+v", top)
	}
	if top.RiskScore < 80 {
		t.Fatalf("expected high storyline risk score >= 80, got %d", top.RiskScore)
	}
}
