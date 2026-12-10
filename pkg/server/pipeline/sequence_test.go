package pipeline

import (
	"net/netip"
	"testing"
	"time"
)

func TestSequenceCorrelator_OfficeShellNetworkAndDropperExec(t *testing.T) {
	sc := NewSequenceCorrelator()
	base := time.Now().UTC()

	// Chain 1: Office -> PowerShell -> External IP within 60s
	procEv := &NormalizedEvent{
		ID:        "p1",
		HostID:    "host-seq",
		Type:      EventTypeProcess,
		Timestamp: base,
		Process: &ProcessInfo{
			PID:        101,
			Name:       "powershell.exe",
			ParentName: "winword.exe",
		},
	}
	if matches := sc.Evaluate(procEv); len(matches) != 0 {
		t.Fatalf("unexpected match on first event: %+v", matches)
	}

	netEv := &NormalizedEvent{
		ID:        "n1",
		HostID:    "host-seq",
		Type:      EventTypeNetwork,
		Timestamp: base.Add(20 * time.Second),
		Network: &NetworkInfo{
			DstIP:   "203.0.113.50",
			DstPort: 443,
			DstAddr: netip.MustParseAddr("203.0.113.50"),
		},
	}
	matches := sc.Evaluate(netEv)
	if len(matches) != 1 || matches[0].RuleID != "seq-office-shell-net" {
		t.Fatalf("expected seq-office-shell-net, got %+v", matches)
	}

	// Cooldown prevents duplicate firing right away.
	if dup := sc.Evaluate(netEv); len(dup) != 0 {
		t.Fatalf("expected cooldown suppression, got %+v", dup)
	}

	// Chain 2: Dropper file -> Executed within 120s
	dropEv := &NormalizedEvent{
		ID:        "h1",
		HostID:    "host-drop",
		Type:      EventTypeHash,
		Timestamp: base,
		Hash: &HashInfo{
			FilePath: `C:\Users\bob\Downloads\payload.exe`,
			SHA256:   "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		},
	}
	sc.Evaluate(dropEv)

	execEv := &NormalizedEvent{
		ID:        "p2",
		HostID:    "host-drop",
		Type:      EventTypeProcess,
		Timestamp: base.Add(30 * time.Second),
		Process: &ProcessInfo{
			PID:  202,
			Name: "payload.exe",
			Path: `C:\Users\bob\Downloads\payload.exe`,
		},
	}
	dropMatches := sc.Evaluate(execEv)
	if len(dropMatches) != 1 || dropMatches[0].RuleID != "seq-dropper-exec" {
		t.Fatalf("expected seq-dropper-exec, got %+v", dropMatches)
	}
}

func TestSequenceCorrelator_RansomwarePrecursor(t *testing.T) {
	sc := NewSequenceCorrelator()
	base := time.Now()

	sc.Evaluate(&NormalizedEvent{
		ID:        "p-vss",
		HostID:    "host-ransom",
		Type:      EventTypeProcess,
		Timestamp: base,
		Process: &ProcessInfo{
			PID:         401,
			Name:        "vssadmin.exe",
			CommandLine: "vssadmin.exe delete shadows /all /quiet",
		},
	})

	matches := sc.Evaluate(&NormalizedEvent{
		ID:        "beh-1",
		HostID:    "host-ransom",
		Type:      EventTypeHash,
		Timestamp: base.Add(20 * time.Second),
		Hash: &HashInfo{
			FilePath:    `C:\Temp\evil.exe`,
			ProcessName: `beh:{"kind":"entropy_burst","pid":402,"risk_score":85}`,
		},
	})
	if len(matches) != 1 || matches[0].RuleID != "seq-ransomware-precursor" {
		t.Fatalf("expected seq-ransomware-precursor, got %+v", matches)
	}
}
