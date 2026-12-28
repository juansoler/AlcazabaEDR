package pipeline

import (
	"net/netip"
	"testing"
	"time"
)

func TestProcessTreeTracker_InheritsLineageAndParentCommandLine(t *testing.T) {
	tr := NewProcessTreeTracker()
	base := time.Now()

	parent := &NormalizedEvent{
		ID:        "ev-parent",
		HostID:    "WS-01",
		Type:      EventTypeProcess,
		Timestamp: base,
		Process: &ProcessInfo{
			PID:         5000,
			PPID:        1200,
			Name:        "WINWORD.EXE",
			Path:        `C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`,
			CommandLine: `"WINWORD.EXE" /n "C:\Users\alice\Downloads\q4.docm"`,
		},
	}
	parentTree := tr.Observe(parent)
	if parentTree == "" {
		t.Fatal("expected non-empty tree_id for parent process")
	}

	child := &NormalizedEvent{
		ID:        "ev-child",
		HostID:    "WS-01",
		Type:      EventTypeProcess,
		Timestamp: base.Add(2 * time.Second),
		Process: &ProcessInfo{
			PID:         5050,
			PPID:        5000,
			Name:        "cmd.exe",
			Path:        `C:\Windows\System32\cmd.exe`,
			CommandLine: `cmd.exe /c hostname`,
		},
	}
	childTree := tr.Observe(child)
	if childTree != parentTree {
		t.Fatalf("expected child to inherit parent tree_id %q, got %q", parentTree, childTree)
	}
	if got := child.EnrichedData["parent_command_line"]; got != parent.Process.CommandLine {
		t.Fatalf("expected parent_command_line=%q, got %v", parent.Process.CommandLine, got)
	}

	netEv := &NormalizedEvent{
		ID:        "ev-net",
		HostID:    "WS-01",
		Type:      EventTypeNetwork,
		Timestamp: base.Add(4 * time.Second),
		Network: &NetworkInfo{
			PID:     5050,
			DstIP:   "198.51.100.25",
			DstPort: 443,
		},
	}
	if netTree := tr.Observe(netEv); netTree != parentTree {
		t.Fatalf("expected network event on child PID to inherit tree_id %q, got %q", parentTree, netTree)
	}
}

func TestSequenceCorrelator_TreeIsolationAndNewChains(t *testing.T) {
	sc := NewSequenceCorrelator()
	base := time.Now().UTC()

	// 1. Unrelated whoami (PID 4100) + Chrome HTTPS (PID 1820) must NOT fire seq-discovery-exfil
	sc.Evaluate(&NormalizedEvent{
		ID: "b1", HostID: "WS-DEV", Type: EventTypeProcess, Timestamp: base,
		Process: &ProcessInfo{PID: 4100, PPID: 4000, Name: "whoami.exe", ParentName: "pwsh.exe"},
	})
	if m := sc.Evaluate(&NormalizedEvent{
		ID: "b2", HostID: "WS-DEV", Type: EventTypeNetwork, Timestamp: base.Add(5 * time.Second),
		Network: &NetworkInfo{PID: 1820, ProcessName: "chrome.exe", DstIP: "142.250.184.14", DstPort: 443, DstAddr: netip.MustParseAddr("142.250.184.14")},
	}); len(m) != 0 {
		t.Fatalf("expected 0 sequence matches for unrelated PIDs, got %+v", m)
	}

	// 2. Recon burst: 3 distinct discovery tools under same non-root PPID within 60s -> fires seq-recon-burst
	sc.Evaluate(&NormalizedEvent{
		ID: "r1", HostID: "WS-ATK", Type: EventTypeProcess, Timestamp: base,
		Process: &ProcessInfo{PID: 7001, PPID: 7000, Name: "whoami.exe", ParentName: "cmd.exe"},
	})
	sc.Evaluate(&NormalizedEvent{
		ID: "r2", HostID: "WS-ATK", Type: EventTypeProcess, Timestamp: base.Add(2 * time.Second),
		Process: &ProcessInfo{PID: 7002, PPID: 7000, Name: "nltest.exe", ParentName: "cmd.exe"},
	})
	reconMatches := sc.Evaluate(&NormalizedEvent{
		ID: "r3", HostID: "WS-ATK", Type: EventTypeProcess, Timestamp: base.Add(4 * time.Second),
		Process: &ProcessInfo{PID: 7003, PPID: 7000, Name: "dsquery.exe", ParentName: "cmd.exe"},
	})
	if len(reconMatches) != 1 || reconMatches[0].RuleID != "seq-recon-burst" {
		t.Fatalf("expected seq-recon-burst, got %+v", reconMatches)
	}

	// 3. Temp executable initiating external egress -> fires seq-temp-exec-egress
	sc.Evaluate(&NormalizedEvent{
		ID: "t1", HostID: "WS-EGRESS", Type: EventTypeProcess, Timestamp: base,
		Process: &ProcessInfo{PID: 8800, PPID: 4200, Name: "agent_sync.exe", Path: `C:\Users\Public\agent_sync.exe`, ParentName: "cmd.exe"},
	})
	egressMatches := sc.Evaluate(&NormalizedEvent{
		ID: "t2", HostID: "WS-EGRESS", Type: EventTypeNetwork, Timestamp: base.Add(3 * time.Second),
		Network: &NetworkInfo{PID: 8800, ProcessName: `C:\Users\Public\agent_sync.exe`, DstIP: "198.51.100.88", DstPort: 8443, DstAddr: netip.MustParseAddr("198.51.100.88")},
	})
	if len(egressMatches) != 1 || egressMatches[0].RuleID != "seq-temp-exec-egress" {
		t.Fatalf("expected seq-temp-exec-egress, got %+v", egressMatches)
	}
}

func TestProcessTreeTracker_NetworkInheritsReportedParent(t *testing.T) {
	tr := NewProcessTreeTracker()
	base := time.Now()

	// Parent (meshagent) was already running before the agent attached, so it is
	// only reported via ProcessInfo.ParentName / ParentPath on the child bash event.
	procEv := &NormalizedEvent{
		ID:        "ev-bash",
		HostID:    "debian13",
		Type:      EventTypeProcess,
		Timestamp: base,
		Process: &ProcessInfo{
			PID:         31786,
			PPID:        1042,
			Name:        "bash",
			Path:        "/usr/bin/bash",
			CommandLine: "/usr/bin/bash",
			User:        "root",
			ParentName:  "meshagent",
			ParentPath:  "/usr/local/mesh_services/meshagent/meshagent",
		},
	}
	procTree := tr.Observe(procEv)
	if procTree == "" {
		t.Fatal("expected non-empty tree_id")
	}

	netEv := &NormalizedEvent{
		ID:        "ev-net-bash",
		HostID:    "debian13",
		Type:      EventTypeNetwork,
		Timestamp: base.Add(3 * time.Second),
		Network: &NetworkInfo{
			PID:         31786,
			ProcessName: "/usr/bin/bash",
			DstIP:       "57.129.98.79",
			DstPort:     443,
		},
	}
	if netTree := tr.Observe(netEv); netTree != procTree {
		t.Fatalf("expected network event tree_id %q, got %q", procTree, netTree)
	}
	if got := netEv.EnrichedData["parent_name"]; got != "meshagent" {
		t.Fatalf("expected parent_name=meshagent, got %v", got)
	}
	if got := netEv.EnrichedData["parent_path"]; got != "/usr/local/mesh_services/meshagent/meshagent" {
		t.Fatalf("expected parent_path, got %v", got)
	}
	if got := netEv.EnrichedData["process_path"]; got != "/usr/bin/bash" {
		t.Fatalf("expected process_path=/usr/bin/bash, got %v", got)
	}
	if got := netEv.EnrichedData["command_line"]; got != "/usr/bin/bash" {
		t.Fatalf("expected command_line=/usr/bin/bash, got %v", got)
	}
	if got := netEv.EnrichedData["user"]; got != "root" {
		t.Fatalf("expected user=root, got %v", got)
	}
	if got := netEv.EnrichedData["parent_pid"]; got != 1042 {
		t.Fatalf("expected parent_pid=1042, got %v", got)
	}
	if got := netEv.EnrichedData["lineage_chain"]; got != "meshagent(1042) -> bash(31786)" {
		t.Fatalf("expected lineage_chain 'meshagent(1042) -> bash(31786)', got %v", got)
	}
}
