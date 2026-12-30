package pipeline

import (
	"net/netip"
	"testing"
	"time"

	"sentinel/pkg/common"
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
			PID:     101,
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

func TestSequenceCorrelator_DropperContextualChecks(t *testing.T) {
	base := time.Now().UTC()
	tiWorkerPath := `C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.26100.10248_none_51ad9cac74a02bdd\TiWorker.exe`
	tiWorkerSHA := "f7826d4e25dc1b179d538874fb74a4ef3e9d6e0789ee4623c4a301c0a55844fe"

	// 1. Legitimate TiWorker.exe in WinSxS with svchost.exe parent, -Embedding, valid Microsoft catalog signature -> 0 alerts
	{
		sc := NewSequenceCorrelator()
		meta, _ := common.EncodeFileDropMetadata(common.FileDropMetadata{
			CreatorImage:  `C:\Windows\System32\svchost.exe`,
			CreatorPID:    1468,
			SigChecked:    true,
			SignedValid:   true,
			CatalogSigned: true,
			Signer:        "Microsoft Corporation",
		})
		sc.Evaluate(&NormalizedEvent{
			ID: "d1", HostID: "CASA", Type: EventTypeHash, Timestamp: base,
			Hash: &HashInfo{FilePath: tiWorkerPath, SHA256: tiWorkerSHA, ProcessName: meta},
		})
		matches := sc.Evaluate(&NormalizedEvent{
			ID: "p1", HostID: "CASA", Type: EventTypeProcess, Timestamp: base.Add(15 * time.Second),
			Process: &ProcessInfo{
				PID: 18416, PPID: 1468, Name: "TiWorker.exe", Path: tiWorkerPath,
				CommandLine: tiWorkerPath + " -Embedding",
				ParentName:  "svchost.exe", ParentPath: `C:\Windows\System32\svchost.exe`,
				Hash: tiWorkerSHA,
			},
		})
		if len(matches) != 0 {
			t.Fatalf("expected 0 alerts for legitimate signed TiWorker.exe, got %+v", matches)
		}
	}

	// 2. Legitimate TiWorker.exe in WinSxS with svchost.exe parent on legacy agent (no signature metadata) -> 0 alerts
	{
		sc := NewSequenceCorrelator()
		sc.Evaluate(&NormalizedEvent{
			ID: "d2", HostID: "CASA", Type: EventTypeHash, Timestamp: base,
			Hash: &HashInfo{FilePath: tiWorkerPath, SHA256: tiWorkerSHA},
		})
		matches := sc.Evaluate(&NormalizedEvent{
			ID: "p2", HostID: "CASA", Type: EventTypeProcess, Timestamp: base.Add(15 * time.Second),
			Process: &ProcessInfo{
				PID: 18416, PPID: 1468, Name: "TiWorker.exe", Path: tiWorkerPath,
				CommandLine: tiWorkerPath + " -Embedding",
				ParentName:  "svchost.exe", ParentPath: `C:\Windows\System32\svchost.exe`,
				Hash: tiWorkerSHA,
			},
		})
		if len(matches) != 0 {
			t.Fatalf("expected 0 alerts for legacy-agent TiWorker.exe in WinSxS, got %+v", matches)
		}
	}

	// 3. Tampered TiWorker.exe in WinSxS with invalid signature -> critical, score >= 95
	{
		sc := NewSequenceCorrelator()
		badMeta, _ := common.EncodeFileDropMetadata(common.FileDropMetadata{
			SigChecked:  true,
			SignedValid: false,
		})
		sc.Evaluate(&NormalizedEvent{
			ID: "d3", HostID: "CASA", Type: EventTypeHash, Timestamp: base,
			Hash: &HashInfo{FilePath: tiWorkerPath, SHA256: tiWorkerSHA, ProcessName: badMeta},
		})
		matches := sc.Evaluate(&NormalizedEvent{
			ID: "p3", HostID: "CASA", Type: EventTypeProcess, Timestamp: base.Add(10 * time.Second),
			Process: &ProcessInfo{
				PID: 18417, PPID: 1468, Name: "TiWorker.exe", Path: tiWorkerPath,
				CommandLine: tiWorkerPath + " -Embedding",
				ParentName:  "svchost.exe", ParentPath: `C:\Windows\System32\svchost.exe`,
			},
		})
		if len(matches) != 1 || matches[0].Severity != "critical" || matches[0].Score < 95 {
			t.Fatalf("expected critical (score>=95) for tampered TiWorker.exe, got %+v", matches)
		}
	}

	// 4. TiWorker.exe dropped & executed from Temp -> fires high/critical with attack.t1204
	{
		sc := NewSequenceCorrelator()
		tempPath := `C:\Users\bob\Temp\TiWorker.exe`
		sc.Evaluate(&NormalizedEvent{
			ID: "d4", HostID: "CASA", Type: EventTypeHash, Timestamp: base,
			Hash: &HashInfo{FilePath: tempPath, SHA256: tiWorkerSHA},
		})
		matches := sc.Evaluate(&NormalizedEvent{
			ID: "p4", HostID: "CASA", Type: EventTypeProcess, Timestamp: base.Add(10 * time.Second),
			Process: &ProcessInfo{
				PID: 9991, PPID: 1200, Name: "TiWorker.exe", Path: tempPath,
				ParentName: "explorer.exe",
			},
		})
		if len(matches) != 1 || (matches[0].Severity != "high" && matches[0].Severity != "critical") {
			t.Fatalf("expected high/critical for Temp TiWorker.exe, got %+v", matches)
		}
		hasT1204 := false
		for _, tag := range matches[0].MitreTags {
			if tag == "attack.t1204" {
				hasT1204 = true
			}
		}
		if !hasT1204 {
			t.Fatalf("expected attack.t1204 for user-writable execution, got %v", matches[0].MitreTags)
		}
	}

	// 5. TiWorker.exe in WinSxS spawned by powershell.exe -> fires seq-dropper-exec
	{
		sc := NewSequenceCorrelator()
		sc.Evaluate(&NormalizedEvent{
			ID: "d5", HostID: "CASA", Type: EventTypeHash, Timestamp: base,
			Hash: &HashInfo{FilePath: tiWorkerPath, SHA256: tiWorkerSHA},
		})
		matches := sc.Evaluate(&NormalizedEvent{
			ID: "p5", HostID: "CASA", Type: EventTypeProcess, Timestamp: base.Add(10 * time.Second),
			Process: &ProcessInfo{
				PID: 9992, PPID: 3333, Name: "TiWorker.exe", Path: tiWorkerPath,
				ParentName: "powershell.exe",
			},
		})
		if len(matches) != 1 || matches[0].RuleID != "seq-dropper-exec" {
			t.Fatalf("expected seq-dropper-exec for powershell->TiWorker.exe, got %+v", matches)
		}
	}

	// 6. Non-servicing executable in Program Files launched by services.exe -> tags attack.t1569.002 (NOT T1204)
	{
		sc := NewSequenceCorrelator()
		svcPath := `C:\Program Files\Custom\svc.exe`
		sc.Evaluate(&NormalizedEvent{
			ID: "d6", HostID: "CASA", Type: EventTypeHash, Timestamp: base,
			Hash: &HashInfo{FilePath: svcPath, SHA256: tiWorkerSHA},
		})
		matches := sc.Evaluate(&NormalizedEvent{
			ID: "p6", HostID: "CASA", Type: EventTypeProcess, Timestamp: base.Add(10 * time.Second),
			Process: &ProcessInfo{
				PID: 5500, PPID: 700, Name: "svc.exe", Path: svcPath,
				ParentName: "services.exe", ParentPath: `C:\Windows\System32\services.exe`,
			},
		})
		if len(matches) != 1 {
			t.Fatalf("expected 1 match for Program Files service exec, got %+v", matches)
		}
		hasT1569 := false
		hasT1204 := false
		for _, tag := range matches[0].MitreTags {
			if tag == "attack.t1569.002" {
				hasT1569 = true
			}
			if tag == "attack.t1204" {
				hasT1204 = true
			}
		}
		if !hasT1569 || hasT1204 {
			t.Fatalf("expected attack.t1569.002 and not attack.t1204, got %v", matches[0].MitreTags)
		}
	}

	// 7. Synthetic reg:/fim:deleted hash events matching exe path -> 0 alerts
	{
		sc := NewSequenceCorrelator()
		sc.Evaluate(&NormalizedEvent{
			ID: "d7a", HostID: "CASA", Type: EventTypeHash, Timestamp: base,
			Hash: &HashInfo{FilePath: `C:\Temp\tool.exe`, ProcessName: "reg:set|medium|val"},
		})
		sc.Evaluate(&NormalizedEvent{
			ID: "d7b", HostID: "CASA", Type: EventTypeHash, Timestamp: base,
			Hash: &HashInfo{FilePath: `C:\Temp\tool.exe`, ProcessName: "fim:deleted|high|abc"},
		})
		matches := sc.Evaluate(&NormalizedEvent{
			ID: "p7", HostID: "CASA", Type: EventTypeProcess, Timestamp: base.Add(5 * time.Second),
			Process: &ProcessInfo{PID: 7777, Name: "tool.exe", Path: `C:\Temp\tool.exe`},
		})
		if len(matches) != 0 {
			t.Fatalf("expected 0 alerts from synthetic reg:/fim:deleted events, got %+v", matches)
		}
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
