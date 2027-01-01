package detection

import (
	"context"
	"testing"

	pb "sentinel/pkg/common"
)

func TestMasterEngine_RegistryRegression_MicrophoneCamera(t *testing.T) {
	t.Setenv("SIGMA_RULES_PATH", t.TempDir())
	m := NewMasterEngine()
	if err := m.Initialize(); err != nil {
		t.Fatal(err)
	}

	ev := &pb.Event{
		EventId:   "reg-fp-camera-1",
		HostId:    "host-win-1",
		EventType: pb.EventType_EVENT_TYPE_HASH,
		EventData: &pb.Event_Hash{Hash: &pb.HashEvent{
			FilePath:    `SOFTWARE\Microsoft\Windows Defender\microphone\Apps\Microsoft.WindowsCamera_8wekyb3d8bbwe`,
			ProcessName: `reg:set|critical||conhost.exe`,
			Pid:         277968,
		}},
	}

	alerts, err := m.EvaluateEventWithContext(context.Background(), ev, "windows", map[string]interface{}{
		"activity_class": "legitimate",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Sigma edr-017 must NOT fire on Defender privacy/capability subkey.
	for _, a := range alerts {
		if a.RuleID == "edr-017" {
			t.Fatalf("edr-017 must not fire on Windows Defender microphone AppX path: %+v", a)
		}
	}

	if len(alerts) != 1 || alerts[0].RuleID != "registry/set" {
		t.Fatalf("expected single informational registry/set event, got %+v", alerts)
	}
	a := alerts[0]
	if a.Severity != "informational" {
		t.Fatalf("severity = %q, want informational", a.Severity)
	}
	if a.EventData["semantic_category"] != "privacy_capability_candidate" {
		t.Fatalf("semantic_category = %v, want privacy_capability_candidate", a.EventData["semantic_category"])
	}
	if a.EventData["persistence"] != false {
		t.Fatalf("persistence = %v, want false", a.EventData["persistence"])
	}
	if a.EventData["attribution_verified"] != false {
		t.Fatalf("attribution_verified = %v, want false", a.EventData["attribution_verified"])
	}
	if len(a.MitreTechniques) != 0 {
		t.Fatalf("mitre_techniques = %v, want empty", a.MitreTechniques)
	}
	if a.EventData["target_object"] != ev.GetHash().FilePath {
		t.Fatalf("original target_object telemetry was not preserved: %v", a.EventData["target_object"])
	}
}

func TestMasterEngine_RegistryRealDefenderTamperingStillDetected(t *testing.T) {
	t.Setenv("SIGMA_RULES_PATH", t.TempDir())
	m := NewMasterEngine()
	if err := m.Initialize(); err != nil {
		t.Fatal(err)
	}

	ev := &pb.Event{
		EventId:   "reg-tp-def-1",
		HostId:    "host-win-1",
		EventType: pb.EventType_EVENT_TYPE_HASH,
		EventData: &pb.Event_Hash{Hash: &pb.HashEvent{
			FilePath:    `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Temp`,
			ProcessName: `reg:set|critical|C:\Temp|powershell.exe`,
			Pid:         5555,
		}},
	}

	alerts, err := m.EvaluateEventWithContext(context.Background(), ev, "windows", map[string]interface{}{
		"has_exclusion_added":   true,
		"has_suspicious_script": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	foundSigma := false
	foundRegCritical := false
	for _, a := range alerts {
		if a.RuleID == "edr-017" {
			foundSigma = true
		}
		if a.RuleID == "registry/set" && a.Severity == "critical" {
			foundRegCritical = true
		}
	}
	if !foundSigma || !foundRegCritical {
		t.Fatalf("expected both edr-017 and critical registry/set alerts, got %+v", alerts)
	}
}

func TestMasterEngine_RegistryInternalAndDefenderSelfSuppressed(t *testing.T) {
	t.Setenv("SIGMA_RULES_PATH", t.TempDir())
	m := NewMasterEngine()
	if err := m.Initialize(); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		path string
		proc string
		op   string
	}{
		{"MsMpEng SpyNet", `SOFTWARE\Microsoft\Windows Defender\SpyNet`, "MsMpEng.exe", "set"},
		{"MsMpEng IFEO DefenderAgentScan", `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\DefenderAgentScan.exe`, "MsMpEng.exe", "set"},
		{"svchost Features SCC", `SOFTWARE\Microsoft\Windows Defender\Features\SCC\Notification`, "svchost.exe", "set"},
		{"svchost FirewallRules", `REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`, "svchost.exe", "delete"},
		{"corrupted LSA FirewallRules", `REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Lsa\FirewallRules`, "svchost.exe", "delete"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := &pb.Event{
				EventId:   "reg-int-" + tc.name,
				HostId:    "host-win-1",
				EventType: pb.EventType_EVENT_TYPE_HASH,
				EventData: &pb.Event_Hash{Hash: &pb.HashEvent{
					FilePath:    tc.path,
					ProcessName: "reg:" + tc.op + "|high||" + tc.proc,
					Pid:         1234,
				}},
			}
			alerts, err := m.EvaluateEvent(context.Background(), ev, "windows")
			if err != nil {
				t.Fatal(err)
			}
			if len(alerts) != 0 {
				t.Fatalf("expected 0 alerts for %s, got %+v", tc.name, alerts)
			}
		})
	}
}
