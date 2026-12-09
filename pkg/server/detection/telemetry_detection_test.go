package detection

import (
	"context"
	"testing"

	pb "sentinel/pkg/common"
)

func TestMasterEngine_FIMRegistryDNSAndScriptBlock(t *testing.T) {
	t.Setenv("SIGMA_RULES_PATH", t.TempDir())
	m := NewMasterEngine()
	if err := m.Initialize(); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	// 1. FIM event
	fimEv := &pb.Event{
		EventId:   "fim-1",
		HostId:    "host-1",
		EventType: pb.EventType_EVENT_TYPE_HASH,
		EventData: &pb.Event_Hash{Hash: &pb.HashEvent{
			FilePath:    "/etc/ld.so.preload",
			Sha256:      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			ProcessName: "fim:created|critical|",
		}},
	}
	alerts, err := m.EvaluateEvent(ctx, fimEv, "linux")
	if err != nil || len(alerts) != 1 || alerts[0].RuleID != "fim/created" || alerts[0].Severity != "critical" {
		t.Fatalf("unexpected FIM alerts: %+v (err=%v)", alerts, err)
	}

	// 2. Registry event (triggers both Sigma edr-017 and agent_registry alert)
	regEv := &pb.Event{
		EventId:   "reg-1",
		HostId:    "host-1",
		EventType: pb.EventType_EVENT_TYPE_HASH,
		EventData: &pb.Event_Hash{Hash: &pb.HashEvent{
			FilePath:    `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Evil`,
			ProcessName: `reg:set|high|C:\Temp\evil.exe`,
			Pid:         444,
		}},
	}
	alerts, err = m.EvaluateEvent(ctx, regEv, "windows")
	if err != nil || len(alerts) < 2 {
		t.Fatalf("expected Sigma + registry alert, got %+v (err=%v)", alerts, err)
	}

	// 3. DNS query event (triggers edr-016)
	dnsEv := &pb.Event{
		EventId:   "dns-1",
		HostId:    "host-1",
		EventType: pb.EventType_EVENT_TYPE_NETWORK,
		EventData: &pb.Event_Network{Network: &pb.NetworkEvent{
			Protocol:      "dns",
			RemoteAddress: "abc123.trycloudflare.com",
			State:         "QUERY",
			Pid:           555,
			ProcessName:   "powershell.exe",
		}},
	}
	alerts, err = m.EvaluateEvent(ctx, dnsEv, "windows")
	if err != nil || len(alerts) != 1 || alerts[0].RuleID != "edr-016" {
		t.Fatalf("expected edr-016 DNS alert, got %+v (err=%v)", alerts, err)
	}

	// 4. PowerShell ScriptBlock 4104 (triggers edr-018)
	psEv := &pb.Event{
		EventId:   "ps-1",
		HostId:    "host-1",
		EventType: pb.EventType_EVENT_TYPE_PROCESS,
		EventData: &pb.Event_Process{Process: &pb.ProcessEvent{
			Pid:         666,
			Name:        "powershell_scriptblock",
			Path:        `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
			CommandLine: `[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')`,
		}},
	}
	alerts, err = m.EvaluateEvent(ctx, psEv, "windows")
	if err != nil {
		t.Fatal(err)
	}
	foundPS := false
	for _, a := range alerts {
		if a.RuleID == "edr-018" {
			foundPS = true
		}
	}
	if !foundPS {
		t.Fatalf("expected edr-018 PS ScriptBlock alert in %+v", alerts)
	}
}
