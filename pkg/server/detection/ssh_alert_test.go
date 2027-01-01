package detection

import (
	"context"
	"testing"

	pb "sentinel/pkg/common"
)

func TestSSHConnectionAlerts(t *testing.T) {
	eng := NewMasterEngine()

	// Inbound public SSH -> high alert
	inEv := &pb.Event{
		EventId: "ssh-in-1", HostId: "lnx-01", EventType: pb.EventType_EVENT_TYPE_NETWORK,
		EventData: &pb.Event_Network{Network: &pb.NetworkEvent{
			Protocol: "TCP", LocalAddress: "10.0.0.5", LocalPort: 22,
			RemoteAddress: "198.51.100.25", RemotePort: 54321, State: "ESTABLISHED", Pid: 900, ProcessName: "sshd",
		}},
	}
	alerts, err := eng.EvaluateEvent(context.Background(), inEv, "linux")
	if err != nil || len(alerts) != 1 || alerts[0].RuleID != "ssh/inbound_connection" || alerts[0].Severity != "high" {
		t.Fatalf("expected high ssh/inbound_connection alert, got err=%v alerts=%+v", err, alerts)
	}

	// Outbound private SSH -> medium alert
	outEv := &pb.Event{
		EventId: "ssh-out-1", HostId: "ws-01", EventType: pb.EventType_EVENT_TYPE_NETWORK,
		EventData: &pb.Event_Network{Network: &pb.NetworkEvent{
			Protocol: "TCP", LocalAddress: "10.0.0.10", LocalPort: 52000,
			RemoteAddress: "10.0.0.50", RemotePort: 22, State: "ESTABLISHED", Pid: 1200, ProcessName: "ssh.exe",
		}},
	}
	alerts, err = eng.EvaluateEvent(context.Background(), outEv, "windows")
	if err != nil || len(alerts) != 1 || alerts[0].RuleID != "ssh/outbound_connection" || alerts[0].Severity != "medium" {
		t.Fatalf("expected medium ssh/outbound_connection alert, got err=%v alerts=%+v", err, alerts)
	}

	// LISTEN socket must be ignored
	listenEv := &pb.Event{
		EventId: "ssh-listen", HostId: "lnx-01", EventType: pb.EventType_EVENT_TYPE_NETWORK,
		EventData: &pb.Event_Network{Network: &pb.NetworkEvent{
			Protocol: "TCP", LocalAddress: "0.0.0.0", LocalPort: 22,
			RemoteAddress: "0.0.0.0", RemotePort: 0, State: "LISTEN", Pid: 900, ProcessName: "sshd",
		}},
	}
	if a, _ := eng.EvaluateEvent(context.Background(), listenEv, "linux"); len(a) != 0 {
		t.Fatalf("expected LISTEN socket ignored, got %+v", a)
	}

	// Loopback must be ignored
	loEv := &pb.Event{
		EventId: "ssh-lo", HostId: "lnx-01", EventType: pb.EventType_EVENT_TYPE_NETWORK,
		EventData: &pb.Event_Network{Network: &pb.NetworkEvent{
			Protocol: "TCP", LocalAddress: "127.0.0.1", LocalPort: 22,
			RemoteAddress: "127.0.0.1", RemotePort: 55555, State: "ESTABLISHED", Pid: 900, ProcessName: "sshd",
		}},
	}
	if a, _ := eng.EvaluateEvent(context.Background(), loEv, "linux"); len(a) != 0 {
		t.Fatalf("expected loopback SSH ignored, got %+v", a)
	}

	// Toggle off suppresses alerts
	eng.SetSSHAlertsEnabled(false)
	if a, _ := eng.EvaluateEvent(context.Background(), inEv, "linux"); len(a) != 0 {
		t.Fatalf("expected SSH alerts suppressed when disabled, got %+v", a)
	}
	eng.SetSSHAlertsEnabled(true)

	// Teardown TCP states must be ignored
	for _, st := range []string{"FIN_WAIT_1", "FIN_WAIT_2", "CLOSE_WAIT", "LAST_ACK", "CLOSING", "CLOSED", "TIME_WAIT"} {
		ev := &pb.Event{
			EventId: "ssh-close-" + st, HostId: "ws-01", EventType: pb.EventType_EVENT_TYPE_NETWORK,
			EventData: &pb.Event_Network{Network: &pb.NetworkEvent{
				Protocol: "TCP", LocalAddress: "10.0.0.10", LocalPort: 52000,
				RemoteAddress: "74.161.79.192", RemotePort: 22, State: st, Pid: 0, ProcessName: "unknown",
			}},
		}
		if a, _ := eng.EvaluateEvent(context.Background(), ev, "windows"); len(a) != 0 {
			t.Fatalf("expected %s SSH socket ignored, got %+v", st, a)
		}
	}

	// RFC 6598 CGNAT (Tailscale) treated as medium, not high
	cgnatEv := &pb.Event{
		EventId: "ssh-cgnat", HostId: "ws-01", EventType: pb.EventType_EVENT_TYPE_NETWORK,
		EventData: &pb.Event_Network{Network: &pb.NetworkEvent{
			Protocol: "TCP", LocalAddress: "100.64.0.1", LocalPort: 22,
			RemoteAddress: "100.121.68.186", RemotePort: 55000, State: "ESTABLISHED", Pid: 900, ProcessName: `C:\Windows\System32\OpenSSH\sshd.exe`,
		}},
	}
	if a, _ := eng.EvaluateEvent(context.Background(), cgnatEv, "windows"); len(a) != 1 || a[0].Severity != "medium" {
		t.Fatalf("expected medium severity for CGNAT SSH, got %+v", a)
	}

	// Routine Git outbound SSH lowered to low
	gitEv := &pb.Event{
		EventId: "ssh-git", HostId: "ws-01", EventType: pb.EventType_EVENT_TYPE_NETWORK,
		EventData: &pb.Event_Network{Network: &pb.NetworkEvent{
			Protocol: "TCP", LocalAddress: "192.168.1.10", LocalPort: 55100,
			RemoteAddress: "20.208.89.80", RemotePort: 22, State: "ESTABLISHED", Pid: 1500, ProcessName: `C:\Program Files\Git\usr\bin\ssh.exe`,
		}},
	}
	if a, _ := eng.EvaluateEvent(context.Background(), gitEv, "windows"); len(a) != 1 || a[0].Severity != "low" {
		t.Fatalf("expected low severity for Git outbound SSH, got %+v", a)
	}
}
