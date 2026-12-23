package main

import (
	"context"
	"testing"
	"time"

	pb "sentinel/pkg/common"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/ingest"
	"sentinel/pkg/server/pipeline"
)

func TestSimulatedEventToProto(t *testing.T) {
	event, err := (&simulatedEvent{
		HostID: "host-9", EventType: "process",
		Process: &simulatedProcess{PID: 42, Name: "svch0st.exe", Path: `C:\Temp\svch0st.exe`, ParentName: "cmd.exe"},
	}).toProto()
	if err != nil {
		t.Fatal(err)
	}
	if event.EventType != pb.EventType_EVENT_TYPE_PROCESS || event.HostId != "host-9" ||
		event.EventId == "" || event.Timestamp == 0 {
		t.Fatalf("event = %+v", event)
	}
	if p := event.GetProcess(); p == nil || p.Name != "svch0st.exe" || p.Pid != 42 {
		t.Fatalf("process = %+v", event.GetProcess())
	}

	event, err = (&simulatedEvent{
		EventType: "network",
		Network:   &simulatedNetwork{RemoteAddress: "203.0.113.7", RemotePort: 4444, ProcessName: "powershell.exe"},
	}).toProto()
	if err != nil {
		t.Fatal(err)
	}
	if event.HostId != "simulator" {
		t.Errorf("host ID = %q, want the default", event.HostId)
	}
	if n := event.GetNetwork(); n == nil || n.RemotePort != 4444 {
		t.Fatalf("network = %+v", event.GetNetwork())
	}

	for name, payload := range map[string]*simulatedEvent{
		"unknown type":    {EventType: "registry"},
		"missing process": {EventType: "process"},
		"missing name":    {EventType: "process", Process: &simulatedProcess{}},
		"missing network": {EventType: "network"},
	} {
		if _, err := payload.toProto(); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

// SendHeartbeat used to panic (and kill the server) when the agent had
// registered without metadata and sent a status map.
func TestSendHeartbeat_WithoutMetadataDoesNotPanic(t *testing.T) {
	server := &Server{agents: map[string]*AgentInfo{
		"host-1": {HostID: "host-1", Metadata: nil},
	}}

	response, err := server.SendHeartbeat(context.Background(), &pb.Heartbeat{
		HostId: "host-1",
		Status: map[string]string{"status": "healthy", "uptime": "10m"},
	})
	if err != nil || !response.Success {
		t.Fatalf("heartbeat: %+v %v", response, err)
	}
	if got := server.agents["host-1"].Metadata["status"]; got != "healthy" {
		t.Errorf("metadata = %+v", server.agents["host-1"].Metadata)
	}
}

func TestAgentOS(t *testing.T) {
	server := &Server{agents: map[string]*AgentInfo{
		"win": {HostID: "win", OS: "windows"},
		"lin": {HostID: "lin", OS: "linux"},
	}}
	if got := server.agentOS("win"); got != "windows" {
		t.Errorf("agentOS(win) = %q", got)
	}
	if got := server.agentOS("unknown"); got != "" {
		t.Errorf("agentOS(unknown) = %q, want empty", got)
	}
}

func TestHeuristicAlertExplainsItself(t *testing.T) {
	event := &pipeline.NormalizedEvent{
		ID: "wire-event-id", HostID: "host-1", Timestamp: time.Now(), Score: 75,
		Process: &pipeline.ProcessInfo{Name: "svch0st.exe"},
		Factors: []pipeline.ScoreFactor{
			{Name: "lookalike_system_binary_name", Points: 50, Detail: "imitates svchost"},
			{Name: "execution_from_user_writable_dir", Points: 25, Detail: "runs from temp"},
		},
	}

	alert := ingest.HeuristicAlert(event, "high")
	if alert.EventID != "wire-event-id" || alert.Score != 75 || alert.Severity != "high" {
		t.Fatalf("alert = %+v", alert)
	}
	// Every factor is named, and the factors carry their ATT&CK tags
	// (lookalike -> T1036.005, user-writable dir -> T1036): the shared
	// defense-evasion tactic is added once, so 5 tags in total.
	if alert.DetectionMethod != "heuristic" || alert.Engine != detection.PipelineEngineName || len(alert.Tags) != 5 {
		t.Errorf("alert = %+v", alert)
	}
	for _, tag := range []string{
		"lookalike_system_binary_name", "execution_from_user_writable_dir",
		"attack.defense_evasion", "attack.t1036.005", "attack.t1036",
	} {
		found := false
		for _, got := range alert.Tags {
			if got == tag {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("tags %v does not include %q", alert.Tags, tag)
		}
	}
	if got := detection.ExtractMitreTechniques(alert.Tags); len(got) != 2 {
		t.Errorf("techniques = %v, want the two masquerading techniques", got)
	}
	if alert.RuleTitle == "" || alert.Description == "" {
		t.Error("the alert must explain why it fired")
	}
}
