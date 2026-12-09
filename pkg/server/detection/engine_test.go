package detection

import (
	"context"
	"testing"

	pb "sentinel/pkg/common"
)

func TestMasterEngine_EvaluateAgentYARAHit(t *testing.T) {
	engine := NewMasterEngine()
	event := &pb.Event{
		EventId:   "evt-yara-1",
		HostId:    "host-win-1",
		EventType: pb.EventType_EVENT_TYPE_HASH,
		Timestamp: 1700000000,
		EventData: &pb.Event_Hash{
			Hash: &pb.HashEvent{
				FilePath:    `C:\Users\victim\Downloads\evil.exe`,
				Sha256:      "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
				FileSize:    4096,
				ProcessName: "yara:Multi_EICAR_ac8f42d6|critical|Multi.EICAR.Not-a-virus",
				Pid:         4242,
			},
		},
	}

	alerts, err := engine.EvaluateEvent(context.Background(), event, "windows")
	if err != nil {
		t.Fatalf("EvaluateEvent: %v", err)
	}
	if len(alerts) != 1 {
		t.Fatalf("got %d alerts, want 1", len(alerts))
	}
	a := alerts[0]
	if a.RuleID != "yara/Multi_EICAR_ac8f42d6" {
		t.Errorf("RuleID = %q", a.RuleID)
	}
	if a.Severity != "critical" {
		t.Errorf("Severity = %q, want critical", a.Severity)
	}
	if a.DetectionMethod != "yara" || a.Source != "agent_yara" {
		t.Errorf("DetectionMethod=%q Source=%q", a.DetectionMethod, a.Source)
	}
	if a.EventData["file_path"] != `C:\Users\victim\Downloads\evil.exe` {
		t.Errorf("EventData file_path = %v", a.EventData["file_path"])
	}
}
