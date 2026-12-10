package detection

import (
	"context"
	"testing"
	"time"

	"sentinel/pkg/common"
	pb "sentinel/pkg/common"
)

func TestMasterEngine_EvaluatesBehaviorPayloadAndIgnoresSigmaFileRules(t *testing.T) {
	eng := NewMasterEngine()
	if err := eng.Initialize(); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}

	encoded, err := common.EncodeBehaviorPayload(common.BehaviorPayload{
		Kind:            common.BehaviorEntropyBurst,
		PID:             3210,
		ProcessName:     "locker.exe",
		ProcessPath:     `C:\Users\bob\Temp\locker.exe`,
		SHA256:          "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		RiskScore:       90,
		Severity:        "critical",
		FilesAffected:   18,
		DirsAffected:    4,
		AvgEntropyDelta: 2.75,
		AutoSuspended:   true,
		Timestamp:       time.Now().Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	ev := &pb.Event{
		EventId:   "beh-test-1",
		HostId:    "host-1",
		EventType: pb.EventType_EVENT_TYPE_HASH,
		Timestamp: time.Now().Unix(),
		EventData: &pb.Event_Hash{Hash: &pb.HashEvent{
			FilePath:    `C:\Users\bob\Temp\locker.exe`,
			ProcessName: encoded,
			Pid:         3210,
			Timestamp:   time.Now().Unix(),
		}},
	}

	alerts, err := eng.EvaluateEvent(context.Background(), ev, "windows")
	if err != nil {
		t.Fatalf("EvaluateEvent failed: %v", err)
	}
	if len(alerts) != 1 {
		t.Fatalf("expected 1 behavior alert, got %d (%+v)", len(alerts), alerts)
	}
	a := alerts[0]
	if a.RuleID != "behavior/entropy_burst" || a.Severity != "critical" || a.Score != 90 {
		t.Fatalf("unexpected alert: %+v", a)
	}
	if a.EventData["avg_entropy_delta"] != 2.75 || a.EventData["auto_suspended"] != true {
		t.Fatalf("missing behavior eventData fields: %+v", a.EventData)
	}
}
