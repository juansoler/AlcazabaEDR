package detection

import (
	"context"
	"testing"

	pb "sentinel/pkg/common"
)

func TestYaraEngine_OSFiltering(t *testing.T) {
	// Create engine manually to avoid file loading in unit test
	y := NewYaraEngine()

	// Add test rules manually
	y.rules = []YaraRule{
		{
			Name:     "WindowsRule",
			RuleText: "rule WindowsRule { strings: $a = \"bad_win\" condition: $a }",
			OS:       []string{"windows"},
			Category: "process_creation",
			Severity: "high",
		},
		{
			Name:     "LinuxRule",
			RuleText: "rule LinuxRule { strings: $a = \"bad_linux\" condition: $a }",
			OS:       []string{"linux"},
			Category: "process_creation",
			Severity: "high",
		},
		{
			Name:     "AllOSRule",
			RuleText: "rule AllOSRule { strings: $a = \"common_bad\" condition: $a }",
			OS:       []string{}, // Empty means all
			Category: "process_creation",
			Severity: "medium",
		},
	}

	tests := []struct {
		name            string
		agentOS         string
		eventData       *pb.ProcessEvent
		expectedMatches []string
	}{
		{
			name:            "Windows Agent - Windows Rule Match",
			agentOS:         "windows",
			eventData:       &pb.ProcessEvent{Name: "bad_win.exe", CommandLine: "bad_win"},
			expectedMatches: []string{"WindowsRule"},
		},
		{
			name:            "Linux Agent - Windows Rule Should Not Match",
			agentOS:         "linux",
			eventData:       &pb.ProcessEvent{Name: "bad_win.exe", CommandLine: "bad_win"},
			expectedMatches: []string{},
		},
		{
			name:            "Linux Agent - Linux Rule Match",
			agentOS:         "linux",
			eventData:       &pb.ProcessEvent{Name: "bad_linux", CommandLine: "bad_linux"},
			expectedMatches: []string{"LinuxRule"},
		},
		{
			name:            "Windows Agent - Common Rule Match",
			agentOS:         "windows",
			eventData:       &pb.ProcessEvent{Name: "common_bad.exe", CommandLine: "common_bad"},
			expectedMatches: []string{"AllOSRule"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event := &pb.Event{
				EventId:   "test-id",
				HostId:    "test-host",
				EventType: pb.EventType_EVENT_TYPE_PROCESS,
				EventData: &pb.Event_Process{Process: tt.eventData},
			}

			alerts, err := y.EvaluateEvent(context.Background(), event, tt.agentOS)
			if err != nil {
				t.Fatalf("EvaluateEvent failed: %v", err)
			}

			// Check if we got expected matches
			if len(alerts) != len(tt.expectedMatches) {
				t.Errorf("Expected %d matches, got %d", len(tt.expectedMatches), len(alerts))
			}

			for _, expected := range tt.expectedMatches {
				found := false
				for _, alert := range alerts {
					if alert.RuleID == expected {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("Expected rule %s to match, but it didn't", expected)
				}
			}
		})
	}
}
