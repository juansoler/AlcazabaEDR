package detection

import (
	"context"
	"fmt"
	"testing"

	pb "sentinel/pkg/common"
	"sentinel/pkg/server/enrichment"
)

func TestIOCEngineDisabledRaisesNothing(t *testing.T) {
	matcher := &fakeIOCMatcher{}
	engine := NewIOCEngine(matcher)
	engine.Disable()

	alerts := engine.EvaluateEvent(context.Background(), &pb.Event{})
	if len(alerts) != 0 {
		t.Fatalf("disabled IOC engine must raise nothing, got %d alerts", len(alerts))
	}
}

func TestIOCEngineNoMatcherRaisesNothing(t *testing.T) {
	engine := NewIOCEngine(nil)
	alerts := engine.EvaluateEvent(context.Background(), &pb.Event{})
	if len(alerts) != 0 {
		t.Fatalf("nil matcher must raise nothing, got %d alerts", len(alerts))
	}
}

func TestIOCEngineNoHashRaisesNothing(t *testing.T) {
	engine := NewIOCEngine(&fakeIOCMatcher{})
	alerts := engine.EvaluateEvent(context.Background(), &pb.Event{})
	if len(alerts) != 0 {
		t.Fatalf("event without hash must raise nothing, got %d alerts", len(alerts))
	}
}

func TestIOCEngineMatchesProcessHash(t *testing.T) {
	const malicious = "9f86d081884c7d659a2feaa0c55ad015a3bf4f8a58f6f8d0a3b1f6a9e5d0c7f2"
	matcher := &fakeIOCMatcher{byHash: map[string]enrichment.IOC{
		malicious: {IOCID: "threatfox-abc-1", IndicatorType: "file", IndicatorValue: malicious},
	}}
	engine := NewIOCEngine(matcher)
	engine.Enable()

	alerts := engine.EvaluateEvent(context.Background(), iocProcessEvent("host-1", malicious))
	if len(alerts) != 1 {
		t.Fatalf("want 1 alert for a matching process hash, got %d", len(alerts))
	}
	a := alerts[0]
	if a.RuleID != "threatfox/threatfox-abc-1" {
		t.Fatalf("RuleID = %s, want threatfox/threatfox-abc-1", a.RuleID)
	}
	if a.Source != enrichment.SourceThreatFox {
		t.Fatalf("Source = %q, want %q", a.Source, enrichment.SourceThreatFox)
	}
	if a.IOCType != "file" || a.IOCValue != malicious {
		t.Fatalf("IOC = %q/%s, want file/%s", a.IOCType, a.IOCValue, malicious)
	}
	if a.DetectionMethod != "ioc" || a.DetectionType != "file_hash" {
		t.Fatalf("method/type = %q/%s, want ioc/file_hash", a.DetectionMethod, a.DetectionType)
	}
	if a.Engine != IOCEngineName || a.EngineVersion != IOCEngineVersion {
		t.Fatalf("engine = %s/%s, want %s/%s", a.Engine, a.EngineVersion, IOCEngineName, IOCEngineVersion)
	}
	if a.HostID != "host-1" {
		t.Fatalf("HostID = %q, want host-1", a.HostID)
	}
	if fmt.Sprintf("%s", a.Description) == "" {
		t.Fatal("description must be set")
	}
}

func TestIOCEngineNonMaliciousHashRaisesNothing(t *testing.T) {
	matcher := &fakeIOCMatcher{byHash: map[string]enrichment.IOC{}}
	engine := NewIOCEngine(matcher)
	alerts := engine.EvaluateEvent(context.Background(), iocProcessEvent("host-1", "known-clean-hash"))
	if len(alerts) != 0 {
		t.Fatalf("non-malicious hash must raise nothing, got %d alerts", len(alerts))
	}
}

func TestIOCEngineMatchesHashEvent(t *testing.T) {
	const malicious = "9f86d081884c7d659a2feaa0c55ad015a3bf4f8a58f6f8d0a3b1f6a9e5d0c7f2"
	matcher := &fakeIOCMatcher{byHash: map[string]enrichment.IOC{malicious: {IOCID: "threatfox-def-2"}}}
	engine := NewIOCEngine(matcher)

	alerts := engine.EvaluateEvent(context.Background(), iocHashEvent("host-2", malicious))
	if len(alerts) != 1 {
		t.Fatalf("want 1 alert for a matching hash event, got %d", len(alerts))
	}
	if alerts[0].HostID != "host-2" {
		t.Fatalf("HostID = %q, want host-2", alerts[0].HostID)
	}
}

func TestIOCEngineCaseInsensitiveMatch(t *testing.T) {
	const malicious = "9F86D081884C7D659A2FEAA0C55AD015A3BF4F8A58F6F8D0A3B1F6A9E5D0C7F2"
	matcher := &fakeIOCMatcher{byHash: map[string]enrichment.IOC{
		"9f86d081884c7d659a2feaa0c55ad015a3bf4f8a58f6f8d0a3b1f6a9e5d0c7f2": {IOCID: "threatfox-ghi-3"},
	}}
	engine := NewIOCEngine(matcher)

	alerts := engine.EvaluateEvent(context.Background(), iocProcessEvent("host-3", malicious))
	if len(alerts) != 1 {
		t.Fatalf("want 1 alert for case-insensitive match, got %d", len(alerts))
	}
}

type fakeIOCMatcher struct {
	byHash map[string]enrichment.IOC
}

func (f *fakeIOCMatcher) MatchFileHash(hash string) (enrichment.IOC, bool) {
	ioc, ok := f.byHash[hash]
	return ioc, ok
}

// synthetic events

func iocProcessEvent(hostID, hash string) *pb.Event {
	return &pb.Event{
		EventId:   "evt-process-1",
		HostId:    hostID,
		EventType: pb.EventType_EVENT_TYPE_PROCESS,
		EventData: &pb.Event_Process{Process: &pb.ProcessEvent{
			Pid:         1234,
			Name:        "test.exe",
			Path:        "C:\\Windows\\Test\\test.exe",
			CommandLine: "cmd /c test",
			Hash:        hash,
		}},
	}
}

func iocHashEvent(hostID, sha256 string) *pb.Event {
	return &pb.Event{
		EventId:   "evt-hash-1",
		HostId:    hostID,
		EventType: pb.EventType_EVENT_TYPE_HASH,
		EventData: &pb.Event_Hash{Hash: &pb.HashEvent{
			FilePath: "C:\\Temp\\suspect.exe",
			Sha256:   sha256,
		}},
	}
}
