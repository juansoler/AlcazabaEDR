package main

import (
	"errors"
	"io"
	"testing"

	pb "sentinel/pkg/common"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/ingest"
	"sentinel/pkg/server/pipeline"
)

// newTestServer builds a Server wired exactly as main wires it: the real
// pipeline, the real detection engine (built-in rules only), an in-memory
// alert store and an in-memory event store.
func newTestServer(t *testing.T) (*Server, *memoryAlertSink, *memoryEventSink) {
	t.Helper()
	t.Setenv("SIGMA_RULES_PATH", t.TempDir())

	engine := detection.NewMasterEngine()
	if err := engine.Initialize(); err != nil {
		t.Fatal(err)
	}
	eventPipeline := pipeline.NewPipeline(pipeline.DefaultConfig())
	alertSink := &memoryAlertSink{}
	eventSink := &memoryEventSink{}
	alertService := detection.NewAlertService(alertSink, nil, detection.DefaultAlertServiceOptions())

	server := &Server{
		agents:          map[string]*AgentInfo{"host-A": {HostID: "host-A", OS: "windows"}},
		eventPipeline:   eventPipeline,
		alertService:    alertService,
		streamManager:   NewAgentStreamManager(),
		detectionEngine: engine,
	}
	ingestService, err := ingest.New(eventPipeline, engine, alertService, eventSink, ingest.Options{
		AgentOS:     server.agentOS,
		SeverityFor: eventPipeline.SeverityFor,
		Logf:        func(string, ...interface{}) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	server.ingest = ingestService
	return server, alertSink, eventSink
}

func parityEvents() []*pb.Event {
	return []*pb.Event{
		{
			EventId: "p1", HostId: "host-A", EventType: pb.EventType_EVENT_TYPE_PROCESS, Timestamp: 1_700_000_000,
			EventData: &pb.Event_Process{Process: &pb.ProcessEvent{
				Pid: 4242, Name: "mimikatz.exe", Path: `C:\Users\bob\AppData\Local\Temp\mimikatz.exe`,
				CommandLine: `mimikatz.exe sekurlsa::logonpasswords`, ParentName: "cmd.exe", User: `CONTOSO\bob`,
			}},
		},
		{
			EventId: "n1", HostId: "host-A", EventType: pb.EventType_EVENT_TYPE_NETWORK, Timestamp: 1_700_000_001,
			EventData: &pb.Event_Network{Network: &pb.NetworkEvent{
				Protocol: "tcp", LocalAddress: "10.0.0.5", LocalPort: 49152, RemoteAddress: "203.0.113.7",
				RemotePort: 4444, State: "ESTABLISHED", Pid: 4242, ProcessName: "powershell.exe",
			}},
		},
		{
			EventId: "p2", HostId: "host-A", EventType: pb.EventType_EVENT_TYPE_PROCESS, Timestamp: 1_700_000_002,
			EventData: &pb.Event_Process{Process: &pb.ProcessEvent{
				Pid: 100, Name: "notepad.exe", Path: `C:\Windows\System32\notepad.exe`, CommandLine: "notepad.exe",
			}},
		},
	}
}

func alertSignature(alerts []*detection.Alert) []string {
	out := make([]string, 0, len(alerts))
	for _, alert := range alerts {
		out = append(out, alert.RuleID+"/"+alert.EventID+"/"+alert.Severity)
	}
	return out
}

func eventIDs(events []*pb.Event) []string {
	out := make([]string, 0, len(events))
	for _, event := range events {
		out = append(out, event.EventId)
	}
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Both ingestion RPCs must produce the same detections and store the same
// events for the same input: there is one processing path, not two.
func TestStreamAndSendEventsProduceTheSameResult(t *testing.T) {
	events := parityEvents()

	streamServer, streamAlerts, streamEvents := newTestServer(t)
	err := streamServer.Stream(&fakeStream{events: events})
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("Stream: %v", err)
	}

	sendServer, sendAlerts, sendEvents := newTestServer(t)
	sendEventsStream := &fakeSendEventsStream{events: events}
	if err := sendServer.SendEvents(sendEventsStream); err != nil {
		t.Fatalf("SendEvents: %v", err)
	}
	if sendEventsStream.received != int32(len(events)) {
		t.Fatalf("SendEvents acknowledged %d events, want %d", sendEventsStream.received, len(events))
	}

	streamAlertsSig := alertSignature(streamAlerts.stored())
	sendAlertsSig := alertSignature(sendAlerts.stored())
	if !equalStrings(streamAlertsSig, sendAlertsSig) {
		t.Fatalf("Stream alerts = %v\nSendEvents alerts = %v", streamAlertsSig, sendAlertsSig)
	}
	if len(streamAlertsSig) == 0 {
		t.Fatal("no alerts were produced; the test proves nothing")
	}

	if got, want := eventIDs(streamEvents.stored()), eventIDs(sendEvents.stored()); !equalStrings(got, want) {
		t.Fatalf("Stream stored %v, SendEvents stored %v", got, want)
	}
	if got := eventIDs(streamEvents.stored()); !equalStrings(got, []string{"p1", "n1", "p2"}) {
		t.Fatalf("stored events = %v", got)
	}

	// The detections themselves: the credential tool raises its rule and its
	// heuristic alert; the ordinary process raises nothing.
	want := []string{"edr-007/p1/critical", "heuristic-score/p1/medium"}
	if !equalStrings(streamAlertsSig, want) {
		t.Fatalf("alerts = %v, want %v", streamAlertsSig, want)
	}
}
