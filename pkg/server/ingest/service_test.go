package ingest

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	pb "sentinel/pkg/common"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/pipeline"
)

type fakeEngine struct {
	mu      sync.Mutex
	calls   int
	lastOS  string
	alerts  []detection.Alert
	err     error
	waitCtx bool
}

func (f *fakeEngine) EvaluateEvent(ctx context.Context, _ *pb.Event, agentOS string) ([]detection.Alert, error) {
	f.mu.Lock()
	f.calls++
	f.lastOS = agentOS
	f.mu.Unlock()
	if f.waitCtx {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return f.alerts, f.err
}

type fakePublisher struct {
	mu        sync.Mutex
	published []detection.Alert
}

func (f *fakePublisher) PublishAll(_ context.Context, alerts []detection.Alert) []detection.Alert {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.published = append(f.published, alerts...)
	out := make([]detection.Alert, len(alerts))
	copy(out, alerts)
	return out
}

func (f *fakePublisher) ruleIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	ids := make([]string, 0, len(f.published))
	for _, alert := range f.published {
		ids = append(ids, alert.RuleID)
	}
	return ids
}

type fakeSink struct {
	mu     sync.Mutex
	events []*pb.Event
	err    error
}

func (f *fakeSink) StoreEvent(_ context.Context, event *pb.Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, event)
	return f.err
}

func (f *fakeSink) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.events)
}

func testOptions() Options {
	options := DefaultOptions()
	options.AgentOS = func(string) string { return "windows" }
	options.Logf = func(string, ...interface{}) {}
	return options
}

func newTestService(t *testing.T, engine Engine, publisher AlertPublisher, sink EventSink, options Options) *Service {
	t.Helper()
	service, err := New(pipeline.NewPipeline(nil), engine, publisher, sink, options)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func sigmaAlert(ruleID string) detection.Alert {
	return detection.Alert{ID: "a-" + ruleID, RuleID: ruleID, RuleTitle: "Rule " + ruleID,
		Severity: "high", HostID: "host-A", EventID: "evt", Timestamp: time.Now(),
		DetectionMethod: "sigma", Engine: detection.SigmaEngineName}
}

// A rule alert must reach the publisher even when the pipeline score of the
// event is far below the alert threshold.
func TestService_RuleAlertIsPublishedWhateverTheScore(t *testing.T) {
	engine := &fakeEngine{alerts: []detection.Alert{sigmaAlert("rule-1")}}
	publisher := &fakePublisher{}
	sink := &fakeSink{}
	service := newTestService(t, engine, publisher, sink, testOptions())

	// An ordinary process: the heuristic score is 0.
	event := processWireEvent()
	event.GetProcess().Name = "notepad.exe"
	event.GetProcess().Path = `C:\Windows\System32\notepad.exe`
	event.GetProcess().CommandLine = "notepad.exe"
	event.GetProcess().ParentName = "explorer.exe"
	event.GetProcess().ParentPath = ""
	result := service.Process(context.Background(), event)

	if !result.Alerted() || len(result.Alerts) != 1 || result.Alerts[0].RuleID != "rule-1" {
		t.Fatalf("alerts = %v", result.Alerts)
	}
	if sink.count() != 1 {
		t.Fatalf("the event was not stored")
	}
	if stats := service.Stats(); stats.AlertsPublished != 1 || stats.EngineErrors != 0 {
		t.Fatalf("stats = %+v", stats)
	}
}

// The scoring incident and the rule alert describe different facts: both
// are published, neither hides the other.
func TestService_RuleAndHeuristicAlertsCoexist(t *testing.T) {
	engine := &fakeEngine{alerts: []detection.Alert{sigmaAlert("edr-007")}}
	publisher := &fakePublisher{}
	service := newTestService(t, engine, publisher, &fakeSink{}, testOptions())

	// mimikatz in a temporary directory scores 65: alert, below the old
	// suppression threshold of the previous behaviour.
	result := service.Process(context.Background(), processWireEvent())

	if len(result.Alerts) != 2 {
		t.Fatalf("alerts = %v, want the rule alert and the heuristic alert", result.Alerts)
	}
	if result.Alerts[0].RuleID != "edr-007" || result.Alerts[1].RuleID != HeuristicRuleID {
		t.Fatalf("alerts = %v", result.Alerts)
	}
	heuristic := result.Alerts[1]
	if heuristic.Score != 65 || heuristic.Engine != detection.PipelineEngineName || heuristic.EventID != "proc-1" {
		t.Fatalf("heuristic alert = %+v", heuristic)
	}
}

func TestService_InvalidEventIsStoredButNotEvaluated(t *testing.T) {
	engine := &fakeEngine{alerts: []detection.Alert{sigmaAlert("rule-1")}}
	publisher := &fakePublisher{}
	sink := &fakeSink{}
	service := newTestService(t, engine, publisher, sink, testOptions())

	event := processWireEvent()
	event.HostId = ""
	result := service.Process(context.Background(), event)

	if result.Normalized != nil || result.Err == nil {
		t.Fatalf("result = %+v, want a validation error", result)
	}
	if engine.calls != 0 || len(publisher.published) != 0 {
		t.Fatalf("a malformed event was evaluated (engine calls %d, alerts %v)", engine.calls, publisher.ruleIDs())
	}
	if sink.count() != 1 {
		t.Fatal("the malformed event was dropped instead of stored")
	}
	if stats := service.Stats(); stats.Invalid != 1 || stats.Processed != 1 {
		t.Fatalf("stats = %+v", stats)
	}
}

// A failing engine must not take the event, the other detections or the
// heuristic alert with it.
func TestService_EngineErrorDoesNotBlockStorageOrHeuristics(t *testing.T) {
	engine := &fakeEngine{err: errors.New("rule file vanished")}
	publisher := &fakePublisher{}
	sink := &fakeSink{}
	service := newTestService(t, engine, publisher, sink, testOptions())

	result := service.Process(context.Background(), processWireEvent()) // scores 65

	if result.Err == nil || !strings.Contains(result.Err.Error(), "detection") {
		t.Fatalf("Err = %v", result.Err)
	}
	if sink.count() != 1 {
		t.Fatal("the event was not stored")
	}
	if len(result.Alerts) != 1 || result.Alerts[0].RuleID != HeuristicRuleID {
		t.Fatalf("alerts = %v, want the heuristic alert", result.Alerts)
	}
	if stats := service.Stats(); stats.EngineErrors != 1 {
		t.Fatalf("stats = %+v", stats)
	}
}

func TestService_StoreFailureIsReportedNotHidden(t *testing.T) {
	sink := &fakeSink{err: errors.New("clickhouse is down")}
	service := newTestService(t, &fakeEngine{}, &fakePublisher{}, sink, testOptions())

	result := service.Process(context.Background(), processWireEvent())
	if result.Err == nil || !strings.Contains(result.Err.Error(), "storing event") {
		t.Fatalf("Err = %v", result.Err)
	}
	if stats := service.Stats(); stats.StoreFailed != 1 {
		t.Fatalf("stats = %+v", stats)
	}
}

// The same delivery repeated (same event_id) is one detection; a different
// event with the same content is a second detection.
func TestService_RepeatedDelivery(t *testing.T) {
	publisher := &fakePublisher{}
	engine := &fakeEngine{alerts: []detection.Alert{sigmaAlert("rule-1")}}
	service := newTestService(t, engine, publisher, &fakeSink{}, testOptions())

	event := processWireEvent()
	service.Process(context.Background(), event)
	second := service.Process(context.Background(), event)

	if !second.Duplicate {
		t.Fatal("the redelivered event was not recognised as a duplicate")
	}
	// The rule engine saw both deliveries; the pipeline-scored alert did
	// not repeat.
	if engine.calls != 2 {
		t.Fatalf("engine calls = %d, want 2", engine.calls)
	}
	if got := publisher.ruleIDs(); len(got) != 3 || got[2] != "rule-1" {
		t.Fatalf("published = %v", got)
	}
}

func TestService_WarningsAreCounted(t *testing.T) {
	service := newTestService(t, &fakeEngine{}, &fakePublisher{}, &fakeSink{}, testOptions())

	event := processWireEvent()
	event.GetProcess().Hash = "not-a-hash"
	service.Process(context.Background(), event)

	network := networkWireEvent()
	network.EventId = "net-2"
	network.GetNetwork().RemoteAddress = "example.com"
	service.Process(context.Background(), network)

	stats := service.Stats()
	if stats.InvalidSHA256 != 1 || stats.InvalidIP != 1 {
		t.Fatalf("stats = %+v", stats)
	}
}

// The processing of one event has a deadline derived from the caller's
// context: a stuck engine is reported, not waited for forever.
func TestService_EventDeadlineBoundsTheEngine(t *testing.T) {
	engine := &fakeEngine{waitCtx: true}
	options := testOptions()
	options.EventTimeout = 30 * time.Millisecond
	service := newTestService(t, engine, &fakePublisher{}, &fakeSink{}, options)

	start := time.Now()
	result := service.Process(context.Background(), processWireEvent())
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("the event took %s; the deadline did not apply", elapsed)
	}
	if result.Err == nil || !errors.Is(result.Err, context.DeadlineExceeded) {
		t.Fatalf("Err = %v, want a deadline error", result.Err)
	}
}

func TestService_CancelledCallerCancelsTheEvent(t *testing.T) {
	engine := &fakeEngine{waitCtx: true}
	service := newTestService(t, engine, &fakePublisher{}, &fakeSink{}, testOptions())

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result := service.Process(ctx, processWireEvent())
	if !errors.Is(result.Err, context.Canceled) {
		t.Fatalf("Err = %v, want context.Canceled", result.Err)
	}
}

func TestService_NewValidatesDependencies(t *testing.T) {
	p := pipeline.NewPipeline(nil)
	engine := &fakeEngine{}
	publisher := &fakePublisher{}
	sink := &fakeSink{}
	tests := map[string]func() error{
		"no pipeline":  func() error { _, err := New(nil, engine, publisher, sink, Options{}); return err },
		"no engine":    func() error { _, err := New(p, nil, publisher, sink, Options{}); return err },
		"no publisher": func() error { _, err := New(p, engine, nil, sink, Options{}); return err },
		"no sink":      func() error { _, err := New(p, engine, publisher, nil, Options{}); return err },
	}
	for name, build := range tests {
		if err := build(); err == nil {
			t.Errorf("%s: New must fail", name)
		}
	}
}

// A rule loaded from disk fires through the whole service and its alert is
// persisted with the metadata that says where it came from.
func TestService_LocalRuleProducesAPersistedAlert(t *testing.T) {
	rulesDir := t.TempDir()
	writeRule(t, rulesDir, "encoded_powershell.yml", `
title: Encoded PowerShell
id: local-encoded-powershell
level: high
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\powershell.exe'
        CommandLine|contains: ' -enc '
    condition: selection
`)
	t.Setenv("SIGMA_RULES_PATH", rulesDir)

	engine := detection.NewMasterEngine()
	if err := engine.Initialize(); err != nil {
		t.Fatal(err)
	}

	sink := &fakeAlertStore{}
	hub := &fakeAlertBroadcaster{}
	alerts := detection.NewAlertService(sink, hub, detection.AlertServiceOptions{
		PersistTimeout: time.Second, DedupWindow: time.Minute, MaxTracked: 100,
	})
	service, err := New(pipeline.NewPipeline(nil), engine, alerts, &fakeSink{}, testOptions())
	if err != nil {
		t.Fatal(err)
	}

	event := processWireEvent()
	event.GetProcess().Name = "powershell.exe"
	event.GetProcess().Path = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	event.GetProcess().CommandLine = "powershell.exe -nop -enc SQBFAFgA"

	result := service.Process(context.Background(), event)
	if !result.Alerted() {
		t.Fatal("the local rule did not produce an alert through the service")
	}
	// The built-in rules fire on the same event; the local rule must be
	// among the persisted alerts, with its provenance.
	var alert *detection.Alert
	for _, stored := range sink.stored() {
		if stored.RuleID == "local-encoded-powershell" {
			alert = stored
		}
	}
	if alert == nil {
		t.Fatalf("the local rule alert was not persisted: %+v", sink.stored())
	}
	if alert.Source != detection.RuleSourceLocal || alert.Engine != detection.SigmaEngineName ||
		alert.EngineVersion == "" || alert.EventID != "proc-1" || alert.HostID != "host-A" ||
		alert.Status != "new" {
		t.Fatalf("persisted alert = %+v", alert)
	}
	if hub.count() != len(sink.stored()) {
		t.Fatalf("broadcasts = %d, stored = %d: every stored alert is broadcast, and only those", hub.count(), len(sink.stored()))
	}
}

// Repeated benign alerts from the same process (different event IDs and PIDs,
// e.g. node.exe relaunched) are suppressed within the dedup window, but high
// and critical alerts are never suppressed: a relaunched threat must alert.
func TestService_RepeatedProcessAlertIsSuppressed(t *testing.T) {
	tests := []struct {
		severity       string
		wantPublished  int
		wantSuppressed int64
	}{
		{severity: "low", wantPublished: 1, wantSuppressed: 1},
		{severity: "medium", wantPublished: 1, wantSuppressed: 1},
		{severity: "high", wantPublished: 2, wantSuppressed: 0},
		{severity: "critical", wantPublished: 2, wantSuppressed: 0},
	}
	for _, tt := range tests {
		t.Run(tt.severity, func(t *testing.T) {
			alert := sigmaAlert("ba3874b9")
			alert.Severity = tt.severity
			engine := &fakeEngine{alerts: []detection.Alert{alert}}
			publisher := &fakePublisher{}
			service := newTestService(t, engine, publisher, &fakeSink{}, testOptions())

			first := processWireEvent()
			first.EventId = "evt-a"
			first.GetProcess().Pid = 100
			first.GetProcess().Name = "node.exe"
			first.GetProcess().Path = `C:\Program Files\nodejs\node.exe`
			first.GetProcess().CommandLine = `node C:\app\script.js`

			second := processWireEvent()
			second.EventId = "evt-b"
			second.GetProcess().Pid = 200
			second.GetProcess().Name = "node.exe"
			second.GetProcess().Path = `C:\Program Files\nodejs\node.exe`
			second.GetProcess().CommandLine = `node C:\app\other.js`

			service.Process(context.Background(), first)
			service.Process(context.Background(), second)

			if got := publisher.ruleIDs(); len(got) != tt.wantPublished {
				t.Fatalf("published = %v, want %d", got, tt.wantPublished)
			}
			if stats := service.Stats(); stats.Suppressed != tt.wantSuppressed {
				t.Fatalf("Suppressed = %d, want %d", stats.Suppressed, tt.wantSuppressed)
			}
		})
	}
}

type fakeAlertStore struct {
	mu     sync.Mutex
	alerts []*detection.Alert
}

func (f *fakeAlertStore) PersistAlert(_ context.Context, alert *detection.Alert) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	copied := *alert
	f.alerts = append(f.alerts, &copied)
	return nil
}

func (f *fakeAlertStore) stored() []*detection.Alert {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*detection.Alert, len(f.alerts))
	copy(out, f.alerts)
	return out
}

type fakeAlertBroadcaster struct {
	mu        sync.Mutex
	broadcast []interface{}
}

func (f *fakeAlertBroadcaster) BroadcastAlert(alert interface{}) {
	f.mu.Lock()
	f.broadcast = append(f.broadcast, alert)
	f.mu.Unlock()
}

func (f *fakeAlertBroadcaster) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.broadcast)
}

func writeRule(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
