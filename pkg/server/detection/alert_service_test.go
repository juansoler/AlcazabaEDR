package detection

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

type fakeAlertSink struct {
	mu      sync.Mutex
	stored  []*Alert
	err     error
	calls   int
	lastCtx context.Context
}

func (f *fakeAlertSink) PersistAlert(ctx context.Context, alert *Alert) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.lastCtx = ctx
	if f.err != nil {
		return f.err
	}
	copied := *alert
	f.stored = append(f.stored, &copied)
	return nil
}

type fakeBroadcaster struct {
	mu        sync.Mutex
	broadcast []interface{}
}

func (f *fakeBroadcaster) BroadcastAlert(alert interface{}) {
	f.mu.Lock()
	f.broadcast = append(f.broadcast, alert)
	f.mu.Unlock()
}

func (f *fakeBroadcaster) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.broadcast)
}

func testAlert(ruleID, hostID, eventID string) *Alert {
	return &Alert{
		ID: "alert-1", RuleID: ruleID, RuleTitle: "A rule", Severity: "high",
		HostID: hostID, EventID: eventID, Timestamp: time.Now(),
	}
}

func newTestAlertService(sink AlertSink, broadcast AlertBroadcaster) *AlertService {
	service := NewAlertService(sink, broadcast, AlertServiceOptions{
		PersistTimeout: time.Second, DedupWindow: time.Minute, MaxTracked: 100,
	})
	service.log = func(string, ...interface{}) {}
	return service
}

// An engine that only labels its alert with the Sigma tags still publishes
// the techniques: the tags name the techniques and Publish is the single
// place every alert passes through.
func TestAlertService_PublishEnrichesMitreTechniquesFromTags(t *testing.T) {
	sink := &fakeAlertSink{}
	service := newTestAlertService(sink, &fakeBroadcaster{})

	alert := testAlert("rule-1", "host-1", "evt-1")
	alert.Tags = []string{"behavior", "ransomware", "attack.impact", "attack.t1486", "canary"}

	published, err := service.Publish(context.Background(), alert)
	if err != nil || !published {
		t.Fatalf("Publish = %v, %v", published, err)
	}
	want := []string{"T1486 - Data Encrypted for Impact"}
	if got := sink.stored[0].MitreTechniques; !equalStrings(got, want) {
		t.Fatalf("stored alert techniques = %v, want %v", got, want)
	}
}

// An alert that already carries its techniques keeps them untouched.
func TestAlertService_PublishKeepsExplicitMitreTechniques(t *testing.T) {
	sink := &fakeAlertSink{}
	service := newTestAlertService(sink, &fakeBroadcaster{})

	alert := testAlert("rule-1", "host-1", "evt-1")
	alert.Tags = []string{"attack.t1059.001"}
	alert.MitreTechniques = []string{"T1059.001 - PowerShell"}

	if published, err := service.Publish(context.Background(), alert); err != nil || !published {
		t.Fatalf("Publish = %v, %v", published, err)
	}
	if got := sink.stored[0].MitreTechniques; !equalStrings(got, []string{"T1059.001 - PowerShell"}) {
		t.Fatalf("techniques were overwritten: %v", got)
	}
}

// The alert must exist in the store before anybody can see it: an analyst
// following a WebSocket alert must always find it.
func TestAlertService_PersistsBeforeBroadcasting(t *testing.T) {
	sink := &fakeAlertSink{}
	var broadcastBeforeStore bool
	hub := &fakeBroadcaster{}
	// The broadcaster checks, at broadcast time, that the alert is stored.
	service := NewAlertService(sink, alertBroadcasterFunc(func(alert interface{}) {
		sink.mu.Lock()
		stored := len(sink.stored)
		sink.mu.Unlock()
		if stored == 0 {
			broadcastBeforeStore = true
		}
		hub.BroadcastAlert(alert)
	}), AlertServiceOptions{PersistTimeout: time.Second, DedupWindow: time.Minute, MaxTracked: 100})
	service.log = func(string, ...interface{}) {}

	published, err := service.Publish(context.Background(), testAlert("rule-1", "host-1", "evt-1"))
	if err != nil || !published {
		t.Fatalf("Publish = %v, %v", published, err)
	}
	if broadcastBeforeStore {
		t.Fatal("the alert was broadcast before it was stored")
	}
	if hub.count() != 1 {
		t.Fatalf("broadcasts = %d, want 1", hub.count())
	}
}

type alertBroadcasterFunc func(alert interface{})

func (f alertBroadcasterFunc) BroadcastAlert(alert interface{}) { f(alert) }

// A WebSocket client must never be shown an alert that is not in the store.
func TestAlertService_FailedPersistIsNeverBroadcast(t *testing.T) {
	sink := &fakeAlertSink{err: errors.New("clickhouse is down")}
	hub := &fakeBroadcaster{}
	service := newTestAlertService(sink, hub)

	published, err := service.Publish(context.Background(), testAlert("rule-1", "host-1", "evt-1"))
	if published || err == nil {
		t.Fatalf("Publish = %v, %v, want false and an error", published, err)
	}
	if hub.count() != 0 {
		t.Fatalf("an alert that was not stored was broadcast %d times", hub.count())
	}
	if stats := service.Stats(); stats.PersistFailed != 1 || stats.Published != 0 {
		t.Fatalf("stats = %+v", stats)
	}
}

func TestAlertService_PublishAllKeepsGoingAfterAFailure(t *testing.T) {
	sink := &fakeAlertSink{}
	// The sink fails for the first alert only.
	service := newTestAlertService(&failOnceSink{sink: sink}, &fakeBroadcaster{})

	alerts := []Alert{*testAlert("rule-1", "host-1", "evt-1"), *testAlert("rule-2", "host-1", "evt-2")}
	published := service.PublishAll(context.Background(), alerts)
	if len(published) != 1 || published[0].RuleID != "rule-2" {
		t.Fatalf("published = %+v, want only rule-2", published)
	}
}

type failOnceSink struct {
	sink *fakeAlertSink
	once bool
}

func (f *failOnceSink) PersistAlert(ctx context.Context, alert *Alert) error {
	if !f.once {
		f.once = true
		return errors.New("first write fails")
	}
	return f.sink.PersistAlert(ctx, alert)
}

func TestAlertService_RepeatsAreSuppressedInsideTheWindow(t *testing.T) {
	sink := &fakeAlertSink{}
	hub := &fakeBroadcaster{}
	service := NewAlertService(sink, hub, AlertServiceOptions{
		PersistTimeout: time.Second, DedupWindow: 40 * time.Millisecond, MaxTracked: 100,
	})
	service.log = func(string, ...interface{}) {}

	if published, err := service.Publish(context.Background(), testAlert("rule-1", "host-1", "evt-1")); !published || err != nil {
		t.Fatalf("first: %v %v", published, err)
	}
	if published, err := service.Publish(context.Background(), testAlert("rule-1", "host-1", "evt-1")); published || err != nil {
		t.Fatalf("repeat inside the window must be suppressed without error: %v %v", published, err)
	}
	// A different rule, host or event is a different alert.
	for _, alert := range []*Alert{
		testAlert("rule-2", "host-1", "evt-1"),
		testAlert("rule-1", "host-2", "evt-1"),
		testAlert("rule-1", "host-1", "evt-2"),
	} {
		if published, err := service.Publish(context.Background(), alert); !published || err != nil {
			t.Fatalf("distinct alert suppressed: %v %v", published, err)
		}
	}
	// After the window, the same alert is new again.
	time.Sleep(60 * time.Millisecond)
	if published, err := service.Publish(context.Background(), testAlert("rule-1", "host-1", "evt-1")); !published || err != nil {
		t.Fatalf("after the window: %v %v", published, err)
	}
	if stats := service.Stats(); stats.Suppressed != 1 || stats.Published != 5 {
		t.Fatalf("stats = %+v", stats)
	}
}

func TestAlertService_TrackedKeysAreBounded(t *testing.T) {
	sink := &fakeAlertSink{}
	service := NewAlertService(sink, &fakeBroadcaster{}, AlertServiceOptions{
		PersistTimeout: time.Second, DedupWindow: time.Hour, MaxTracked: 8,
	})
	service.log = func(string, ...interface{}) {}

	for i := 0; i < 100; i++ {
		if _, err := service.Publish(context.Background(), testAlert("rule", "host", fmt.Sprintf("evt-%d", i))); err != nil {
			t.Fatal(err)
		}
		service.mu.Lock()
		size := len(service.tracked)
		service.mu.Unlock()
		if size > 8 {
			t.Fatalf("tracked %d keys, the limit is 8", size)
		}
	}
}

func TestAlertService_ConcurrentRepeatsPublishOnce(t *testing.T) {
	sink := &fakeAlertSink{}
	hub := &fakeBroadcaster{}
	service := newTestAlertService(sink, hub)

	var wg sync.WaitGroup
	results := make([]bool, 32)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			published, err := service.Publish(context.Background(), testAlert("rule-1", "host-1", "evt-1"))
			if err != nil {
				t.Errorf("Publish: %v", err)
			}
			results[i] = published
		}(i)
	}
	wg.Wait()

	published := 0
	for _, ok := range results {
		if ok {
			published++
		}
	}
	if published != 1 || hub.count() != 1 {
		t.Fatalf("%d concurrent repeats published %d alerts and %d broadcasts, want 1 and 1", len(results), published, hub.count())
	}
}

func TestAlertService_AFailedPersistCanBeRetried(t *testing.T) {
	sink := &fakeAlertSink{err: errors.New("down")}
	service := newTestAlertService(sink, &fakeBroadcaster{})

	if _, err := service.Publish(context.Background(), testAlert("rule-1", "host-1", "evt-1")); err == nil {
		t.Fatal("expected an error")
	}
	// The failed alert did not reserve its key: the next delivery is stored.
	sink.err = nil
	if published, err := service.Publish(context.Background(), testAlert("rule-1", "host-1", "evt-1")); !published || err != nil {
		t.Fatalf("retry after the failure: %v %v", published, err)
	}
}

func TestAlertService_DefaultStatusAndValidation(t *testing.T) {
	service := newTestAlertService(&fakeAlertSink{}, &fakeBroadcaster{})
	if _, err := service.Publish(context.Background(), nil); err == nil {
		t.Fatal("a nil alert must be an error")
	}
	if _, err := NewAlertService(nil, nil, AlertServiceOptions{}).Publish(context.Background(), testAlert("r", "h", "e")); err == nil {
		t.Fatal("a service without a sink must report it")
	}

	alert := testAlert("rule-1", "host-1", "evt-1")
	alert.Status = ""
	if _, err := service.Publish(context.Background(), alert); err != nil {
		t.Fatal(err)
	}
	if alert.Status != "new" {
		t.Fatalf("Status = %q, want the default %q", alert.Status, "new")
	}
}
