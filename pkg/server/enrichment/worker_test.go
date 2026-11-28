package enrichment

import (
	"context"
	"errors"
	"testing"
	"time"
)

// fakeQuerier answers lookups from a table.
type fakeQuerier struct {
	reputations map[string]*IPReputation
	errs        map[string]error
}

func (f *fakeQuerier) GetReputation(_ context.Context, ip string) (*IPReputation, error) {
	if err := f.errs[ip]; err != nil {
		return nil, err
	}
	return f.reputations[ip], nil
}

// startWorker runs the worker until the test ends.
func startWorker(t *testing.T, worker *ThreatIntelWorker) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go worker.Start(ctx)
}

// waitFor polls until the condition holds, or fails the test after five seconds.
func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for the worker")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestWorker_ReportsOnlyMaliciousAddresses(t *testing.T) {
	querier := &fakeQuerier{reputations: map[string]*IPReputation{
		"51.91.185.74": {IP: "51.91.185.74", Score: 90, Verdict: "malicious"},
		"1.2.3.4":      {IP: "1.2.3.4", Score: 10, Verdict: "not_flagged"},
	}}
	worker := NewThreatIntelWorker(querier)

	// The handler runs on the worker goroutine, so it reports through a channel.
	findings := make(chan Lookup, 4)
	worker.SetFindingHandler(func(lookup Lookup, reputation *IPReputation) {
		if reputation.Score < MaliciousScore {
			t.Errorf("reported a reputation below %d: %+v", MaliciousScore, reputation)
		}
		findings <- lookup
	})
	startWorker(t, worker)

	worker.Queue(Lookup{IP: "51.91.185.74", HostID: "host-1", EventID: "evt-1"})
	worker.Queue(Lookup{IP: "1.2.3.4", HostID: "host-1", EventID: "evt-2"})
	waitFor(t, func() bool { return worker.Stats().Lookups == 2 })

	select {
	case lookup := <-findings:
		if lookup.IP != "51.91.185.74" || lookup.HostID != "host-1" || lookup.EventID != "evt-1" {
			t.Errorf("finding lost its context: %+v", lookup)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the malicious address was not reported")
	}

	// Give the worker time to (wrongly) report the second address.
	time.Sleep(50 * time.Millisecond)
	select {
	case lookup := <-findings:
		t.Errorf("address below the threshold was reported: %+v", lookup)
	default:
	}

	if stats := worker.Stats(); stats.Findings != 1 || stats.Errors != 0 {
		t.Errorf("stats = %+v, want one finding and no errors", stats)
	}
}

func TestWorker_KeepsGoingAfterErrorsAndPanics(t *testing.T) {
	querier := &fakeQuerier{
		reputations: map[string]*IPReputation{"9.9.9.9": {IP: "9.9.9.9", Score: 100}},
		errs:        map[string]error{"8.8.8.8": errors.New("source down")},
	}
	worker := NewThreatIntelWorker(querier)

	findings := make(chan Lookup, 4)
	calls := 0
	worker.SetFindingHandler(func(lookup Lookup, reputation *IPReputation) {
		calls++
		if calls == 1 {
			panic("bug in the handler")
		}
		findings <- lookup
	})
	startWorker(t, worker)

	worker.Queue(Lookup{IP: "8.8.8.8"}) // lookup error
	worker.Queue(Lookup{IP: "9.9.9.9"}) // handler panics
	worker.Queue(Lookup{IP: "9.9.9.9"}) // handler succeeds

	select {
	case <-findings:
	case <-time.After(5 * time.Second):
		t.Fatal("the worker did not survive the error and the panic")
	}
	waitFor(t, func() bool { return worker.Stats().Lookups == 3 })
	if stats := worker.Stats(); stats.Errors != 1 || stats.Findings != 2 {
		t.Errorf("stats = %+v, want two findings and one error", stats)
	}
}

func TestWorker_QueueNeverBlocks(t *testing.T) {
	worker := NewThreatIntelWorker(&fakeQuerier{})
	for i := 0; i < cap(worker.queue); i++ {
		worker.Queue(Lookup{IP: "1.1.1.1"})
	}
	if worker.Queue(Lookup{IP: "1.1.1.1"}) {
		t.Error("a full queue must refuse the lookup instead of blocking")
	}
	if worker.Queue(Lookup{HostID: "host-1"}) {
		t.Error("a lookup without an IP must be refused")
	}
	if stats := worker.Stats(); stats.Dropped != 1 {
		t.Errorf("dropped = %d, want 1", stats.Dropped)
	}
}
