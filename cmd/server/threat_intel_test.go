package main

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/enrichment"
	"sentinel/pkg/server/pipeline"
)

// fakeQuerier answers every lookup with the same reputation.
type fakeQuerier struct{ reputation *enrichment.IPReputation }

func (f fakeQuerier) GetReputation(context.Context, string) (*enrichment.IPReputation, error) {
	return f.reputation, nil
}

func TestThreatIntelConfigFromEnv(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		want string // enabled sources, empty when the feature stays off
	}{
		{name: "nothing configured", want: ""},
		{name: "AbuseIPDB needs its key", env: map[string]string{"ABUSEIPDB_API_KEY": " key "}, want: "abuseipdb"},
		{name: "GreyNoise needs its key", env: map[string]string{"GREYNOISE_API_KEY": "g"}, want: "greynoise"},
		{name: "OTX is enabled by an explicit switch", env: map[string]string{"ALIENVAULT_OTX_ENABLED": "true"}, want: "alienvault"},
		{name: "an OTX key alone does not enable it", env: map[string]string{"ALIENVAULT_OTX_API_KEY": "key"}, want: ""},
		{name: "every source", env: map[string]string{
			"ABUSEIPDB_API_KEY": "a", "GREYNOISE_API_KEY": "g", "ALIENVAULT_OTX_ENABLED": "true",
		}, want: "abuseipdb,alienvault,greynoise"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, key := range []string{"ABUSEIPDB_API_KEY", "GREYNOISE_API_KEY", "ALIENVAULT_OTX_ENABLED", "ALIENVAULT_OTX_API_KEY"} {
				t.Setenv(key, tt.env[key])
			}

			config := threatIntelConfigFromEnv()
			if tt.want == "" {
				if config != nil {
					t.Fatalf("config = %+v, want none", config)
				}
				return
			}
			if config == nil {
				t.Fatal("config = nil, want one")
			}
			if got := strings.Join(config.EnabledSources(), ","); got != tt.want {
				t.Errorf("sources = %q, want %q", got, tt.want)
			}
		})
	}

	t.Setenv("ABUSEIPDB_API_KEY", " key ")
	if config := threatIntelConfigFromEnv(); config.AbuseIPDBAPIKey != "key" {
		t.Errorf("API key = %q, want it trimmed", config.AbuseIPDBAPIKey)
	}
}

func TestQueueThreatIntel_OnlyPublicAddressesReachTheWorker(t *testing.T) {
	worker := enrichment.NewThreatIntelWorker(fakeQuerier{&enrichment.IPReputation{IP: "51.91.185.74", Score: 90}})
	server := &Server{threatIntel: worker}

	// The handler runs on the worker goroutine, so it reports through a channel.
	lookedUp := make(chan string, 8)
	worker.SetFindingHandler(func(lookup enrichment.Lookup, _ *enrichment.IPReputation) {
		lookedUp <- lookup.IP + "|" + lookup.HostID + "|" + lookup.EventID
	})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go worker.Start(ctx)

	server.queueThreatIntel("host-1", "evt-1", "51.91.185.74")
	for _, ip := range []string{"10.0.0.1", "127.0.0.1", "192.168.1.1", "203.0.113.5", "", "not-an-ip"} {
		server.queueThreatIntel("host-1", "evt-2", ip)
	}

	select {
	case got := <-lookedUp:
		if got != "51.91.185.74|host-1|evt-1" {
			t.Errorf("lookup = %q, want the address with its host and event", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the public address was not looked up")
	}

	// Give the worker time to (wrongly) look up a refused address.
	time.Sleep(50 * time.Millisecond)
	if stats := worker.Stats(); stats.Lookups != 1 {
		t.Errorf("lookups = %d, want 1: %+v", stats.Lookups, stats)
	}

	// Without a worker configured, queueing is a no-op.
	(&Server{}).queueThreatIntel("host-1", "evt-3", "8.8.8.8")
}

func TestHandleThreatIntelFinding_PublishesOneAlertPerHostAndAddress(t *testing.T) {
	server := &Server{
		wsHub:         NewWebSocketHub(),
		eventPipeline: pipeline.NewPipeline(pipeline.DefaultConfig()),
	}
	server.alertService = detection.NewAlertService(&memoryAlertSink{}, server.wsHub, detection.DefaultAlertServiceOptions())
	reputation := &enrichment.IPReputation{
		IP:      "51.91.185.74",
		Score:   88,
		Verdict: "malicious",
		Country: "NL",
		Contributions: []enrichment.SourceContribution{
			{Source: "abuseipdb", Score: 88, Detail: "12 reports, confidence 88"},
		},
	}
	lookup := enrichment.Lookup{IP: "51.91.185.74", HostID: "host-1", EventID: "evt-1"}

	server.handleThreatIntelFinding(lookup, reputation)
	server.handleThreatIntelFinding(lookup, reputation) // same host and address: not repeated
	otherHost := lookup
	otherHost.HostID = "host-2"
	server.handleThreatIntelFinding(otherHost, reputation)
	server.handleThreatIntelFinding(lookup, &enrichment.IPReputation{IP: lookup.IP, Score: 20}) // below the threshold

	if got := len(server.wsHub.broadcast); got != 2 {
		t.Fatalf("published %d alerts, want one per host and address", got)
	}

	var envelope struct {
		Type    string          `json:"type"`
		Payload detection.Alert `json:"payload"`
	}
	if err := json.Unmarshal(<-server.wsHub.broadcast, &envelope); err != nil {
		t.Fatalf("decoding the broadcast alert: %v", err)
	}
	alert := envelope.Payload
	if envelope.Type != "alert" || alert.RuleID != "threat-intel/ip-reputation" {
		t.Errorf("broadcast = %s/%s", envelope.Type, alert.RuleID)
	}
	if alert.Severity != "high" || alert.Score != 88 {
		t.Errorf("severity/score = %s/%v, want high/88 (the pipeline thresholds)", alert.Severity, alert.Score)
	}
	if alert.HostID != "host-1" || alert.EventID != "evt-1" {
		t.Errorf("the alert lost its context: host %q, event %q", alert.HostID, alert.EventID)
	}
	if alert.EventData["ip"] != "51.91.185.74" || len(alert.Indicators) != 1 {
		t.Errorf("indicators = %v, event data = %v", alert.Indicators, alert.EventData)
	}
	if alert.ScoreBreakdown == nil || len(alert.ScoreBreakdown.Factors) != 1 || alert.ScoreBreakdown.Factors[0].Weight != 88 {
		t.Errorf("score breakdown = %+v, want one factor per source", alert.ScoreBreakdown)
	}
	if !strings.Contains(alert.Description, "abuseipdb: 12 reports, confidence 88") {
		t.Errorf("description does not cite the sources: %q", alert.Description)
	}
}

func TestFirstFinding_ExpiresAndPrunes(t *testing.T) {
	server := &Server{findings: make(map[string]time.Time, maxFindings)}
	now := time.Now()
	for i := 0; i < maxFindings; i++ {
		server.findings["old"+strconv.Itoa(i)] = now.Add(-2 * findingRepeatInterval)
	}

	if !server.firstFinding("host-1", "8.8.8.8", now) {
		t.Error("the first finding was suppressed")
	}
	if len(server.findings) != 1 {
		t.Errorf("%d entries kept, expired ones must be pruned", len(server.findings))
	}
	if server.firstFinding("host-1", "8.8.8.8", now.Add(time.Minute)) {
		t.Error("a finding inside the repeat interval was published again")
	}
	if !server.firstFinding("host-1", "8.8.8.8", now.Add(findingRepeatInterval)) {
		t.Error("a finding after the repeat interval was suppressed")
	}
}
