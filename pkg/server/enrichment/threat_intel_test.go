package enrichment

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// serve starts a test HTTP API that counts the requests it receives.
func serve(t *testing.T, handler http.HandlerFunc) (url string, requests *atomic.Int32) {
	t.Helper()
	var count atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		handler(w, r)
	}))
	t.Cleanup(server.Close)
	return server.URL, &count
}

func respond(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

// stringCell is a string written by a server goroutine and read by the test,
// without a data race.
type stringCell struct{ value atomic.Value }

func (c *stringCell) set(text string) { c.value.Store(text) }

func (c *stringCell) get() string {
	text, _ := c.value.Load().(string)
	return text
}

const (
	abuseIPDBBody = `{"data":{"abuseConfidenceScore":88,"countryCode":"US","asn":"AS15169",
		"isp":"Google LLC","totalReports":12,"lastReportedAt":"2024-02-01T10:00:00+00:00"}}`
	alienVaultBody = `{"reputation":0,"pulse_info":{"count":3},"pulse_info.count":3,
		"country_code":"US","asn":"AS15169 google llc","validation":[]}`
	greyNoiseNotFound = `{"ip":"196.188.245.219","noise":false,"riot":false,
		"message":"IP not observed scanning the internet or contained in RIOT data set."}`
	greyNoiseRIOT = `{"ip":"1.1.1.1","noise":false,"riot":true,"classification":"benign",
		"name":"Cloudflare","last_seen":"2020-01-01","message":"Success"}`
	greyNoiseNoise = `{"ip":"51.91.185.74","noise":true,"riot":false,"classification":"malicious",
		"name":"unknown","last_seen":"2021-03-18","message":"Success"}`
)

// abuseBody is an AbuseIPDB answer with the given confidence score.
func abuseBody(score int) string {
	return `{"data":{"abuseConfidenceScore":` + strconv.Itoa(score) + `,"totalReports":40}}`
}

// newTestClient wires a client to the given test APIs. An empty URL leaves the
// source unconfigured.
func newTestClient(t *testing.T, abuseIPDBURL, alienVaultURL, greyNoiseURL string) *ThreatIntelClient {
	t.Helper()
	config := NewDefaultThreatIntelConfig()
	config.RateLimit = 0
	client := NewThreatIntelClient(config)

	if abuseIPDBURL != "" {
		config.AbuseIPDBEnabled, config.AbuseIPDBAPIKey = true, "abuse-secret-key"
		client.abuseIPDBURL = abuseIPDBURL + "/api/v2/check"
	}
	if alienVaultURL != "" {
		config.AlienVaultEnabled = true
		client.alienVaultURL = alienVaultURL + "/api/v1/indicators/IPv4/%s/general"
		client.alienVaultURL6 = alienVaultURL + "/api/v1/indicators/IPv6/%s/general"
	}
	if greyNoiseURL != "" {
		config.GreyNoiseEnabled, config.GreyNoiseAPIKey = true, "greynoise-secret-key"
		client.greyNoiseURL = greyNoiseURL + "/v3/community/%s"
	}
	return client
}

func TestGetReputation_AggregatesEverySource(t *testing.T) {
	var otxPath, otxKey, greyNoiseKey stringCell
	abuseURL, abuseRequests := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Key") != "abuse-secret-key" {
			t.Errorf("AbuseIPDB key header = %q", r.Header.Get("Key"))
		}
		if !strings.Contains(r.URL.RawQuery, "ipAddress=51.91.185.74") {
			t.Errorf("AbuseIPDB query = %q", r.URL.RawQuery)
		}
		respond(http.StatusOK, abuseIPDBBody)(w, r)
	})
	otxURL, otxRequests := serve(t, func(w http.ResponseWriter, r *http.Request) {
		otxPath.set(r.URL.Path)
		otxKey.set(r.Header.Get("X-OTX-API-KEY"))
		respond(http.StatusOK, alienVaultBody)(w, r)
	})
	greyURL, greyRequests := serve(t, func(w http.ResponseWriter, r *http.Request) {
		greyNoiseKey.set(r.Header.Get("key"))
		respond(http.StatusNotFound, greyNoiseNotFound)(w, r)
	})

	reputation, err := newTestClient(t, abuseURL, otxURL, greyURL).GetReputation(context.Background(), "51.91.185.74")
	if err != nil {
		t.Fatalf("GetReputation: %v", err)
	}

	if reputation.Score != 88 || reputation.Verdict != "malicious" {
		t.Errorf("score/verdict = %d/%s, want 88/malicious (the highest source confidence)",
			reputation.Score, reputation.Verdict)
	}
	if strings.Join(reputation.Sources, ",") != "abuseipdb,alienvault,greynoise" {
		t.Errorf("sources = %v", reputation.Sources)
	}
	if len(reputation.Errors) != 0 {
		t.Errorf("errors = %v, want none", reputation.Errors)
	}
	if reputation.Country != "US" || reputation.ASN != "AS15169" || reputation.ASNName != "Google LLC" {
		t.Errorf("context = %q %q %q", reputation.Country, reputation.ASN, reputation.ASNName)
	}
	if reputation.ReportCount != 12 || reputation.LastReported == nil || reputation.LastReported.Year() != 2024 {
		t.Errorf("reports = %d, last reported = %v", reputation.ReportCount, reputation.LastReported)
	}
	if len(reputation.Contributions) != 3 || reputation.Contributions[1].Score != 45 {
		t.Errorf("contributions = %+v, want the OTX score of 3 pulses (45) in second place", reputation.Contributions)
	}

	if otxPath.get() != "/api/v1/indicators/IPv4/51.91.185.74/general" {
		t.Errorf("OTX path = %q", otxPath.get())
	}
	if otxKey.get() != "" {
		t.Errorf("an OTX key was sent although none is configured: %q", otxKey.get())
	}
	if greyNoiseKey.get() != "greynoise-secret-key" {
		t.Errorf("GreyNoise key header = %q", greyNoiseKey.get())
	}
	if abuseRequests.Load() != 1 || otxRequests.Load() != 1 || greyRequests.Load() != 1 {
		t.Errorf("requests = %d/%d/%d, want one per source",
			abuseRequests.Load(), otxRequests.Load(), greyRequests.Load())
	}
}

func TestGetReputation_UsesIPv6EndpointForIPv6Addresses(t *testing.T) {
	var otxPath stringCell
	otxURL, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		otxPath.set(r.URL.Path)
		respond(http.StatusOK, `{"pulse_info":{"count":0},"validation":[]}`)(w, r)
	})

	reputation, err := newTestClient(t, "", otxURL, "").GetReputation(context.Background(), "2606:4700:4700::1111")
	if err != nil {
		t.Fatalf("GetReputation: %v", err)
	}
	if otxPath.get() != "/api/v1/indicators/IPv6/2606:4700:4700::1111/general" {
		t.Errorf("OTX path = %q", otxPath.get())
	}
	if reputation.Score != 0 || reputation.Verdict != "not_flagged" {
		t.Errorf("score/verdict = %d/%s, want 0/not_flagged", reputation.Score, reputation.Verdict)
	}
}

func TestGetReputation_ScannerAloneIsNotMalicious(t *testing.T) {
	greyURL, _ := serve(t, respond(http.StatusOK, greyNoiseNoise))

	reputation, err := newTestClient(t, "", "", greyURL).GetReputation(context.Background(), "51.91.185.74")
	if err != nil {
		t.Fatalf("GetReputation: %v", err)
	}
	if reputation.Score != greyNoiseScannerScore || reputation.Verdict != "not_flagged" || !reputation.Scanner {
		t.Errorf("scanner reputation = %+v, want score %d, not flagged", reputation, greyNoiseScannerScore)
	}
}

func TestGetReputation_DampensKnownBenignAddresses(t *testing.T) {
	// GreyNoise RIOT: a common internet service keeps half of the AbuseIPDB confidence.
	abuseURL, _ := serve(t, respond(http.StatusOK, abuseBody(100)))
	greyURL, _ := serve(t, respond(http.StatusOK, greyNoiseRIOT))
	reputation, err := newTestClient(t, abuseURL, "", greyURL).GetReputation(context.Background(), "1.1.1.1")
	if err != nil {
		t.Fatalf("GetReputation: %v", err)
	}
	if reputation.Score != 50 || reputation.Verdict != "not_flagged" || !reputation.CommonService {
		t.Errorf("RIOT address = %+v, want score 50, not flagged, common service", reputation)
	}
	if reputation.Contributions[0].Score != 100 {
		t.Errorf("the contribution must keep what the source said: %+v", reputation.Contributions)
	}

	// OTX validation: known false positive, even with pulses against it.
	abuseURL, _ = serve(t, respond(http.StatusOK, abuseBody(90)))
	otxURL, _ := serve(t, respond(http.StatusOK, `{"pulse_info":{"count":5},
		"validation":[{"source":"false_positive","name":"Known False Positive"}]}`))
	reputation, err = newTestClient(t, abuseURL, otxURL, "").GetReputation(context.Background(), "8.8.8.8")
	if err != nil {
		t.Fatalf("GetReputation: %v", err)
	}
	if reputation.Score != 45 || !reputation.KnownClean || reputation.Contributions[1].Score != 0 {
		t.Errorf("known clean address = %+v, want score 45 with OTX contributing 0", reputation)
	}
}

func TestGetReputation_FailureIsNeverACleanVerdict(t *testing.T) {
	abuseURL, abuseRequests := serve(t, respond(http.StatusInternalServerError, ""))
	otxURL, otxRequests := serve(t, respond(http.StatusTooManyRequests, `{"message":"slow down"}`))
	greyURL, greyRequests := serve(t, respond(http.StatusBadGateway, ""))
	client := newTestClient(t, abuseURL, otxURL, greyURL)

	reputation, err := client.GetReputation(context.Background(), "51.91.185.74")
	if err == nil || reputation != nil {
		t.Fatalf("GetReputation = (%+v, %v), want an error when every source fails", reputation, err)
	}
	for _, want := range []string{"abuseipdb", "status 500", "alienvault", "rate limit exceeded", "greynoise"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not explain the failure (%q)", err, want)
		}
	}

	// The failure is remembered for a short time instead of being retried for
	// every event, and it is still an error when reused.
	for i := 0; i < 3; i++ {
		if _, err := client.GetReputation(context.Background(), "51.91.185.74"); err == nil {
			t.Fatal("a remembered failure must not turn into a reputation")
		}
	}
	if abuseRequests.Load() != 1 || otxRequests.Load() != 1 || greyRequests.Load() != 1 {
		t.Errorf("requests = %d/%d/%d, the remembered failure must not be retried at once",
			abuseRequests.Load(), otxRequests.Load(), greyRequests.Load())
	}
}

func TestGetReputation_PartialFailureKeepsTheAnswerAndTheError(t *testing.T) {
	abuseURL, _ := serve(t, respond(http.StatusOK, `{"data":{"abuseConfidenceScore":20,"totalReports":2}}`))
	greyURL, _ := serve(t, respond(http.StatusTooManyRequests, ""))

	reputation, err := newTestClient(t, abuseURL, "", greyURL).GetReputation(context.Background(), "51.91.185.74")
	if err != nil {
		t.Fatalf("GetReputation: %v", err)
	}
	if reputation.Score != 20 || strings.Join(reputation.Sources, ",") != "abuseipdb" {
		t.Errorf("reputation = %+v, want score 20 from AbuseIPDB alone", reputation)
	}
	if !strings.Contains(reputation.Errors["greynoise"], "rate limit") {
		t.Errorf("errors = %v, want the GreyNoise failure to be visible", reputation.Errors)
	}
}

func TestGetReputation_ReusesCompleteAnswers(t *testing.T) {
	abuseURL, requests := serve(t, respond(http.StatusOK, abuseIPDBBody))
	client := newTestClient(t, abuseURL, "", "")

	first, err := client.GetReputation(context.Background(), "51.91.185.74")
	if err != nil {
		t.Fatalf("GetReputation: %v", err)
	}
	second, err := client.GetReputation(context.Background(), "51.91.185.74")
	if err != nil {
		t.Fatalf("GetReputation: %v", err)
	}
	if first != second || requests.Load() != 1 {
		t.Errorf("requests = %d, the second lookup must reuse the first answer", requests.Load())
	}
}

func TestGetReputation_RejectsAddressesWithoutPublicReputation(t *testing.T) {
	otxURL, requests := serve(t, respond(http.StatusOK, alienVaultBody))
	client := newTestClient(t, "", otxURL, "")

	for _, ip := range []string{"", "not-an-ip", "10.0.0.1", "127.0.0.1", "169.254.1.1", "::1", "fe80::1",
		"fc00::1", "192.0.2.1", "198.51.100.7", "203.0.113.7", "100.64.0.1", "224.0.0.1", "0.1.2.3", "240.0.0.1"} {
		if IsPublicIP(ip) {
			t.Errorf("IsPublicIP(%q) = true, want false", ip)
		}
		if _, err := client.GetReputation(context.Background(), ip); err == nil {
			t.Errorf("GetReputation(%q) succeeded, want it refused", ip)
		}
	}
	for _, ip := range []string{"8.8.8.8", "51.91.185.74", "2606:4700:4700::1111", "::ffff:8.8.8.8", " 8.8.8.8 "} {
		if !IsPublicIP(ip) {
			t.Errorf("IsPublicIP(%q) = false, want true", ip)
		}
	}
	if requests.Load() != 0 {
		t.Errorf("a refused address reached the source %d times", requests.Load())
	}
}

func TestGetReputation_RequiresAConfiguredSource(t *testing.T) {
	if _, err := NewThreatIntelClient(nil).GetReputation(context.Background(), "8.8.8.8"); err == nil {
		t.Error("a lookup without any source must fail instead of reporting a clean address")
	}

	// A source that needs a key is skipped while the key is missing.
	config := NewDefaultThreatIntelConfig()
	config.AbuseIPDBEnabled, config.GreyNoiseEnabled = true, true
	if sources := config.EnabledSources(); len(sources) != 0 {
		t.Errorf("sources = %v, want none without keys", sources)
	}
	config.GreyNoiseAPIKey = "k"
	if sources := config.EnabledSources(); strings.Join(sources, ",") != "greynoise" {
		t.Errorf("sources = %v, want greynoise", sources)
	}
	config.AlienVaultEnabled = true
	if sources := config.EnabledSources(); strings.Join(sources, ",") != "alienvault,greynoise" {
		t.Errorf("sources = %v, want alienvault,greynoise", sources)
	}
}

func TestGetReputation_SpacesLookupsOut(t *testing.T) {
	abuseURL, _ := serve(t, respond(http.StatusOK, abuseIPDBBody))
	client := newTestClient(t, abuseURL, "", "")
	client.config.RateLimit = 60 * time.Millisecond

	started := time.Now()
	for _, ip := range []string{"8.8.8.8", "9.9.9.9"} {
		if _, err := client.GetReputation(context.Background(), ip); err != nil {
			t.Fatalf("GetReputation(%s): %v", ip, err)
		}
	}
	if elapsed := time.Since(started); elapsed < 60*time.Millisecond {
		t.Errorf("two lookups took %s, the rate limit was not applied", elapsed)
	}
}

func TestGetReputation_RespectsCancelledContext(t *testing.T) {
	abuseURL, requests := serve(t, respond(http.StatusOK, abuseIPDBBody))
	client := newTestClient(t, abuseURL, "", "")
	client.config.RateLimit = time.Hour

	if _, err := client.GetReputation(context.Background(), "8.8.8.8"); err != nil {
		t.Fatalf("GetReputation: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.GetReputation(ctx, "9.9.9.9"); !errors.Is(err, context.Canceled) {
		t.Fatalf("GetReputation error = %v, want context.Canceled", err)
	}
	if requests.Load() != 1 {
		t.Errorf("a cancelled lookup reached the source (%d requests, want 1)", requests.Load())
	}
}

func TestOTXPulseScore(t *testing.T) {
	for pulses, want := range map[int]int{0: 0, -1: 0, 1: 25, 2: 35, 3: 45, 7: 80, 1000: 80} {
		if got := otxPulseScore(pulses); got != want {
			t.Errorf("otxPulseScore(%d) = %d, want %d", pulses, got, want)
		}
	}
}
