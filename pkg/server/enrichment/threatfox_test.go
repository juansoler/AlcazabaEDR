package enrichment

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestThreatFoxClientFetchesAndCaches(t *testing.T) {
	var hits int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"iocs":[{"ioc_id":"threatfox-abc-1","indicator_type":"file","indicator_value":"9f86d081884c7d659a2feaa0c55ad015a3bf4f8a58f6f8d0a3b1f6a9e5d0c7f2","first_seen":"2026-11-01T00:00:00Z","last_seen":"2026-11-29T00:00:00Z"}]}`))
	}))
	defer server.Close()

	client := NewThreatFoxClient(server.Client())
	client.url = server.URL

	first, err := client.FetchIOCs(context.Background())
	if err != nil {
		t.Fatalf("FetchIOCs: %v", err)
	}
	if len(first) != 1 || first[0].IOCID != "threatfox-abc-1" || first[0].IndicatorType != "file" {
		t.Fatalf("first = %+v", first)
	}
	if hits != 1 {
		t.Fatalf("hits after the first fetch = %d, want 1", hits)
	}

	// A second call inside the TTL reuses the cached answer.
	second, err := client.FetchIOCs(context.Background())
	if err != nil {
		t.Fatalf("cached FetchIOCs: %v", err)
	}
	if len(second) != 1 || second[0].IOCID != "threatfox-abc-1" {
		t.Fatalf("cached = %+v", second)
	}
	if hits != 1 {
		t.Fatalf("hits after the cached fetch = %d, want 1", hits)
	}
}

func TestThreatFoxClientCachesFailures(t *testing.T) {
	var hits int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	client := NewThreatFoxClient(server.Client())
	client.url = server.URL
	client.ttl = time.Minute

	if _, err := client.FetchIOCs(context.Background()); err == nil {
		t.Fatal("a failing feed must return an error")
	}
	if _, err := client.FetchIOCs(context.Background()); err == nil {
		t.Fatal("a cached failure must be reused")
	}
	if hits != 1 {
		t.Fatalf("hits = %d, want 1 (the failure is cached)", hits)
	}
}

func TestThreatFoxClientPropagatesMalformedFeed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{not json`))
	}))
	defer server.Close()

	client := NewThreatFoxClient(server.Client())
	client.url = server.URL
	if _, err := client.FetchIOCs(context.Background()); err == nil {
		t.Fatal("a malformed feed must return an error")
	}
}

func TestThreatFoxClientWithoutCache(t *testing.T) {
	client := NewThreatFoxClient(nil)
	client.url = "http://127.0.0.1:1/threatfox" // nothing listens there
	if client == nil {
		t.Fatal("nil client")
	}
	if iocs := client.IOCs(); iocs != nil {
		t.Fatalf("before the first fetch the cache is empty, got %v", iocs)
	}
	if err := client.Refresh(context.Background()); err == nil {
		t.Fatal("Refresh without a reachable feed must fail")
	}
	if err := client.Refresh(context.Background()); err == nil {
		t.Fatal("a cached failure must be reused by Refresh")
	}
}

func TestThreatFoxClientNilIsAnError(t *testing.T) {
	var client *ThreatFoxClient
	if _, err := client.FetchIOCs(context.Background()); err == nil {
		t.Fatal("a nil client must report an error")
	}
}

func TestThreatFoxClientMatchFileHash(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"iocs":[
			{"ioc_id":"threatfox-abc-1","indicator_type":"file","indicator_value":"9f86d081884c7d659a2feaa0c55ad015a3bf4f8a58f6f8d0a3b1f6a9e5d0c7f2","first_seen":"2026-11-01T00:00:00Z","last_seen":"2026-11-29T00:00:00Z"},
			{"ioc_id":"threatfox-ip-1","indicator_type":"ip","indicator_value":"203.0.113.9","first_seen":"2026-11-01T00:00:00Z","last_seen":"2026-11-29T00:00:00Z"}
		]}`))
	}))
	defer server.Close()

	client := NewThreatFoxClient(server.Client())
	client.url = server.URL
	if _, err := client.FetchIOCs(context.Background()); err != nil {
		t.Fatalf("FetchIOCs: %v", err)
	}

	matched, ok := client.MatchFileHash("9F86D081884C7D659A2FEAA0C55AD015A3BF4F8A58F6F8D0A3B1F6A9E5D0C7F2")
	if !ok {
		t.Fatal("the hash must be matched case-insensitively after canonicalization")
	}
	if matched.IOCID != "threatfox-abc-1" {
		t.Fatalf("matched = %+v", matched)
	}

	if _, ok := client.MatchFileHash("0000000000000000000000000000000000000000000000000000000000000000"); ok {
		t.Fatal("an unknown hash must not match")
	}

	if _, ok := client.MatchFileHash("203.0.113.9"); ok {
		t.Fatal("an IP indicator must not be matched by MatchFileHash")
	}
}

func TestThreatFoxClientMatchFileHashBeforeCache(t *testing.T) {
	client := NewThreatFoxClient(nil)
	client.url = "http://127.0.0.1:1/threatfox"
	if _, ok := client.MatchFileHash("deadbeef"); ok {
		t.Fatal("no cache yet means no match")
	}
}

func TestThreatFoxIOCFeedFields(t *testing.T) {
	if SourceThreatFox == "" {
		t.Fatal("the ThreatFox source name is empty")
	}
	if ThreatFoxFeedURL == "" {
		t.Fatal("the ThreatFox feed URL is empty")
	}
}

func TestThreatFoxClientMatchURLAndDomain(t *testing.T) {
	hc := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			body := `{"iocs":[
				{"ioc_id":"tf-url-1","indicator_type":"url","indicator_value":"https://malware-c2.example/drop.exe"},
				{"ioc_id":"tf-url-shared","indicator_type":"url","indicator_value":"https://drive.google.com/uc?id=evil"},
				{"ioc_id":"tf-dom-1","indicator_type":"domain","indicator_value":"phish-corp.example"}
			]}`
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(body)),
				Header:     make(http.Header),
			}, nil
		}),
	}
	client := NewThreatFoxClient(hc)
	if _, err := client.FetchIOCs(context.Background()); err != nil {
		t.Fatalf("FetchIOCs: %v", err)
	}
	if ioc, ok := client.MatchURL("https://malware-c2.example/drop.exe"); !ok || ioc.IOCID != "tf-url-1" {
		t.Fatalf("expected URL match, got ok=%v ioc=%+v", ok, ioc)
	}
	if ioc, ok := client.MatchDomain("sub.phish-corp.example"); !ok || ioc.IOCID != "tf-dom-1" {
		t.Fatalf("expected parent domain match, got ok=%v ioc=%+v", ok, ioc)
	}
	if _, ok := client.MatchURL("https://drive.google.com/uc?id=evil"); !ok {
		t.Fatal("expected exact shared-host URL match")
	}
	if _, ok := client.MatchURL("https://drive.google.com/safe"); ok {
		t.Fatal("shared-host domain must not match unrelated URL")
	}
	if _, ok := client.MatchDomain("drive.google.com"); ok {
		t.Fatal("shared-host domain must not match on MatchDomain")
	}
}
