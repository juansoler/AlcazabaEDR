package enrichment

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type memoryURLStore struct {
	data map[string]URLRiskReport
}

func (m *memoryURLStore) Get(_ context.Context, urlHash string) (*URLRiskReport, error) {
	rep, ok := m.data[urlHash]
	if !ok {
		return nil, ErrCachedURLNotFound
	}
	return &rep, nil
}

func (m *memoryURLStore) Put(_ context.Context, report URLRiskReport, _ time.Time) error {
	m.data[report.URLHash] = report
	return nil
}

func TestURLReputationEngine_MultiFeedScoringAndSpecialRules(t *testing.T) {
	hc := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var body string
			switch r.URL.String() {
			case "https://mock.urlhaus/feed":
				body = "https://malware-only.example/drop.exe\nhttps://multi-hit.example/evil\n"
			case "https://mock.openphish/feed":
				body = "https://phish-only.example/login\nhttps://multi-hit.example/evil\n"
			case "https://mock.phishunt/feed":
				body = "https://phishunt-hit.example/auth\n"
			case "https://mock.phishstats/feed.csv":
				body = "# header\n2026-12-10,8.5,https://phishstats-hit.example/verify\n"
			case "https://mock.phishingdb/feed":
				body = "https://phishingdb-hit.example/bank\n"
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(body)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	feeds := NewURLFeedManager(URLFeedConfig{
		Enabled:           true,
		URLhausEnabled:    true,
		URLhausURL:        "https://mock.urlhaus/feed",
		OpenPhishEnabled:  true,
		OpenPhishURL:      "https://mock.openphish/feed",
		PhishuntEnabled:   true,
		PhishuntURL:       "https://mock.phishunt/feed",
		PhishStatsEnabled: true,
		PhishStatsURL:     "https://mock.phishstats/feed.csv",
		PhishingDBEnabled: true,
		PhishingDBURL:     "https://mock.phishingdb/feed",
		DataDir:           t.TempDir(),
	}, hc)
	if err := feeds.RefreshAll(context.Background()); err != nil {
		t.Fatalf("RefreshAll: %v", err)
	}

	eng := NewURLReputationEngine(feeds, URLOnlineConfig{}, hc)

	// 1. Confirmed phishing floor >= 80
	phishRep := eng.Evaluate(context.Background(), URLRiskRequest{URL: "https://phish-only.example/login"})
	if phishRep.Score < 80 || phishRep.RiskLevel != "critical" || phishRep.Verdict != "block" {
		t.Fatalf("expected phishing floor >=80 critical, got %+v", phishRep)
	}

	// 2. Confirmed malware floor >= 90
	malRep := eng.Evaluate(context.Background(), URLRiskRequest{URL: "https://malware-only.example/drop.exe"})
	if malRep.Score < 90 || malRep.RiskLevel != "critical" || malRep.Verdict != "block" {
		t.Fatalf("expected malware floor >=90 critical, got %+v", malRep)
	}

	// 3. Multi-source corroboration (>= 2 independent feeds)
	multiRep := eng.Evaluate(context.Background(), URLRiskRequest{URL: "https://multi-hit.example/evil"})
	if len(multiRep.Sources) < 2 || multiRep.Confidence < 0.95 || multiRep.Score < 90 {
		t.Fatalf("expected multi-source corroboration and high confidence, got %+v", multiRep)
	}

	// 4. Additional feeds (phishunt, phishstats, phishing_database) match
	for _, tc := range []struct {
		url    string
		source string
	}{
		{"https://phishunt-hit.example/auth", "phishunt"},
		{"https://phishstats-hit.example/verify", "phishstats"},
		{"https://phishingdb-hit.example/bank", "phishing_database"},
	} {
		rep := eng.Evaluate(context.Background(), URLRiskRequest{URL: tc.url})
		if rep.Score < 80 || len(rep.Sources) == 0 || rep.Sources[0] != tc.source {
			t.Fatalf("expected %s hit >=80 for %s, got %+v", tc.source, tc.url, rep)
		}
	}

	// 5. Typosquatting + Process-to-URL correlation (powershell.exe vs chrome.exe)
	chromeRep := eng.Evaluate(context.Background(), URLRiskRequest{
		URL:         "https://paypa1.com/signin",
		ProcessName: "chrome.exe",
	})
	psRep := eng.Evaluate(context.Background(), URLRiskRequest{
		URL:         "https://paypa1.com/signin",
		ProcessName: "powershell.exe",
	})
	if chromeRep.Typosquatting == nil || chromeRep.Score < 20 {
		t.Fatalf("expected typosquatting suspicious score for paypa1.com, got %+v", chromeRep)
	}
	if psRep.Score != chromeRep.Score+20 || psRep.ProcessContext != "high_risk_process" {
		t.Fatalf("expected +20 high-risk process correlation, chrome=%d ps=%+v", chromeRep.Score, psRep)
	}
}

func TestURLReputationEngine_OnlineAPIsPrivacyGuardAndCache(t *testing.T) {
	var externalCalls atomic.Int32
	hc := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			externalCalls.Add(1)
			u := r.URL.String()
			switch {
			case strings.Contains(u, "safebrowsing"):
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"matches":[{"threatType":"SOCIAL_ENGINEERING"}]}`)),
					Header:     make(http.Header),
				}, nil
			case strings.Contains(u, "virustotal"):
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"data":{"attributes":{"last_analysis_stats":{"malicious":6,"suspicious":1,"harmless":60,"undetected":3}}}}`)),
					Header:     make(http.Header),
				}, nil
			case strings.Contains(u, "urlscan"):
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"results":[{"verdicts":{"overall":{"malicious":true,"score":100}},"page":{"ip":"198.51.100.9","asnname":"EVIL-ASN","country":"RU"},"screenshot":"https://urlscan.io/screenshots/abc.png"}]}`)),
					Header:     make(http.Header),
				}, nil
			}
			return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader(""))}, nil
		}),
	}

	eng := NewURLReputationEngine(nil, URLOnlineConfig{
		GoogleSafeBrowsingAPIKey: "gsb-key",
		GoogleSafeBrowsingURL:    "https://mock.safebrowsing/v4/threatMatches:find",
		VirusTotalAPIKey:         "vt-key",
		VirusTotalURLEnabled:     true,
		VirusTotalBaseURL:        "https://mock.virustotal/api/v3",
		URLScanEnabled:           true,
		URLScanBaseURL:           "https://mock.urlscan/api/v1",
		CacheTTL:                 time.Hour,
		VTRateLimit:              0,
	}, hc)
	store := &memoryURLStore{data: make(map[string]URLRiskReport)}
	eng.SetStore(store)

	// 1. Privacy Guard blocks external queries for sensitive token URLs and .local hosts
	privRep := eng.Evaluate(context.Background(), URLRiskRequest{
		URL:           "https://portal.example/reset?token=supersecret",
		IncludeOnline: true,
	})
	if !privRep.PrivacySkippedOnline || externalCalls.Load() != 0 {
		t.Fatalf("privacy guard must skip external APIs for token URLs, calls=%d rep=%+v", externalCalls.Load(), privRep)
	}

	localRep := eng.Evaluate(context.Background(), URLRiskRequest{
		URL:           "http://app.corp.local/dashboard",
		IncludeOnline: true,
	})
	if !localRep.PrivacySkippedOnline || externalCalls.Load() != 0 {
		t.Fatalf("privacy guard must skip external APIs for .local URLs, calls=%d", externalCalls.Load())
	}

	// 2. Public clean-syntax URL queries all 3 online APIs and caches in memory + store
	pubRep := eng.Evaluate(context.Background(), URLRiskRequest{
		URL:           "https://online-evil.example/campaign",
		IncludeOnline: true,
	})
	if externalCalls.Load() != 3 || pubRep.Score < 90 || len(pubRep.OnlineResults) != 3 {
		t.Fatalf("expected 3 online calls and score>=90, calls=%d rep=%+v", externalCalls.Load(), pubRep)
	}
	if len(store.data) == 0 {
		t.Fatal("expected verdict persisted in URLVerdictStore")
	}

	// 3. Second evaluation hits cache with 0 new external API calls
	cachedRep := eng.Evaluate(context.Background(), URLRiskRequest{
		URL:           "https://online-evil.example/campaign",
		IncludeOnline: true,
	})
	if !cachedRep.Cached || externalCalls.Load() != 3 {
		t.Fatalf("expected cached hit with no extra API calls, cached=%v calls=%d", cachedRep.Cached, externalCalls.Load())
	}

	// 4. Allowlist check overrides both malicious feed/online cache and returns clean allow verdict
	eng.SetAllowlistCheck(func(req URLRiskRequest, domain, rawURL string) bool {
		return domain == "online-evil.example"
	})
	allowedRep := eng.Evaluate(context.Background(), URLRiskRequest{
		URL:           "https://online-evil.example/campaign",
		IncludeOnline: true,
	})
	if allowedRep.Score != 0 || allowedRep.Verdict != "allow" || len(allowedRep.Sources) != 1 || allowedRep.Sources[0] != "allowlist" {
		t.Fatalf("expected allowlist override to return score=0 verdict=allow, got %+v", allowedRep)
	}
}

// La comprobación de lista blanca recibe el contexto completo del request,
// de forma que una entrada acotada (proceso + prefijo) solo permite la
// actividad legítima y deja puntuando el resto.
func TestURLReputationEngine_ScopedAllowlistReceivesProcessContext(t *testing.T) {
	eng := NewURLReputationEngine(nil, URLOnlineConfig{}, nil)
	var seenReq URLRiskRequest
	eng.SetAllowlistCheck(func(req URLRiskRequest, domain, rawURL string) bool {
		seenReq = req
		return domain == "s3.eu-north-1.amazonaws.com" &&
			req.ProcessName == "rclone" &&
			strings.Contains(rawURL, "backups-bucket/")
	})

	allowed := eng.Evaluate(context.Background(), URLRiskRequest{
		URL:         "https://s3.eu-north-1.amazonaws.com/backups-bucket/full.tar.zst",
		ProcessName: "rclone",
		ProcessPath: "/usr/local/bin/rclone",
		HostID:      "debian13",
	})
	if allowed.Score != 0 || allowed.Verdict != "allow" {
		t.Fatalf("expected scoped allowlist match to allow, got %+v", allowed)
	}
	if seenReq.ProcessName != "rclone" || seenReq.ProcessPath != "/usr/local/bin/rclone" || seenReq.HostID != "debian13" {
		t.Fatalf("allowlist callback did not receive full request context: %+v", seenReq)
	}

	// Otro proceso hacia el mismo bucket: el callback devuelve false y el
	// veredicto no proviene de la lista blanca (sigue el pipeline normal).
	denied := eng.Evaluate(context.Background(), URLRiskRequest{
		URL:         "https://s3.eu-north-1.amazonaws.com/backups-bucket/stolen.db",
		ProcessName: "curl",
	})
	if len(denied.Sources) == 1 && denied.Sources[0] == "allowlist" {
		t.Fatalf("expected non-matching process to not be allowlisted, got %+v", denied)
	}
}
