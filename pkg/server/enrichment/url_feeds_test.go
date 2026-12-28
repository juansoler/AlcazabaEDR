package enrichment

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestURLFeedManager_RefreshAndMatch(t *testing.T) {
	urlhausBody := "# URLhaus feed\nhttps://malware-drop.example/bin/payload.exe\nhttps://drive.google.com/uc?id=malicious\n"
	openphishBody := "https://phishing-login.example/auth\n"
	phishtankBody := "phish_id,url,phish_detail_url\n1001,https://tank-phish.example/verify,http://phishtank.com/1001\n"

	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var body string
			switch r.URL.String() {
			case "https://mock.urlhaus/feed":
				body = urlhausBody
			case "https://mock.openphish/feed":
				body = openphishBody
			case "https://mock.phishtank/feed.csv":
				body = phishtankBody
			default:
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader(""))}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(body)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	cfg := URLFeedConfig{
		Enabled:          true,
		URLhausEnabled:   true,
		URLhausURL:       "https://mock.urlhaus/feed",
		OpenPhishEnabled: true,
		OpenPhishURL:     "https://mock.openphish/feed",
		PhishTankEnabled: true,
		PhishTankURL:     "https://mock.phishtank/feed.csv",
		DataDir:          t.TempDir(),
	}
	mgr := NewURLFeedManager(cfg, client)
	if err := mgr.RefreshAll(context.Background()); err != nil {
		t.Fatalf("RefreshAll: %v", err)
	}

	if ind, ok := mgr.MatchURL("https://malware-drop.example/bin/payload.exe"); !ok || ind.Source != "urlhaus" {
		t.Fatalf("expected urlhaus match, got ok=%v ind=%+v", ok, ind)
	}
	if ind, ok := mgr.MatchDomain("sub.phishing-login.example"); !ok || ind.Source != "openphish" {
		t.Fatalf("expected openphish parent domain match, got ok=%v ind=%+v", ok, ind)
	}
	if ind, ok := mgr.MatchURL("https://tank-phish.example/verify"); !ok || ind.Source != "phishtank" {
		t.Fatalf("expected phishtank match, got ok=%v ind=%+v", ok, ind)
	}

	// Shared hosting safety
	if _, ok := mgr.MatchURL("https://drive.google.com/uc?id=malicious"); !ok {
		t.Fatal("expected exact shared-host URL match")
	}
	if _, ok := mgr.MatchURL("https://drive.google.com/safe/doc"); ok {
		t.Fatal("shared-host domain must not match unrelated URL")
	}
	if _, ok := mgr.MatchDomain("drive.google.com"); ok {
		t.Fatal("shared-host domain must not match on MatchDomain")
	}

	// Custom blocklist persistence
	entry, err := mgr.AddCustomEntry("custom-evil.example", "c2", "manual block", "analyst")
	if err != nil {
		t.Fatalf("AddCustomEntry: %v", err)
	}
	if ind, ok := mgr.MatchDomain("sub.custom-evil.example"); !ok || ind.Source != "custom_blocklist" {
		t.Fatalf("expected custom_blocklist match, got ok=%v ind=%+v", ok, ind)
	}

	reloaded := NewURLFeedManager(cfg, client)
	if _, ok := reloaded.MatchDomain("custom-evil.example"); !ok {
		t.Fatal("expected custom blocklist to persist across reload")
	}
	if _, removed, err := reloaded.RemoveCustomEntry(entry.ID); err != nil || !removed {
		t.Fatalf("RemoveCustomEntry failed: removed=%v err=%v", removed, err)
	}
	if _, ok := reloaded.MatchDomain("custom-evil.example"); ok {
		t.Fatal("domain should not match after removal")
	}
}

func TestURLFeedManager_BuiltinSecurityTestDomains(t *testing.T) {
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("")),
				Header:     make(http.Header),
			}, nil
		}),
	}

	mgr := NewURLFeedManager(URLFeedConfig{
		Enabled:        true,
		URLhausEnabled: true,
		URLhausURL:     "https://mock.urlhaus/empty",
		DataDir:        t.TempDir(),
	}, client)

	check := func(stage string) {
		t.Helper()
		if ind, ok := mgr.MatchDomain("testsafebrowsing.appspot.com"); !ok || ind.Source != "security_test_url" {
			t.Fatalf("%s: expected MatchDomain(testsafebrowsing.appspot.com) to match security_test_url, got ok=%v ind=%+v", stage, ok, ind)
		}
		if ind, ok := mgr.MatchDomain("secure.eicar.org"); !ok || ind.Source != "security_test_url" {
			t.Fatalf("%s: expected MatchDomain(secure.eicar.org) to match security_test_url, got ok=%v ind=%+v", stage, ok, ind)
		}
		if _, ok := mgr.MatchDomain("www.amtso.org"); ok {
			t.Fatalf("%s: expected MatchDomain(www.amtso.org) to remain false (shared domain)", stage)
		}
		if ind, ok := mgr.MatchURL("https://www.amtso.org/check-desktop-phishing-page"); !ok || ind.Source != "security_test_url" {
			t.Fatalf("%s: expected exact AMTSO URL to match, got ok=%v ind=%+v", stage, ok, ind)
		}
	}

	check("initial")
	if err := mgr.RefreshAll(context.Background()); err != nil {
		t.Fatalf("RefreshAll: %v", err)
	}
	check("after RefreshAll")
}

func TestURLFeedManager_PhishTankGzipUserAgentAndHTMLGuard(t *testing.T) {
	csvData := "phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target\n" +
		"999001,https://cloudbeds-online.forum/,https://phishtank.org/phish_detail.php?phish_id=999001,2026-12-10T10:00:00+00:00,yes,2026-12-10T10:05:00+00:00,yes,Other\n"

	var gzBuf bytes.Buffer
	zw := gzip.NewWriter(&gzBuf)
	_, _ = zw.Write([]byte(csvData))
	_ = zw.Close()

	var seenUA string
	returnHTML := false
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			seenUA = r.Header.Get("User-Agent")
			if returnHTML {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader("<html><body>429 Too Many Requests</body></html>")),
					Header:     make(http.Header),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(gzBuf.Bytes())),
				Header:     make(http.Header),
			}, nil
		}),
	}

	mgr := NewURLFeedManager(URLFeedConfig{
		Enabled:          true,
		PhishTankEnabled: true,
		PhishTankURL:     "https://mock.phishtank/online-valid.csv.gz",
		DataDir:          t.TempDir(),
	}, client)

	if err := mgr.RefreshAll(context.Background()); err != nil {
		t.Fatalf("RefreshAll gzip phishtank: %v", err)
	}
	if !strings.HasPrefix(seenUA, "phishtank/") {
		t.Fatalf("expected PhishTank User-Agent prefix 'phishtank/', got %q", seenUA)
	}
	if ind, ok := mgr.MatchURL("https://cloudbeds-online.forum/"); !ok || ind.Source != "phishtank" {
		t.Fatalf("expected MatchURL to match phishtank, got ok=%v ind=%+v", ok, ind)
	}
	if ind, ok := mgr.MatchDomain("cloudbeds-online.forum"); !ok || ind.Source != "phishtank" {
		t.Fatalf("expected MatchDomain to match phishtank, got ok=%v ind=%+v", ok, ind)
	}

	returnHTML = true
	err := mgr.RefreshAll(context.Background())
	if err == nil {
		t.Fatal("expected error when PhishTank returns HTML challenge")
	}
	st := mgr.Stats()
	if !strings.Contains(st.SourceErrors["phishtank"], "HTML") {
		t.Fatalf("expected HTML error in source_errors[phishtank], got %q", st.SourceErrors["phishtank"])
	}
}

func TestURLFeedManager_PhishingDBDomainsFeed(t *testing.T) {
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if strings.Contains(r.URL.String(), "domains") {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader("# comment\ncloudbeds-online.forum\nevil-bank.top\n")),
					Header:     make(http.Header),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("https://active-link-phish.example/login\n")),
				Header:     make(http.Header),
			}, nil
		}),
	}

	mgr := NewURLFeedManager(URLFeedConfig{
		Enabled:              true,
		PhishingDBEnabled:    true,
		PhishingDBURL:        "https://mock.phishingdb/links.txt",
		PhishingDBDomainsURL: "https://mock.phishingdb/domains.txt",
		DataDir:              t.TempDir(),
	}, client)

	if err := mgr.RefreshAll(context.Background()); err != nil {
		t.Fatalf("RefreshAll: %v", err)
	}
	if ind, ok := mgr.MatchDomain("cloudbeds-online.forum"); !ok || ind.Source != "phishing_database" {
		t.Fatalf("expected MatchDomain(cloudbeds-online.forum) from phishing_database, got ok=%v ind=%+v", ok, ind)
	}
	if ind, ok := mgr.MatchURL("https://cloudbeds-online.forum/"); !ok || ind.Source != "phishing_database" {
		t.Fatalf("expected MatchURL(https://cloudbeds-online.forum/) from phishing_database, got ok=%v ind=%+v", ok, ind)
	}
}

func TestURLFeedConfigFromEnv_AllPublicFeedsEnabledByDefault(t *testing.T) {
	t.Setenv("PHISHTANK_ENABLED", "")
	t.Setenv("PHISHSTATS_ENABLED", "")
	t.Setenv("PHISHING_DB_ENABLED", "")
	t.Setenv("PHISHTANK_API_KEY", "")

	cfg := URLFeedConfigFromEnv(t.TempDir())
	if !cfg.PhishTankEnabled || !cfg.PhishStatsEnabled || !cfg.PhishingDBEnabled {
		t.Fatalf("expected PhishTank, PhishStats, and PhishingDB enabled by default, got %+v", cfg)
	}
	if cfg.PhishTankURL != DefaultPhishTankFeedURL || cfg.PhishingDBDomainsURL != DefaultPhishingDBDomainsURL {
		t.Fatalf("unexpected default URLs: %+v", cfg)
	}

	t.Setenv("PHISHTANK_ENABLED", "false")
	t.Setenv("PHISHTANK_API_KEY", "mykey123")
	cfg2 := URLFeedConfigFromEnv(t.TempDir())
	if cfg2.PhishTankEnabled {
		t.Fatal("expected PHISHTANK_ENABLED=false to disable PhishTank")
	}
	if cfg2.PhishTankURL != "https://data.phishtank.com/data/mykey123/online-valid.csv.gz" {
		t.Fatalf("expected API key URL, got %q", cfg2.PhishTankURL)
	}
}

func TestURLFeedManager_PhishTankGoogleShareDoesNotBlockGoogle(t *testing.T) {
	csvData := "phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target\n" +
		"9566335,https://www.google.com/share.google?q=590HErrhdKzUkUarK,http://www.phishtank.com/phish_detail.php?phish_id=9566335,2026-11-27T15:38:11+00:00,yes,2026-11-28T02:31:42+00:00,yes,Other\n" +
		"9555902,https://google.lu/share.google?q=AfHMXxtYOGC9yB6rZ,http://www.phishtank.com/phish_detail.php?phish_id=9555902,2026-11-06T15:34:10+00:00,yes,2026-11-06T17:31:30+00:00,yes,Internal Revenue Service\n"

	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(csvData)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	mgr := NewURLFeedManager(URLFeedConfig{
		Enabled:          true,
		PhishTankEnabled: true,
		PhishTankURL:     "https://mock.phishtank/online-valid.csv",
		DataDir:          t.TempDir(),
	}, client)
	if err := mgr.RefreshAll(context.Background()); err != nil {
		t.Fatalf("RefreshAll: %v", err)
	}

	if ind, ok := mgr.MatchURL("https://www.google.com/share.google?q=590HErrhdKzUkUarK"); !ok || ind.Source != "phishtank" {
		t.Fatalf("expected exact PhishTank share URL to match, got ok=%v ind=%+v", ok, ind)
	}
	for _, safeURL := range []string{
		"https://www.google.com/search?q=rtx+4060+ti",
		"https://clients2.google.com/cr/report",
	} {
		if ind, ok := mgr.MatchURL(safeURL); ok {
			t.Fatalf("safe URL %q must not match, got %+v", safeURL, ind)
		}
	}
	for _, safeDomain := range []string{"www.google.com", "clients2.google.com", "google.lu"} {
		if ind, ok := mgr.MatchDomain(safeDomain); ok {
			t.Fatalf("shared domain %q must not match wholesale, got %+v", safeDomain, ind)
		}
	}
}

func TestURLFeedManager_PhishingDBLinksDomainsAndIPs(t *testing.T) {
	if !strings.Contains(DefaultPhishingDBFeedURL, "phish.co.za/latest/") ||
		!strings.Contains(DefaultPhishingDBDomainsURL, "phish.co.za/latest/") ||
		!strings.Contains(DefaultPhishingDBIPsURL, "phish.co.za/latest/") {
		t.Fatalf("expected official phish.co.za/latest/ URLs, got %q %q %q",
			DefaultPhishingDBFeedURL, DefaultPhishingDBDomainsURL, DefaultPhishingDBIPsURL)
	}

	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var body string
			switch r.URL.String() {
			case "https://mock.phishingdb/links.txt":
				body = "https://phish-link.example/login\n"
			case "https://mock.phishingdb/domains.txt":
				body = "phish-dom.example\n"
			case "https://mock.phishingdb/ips.txt":
				body = "# comment\n101.99.90.128\n127.0.0.1\n192.168.1.10\ninvalid-ip\n"
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(body)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	mgr := NewURLFeedManager(URLFeedConfig{
		Enabled:              true,
		PhishingDBEnabled:    true,
		PhishingDBURL:        "https://mock.phishingdb/links.txt",
		PhishingDBDomainsURL: "https://mock.phishingdb/domains.txt",
		PhishingDBIPsURL:     "https://mock.phishingdb/ips.txt",
		DataDir:              t.TempDir(),
	}, client)
	if err := mgr.RefreshAll(context.Background()); err != nil {
		t.Fatalf("RefreshAll: %v", err)
	}

	if ind, ok := mgr.MatchIP("101.99.90.128"); !ok || ind.Source != "phishing_database" {
		t.Fatalf("expected MatchIP(101.99.90.128) from phishing_database, got ok=%v ind=%+v", ok, ind)
	}
	if ind, ok := mgr.MatchDomain("101.99.90.128"); !ok || ind.Source != "phishing_database" {
		t.Fatalf("expected MatchDomain(101.99.90.128) from phishing_database, got ok=%v ind=%+v", ok, ind)
	}
	if ind, ok := mgr.MatchURL("http://101.99.90.128/login"); !ok || ind.Source != "phishing_database" {
		t.Fatalf("expected MatchURL(http://101.99.90.128/login) from phishing_database, got ok=%v ind=%+v", ok, ind)
	}
	for _, safeIP := range []string{"127.0.0.1", "192.168.1.10"} {
		if _, ok := mgr.MatchIP(safeIP); ok {
			t.Fatalf("private/loopback IP %q must not be indexed", safeIP)
		}
	}
	if st := mgr.Stats(); st.TotalIPs != 1 {
		t.Fatalf("expected TotalIPs=1, got %d", st.TotalIPs)
	}
}

func TestURLFeedManager_URLhausAPIv1JSONAndAuthKey(t *testing.T) {
	var calls int
	var seenAuthKey string
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			seenAuthKey = r.Header.Get("Auth-Key")
			body := `{
				"query_status": "ok",
				"urls": [
					{"id": 101, "url": "https://active-malware.example/drop.exe", "url_status": "online", "threat": "malware_download"},
					{"id": "102", "url": "https://dead-malware.example/old.exe", "url_status": "offline", "threat": "malware_download"}
				]
			}`
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(body)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	mgr := NewURLFeedManager(URLFeedConfig{
		Enabled:        true,
		URLhausEnabled: true,
		URLhausURL:     DefaultURLhausFeedURL,
		DataDir:        t.TempDir(),
	}, client)

	err := mgr.RefreshAll(context.Background())
	if err == nil {
		t.Fatal("expected error when ABUSECH_AUTH_KEY is missing for DefaultURLhausFeedURL")
	}
	if calls != 0 {
		t.Fatalf("expected 0 HTTP calls without Auth-Key, got %d", calls)
	}
	if !strings.Contains(mgr.Stats().SourceErrors["urlhaus"], "ABUSECH_AUTH_KEY") {
		t.Fatalf("expected actionable ABUSECH_AUTH_KEY error, got %q", mgr.Stats().SourceErrors["urlhaus"])
	}

	mgr.SetURLhausAuthKey("test-abusech-key")
	if err := mgr.RefreshAll(context.Background()); err != nil {
		t.Fatalf("RefreshAll with Auth-Key failed: %v", err)
	}
	if calls != 1 || seenAuthKey != "test-abusech-key" {
		t.Fatalf("expected 1 call with Auth-Key header, got calls=%d key=%q", calls, seenAuthKey)
	}
	if ind, ok := mgr.MatchURL("https://active-malware.example/drop.exe"); !ok || ind.Source != "urlhaus" || ind.ID != "101" {
		t.Fatalf("expected online URLhaus entry (id=101) to match, got ok=%v ind=%+v", ok, ind)
	}
	if _, ok := mgr.MatchURL("https://dead-malware.example/old.exe"); ok {
		t.Fatal("offline URLhaus entry must not be indexed")
	}
}

func TestURLFeedManager_PhishStatsJSONHeaderAndCacheFallback(t *testing.T) {
	var seenAPIKey string
	statusCode := http.StatusOK
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			seenAPIKey = r.Header.Get("X-API-Key")
			if statusCode != http.StatusOK {
				return &http.Response{
					StatusCode: statusCode,
					Body:       io.NopCloser(strings.NewReader("rate limited")),
					Header:     make(http.Header),
				}, nil
			}
			body := `[
				{"id": 55501, "url": "https://ps-phish.example/signin", "score": 8.5}
			]`
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(body)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	mgr := NewURLFeedManager(URLFeedConfig{
		Enabled:           true,
		PhishStatsEnabled: true,
		PhishStatsURL:     DefaultPhishStatsFeedURL,
		PhishStatsAPIKey:  "psk_test_123",
		DataDir:           t.TempDir(),
	}, client)

	if err := mgr.RefreshAll(context.Background()); err != nil {
		t.Fatalf("RefreshAll PhishStats JSON: %v", err)
	}
	if seenAPIKey != "psk_test_123" {
		t.Fatalf("expected X-API-Key header 'psk_test_123', got %q", seenAPIKey)
	}
	if ind, ok := mgr.MatchURL("https://ps-phish.example/signin"); !ok || ind.Source != "phishstats" {
		t.Fatalf("expected MatchURL from phishstats, got ok=%v ind=%+v", ok, ind)
	}
	if ind, ok := mgr.MatchDomain("ps-phish.example"); !ok || ind.Source != "phishstats" {
		t.Fatalf("expected MatchDomain from phishstats, got ok=%v ind=%+v", ok, ind)
	}

	// Simulate HTTP 429 on subsequent refresh: should fall back to cached JSON.
	statusCode = http.StatusTooManyRequests
	if err := mgr.RefreshAll(context.Background()); err != nil {
		t.Fatalf("expected disk cache fallback on HTTP 429, got %v", err)
	}
	if _, ok := mgr.MatchURL("https://ps-phish.example/signin"); !ok {
		t.Fatal("expected cached PhishStats entry to remain matched after HTTP 429")
	}
}
