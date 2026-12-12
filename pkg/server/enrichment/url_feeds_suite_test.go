package enrichment

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestURLFeedManager_PartialFailurePreservesOtherFeeds(t *testing.T) {
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if strings.Contains(r.URL.String(), "urlhaus") {
				return &http.Response{
					StatusCode: http.StatusInternalServerError,
					Body:       io.NopCloser(strings.NewReader("server error")),
					Header:     make(http.Header),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("https://openphish-bad.example/login\n")),
				Header:     make(http.Header),
			}, nil
		}),
	}

	mgr := NewURLFeedManager(URLFeedConfig{
		Enabled:          true,
		URLhausEnabled:   true,
		URLhausURL:       "https://mock.urlhaus/feed",
		OpenPhishEnabled: true,
		OpenPhishURL:     "https://mock.openphish/feed",
		DataDir:          t.TempDir(),
	}, client)

	if err := mgr.RefreshAll(context.Background()); err != nil {
		t.Fatalf("expected partial success when one feed succeeds, got %v", err)
	}
	st := mgr.Stats()
	if st.SourceErrors["urlhaus"] == "" {
		t.Fatal("expected error recorded for urlhaus")
	}
	if st.SourceCounts["openphish"] != 1 {
		t.Fatalf("expected openphish count=1, got %d", st.SourceCounts["openphish"])
	}
	if ind, ok := mgr.MatchDomain("sub.openphish-bad.example"); !ok || ind.Source != "openphish" {
		t.Fatalf("expected openphish match, got ok=%v ind=%+v", ok, ind)
	}
}

func TestURLFeedManager_AllFeedsFailKeepsPreviousCache(t *testing.T) {
	failAll := false
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if failAll {
				return nil, errors.New("network unreachable")
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("https://cached-evil.example/payload.exe\n")),
				Header:     make(http.Header),
			}, nil
		}),
	}

	mgr := NewURLFeedManager(URLFeedConfig{
		Enabled:        true,
		URLhausEnabled: true,
		URLhausURL:     "https://mock.urlhaus/feed",
		DataDir:        t.TempDir(),
	}, client)

	if err := mgr.RefreshAll(context.Background()); err != nil {
		t.Fatalf("initial RefreshAll: %v", err)
	}

	failAll = true
	if err := mgr.RefreshAll(context.Background()); err == nil {
		t.Fatal("expected error when all feeds fail")
	}
	if _, ok := mgr.MatchURL("https://cached-evil.example/payload.exe"); !ok {
		t.Fatal("previous cache must remain active after failed refresh")
	}
}

func TestURLFeedManager_SharedHostingAndSubdomainSafety(t *testing.T) {
	feedBody := strings.Join([]string{
		"https://drive.google.com/uc?id=evil1",
		"https://github.com/eviluser/repo/raw/main/drop.exe",
		"https://dropbox.com/s/bad/file.zip",
		"https://cdn.discordapp.com/attachments/1/2/rat.exe",
		"https://s3.amazonaws.com/bad-bucket/payload.bin",
		"https://bad-phish.example/auth",
	}, "\n")

	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(feedBody)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	mgr := NewURLFeedManager(URLFeedConfig{
		Enabled:        true,
		URLhausEnabled: true,
		URLhausURL:     "https://mock.urlhaus/feed",
		DataDir:        t.TempDir(),
	}, client)
	if err := mgr.RefreshAll(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Exact shared-host URLs match, unrelated ones do not
	if _, ok := mgr.MatchURL("https://drive.google.com/uc?id=evil1"); !ok {
		t.Fatal("expected exact drive.google.com URL match")
	}
	for _, safe := range []string{
		"https://drive.google.com/drive/my-drive",
		"https://github.com/golang/go",
		"https://dropbox.com/home",
		"https://cdn.discordapp.com/icons/clean.png",
		"https://s3.amazonaws.com/public/doc.pdf",
	} {
		if _, ok := mgr.MatchURL(safe); ok {
			t.Fatalf("safe shared-host URL %q must not match", safe)
		}
	}

	// Non-shared domain matches deep subdomain
	if _, ok := mgr.MatchDomain("a.b.bad-phish.example"); !ok {
		t.Fatal("expected deep subdomain of bad-phish.example to match")
	}
}

func TestURLFeedManager_ThreatFoxAndSyncDomains(t *testing.T) {
	hc := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if strings.Contains(r.URL.String(), "threatfox") {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body: io.NopCloser(strings.NewReader(`{"iocs":[
						{"ioc_id":"tf-1","indicator_type":"url","indicator_value":"https://tf-c2.example/gate.php"},
						{"ioc_id":"tf-2","indicator_type":"domain","indicator_value":"tf-dom.example"}
					]}`)),
					Header: make(http.Header),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("https://feed1.example/a\nhttps://feed2.example/b\nhttps://feed3.example/c\n")),
				Header:     make(http.Header),
			}, nil
		}),
	}

	tf := NewThreatFoxClient(hc)
	tf.url = "https://mock.threatfox/api"
	if _, err := tf.FetchIOCs(context.Background()); err != nil {
		t.Fatal(err)
	}

	mgr := NewURLFeedManager(URLFeedConfig{
		Enabled:        true,
		URLhausEnabled: true,
		URLhausURL:     "https://mock.urlhaus/feed",
		DataDir:        t.TempDir(),
	}, hc)
	mgr.SetThreatFox(tf)
	if err := mgr.RefreshAll(context.Background()); err != nil {
		t.Fatal(err)
	}

	if ind, ok := mgr.MatchURL("https://tf-c2.example/gate.php"); !ok || ind.Source != SourceThreatFox {
		t.Fatalf("expected ThreatFox URL match, got ok=%v ind=%+v", ok, ind)
	}
	if ind, ok := mgr.MatchDomain("sub.tf-dom.example"); !ok || ind.Source != SourceThreatFox {
		t.Fatalf("expected ThreatFox domain match, got ok=%v ind=%+v", ok, ind)
	}

	if _, err := mgr.AddCustomEntry("priority-custom.example", "custom_block", "test", "admin"); err != nil {
		t.Fatal(err)
	}
	synced := mgr.SyncDomains(2)
	if len(synced) != 2 || synced[0] != "priority-custom.example" {
		t.Fatalf("expected custom domain first and limit=2, got %v", synced)
	}
}

func TestURLFeedManager_CustomBlocklistDeduplicationAndRemoval(t *testing.T) {
	mgr := NewURLFeedManager(URLFeedConfig{Enabled: true, DataDir: t.TempDir()}, nil)

	e1, err := mgr.AddCustomEntry("dup-evil.example", "c2", "first", "op1")
	if err != nil {
		t.Fatal(err)
	}
	e2, err := mgr.AddCustomEntry("DUP-EVIL.example.", "c2", "second", "op2")
	if err != nil {
		t.Fatal(err)
	}
	if len(mgr.ListCustomEntries()) != 1 || e1.ID != e2.ID {
		t.Fatalf("expected deduplicated custom domain entries, got len=%d e1=%s e2=%s", len(mgr.ListCustomEntries()), e1.ID, e2.ID)
	}
	u1, err := mgr.AddCustomEntry("https://dup-url.example/a", "phish", "first", "op1")
	if err != nil {
		t.Fatal(err)
	}
	u2, err := mgr.AddCustomEntry("https://DUP-URL.example:443/a#frag", "phish", "second", "op2")
	if err != nil {
		t.Fatal(err)
	}
	if len(mgr.ListCustomEntries()) != 2 || u1.ID != u2.ID {
		t.Fatalf("expected deduplicated custom URL entries, got len=%d u1=%s u2=%s", len(mgr.ListCustomEntries()), u1.ID, u2.ID)
	}

	if _, ok, err := mgr.RemoveCustomEntry("dup-evil.example"); err != nil || !ok {
		t.Fatalf("expected removal by domain, ok=%v err=%v", ok, err)
	}
	if _, ok, err := mgr.RemoveCustomEntry(u1.ID); err != nil || !ok {
		t.Fatalf("expected removal by ID, ok=%v err=%v", ok, err)
	}
	if len(mgr.ListCustomEntries()) != 0 {
		t.Fatal("expected empty custom blocklist after removal")
	}
}
