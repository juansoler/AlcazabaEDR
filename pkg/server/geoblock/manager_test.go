package geoblock

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestManager_FetchesFiltersAndBuildsHostRules(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ru-aggregated.zone":
			// Include a private CIDR and /0 that MUST be rejected.
			_, _ = w.Write([]byte("# comment\n192.168.0.0/16\n10.0.0.0/8\n0.0.0.0/0\n5.188.0.0/16\n91.219.236.0/24\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	dir := t.TempDir()
	mgr := NewManager(dir)
	mgr.SetZoneBaseURL(ts.URL)

	pol, err := mgr.CreateOrUpdate(context.Background(), Policy{
		HostID:       "web-01",
		CountryCodes: []string{"ru"},
		Direction:    "both",
		Port:         0,
		Protocol:     "any",
	})
	if err != nil {
		t.Fatalf("CreateOrUpdate failed: %v", err)
	}
	if pol.CIDRCount != 2 {
		t.Fatalf("expected 2 safe public CIDRs (filtered private/0), got %d", pol.CIDRCount)
	}

	rules := mgr.RulesForHost("web-01")
	if len(rules) != 1 || rules[0].NetworkShield == nil || rules[0].NetworkShield.Action != "block_cidrs" {
		t.Fatalf("unexpected rules for web-01: %+v", rules)
	}
	if len(mgr.RulesForHost("other-host")) != 0 {
		t.Fatal("expected no rules for other-host")
	}

	// Reload from disk to confirm persistence.
	mgr2 := NewManager(dir)
	if len(mgr2.ListPolicies()) != 1 {
		t.Fatalf("expected persisted policy after reload, got %d", len(mgr2.ListPolicies()))
	}
	if host, ok := mgr2.Delete(pol.ID); !ok || host != "web-01" {
		t.Fatalf("expected delete to return web-01, got host=%s ok=%v", host, ok)
	}
}
