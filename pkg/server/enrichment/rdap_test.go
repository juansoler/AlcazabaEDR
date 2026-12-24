package enrichment

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRDAPClient_LookupParsesResponseAndCaches(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = w.Write([]byte(`{
			"handle": "54.37.79.0 - 54.37.79.255",
			"name": "OVH-NET",
			"country": "FR",
			"cidr0_cidrs": [{"v4prefix": "54.37.79.0", "length": 24}],
			"entities": [{
				"roles": ["registrant"],
				"vcardArray": ["vcard", [["fn", {}, "text", "OVH SAS"]]]
			}]
		}`))
	}))
	defer srv.Close()

	client := NewRDAPClient(srv.URL, srv.Client())
	info := client.Lookup(context.Background(), "54.37.79.68", true, false)
	if info == nil {
		t.Fatal("expected RDAPInfo, got nil")
	}
	if info.Organization != "OVH SAS" {
		t.Fatalf("got org %q, want %q", info.Organization, "OVH SAS")
	}
	if info.Country != "FR" {
		t.Fatalf("got country %q, want FR", info.Country)
	}
	if info.CIDR != "54.37.79.0/24" {
		t.Fatalf("got cidr %q, want 54.37.79.0/24", info.CIDR)
	}

	// Second call must hit cache.
	_ = client.Lookup(context.Background(), "54.37.79.68", true, false)
	if hits != 1 {
		t.Fatalf("expected 1 HTTP hit due to caching, got %d", hits)
	}
}

func TestRDAPClient_SkipsPrivateIP(t *testing.T) {
	client := NewRDAPClient("http://127.0.0.1:0/", nil)
	if info := client.Lookup(context.Background(), "192.168.1.10", true, true); info != nil {
		t.Fatalf("expected nil for private IP, got %+v", info)
	}
}
