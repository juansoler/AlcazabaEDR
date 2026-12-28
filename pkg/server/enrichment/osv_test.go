package enrichment

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestOSVClient_QueryBatch(t *testing.T) {
	client := NewOSVClient("https://osv.mock", &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if strings.HasPrefix(r.URL.Path, "/v1/vulns/") {
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Body:       io.NopCloser(strings.NewReader("")),
					Header:     make(http.Header),
				}, nil
			}
			if r.URL.Path != "/v1/querybatch" {
				t.Fatalf("unexpected path: %s", r.URL.Path)
			}
			body := `{"results":[{"vulns":[{"id":"CVE-2024-0001"},{"id":"DSA-5555-1"}]},{"vulns":[]}]}`
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(body)),
				Header:     make(http.Header),
			}, nil
		}),
	})

	vulns, err := client.QueryBatch(context.Background(), []PackageQuery{
		{Name: "openssl", Version: "3.0.11", Ecosystem: "Debian"},
		{Name: "bash", Version: "5.2", Ecosystem: "Debian"},
		{Name: "notepad", Version: "1.0", Ecosystem: "Windows"}, // skipped (not in OSV)
	})
	if err != nil {
		t.Fatalf("QueryBatch failed: %v", err)
	}
	if len(vulns) != 1 || vulns[0].Package != "openssl" || len(vulns[0].VulnIDs) != 2 {
		t.Fatalf("unexpected vulnerabilities: %+v", vulns)
	}
}

func TestOSVClient_QueryBatchEnrichesDetailsAndClassifiesDoSvsRCE(t *testing.T) {
	client := NewOSVClient("https://osv.mock", &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var body string
			switch r.URL.Path {
			case "/v1/querybatch":
				body = `{"results":[{"vulns":[{"id":"DEBIAN-CVE-2026-102473"}]},{"vulns":[{"id":"CVE-2026-99999"}]}]}`
			case "/v1/vulns/DEBIAN-CVE-2026-102473":
				body = `{"id":"DEBIAN-CVE-2026-102473","aliases":["CVE-2026-102473"],"summary":"dash pmatch unbounded recursion DoS","details":"Multiple wildcards cause unbounded recursion and excessive CPU consumption for a local user.","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H"}]}`
			case "/v1/vulns/CVE-2026-99999":
				body = `{"id":"CVE-2026-99999","summary":"Remote code execution in web server","details":"Unauthenticated remote attacker can execute arbitrary commands.","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}`
			default:
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Body:       io.NopCloser(strings.NewReader("")),
					Header:     make(http.Header),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(body)),
				Header:     make(http.Header),
			}, nil
		}),
	})

	vulns, err := client.QueryBatch(context.Background(), []PackageQuery{
		{Name: "dash", Version: "0.5.12-12", Ecosystem: "Debian"},
		{Name: "nginx", Version: "1.24.0", Ecosystem: "Debian"},
	})
	if err != nil {
		t.Fatalf("QueryBatch failed: %v", err)
	}
	if len(vulns) != 2 {
		t.Fatalf("expected 2 vulnerable packages, got %+v", vulns)
	}

	// dash CVE-2026-102473 -> DoS, local
	if len(vulns[0].Details) != 1 {
		t.Fatalf("expected enriched detail for dash, got %+v", vulns[0])
	}
	dashDetail := vulns[0].Details[0]
	if dashDetail.AttackClass != "dos" || dashDetail.RemoteVector {
		t.Fatalf("expected dash detail to be local dos, got %+v", dashDetail)
	}

	// nginx CVE-2026-99999 -> RCE, remote
	if len(vulns[1].Details) != 1 {
		t.Fatalf("expected enriched detail for nginx, got %+v", vulns[1])
	}
	nginxDetail := vulns[1].Details[0]
	if nginxDetail.AttackClass != "rce" || !nginxDetail.RemoteVector || nginxDetail.Severity != "critical" {
		t.Fatalf("expected nginx detail to be critical remote rce, got %+v", nginxDetail)
	}
}
