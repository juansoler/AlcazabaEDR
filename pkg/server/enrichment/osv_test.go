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
