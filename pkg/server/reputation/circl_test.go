package reputation

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The answers below have the shape of the real hashlookup service: a record
// with no KnownMalicious for ordinary files, a record naming the source for
// a file it knows as malicious, and 404 for the rest.
func TestCIRCLProvider(t *testing.T) {
	const eicarSHA = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
	tests := map[string]struct {
		hash    string
		status  int
		body    string
		want    VerdictKind
		wantFam string
	}{
		"flagged as malicious": {
			hash: eicarSHA, status: http.StatusOK,
			body: `{"FileName":"eicar.com","FileSize":"68","KnownMalicious":"malshare.com","db":"nsrl_legacy"}`,
			want: VerdictMalicious, wantFam: "known malicious per malshare.com",
		},
		"known software": {
			hash: knownGoodSHA, status: http.StatusOK,
			body: `{"FileName":"./usr/lib/python3/dist-packages/zzzeeksphinx-1.0.20.egg-info/requires.txt","db":"nsrl_legacy"}`,
			want: VerdictKnownGood, wantFam: "./usr/lib/python3/dist-packages/zzzeeksphinx-1.0.20.egg-info/requires.txt",
		},
		"boolean false": {
			hash: knownGoodSHA, status: http.StatusOK,
			body: `{"FileName":"putty.exe","KnownMalicious":false}`,
			want: VerdictKnownGood, wantFam: "putty.exe",
		},
		"empty source": {
			hash: knownGoodSHA, status: http.StatusOK,
			body: `{"FileName":"putty.exe","KnownMalicious":" "}`,
			want: VerdictKnownGood, wantFam: "putty.exe",
		},
		"boolean true": {
			hash: eicarSHA, status: http.StatusOK,
			body: `{"FileName":"eicar.com","KnownMalicious":true}`,
			want: VerdictMalicious, wantFam: "known malicious per hashlookup",
		},
		"never seen": {
			hash: unknownSHA, status: http.StatusNotFound, body: "",
			want: VerdictUnknown,
		},
	}
	for name, tc := range tests {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if got := r.URL.Path; got != "/lookup/sha256/"+tc.hash {
				t.Errorf("%s: asked for %q, want the lookup of %s", name, got, tc.hash)
			}
			w.WriteHeader(tc.status)
			fmt.Fprint(w, tc.body)
		}))
		provider := NewCIRCLProvider(server.URL+"/lookup/sha256/", server.Client())

		got, err := provider.Lookup(context.Background(), tc.hash)
		if err != nil {
			t.Errorf("%s: Lookup: %v", name, err)
			continue
		}
		if got.Kind != tc.want || got.SHA256 != tc.hash || got.Source != "circl_hashlookup" || got.Family != tc.wantFam {
			t.Errorf("%s: verdict = %+v, want kind %q and family %q", name, got, tc.want, tc.wantFam)
		}
		server.Close()
	}
}

func TestCIRCLProvider_ReportsServerErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	if _, err := NewCIRCLProvider(server.URL, server.Client()).Lookup(context.Background(), knownGoodSHA); err == nil {
		t.Fatal("Lookup turned a server error into an answer")
	}
}

// CIRCL is asked first. A file it flags as malicious must come back as
// malicious, which raises an alert; it must not come back as known good,
// which would end the lookup before the other providers are asked.
func TestLookupProviders_FlaggedByCIRCL(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"FileName":"eicar.com","KnownMalicious":"malshare.com"}`)
	}))
	defer server.Close()

	circl := NewCIRCLProvider(server.URL+"/lookup/sha256/", server.Client())
	bazaar := &hashProvider{verdicts: map[string]Verdict{knownGoodSHA: {Kind: VerdictMalicious}}}
	svc := &Service{providers: []Provider{circl, bazaar}}

	got := svc.lookupProviders(context.Background(), knownGoodSHA)
	if got.Kind != VerdictMalicious || got.Source != circl.Name() {
		t.Fatalf("verdict = %+v, want the malicious verdict of CIRCL", got)
	}
	if bazaar.called(knownGoodSHA) != 0 {
		t.Fatal("the lookup went on although the first provider had the answer")
	}
}
