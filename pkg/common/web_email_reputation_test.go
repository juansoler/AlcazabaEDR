package common

import "testing"

func TestDetectTyposquatting(t *testing.T) {
	positives := []struct {
		domain    string
		wantBrand string
	}{
		{"paypa1.com", "paypal"},
		{"micr0soft-login.com", "microsoft"},
		{"santanderr.es", "santander"},
		{"g00gle.net", "google"},
		{"correeos.es", "correos"},
		{"paypal.tk", "paypal"},
	}
	for _, tc := range positives {
		f := DetectTyposquatting(tc.domain)
		if f == nil || f.MatchedBrand != tc.wantBrand {
			t.Fatalf("DetectTyposquatting(%q) = %+v, want brand %q", tc.domain, f, tc.wantBrand)
		}
	}

	negatives := []string{
		"paypal.com",
		"login.microsoft.com",
		"accounts.google.com",
		"santander.es",
		"correos.es",
		"github.com",
		"192.168.1.10",
		"example-company.org",
	}
	for _, d := range negatives {
		if f := DetectTyposquatting(d); f != nil {
			t.Fatalf("official/unrelated domain %q must not flag typosquatting, got %+v", d, f)
		}
	}
}

func TestIsSafeForExternalURLQuery(t *testing.T) {
	unsafe := []string{
		"http://localhost:8080/admin",
		"https://intranet.corp.local/hr",
		"http://192.168.1.5/login",
		"http://10.0.0.12/api",
		"https://user:pass@public.example/auth",
		"https://portal.example/reset?token=secret123",
		"https://portal.example/app?session=xyz",
		"not-a-url",
	}
	for _, u := range unsafe {
		if safe, _, reason := IsSafeForExternalURLQuery(u); safe {
			t.Fatalf("expected %q to be unsafe for external query", u)
		} else if reason == "" {
			t.Fatalf("expected privacy reason for %q", u)
		}
	}

	safe, norm, reason := IsSafeForExternalURLQuery("HTTPS://Evil-Phish.Example:443/login?page=1")
	if !safe || norm != "https://evil-phish.example/login?page=1" || reason != "" {
		t.Fatalf("expected safe normalized URL, got safe=%v norm=%q reason=%q", safe, norm, reason)
	}
}

func TestClassifyURLProcessAndURLHash(t *testing.T) {
	for _, p := range []string{"powershell.exe", `C:\Windows\System32\mshta.exe`, "curl.exe", "/usr/bin/wget"} {
		high, browser := ClassifyURLProcess(p)
		if !high || browser {
			t.Fatalf("expected highRisk=true, browser=false for %q", p)
		}
	}
	for _, p := range []string{"chrome.exe", `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`, "firefox"} {
		high, browser := ClassifyURLProcess(p)
		if high || !browser {
			t.Fatalf("expected highRisk=false, browser=true for %q", p)
		}
	}

	h1 := URLHash("HTTPS://Example.COM:443/a#frag")
	h2 := URLHash("https://example.com/a")
	if len(h1) != 64 || h1 != h2 {
		t.Fatalf("expected canonical 64-hex URLHash match, got %q vs %q", h1, h2)
	}
}
