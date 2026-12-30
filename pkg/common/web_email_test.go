package common

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

func TestNormalizeURLAndDomain(t *testing.T) {
	u, host, ok := NormalizeURL(`  "HTTPS://Evil.Example.COM:443/login?a=1#frag" `)
	if !ok {
		t.Fatal("expected valid URL")
	}
	if host != "evil.example.com" {
		t.Fatalf("unexpected host: %q", host)
	}
	if u != "https://evil.example.com/login?a=1" {
		t.Fatalf("unexpected normalized URL: %q", u)
	}

	if d := NormalizeDomain("https://Sub.Example.COM:8443/path"); d != "sub.example.com" {
		t.Fatalf("unexpected normalized domain: %q", d)
	}
	if !IsSharedHostingDomain("drive.google.com") || IsSharedHostingDomain("evil.example.com") {
		t.Fatal("shared hosting domain check mismatch")
	}
}

func TestExtractURLsAndHeuristics(t *testing.T) {
	body := `Visit https://safe.example.org/docs. Also <a href="http://192.0.2.10/drop/payload.exe">click</a> and https://paypal.verify.login.evil.tk/signin`
	urls := ExtractURLsFromText(body)
	if len(urls) != 3 {
		t.Fatalf("expected 3 URLs, got %d: %v", len(urls), urls)
	}

	s1, _ := EvaluateURLHeuristics("http://192.0.2.10/drop/payload.exe")
	if s1 < 50 {
		t.Fatalf("expected >=50 for raw IP exe download, got %d", s1)
	}

	s2, _ := EvaluateURLHeuristics("https://user:pass@paypal.verify.login.evil.tk/factura.pdf.exe")
	if s2 < 80 {
		t.Fatalf("expected >=80 for creds+double-ext+phishing TLD, got %d", s2)
	}
}

func TestInspectAttachment_HeaderMismatchAndEntropy(t *testing.T) {
	// PE executable (MZ header) disguised as .pdf with high-entropy payload
	pe := make([]byte, 2048)
	pe[0] = 'M'
	pe[1] = 'Z'
	_, _ = rand.Read(pe[2:])

	f := InspectAttachment("factura.pdf", "application/pdf", pe)
	if !f.HeaderMismatch || !f.DangerousMismatch {
		t.Fatalf("expected dangerous header mismatch, got %+v", f)
	}
	if f.DetectedType != "pe_executable" || f.ExpectedType != "pdf" {
		t.Fatalf("unexpected types: detected=%s expected=%s", f.DetectedType, f.ExpectedType)
	}
	if f.Entropy < 7.0 {
		t.Fatalf("expected high entropy, got %.2f", f.Entropy)
	}
	if f.RiskScore < 75 {
		t.Fatalf("expected risk >= 75, got %d", f.RiskScore)
	}
}

func TestInspectAttachment_DoubleExtAndPDF(t *testing.T) {
	f1 := InspectAttachment("invoice.pdf.exe", "application/octet-stream", []byte("MZ\x90\x00"))
	if !f1.DoubleExtension || f1.RiskScore < 70 {
		t.Fatalf("expected double extension high risk, got %+v", f1)
	}

	pdf := []byte("%PDF-1.7\n1 0 obj\n<< /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\nendobj")
	f2 := InspectAttachment("statement.pdf", "application/pdf", pdf)
	if !f2.HasSuspiciousPDF || f2.RiskScore < 55 {
		t.Fatalf("expected suspicious PDF, got %+v", f2)
	}
}

func TestInspectAttachment_ZipWithExeAndMacros(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w1, _ := zw.Create("vbaProject.bin")
	_, _ = w1.Write([]byte("Attribute VB_Name = \"Module1\""))
	w2, _ := zw.Create("dropper.exe")
	_, _ = w2.Write([]byte("MZ\x90\x00test"))
	_ = zw.Close()

	f := InspectAttachment("order.zip", "application/zip", buf.Bytes())
	if !f.HasMacros {
		t.Fatal("expected HasMacros=true")
	}
	if len(f.InnerDangerousFiles) != 1 || f.InnerDangerousFiles[0] != "dropper.exe" {
		t.Fatalf("unexpected inner dangerous files: %v", f.InnerDangerousFiles)
	}
	if len(f.InnerHashes) != 1 || len(f.InnerHashes[0]) != 64 {
		t.Fatalf("expected inner SHA256, got %v", f.InnerHashes)
	}
	if f.RiskScore < 80 {
		t.Fatalf("expected high risk score, got %d", f.RiskScore)
	}
}

func TestAnalyzeRawEmail_PhishingAndMaliciousAttachment(t *testing.T) {
	pe := append([]byte("MZ\x90\x00"), bytes.Repeat([]byte{0x41}, 128)...)
	b64Att := base64.StdEncoding.EncodeToString(pe)

	raw := fmt.Sprintf("From: \"ceo@corp.com\" <attacker@evil.tk>\r\n"+
		"Reply-To: support@phish-domain.xyz\r\n"+
		"To: victim@corp.com\r\n"+
		"Subject: Urgent action required: factura vencida\r\n"+
		"Authentication-Results: mx.corp.com; spf=fail; dkim=fail; dmarc=fail\r\n"+
		"MIME-Version: 1.0\r\n"+
		"Content-Type: multipart/mixed; boundary=\"BOUND123\"\r\n"+
		"\r\n"+
		"--BOUND123\r\n"+
		"Content-Type: text/html; charset=utf-8\r\n"+
		"\r\n"+
		"<html><body><p>Verifica tu cuenta ahora:</p>"+
		"<a href=\"https://evil-stealer.tk/login\">https://portal.corp.com/login</a>"+
		"</body></html>\r\n"+
		"--BOUND123\r\n"+
		"Content-Type: application/pdf; name=\"factura.pdf\"\r\n"+
		"Content-Disposition: attachment; filename=\"factura.pdf\"\r\n"+
		"Content-Transfer-Encoding: base64\r\n"+
		"\r\n"+
		"%s\r\n"+
		"--BOUND123--\r\n", b64Att)

	res := AnalyzeRawEmail([]byte(raw), "C:\\Users\\test\\Downloads\\phish.eml")
	if res.Verdict != "block" {
		t.Fatalf("expected verdict=block, got %s (score=%d)", res.Verdict, res.RiskScore)
	}
	if res.SPFStatus != "fail" || res.DKIMStatus != "fail" || res.DMARCStatus != "fail" {
		t.Fatalf("expected spf/dkim/dmarc fail, got %s/%s/%s", res.SPFStatus, res.DKIMStatus, res.DMARCStatus)
	}
	if len(res.SpoofingIndicators) == 0 || len(res.PhishingIndicators) == 0 {
		t.Fatalf("expected spoofing and phishing indicators, got spoof=%v phish=%v", res.SpoofingIndicators, res.PhishingIndicators)
	}
	if len(res.Attachments) != 1 || !res.Attachments[0].DangerousMismatch {
		t.Fatalf("expected 1 attachment with DangerousMismatch, got %+v", res.Attachments)
	}
	encoded, err := EncodeEmailPayload(*res)
	if err != nil || !strings.HasPrefix(encoded, EmailEventPrefix) {
		t.Fatalf("EncodeEmailPayload failed: %v", err)
	}
	decoded, ok := DecodeEmailPayload(encoded)
	if !ok || decoded.Subject != res.Subject {
		t.Fatalf("DecodeEmailPayload failed: ok=%v", ok)
	}
}

func TestIsSharedHostingDomain_ProtectsGlobalPlatforms(t *testing.T) {
	shouldProtect := []string{
		"www.google.com",
		"clients2.google.com",
		"google.com",
		"www.google.es",
		"google.lu",
		"explore.microsoft.com",
		"www.amazon.es",
		"drive.google.com",
		"urlscan.io",
		"www.virustotal.com",
		"telegram.org",
		"api.telegram.org",
		"t.me",
	}
	for _, d := range shouldProtect {
		if !IsSharedHostingDomain(d) {
			t.Errorf("IsSharedHostingDomain(%q) = false, want true", d)
		}
	}

	shouldNotProtect := []string{
		"testsafebrowsing.appspot.com",
		"secure.eicar.org",
		"google.nextstepweb.org",
		"accounts.google.analiseja.site",
		"evil.example.com",
	}
	for _, d := range shouldNotProtect {
		if IsSharedHostingDomain(d) {
			t.Errorf("IsSharedHostingDomain(%q) = true, want false", d)
		}
	}
}
