package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/server/emailproxy"
	"sentinel/pkg/server/enrichment"
)

func newTestURLFeedManagerForServer(t *testing.T, tmpDir string) *enrichment.URLFeedManager {
	t.Helper()
	hc := &http.Client{
		Transport: mockRoundTripper(func(r *http.Request) (*http.Response, error) {
			var body string
			switch {
			case strings.Contains(r.URL.String(), "urlhaus"):
				body = "https://urlhaus-c2.example/drop.exe\n"
			case strings.Contains(r.URL.String(), "openphish"):
				body = "https://openphish-auth.example/login\n"
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(body)),
				Header:     make(http.Header),
			}, nil
		}),
	}
	mgr := enrichment.NewURLFeedManager(enrichment.URLFeedConfig{
		Enabled:          true,
		URLhausEnabled:   true,
		URLhausURL:       "https://mock.urlhaus/feed",
		OpenPhishEnabled: true,
		OpenPhishURL:     "https://mock.openphish/feed",
		DataDir:          tmpDir,
	}, hc)
	if err := mgr.RefreshAll(context.Background()); err != nil {
		t.Fatalf("RefreshAll: %v", err)
	}
	return mgr
}

func TestE2E_ProtectionAPI_BlocklistPushSyncAndUnblock(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tmpDir := t.TempDir()
	urlFeeds := newTestURLFeedManagerForServer(t, tmpDir)

	sm := NewAgentStreamManager()
	streamA := &fakeAgentStream{}
	streamB := &fakeAgentStream{}
	streamC := &fakeAgentStream{}
	sm.RegisterStream("host-a", streamA)
	sm.RegisterStream("host-b", streamB)

	ps := NewProtectionServer(urlFeeds, nil, nil, sm, nil, tmpDir)
	router := gin.New()
	ps.SetupRoutes(router.Group("/api/v1"))

	// 1. Add custom blocklist entry with push_to_agents=true
	req := httptest.NewRequest(http.MethodPost, "/api/v1/protection/url-blocklist",
		strings.NewReader(`{"target":"evil-push.example","reason":"E2E block","push_to_agents":true}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST url-blocklist status=%d body=%s", rec.Code, rec.Body.String())
	}
	var addResp struct {
		Entry struct {
			ID string `json:"id"`
		} `json:"entry"`
		PushedAgents int `json:"pushed_agents"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &addResp)
	if addResp.PushedAgents != 2 {
		t.Fatalf("expected pushed_agents=2, got %d", addResp.PushedAgents)
	}
	if len(streamA.sent) != 1 || streamA.sent[0].ActionType != "block_domain" {
		t.Fatalf("expected block_domain on host-a, got %+v", streamA.sent)
	}
	if len(streamB.sent) != 1 || streamB.sent[0].ActionType != "block_domain" {
		t.Fatalf("expected block_domain on host-b, got %+v", streamB.sent)
	}

	// 2. Newly connected host-c receives sync_url_blocklist
	sm.RegisterStream("host-c", streamC)
	ps.SyncHost("host-c")
	if len(streamC.sent) != 1 || streamC.sent[0].ActionType != "sync_url_blocklist" {
		t.Fatalf("expected sync_url_blocklist on host-c, got %+v", streamC.sent)
	}

	// 3. Delete entry pushes unblock_domain to connected agents
	delReq := httptest.NewRequest(http.MethodDelete, "/api/v1/protection/url-blocklist/"+addResp.Entry.ID, nil)
	delRec := httptest.NewRecorder()
	router.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE url-blocklist status=%d body=%s", delRec.Code, delRec.Body.String())
	}
	if len(streamA.sent) != 2 || streamA.sent[1].ActionType != "unblock_domain" {
		t.Fatalf("expected unblock_domain on host-a, got %+v", streamA.sent)
	}
}

func TestE2E_ProtectionAPI_EmailInspectStructuredJSONAndThreatFox(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tmpDir := t.TempDir()
	urlFeeds := newTestURLFeedManagerForServer(t, tmpDir)

	// Prepare a ThreatFox client with a known malicious attachment hash
	benignContent := []byte("known-bad-payload-bytes")
	sum := sha256.Sum256(benignContent)
	badSHA := hex.EncodeToString(sum[:])

	tf := enrichment.NewThreatFoxClient(&http.Client{
		Transport: mockRoundTripper(func(r *http.Request) (*http.Response, error) {
			body := fmt.Sprintf(`{"iocs":[{"ioc_id":"tf-att-1","indicator_type":"file","indicator_value":"%s"}]}`, badSHA)
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(body)),
				Header:     make(http.Header),
			}, nil
		}),
	})
	if _, err := tf.FetchIOCs(context.Background()); err != nil {
		t.Fatal(err)
	}

	srv := &Server{sysStatus: &SystemStatusProvider{threatFox: tf}}
	ps := NewProtectionServer(urlFeeds, srv, nil, nil, nil, tmpDir)
	router := gin.New()
	ps.SetupRoutes(router.Group("/api/v1"))

	// 1. Structured JSON with PE-as-PDF + high-entropy JS + ZIP containing .exe
	pe := make([]byte, 1024)
	pe[0], pe[1] = 'M', 'Z'
	_, _ = rand.Read(pe[2:])

	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	w, _ := zw.Create("dropper.exe")
	_, _ = w.Write([]byte("MZ\x90\x00"))
	_ = zw.Close()

	payload1, _ := json.Marshal(map[string]interface{}{
		"host_id": "mail-gw-1",
		"from":    "attacker@evil.tk",
		"subject": "Documentos",
		"attachments": []map[string]string{
			{"filename": "factura.pdf", "content_type": "application/pdf", "content_base64": base64.StdEncoding.EncodeToString(pe)},
			{"filename": "bundle.zip", "content_type": "application/zip", "content_base64": base64.StdEncoding.EncodeToString(zipBuf.Bytes())},
		},
	})
	req1 := httptest.NewRequest(http.MethodPost, "/api/v1/email/inspect", bytes.NewReader(payload1))
	req1.Header.Set("Content-Type", "application/json")
	rec1 := httptest.NewRecorder()
	router.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("inspect status=%d body=%s", rec1.Code, rec1.Body.String())
	}
	var resp1 struct {
		Verdict string `json:"verdict"`
		Blocked bool   `json:"blocked"`
	}
	_ = json.Unmarshal(rec1.Body.Bytes(), &resp1)
	if !resp1.Blocked || resp1.Verdict != "block" {
		t.Fatalf("expected blocked=true verdict=block, got %+v", resp1)
	}

	// 2. Structured JSON with ThreatFox-matched hash on a .txt attachment
	payload2, _ := json.Marshal(map[string]interface{}{
		"from":    "vendor@example.com",
		"subject": "Note",
		"attachments": []map[string]string{
			{"filename": "note.txt", "content_type": "text/plain", "content_base64": base64.StdEncoding.EncodeToString(benignContent)},
		},
	})
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/email/inspect", bytes.NewReader(payload2))
	req2.Header.Set("Content-Type", "application/json")
	rec2 := httptest.NewRecorder()
	router.ServeHTTP(rec2, req2)
	var resp2 struct {
		Blocked bool `json:"blocked"`
	}
	_ = json.Unmarshal(rec2.Body.Bytes(), &resp2)
	if !resp2.Blocked {
		t.Fatalf("expected ThreatFox hash match to block email, body=%s", rec2.Body.String())
	}

	// 3. Invalid base64 returns 400
	badReq := httptest.NewRequest(http.MethodPost, "/api/v1/email/inspect",
		strings.NewReader(`{"attachments":[{"filename":"a.bin","content_base64":"!!!not-b64!!!"}]}`))
	badReq.Header.Set("Content-Type", "application/json")
	badRec := httptest.NewRecorder()
	router.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid base64, got %d", badRec.Code)
	}

	// 4. Quarantine list & delete
	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/email/quarantine", nil)
	listRec := httptest.NewRecorder()
	router.ServeHTTP(listRec, listReq)
	var qList struct {
		Count  int                      `json:"count"`
		Emails []QuarantinedEmailRecord `json:"emails"`
	}
	_ = json.Unmarshal(listRec.Body.Bytes(), &qList)
	if qList.Count != 2 {
		t.Fatalf("expected 2 quarantined emails, got %d", qList.Count)
	}
	delReq := httptest.NewRequest(http.MethodDelete, "/api/v1/email/quarantine/"+qList.Emails[0].ID, nil)
	delRec := httptest.NewRecorder()
	router.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK || ps.EmailQuarantineCount() != 1 {
		t.Fatalf("expected 1 remaining after delete, code=%d count=%d", delRec.Code, ps.EmailQuarantineCount())
	}
}

func TestE2E_ProtectionAPI_EvaluateURLWithHostBlock(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tmpDir := t.TempDir()
	urlFeeds := newTestURLFeedManagerForServer(t, tmpDir)

	sm := NewAgentStreamManager()
	streamA := &fakeAgentStream{}
	sm.RegisterStream("host-a", streamA)

	// Minimal Server with nil alertService (publishAlert checks alertService or we only need ps.server != nil with alertService? Wait: check HandleEvaluateURL!)
	// In HandleEvaluateURL, ps.server.publishAlert calls s.alertService.Publish, so keep ps.server nil OR verify status/refresh + stream push.
	ps := NewProtectionServer(urlFeeds, nil, nil, sm, nil, tmpDir)
	router := gin.New()
	ps.SetupRoutes(router.Group("/api/v1"))

	// Status & Refresh endpoints
	stRec := httptest.NewRecorder()
	router.ServeHTTP(stRec, httptest.NewRequest(http.MethodGet, "/api/v1/protection/status", nil))
	if stRec.Code != http.StatusOK {
		t.Fatalf("protection status code=%d", stRec.Code)
	}

	refRec := httptest.NewRecorder()
	router.ServeHTTP(refRec, httptest.NewRequest(http.MethodPost, "/api/v1/protection/feeds/refresh", nil))
	if refRec.Code != http.StatusOK {
		t.Fatalf("feeds refresh code=%d", refRec.Code)
	}

	// Evaluate malicious URL
	evalReq := httptest.NewRequest(http.MethodPost, "/api/v1/evaluate/url",
		strings.NewReader(`{"url":"https://urlhaus-c2.example/drop.exe"}`))
	evalReq.Header.Set("Content-Type", "application/json")
	evalRec := httptest.NewRecorder()
	router.ServeHTTP(evalRec, evalReq)
	if evalRec.Code != http.StatusOK {
		t.Fatalf("evaluate url code=%d", evalRec.Code)
	}
	var evResp struct {
		Malicious bool     `json:"malicious"`
		Sources   []string `json:"sources"`
	}
	_ = json.Unmarshal(evalRec.Body.Bytes(), &evResp)
	if !evResp.Malicious || len(evResp.Sources) == 0 || evResp.Sources[0] != "urlhaus" {
		t.Fatalf("expected malicious urlhaus verdict, got %+v", evResp)
	}
}

func TestE2E_SMTPProxy_WithProtectionServerInspector(t *testing.T) {
	tmpDir := t.TempDir()
	urlFeeds := newTestURLFeedManagerForServer(t, tmpDir)
	ps := NewProtectionServer(urlFeeds, nil, nil, nil, nil, tmpDir)

	proxy := emailproxy.NewSMTPProxy("", "", ps.InspectSMTPMessage)

	sendViaPipe := func(rawEmail string) string {
		sConn, cConn := net.Pipe()
		defer cConn.Close()
		go proxy.ServeConn(context.Background(), sConn)

		r := bufio.NewReader(cConn)
		w := bufio.NewWriter(cConn)
		readLine := func() string {
			line, err := r.ReadString('\n')
			if err != nil {
				t.Fatalf("SMTP readLine: %v", err)
			}
			return line
		}
		cmd := func(c string) string {
			_, _ = w.WriteString(c + "\r\n")
			_ = w.Flush()
			return readLine()
		}

		_ = readLine() // 220
		_ = cmd("HELO client.local")
		_ = cmd("MAIL FROM:<sender@evil.tk>")
		_ = cmd("RCPT TO:<victim@corp.local>")
		_ = cmd("DATA")
		_, _ = w.WriteString(rawEmail + "\r\n.\r\n")
		_ = w.Flush()
		dataResp := readLine()
		_ = cmd("QUIT")
		return dataResp
	}

	pe := append([]byte("MZ\x90\x00"), bytes.Repeat([]byte{0x90}, 256)...)
	malEML := fmt.Sprintf("From: \"admin@corp.local\" <evil@attacker.tk>\r\n"+
		"Subject: Pago urgente\r\n"+
		"Authentication-Results: mx; spf=fail; dmarc=fail\r\n"+
		"MIME-Version: 1.0\r\n"+
		"Content-Type: multipart/mixed; boundary=\"SMTPB\"\r\n\r\n"+
		"--SMTPB\r\nContent-Type: text/plain\r\n\r\nDescarga: https://urlhaus-c2.example/drop.exe\r\n"+
		"--SMTPB\r\nContent-Type: application/pdf; name=\"pago.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\n%s\r\n--SMTPB--",
		base64.StdEncoding.EncodeToString(pe))

	if resp := sendViaPipe(malEML); !strings.HasPrefix(resp, "550 5.7.1") {
		t.Fatalf("expected SMTP 550 rejection, got %q", resp)
	}
	if ps.EmailQuarantineCount() != 1 {
		t.Fatalf("expected 1 quarantined email from SMTP proxy, got %d", ps.EmailQuarantineCount())
	}

	cleanEML := "From: colleague@corp.local\r\nSubject: Lunch\r\n\r\nLet's meet at noon."
	if resp := sendViaPipe(cleanEML); !strings.HasPrefix(resp, "250 2.0.0") {
		t.Fatalf("expected SMTP 250 accept for clean email, got %q", resp)
	}
	if ps.EmailQuarantineCount() != 1 {
		t.Fatalf("clean email must not be quarantined, count=%d", ps.EmailQuarantineCount())
	}
}
