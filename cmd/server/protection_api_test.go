package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/server/enrichment"
	"sentinel/pkg/server/response"
)

type mockRoundTripper func(*http.Request) (*http.Response, error)

func (f mockRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestProtectionAPI_URLEvaluationBlocklistAndEmailInspect(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tmpDir := t.TempDir()

	httpClient := &http.Client{
		Transport: mockRoundTripper(func(r *http.Request) (*http.Response, error) {
			var body string
			switch r.URL.String() {
			case "https://mock.urlhaus/feed":
				body = "https://malware-drop.example/bin.exe\n"
			case "https://mock.openphish/feed":
				body = "https://phish-bank.example/login\n"
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(body)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	urlFeeds := enrichment.NewURLFeedManager(enrichment.URLFeedConfig{
		Enabled:          true,
		URLhausEnabled:   true,
		URLhausURL:       "https://mock.urlhaus/feed",
		OpenPhishEnabled: true,
		OpenPhishURL:     "https://mock.openphish/feed",
		DataDir:          tmpDir,
	}, httpClient)
	if err := urlFeeds.RefreshAll(context.Background()); err != nil {
		t.Fatalf("RefreshAll: %v", err)
	}

	ps := NewProtectionServer(urlFeeds, nil, nil, nil, nil, tmpDir)
	router := gin.New()
	api := router.Group("/api/v1")
	ps.SetupRoutes(api)

	// 1. Evaluate malicious URL from public feed
	evalBody := `{"url":"https://malware-drop.example/bin.exe"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/evaluate/url", strings.NewReader(evalBody))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("evaluate url status=%d body=%s", rec.Code, rec.Body.String())
	}
	var evalResp map[string]interface{}
	_ = json.Unmarshal(rec.Body.Bytes(), &evalResp)
	if evalResp["verdict"] != "block" || evalResp["malicious"] != true {
		t.Fatalf("expected block verdict, got %+v", evalResp)
	}

	// 2. Add and list custom blocklist
	addReq := httptest.NewRequest(http.MethodPost, "/api/v1/protection/url-blocklist", strings.NewReader(`{"target":"custom-c2.example","reason":"test"}`))
	addReq.Header.Set("Content-Type", "application/json")
	addRec := httptest.NewRecorder()
	router.ServeHTTP(addRec, addReq)
	if addRec.Code != http.StatusOK {
		t.Fatalf("add blocklist status=%d body=%s", addRec.Code, addRec.Body.String())
	}

	// 3. Inspect malicious email (PE disguised as PDF + URLhaus link + high entropy)
	pe := make([]byte, 1024)
	pe[0], pe[1] = 'M', 'Z'
	_, _ = rand.Read(pe[2:])
	b64Att := base64.StdEncoding.EncodeToString(pe)
	rawEML := fmt.Sprintf("From: \"admin@corp.com\" <evil@attacker.tk>\r\n"+
		"Subject: Factura urgente\r\n"+
		"Authentication-Results: mx; spf=fail; dmarc=fail\r\n"+
		"MIME-Version: 1.0\r\n"+
		"Content-Type: multipart/mixed; boundary=\"B1\"\r\n\r\n"+
		"--B1\r\nContent-Type: text/plain\r\n\r\nDescarga: https://malware-drop.example/bin.exe\r\n"+
		"--B1\r\nContent-Type: application/pdf; name=\"factura.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\n%s\r\n--B1--\r\n", b64Att)

	mailReq := httptest.NewRequest(http.MethodPost, "/api/v1/email/inspect", bytes.NewReader([]byte(rawEML)))
	mailReq.Header.Set("Content-Type", "message/rfc822")
	mailRec := httptest.NewRecorder()
	router.ServeHTTP(mailRec, mailReq)
	if mailRec.Code != http.StatusOK {
		t.Fatalf("email inspect status=%d body=%s", mailRec.Code, mailRec.Body.String())
	}
	var mailResp struct {
		Verdict string `json:"verdict"`
		Blocked bool   `json:"blocked"`
	}
	_ = json.Unmarshal(mailRec.Body.Bytes(), &mailResp)
	if !mailResp.Blocked || mailResp.Verdict != "block" {
		t.Fatalf("expected email blocked, got %+v (%s)", mailResp, mailRec.Body.String())
	}

	// 4. Clean email must be allowed
	cleanEML := "From: colleague@corp.com\r\nSubject: Weekly meeting\r\n\r\nSee you at 10am.\r\n"
	cleanReq := httptest.NewRequest(http.MethodPost, "/api/v1/email/inspect", strings.NewReader(cleanEML))
	cleanReq.Header.Set("Content-Type", "message/rfc822")
	cleanRec := httptest.NewRecorder()
	router.ServeHTTP(cleanRec, cleanReq)
	var cleanResp struct {
		Verdict string `json:"verdict"`
		Blocked bool   `json:"blocked"`
	}
	_ = json.Unmarshal(cleanRec.Body.Bytes(), &cleanResp)
	if cleanResp.Blocked || cleanResp.Verdict != "allow" {
		t.Fatalf("expected clean email allowed, got %+v", cleanResp)
	}

	// 5. Quarantine list should contain the blocked email
	qReq := httptest.NewRequest(http.MethodGet, "/api/v1/email/quarantine", nil)
	qRec := httptest.NewRecorder()
	router.ServeHTTP(qRec, qReq)
	var qResp struct {
		Count int `json:"count"`
	}
	_ = json.Unmarshal(qRec.Body.Bytes(), &qResp)
	if qResp.Count != 1 {
		t.Fatalf("expected 1 quarantined email, got %d", qResp.Count)
	}
}

func TestProtectionAPI_ActiveBlocksUnblockAndAllowlist(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tmpDir := t.TempDir()

	urlFeeds := enrichment.NewURLFeedManager(enrichment.URLFeedConfig{
		Enabled: true,
		DataDir: tmpDir,
	}, nil)
	rs := NewResponseServer(nil, tmpDir, nil, nil)
	_ = rs.responseMgr.SaveResponseAction(response.ResponseAction{
		ActionID:   "auto_blk_1",
		AlertID:    "alert_phish_1",
		HostID:     "host-win-1",
		ActionType: "block_domain",
		TargetID:   "evil-auto.example",
		TargetType: "network",
		Status:     "completed",
		ExecutedBy: "auto_policy",
	})

	ps := NewProtectionServer(urlFeeds, nil, rs, nil, nil, tmpDir)
	router := gin.New()
	ps.SetupRoutes(router.Group("/api/v1"))

	// 1. Active blocks lists the auto-blocked domain
	abReq := httptest.NewRequest(http.MethodGet, "/api/v1/protection/active-blocks", nil)
	abRec := httptest.NewRecorder()
	router.ServeHTTP(abRec, abReq)
	if abRec.Code != http.StatusOK {
		t.Fatalf("active-blocks status=%d body=%s", abRec.Code, abRec.Body.String())
	}
	var abResp struct {
		Entries []ActiveURLBlockEntry `json:"entries"`
		Count   int                   `json:"count"`
	}
	_ = json.Unmarshal(abRec.Body.Bytes(), &abResp)
	if abResp.Count != 1 || abResp.Entries[0].Target != "evil-auto.example" {
		t.Fatalf("expected 1 active block for evil-auto.example, got %+v", abResp)
	}

	// 2. Unblock + add to allowlist clears active blocks and creates allowlist entry
	unblkReq := httptest.NewRequest(http.MethodPost, "/api/v1/protection/unblock", strings.NewReader(`{
		"target":"evil-auto.example",
		"host_id":"host-win-1",
		"add_to_allowlist":true,
		"reason":"False positive"
	}`))
	unblkReq.Header.Set("Content-Type", "application/json")
	unblkRec := httptest.NewRecorder()
	router.ServeHTTP(unblkRec, unblkReq)
	if unblkRec.Code != http.StatusOK {
		t.Fatalf("unblock status=%d body=%s", unblkRec.Code, unblkRec.Body.String())
	}

	abRec2 := httptest.NewRecorder()
	router.ServeHTTP(abRec2, httptest.NewRequest(http.MethodGet, "/api/v1/protection/active-blocks", nil))
	var abResp2 struct {
		Count int `json:"count"`
	}
	_ = json.Unmarshal(abRec2.Body.Bytes(), &abResp2)
	if abResp2.Count != 0 {
		t.Fatalf("expected 0 active blocks after unblock, got %d (%s)", abResp2.Count, abRec2.Body.String())
	}

	// 3. URL allowlist lists evil-auto.example, supports POST + DELETE
	alRec := httptest.NewRecorder()
	router.ServeHTTP(alRec, httptest.NewRequest(http.MethodGet, "/api/v1/protection/url-allowlist", nil))
	var alResp struct {
		Entries []response.AllowlistEntry `json:"entries"`
		Count   int                       `json:"count"`
	}
	_ = json.Unmarshal(alRec.Body.Bytes(), &alResp)
	if alResp.Count != 1 || alResp.Entries[0].Value != "evil-auto.example" {
		t.Fatalf("expected 1 allowlist entry, got %+v", alResp)
	}

	addAlReq := httptest.NewRequest(http.MethodPost, "/api/v1/protection/url-allowlist", strings.NewReader(`{"target":"intranet.corp.local","reason":"Internal app"}`))
	addAlReq.Header.Set("Content-Type", "application/json")
	addAlRec := httptest.NewRecorder()
	router.ServeHTTP(addAlRec, addAlReq)
	if addAlRec.Code != http.StatusOK {
		t.Fatalf("POST url-allowlist status=%d body=%s", addAlRec.Code, addAlRec.Body.String())
	}

	// 4. Scoped allowlist entry: persists conditions and must NOT unblock the
	// domain on endpoints (that would nullify the scope globally).
	scopedBody := `{
		"target":"s3.eu-north-1.amazonaws.com",
		"reason":"dokploy rclone backup",
		"process_name":"rclone",
		"url_prefix":"https://s3.eu-north-1.amazonaws.com/backups-bucket/",
		"host_id":"debian13"
	}`
	scopedReq := httptest.NewRequest(http.MethodPost, "/api/v1/protection/url-allowlist", strings.NewReader(scopedBody))
	scopedReq.Header.Set("Content-Type", "application/json")
	scopedRec := httptest.NewRecorder()
	router.ServeHTTP(scopedRec, scopedReq)
	if scopedRec.Code != http.StatusOK {
		t.Fatalf("POST scoped url-allowlist status=%d body=%s", scopedRec.Code, scopedRec.Body.String())
	}
	var scopedResp struct {
		Scoped       bool `json:"scoped"`
		PushedAgents int  `json:"pushed_agents"`
	}
	_ = json.Unmarshal(scopedRec.Body.Bytes(), &scopedResp)
	if !scopedResp.Scoped {
		t.Fatalf("expected scoped=true, got %s", scopedRec.Body.String())
	}
	if scopedResp.PushedAgents != 0 {
		t.Fatalf("scoped entry must not push global unblock, pushed=%d", scopedResp.PushedAgents)
	}
	alRec2 := httptest.NewRecorder()
	router.ServeHTTP(alRec2, httptest.NewRequest(http.MethodGet, "/api/v1/protection/url-allowlist", nil))
	var alResp2 struct {
		Entries []response.AllowlistEntry `json:"entries"`
		Count   int                       `json:"count"`
	}
	_ = json.Unmarshal(alRec2.Body.Bytes(), &alResp2)
	var scopedEntry *response.AllowlistEntry
	for i := range alResp2.Entries {
		if alResp2.Entries[i].Value == "s3.eu-north-1.amazonaws.com" {
			scopedEntry = &alResp2.Entries[i]
		}
	}
	if scopedEntry == nil || scopedEntry.ProcessName != "rclone" ||
		scopedEntry.URLPrefix != "https://s3.eu-north-1.amazonaws.com/backups-bucket/" ||
		scopedEntry.HostID != "debian13" {
		t.Fatalf("scoped entry not persisted correctly: %+v", alResp2)
	}

	delAlRec := httptest.NewRecorder()
	router.ServeHTTP(delAlRec, httptest.NewRequest(http.MethodDelete, "/api/v1/protection/url-allowlist/"+alResp.Entries[0].EntryID, nil))
	if delAlRec.Code != http.StatusOK {
		t.Fatalf("DELETE url-allowlist status=%d body=%s", delAlRec.Code, delAlRec.Body.String())
	}
}
