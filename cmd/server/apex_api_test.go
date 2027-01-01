package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestApexAPI_EndToEnd(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	api := r.Group("/api/v1")

	apex := NewApexServer(nil, nil, nil, true, true, true)
	apex.SetupRoutes(api)

	// 1. S-KQL SIEM query
	req := httptest.NewRequest(http.MethodPost, "/api/v1/siem/query", bytes.NewBufferString(`{"query":"alerts | where severity == \"critical\" | limit 10"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("siem/query expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// 2. S-KQL SQL injection rejected
	reqBad := httptest.NewRequest(http.MethodPost, "/api/v1/siem/query", bytes.NewBufferString(`{"query":"alerts; DROP TABLE alerts"}`))
	reqBad.Header.Set("Content-Type", "application/json")
	wBad := httptest.NewRecorder()
	r.ServeHTTP(wBad, reqBad)
	if wBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SQL injection, got %d", wBad.Code)
	}

	// 3. SOAR dry-run execution
	reqSOAR := httptest.NewRequest(http.MethodPost, "/api/v1/soar/playbooks/ransomware-auto-contain-rollback/execute", bytes.NewBufferString(`{"dry_run":true,"context":{"host_id":"WKSTN-01","severity":"critical"}}`))
	reqSOAR.Header.Set("Content-Type", "application/json")
	wSOAR := httptest.NewRecorder()
	r.ServeHTTP(wSOAR, reqSOAR)
	if wSOAR.Code != http.StatusOK {
		t.Fatalf("soar execute expected 200, got %d: %s", wSOAR.Code, wSOAR.Body.String())
	}

	// 4. ITDR + Cloud XDR + Compliance + Audit verify + Benchmark
	for _, ep := range []struct {
		method, path, body string
		wantCode           int
	}{
		{http.MethodPost, "/api/v1/xdr/identity/ingest/ad", `{"action":"ad_replication","user":"eve","replication_id":"1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"}`, http.StatusAccepted},
		{http.MethodPost, "/api/v1/xdr/cloud/ingest/aws", `{"event_name":"StopLogging","actor":"atk","resource":"trail"}`, http.StatusAccepted},
		{http.MethodGet, "/api/v1/enterprise/audit/verify", "", http.StatusOK},
		{http.MethodGet, "/api/v1/enterprise/compliance", "", http.StatusOK},
		{http.MethodGet, "/api/v1/benchmark/scorecard", "", http.StatusOK},
		{http.MethodGet, "/api/v1/storylines", "", http.StatusOK},
	} {
		var bodyBuf *bytes.Buffer
		if ep.body != "" {
			bodyBuf = bytes.NewBufferString(ep.body)
		} else {
			bodyBuf = &bytes.Buffer{}
		}
		q := httptest.NewRequest(ep.method, ep.path, bodyBuf)
		if ep.body != "" {
			q.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, q)
		if rec.Code != ep.wantCode {
			t.Fatalf("%s %s expected %d, got %d: %s", ep.method, ep.path, ep.wantCode, rec.Code, rec.Body.String())
		}
	}

	// Verify audit chain intact
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/enterprise/audit/verify", nil))
	var auditResp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &auditResp)
	if auditResp["intact"] != true {
		t.Fatalf("expected intact audit chain, got %+v", auditResp)
	}
}
