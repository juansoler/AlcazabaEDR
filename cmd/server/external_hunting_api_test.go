package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/server/actions"
)

func TestExternalIngestAPI_SuricataZeekFalcoTetragon(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	api := r.Group("/api/v1")
	registerExternalIngestRoutes(api, nil)

	cases := []struct {
		name       string
		path       string
		body       string
		wantParsed int
		wantAlerts int
	}{
		{
			name:       "suricata eve",
			path:       "/api/v1/ingest/suricata",
			body:       `{"event_type":"alert","src_ip":"10.0.0.5","dest_ip":"203.0.113.1","dest_port":4444,"proto":"TCP","alert":{"signature":"ET C2","signature_id":1001,"severity":1}}`,
			wantParsed: 1,
			wantAlerts: 1,
		},
		{
			name:       "zeek dns",
			path:       "/api/v1/ingest/zeek",
			body:       `{"ts":1767268800,"uid":"Z1","id.orig_h":"10.0.0.5","id.resp_h":"8.8.8.8","query":"evil.example.com"}`,
			wantParsed: 1,
			wantAlerts: 0,
		},
		{
			name:       "falco webhook",
			path:       "/api/v1/ingest/falco",
			body:       `{"rule":"Shell in container","priority":"Critical","output":"sh spawned"}`,
			wantParsed: 1,
			wantAlerts: 1,
		},
		{
			name:       "tetragon json",
			path:       "/api/v1/ingest/tetragon",
			body:       `{"node_name":"n1","process_exec":{"process":{"pid":10,"binary":"/bin/sh"},"parent":{"pid":1,"binary":"/usr/bin/containerd-shim"}}}`,
			wantParsed: 1,
			wantAlerts: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(tc.body))
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)
			if rec.Code != http.StatusAccepted {
				t.Fatalf("status = %d, want 202 (%s)", rec.Code, rec.Body.String())
			}
			var resp struct {
				Parsed          int `json:"parsed"`
				AlertsPublished int `json:"alerts_published"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			if resp.Parsed != tc.wantParsed || resp.AlertsPublished != tc.wantAlerts {
				t.Fatalf("got %+v, want parsed=%d alerts=%d", resp, tc.wantParsed, tc.wantAlerts)
			}
		})
	}
}

func TestHuntingAPI_LiveQueryValidation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	api := r.Group("/api/v1")
	rs := NewResponseServer(nil, t.TempDir(), NewAgentStreamManager(), actions.NewActionManager())
	rs.SetupHuntingRoutes(api)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/host-1/query", bytes.NewBufferString(`{"query":"DROP TABLE processes"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for DROP TABLE query, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Valid query with no connected agent returns 409 Conflict (no_agent).
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/agents/host-1/query", bytes.NewBufferString(`{"query":"SELECT * FROM processes"}`))
	req2.Header.Set("Content-Type", "application/json")
	rec2 := httptest.NewRecorder()
	r.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusConflict {
		t.Fatalf("expected 409 when agent offline, got %d (%s)", rec2.Code, rec2.Body.String())
	}
}
