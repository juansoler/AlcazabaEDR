package wazuh

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestClients_ManagerJWTAndIndexerV4V5Probe(t *testing.T) {
	var authHits atomic.Int32
	var infoHits atomic.Int32

	mgrSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/security/user/authenticate":
			authHits.Add(1)
			u, p, ok := r.BasicAuth()
			if !ok || u != "wazuh" || p != "secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]string{"token": "jwt-token-test"},
			})
		case "/manager/info":
			hit := infoHits.Add(1)
			if hit == 1 {
				// Simulate expired token once to test automatic refresh.
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]string{"version": "v4.9.0", "name": "mgr-1"},
			})
		case "/manager/status":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": map[string]interface{}{
					"affected_items": []map[string]string{{"wazuh-manager": "running"}},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mgrSrv.Close()

	idxSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"cluster_name": "wazuh-cluster",
				"version":      map[string]string{"number": "2.13.0"},
			})
		default:
			if r.URL.Path == "/_cat/indices/wazuh-events-v5-*" {
				_ = json.NewEncoder(w).Encode([]map[string]string{{"index": "wazuh-events-v5-2026.12"}})
				return
			}
			_ = json.NewEncoder(w).Encode([]map[string]string{})
		}
	}))
	defer idxSrv.Close()

	cfg := DefaultConfig()
	cfg.AllowLoopback = true
	cfg.ManagerEnabled = true
	cfg.ManagerURL = mgrSrv.URL
	cfg.ManagerUsername = "wazuh"
	cfg.ManagerPassword = "secret"
	cfg.IndexerEnabled = true
	cfg.IndexerURL = idxSrv.URL

	rep := TestConnectivity(context.Background(), cfg)
	if !rep.Manager.AuthOK || rep.Manager.Generation != "4.x" {
		t.Fatalf("unexpected manager check: %+v", rep.Manager)
	}
	if authHits.Load() < 2 {
		t.Fatalf("expected JWT refresh retry, authHits=%d", authHits.Load())
	}
	if !rep.Indexer.AuthOK || rep.Indexer.Generation != "5.x" {
		t.Fatalf("unexpected indexer check: %+v", rep.Indexer)
	}
}
