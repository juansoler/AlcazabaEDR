package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAutoUpdate_DownloadAndVerifyNestedChecksums(t *testing.T) {
	payload := []byte("new-agent-binary-content")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var body []byte
			switch r.URL.Path {
			case "/api/v1/deploy/info":
				body, _ = json.Marshal(deployInfoResponse{Version: "v2.0.0"})
			case "/api/v1/deploy/checksums":
				body, _ = json.Marshal(map[string]interface{}{
					"version": "v2.0.0",
					"binaries": map[string]interface{}{
						runtime.GOOS: map[string]string{
							"file":   "sentinel-agent",
							"sha256": hexSum,
						},
					},
				})
			case "/api/v1/deploy/download/" + runtime.GOOS:
				body = payload
			default:
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(bytes.NewReader(nil))}, nil
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body))}, nil
		}),
	}

	info, err := fetchDeployInfo(context.Background(), client, "http://sentinel.local", "k")
	if err != nil || info.Version != "v2.0.0" {
		t.Fatalf("fetchDeployInfo = %+v, err=%v", info, err)
	}

	gotSum, err := fetchExpectedChecksum(context.Background(), client, "http://sentinel.local", "k", runtime.GOOS)
	if err != nil || gotSum != hexSum {
		t.Fatalf("fetchExpectedChecksum = %q, err=%v (want %q)", gotSum, err, hexSum)
	}

	dest := filepath.Join(t.TempDir(), "agent.bin")
	if err := downloadAndVerify(context.Background(), client, "http://sentinel.local/api/v1/deploy/download/"+runtime.GOOS, "k", dest, gotSum); err != nil {
		t.Fatalf("downloadAndVerify failed: %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("downloaded content mismatch: %q", got)
	}
}

func TestAutoUpdate_RejectsZeroChecksum(t *testing.T) {
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			body, _ := json.Marshal(map[string]interface{}{
				"version": "v2.0.0",
				"binaries": map[string]interface{}{
					runtime.GOOS: map[string]string{
						"file":   "sentinel-agent",
						"sha256": strings.Repeat("0", 64),
					},
				},
			})
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body))}, nil
		}),
	}
	_, err := fetchExpectedChecksum(context.Background(), client, "http://sentinel.local", "k", runtime.GOOS)
	if err == nil {
		t.Fatal("expected error for zero checksum, got nil")
	}
}
