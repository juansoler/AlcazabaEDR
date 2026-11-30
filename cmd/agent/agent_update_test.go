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
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAutoUpdate_DownloadAndVerifyChecksum(t *testing.T) {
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
				body, _ = json.Marshal(map[string]string{runtime.GOOS: hexSum})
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

	dest := filepath.Join(t.TempDir(), "agent.bin")
	if err := downloadAndVerify(context.Background(), client, "http://sentinel.local/api/v1/deploy/download/"+runtime.GOOS, "k", dest, hexSum); err != nil {
		t.Fatalf("downloadAndVerify failed: %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("downloaded content mismatch: %q", got)
	}
}
