package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

type deployInfoResponse struct {
	Version string `json:"version"`
}

// startAutoUpdateLoop periodically checks the server's /api/v1/deploy/info
// endpoint and self-updates the agent binary when a new version is published.
func startAutoUpdateLoop(ctx context.Context) {
	if os.Getenv("SENTINEL_AUTO_UPDATE") == "false" {
		return
	}
	baseURL := strings.TrimRight(os.Getenv("SENTINEL_HTTP_URL"), "/")
	if baseURL == "" {
		return
	}
	apiKey := os.Getenv("SENTINEL_API_KEY")

	interval := 15 * time.Minute
	if raw := os.Getenv("SENTINEL_UPDATE_INTERVAL"); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			interval = d
		}
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if updated, err := checkAndApplyUpdate(ctx, &http.Client{Timeout: 30 * time.Second}, baseURL, apiKey, version); err != nil {
				log.Printf("auto-update: %v", err)
			} else if updated {
				return
			}
		}
	}
}

func checkAndApplyUpdate(ctx context.Context, client *http.Client, baseURL, apiKey, currentVersion string) (bool, error) {
	info, err := fetchDeployInfo(ctx, client, baseURL, apiKey)
	if err != nil {
		return false, err
	}
	if info.Version == "" || info.Version == currentVersion {
		return false, nil
	}

	platform := runtime.GOOS
	if platform != "windows" && platform != "linux" {
		return false, nil
	}

	expectedSHA, err := fetchExpectedChecksum(ctx, client, baseURL, apiKey, platform)
	if err != nil {
		return false, err
	}

	exePath, err := os.Executable()
	if err != nil {
		return false, err
	}
	tmpPath := exePath + ".new"
	if err := downloadAndVerify(ctx, client, baseURL+"/api/v1/deploy/download/"+platform, apiKey, tmpPath, expectedSHA); err != nil {
		_ = os.Remove(tmpPath)
		return false, err
	}

	if err := replaceAndRestart(exePath, tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return false, err
	}
	return true, nil
}

func fetchDeployInfo(ctx context.Context, client *http.Client, baseURL, apiKey string) (deployInfoResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/deploy/info", nil)
	if err != nil {
		return deployInfoResponse{}, err
	}
	if apiKey != "" {
		req.Header.Set("X-API-Key", apiKey)
	}
	resp, err := client.Do(req)
	if err != nil {
		return deployInfoResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return deployInfoResponse{}, fmt.Errorf("deploy/info status %d", resp.StatusCode)
	}
	var info deployInfoResponse
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return deployInfoResponse{}, err
	}
	return info, nil
}

func fetchExpectedChecksum(ctx context.Context, client *http.Client, baseURL, apiKey, platform string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/deploy/checksums", nil)
	if err != nil {
		return "", err
	}
	if apiKey != "" {
		req.Header.Set("X-API-Key", apiKey)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("deploy/checksums status %d", resp.StatusCode)
	}
	var sums map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&sums); err != nil {
		return "", err
	}
	sum := strings.TrimSpace(sums[platform])
	if sum == "" {
		return "", fmt.Errorf("no checksum available for %s", platform)
	}
	return strings.ToLower(sum), nil
}

func downloadAndVerify(ctx context.Context, client *http.Client, url, apiKey, destPath, expectedSHA string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	if apiKey != "" {
		req.Header.Set("X-API-Key", apiKey)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download status %d", resp.StatusCode)
	}

	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), resp.Body); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	got := hex.EncodeToString(h.Sum(nil))
	if got != expectedSHA {
		return fmt.Errorf("checksum mismatch: got %s, want %s", got, expectedSHA)
	}
	return nil
}

func replaceAndRestart(exePath, tmpPath string) error {
	oldPath := exePath + ".old"
	_ = os.Remove(oldPath)
	if err := os.Rename(exePath, oldPath); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, exePath); err != nil {
		_ = os.Rename(oldPath, exePath)
		return err
	}
	log.Printf("auto-update: updated binary at %s, restarting", exePath)
	cmd := exec.Command(exePath, os.Args[1:]...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	os.Exit(0)
	return nil
}
