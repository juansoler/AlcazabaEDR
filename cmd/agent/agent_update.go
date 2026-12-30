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
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"sentinel/pkg/common"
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
	baseURL := resolvedHTTPURL()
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

	// Run an initial check shortly after startup so outdated agents update quickly.
	initTimer := time.NewTimer(15 * time.Second)
	defer initTimer.Stop()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-initTimer.C:
			if apiKey == "" {
				continue
			}
			if updated, _, err := checkAndApplyUpdate(ctx, &http.Client{Timeout: 60 * time.Second}, baseURL, apiKey, version, false, false); err != nil {
				log.Printf("auto-update: %v", err)
			} else if updated {
				return
			}
		case <-ticker.C:
			if apiKey == "" {
				continue
			}
			if updated, _, err := checkAndApplyUpdate(ctx, &http.Client{Timeout: 60 * time.Second}, baseURL, apiKey, version, false, false); err != nil {
				log.Printf("auto-update: %v", err)
			} else if updated {
				return
			}
		}
	}
}

func checkAndApplyUpdate(ctx context.Context, client *http.Client, baseURL, apiKey, currentVersion string, force bool, deferRestart bool) (bool, string, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		baseURL = resolvedHTTPURL()
	}
	if apiKey == "" {
		apiKey = os.Getenv("SENTINEL_API_KEY")
	}

	globalState.SetUpdateInfo("checking", "", "", "", false)

	info, err := fetchDeployInfo(ctx, client, baseURL, apiKey)
	if err != nil {
		globalState.SetUpdateInfo("error", "", "", err.Error(), false)
		return false, "", err
	}

	platform := runtime.GOOS
	if platform != "windows" && platform != "linux" {
		globalState.SetUpdateInfo("up_to_date", info.Version, "", "", false)
		return false, "unsupported platform for auto-update", nil
	}

	expectedSHA, err := fetchExpectedChecksum(ctx, client, baseURL, apiKey, platform)
	if err != nil {
		globalState.SetUpdateInfo("error", info.Version, "", err.Error(), false)
		return false, "", err
	}

	currentSHA := globalState.Snapshot().BinarySHA256
	if currentSHA == "" {
		currentSHA = computeSelfSHA256()
	}

	versionDiff := info.Version != "" && info.Version != currentVersion
	hashDiff := expectedSHA != "" && currentSHA != "" && !strings.EqualFold(expectedSHA, currentSHA)
	needsUpdate := force || versionDiff || hashDiff

	if !needsUpdate {
		globalState.SetUpdateInfo("up_to_date", info.Version, expectedSHA, "", false)
		return false, fmt.Sprintf("agente actualizado (%s)", currentVersion), nil
	}

	globalState.SetUpdateInfo("downloading", info.Version, expectedSHA, "", true)

	exePath, err := os.Executable()
	if err != nil {
		globalState.SetUpdateInfo("error", info.Version, expectedSHA, err.Error(), true)
		return false, "", err
	}
	tmpPath := exePath + ".new"
	if err := downloadAndVerify(ctx, client, baseURL+"/api/v1/deploy/download/"+platform, apiKey, tmpPath, expectedSHA); err != nil {
		_ = os.Remove(tmpPath)
		globalState.SetUpdateInfo("error", info.Version, expectedSHA, err.Error(), true)
		return false, "", err
	}

	globalState.SetUpdateInfo("restarting", info.Version, expectedSHA, "", false)
	msg := fmt.Sprintf("actualización aplicada a %s (SHA-256 %s); reiniciando agente", info.Version, expectedSHA[:12])

	if deferRestart {
		go func() {
			time.Sleep(1500 * time.Millisecond)
			if err := replaceAndRestart(exePath, tmpPath); err != nil {
				_ = os.Remove(tmpPath)
				log.Printf("auto-update restart failed: %v", err)
			}
		}()
		return true, msg, nil
	}

	if err := replaceAndRestart(exePath, tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		globalState.SetUpdateInfo("error", info.Version, expectedSHA, err.Error(), true)
		return false, "", err
	}
	return true, msg, nil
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

// fetchExpectedChecksum supports both the nested server Checksums payload
// ({"version":"...","binaries":{"windows":{"sha256":"..."},"linux":{"sha256":"..."}}})
// and legacy flat {"windows":"...","linux":"..."} responses.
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
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}

	var nested struct {
		Version  string `json:"version"`
		Binaries map[string]struct {
			File   string `json:"file"`
			SHA256 string `json:"sha256"`
		} `json:"binaries"`
	}
	var sum string
	if json.Unmarshal(raw, &nested) == nil && len(nested.Binaries) > 0 {
		sum = strings.TrimSpace(nested.Binaries[platform].SHA256)
	}
	if sum == "" {
		var flat map[string]string
		if json.Unmarshal(raw, &flat) == nil {
			sum = strings.TrimSpace(flat[platform])
		}
	}
	sum = strings.ToLower(sum)
	if sum == "" || strings.Trim(sum, "0") == "" {
		return "", fmt.Errorf("no valid checksum available for %s", platform)
	}
	return sum, nil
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
	if !strings.EqualFold(got, expectedSHA) {
		return fmt.Errorf("checksum mismatch: got %s, want %s", got, expectedSHA)
	}
	if verifyPub := strings.TrimSpace(os.Getenv("SENTINEL_VERIFY_PUBKEY")); verifyPub != "" {
		sig := strings.TrimSpace(resp.Header.Get("X-Binary-Signature"))
		if sig == "" {
			return fmt.Errorf("missing X-Binary-Signature header required by SENTINEL_VERIFY_PUBKEY")
		}
		data, err := os.ReadFile(destPath)
		if err != nil {
			return fmt.Errorf("failed reading downloaded binary for signature check: %w", err)
		}
		if !common.VerifyEd25519(verifyPub, data, sig) {
			return fmt.Errorf("invalid Ed25519 binary signature")
		}
	}
	return nil
}

func cleanupOldBinaries(exePath string) {
	dir := filepath.Dir(exePath)
	base := filepath.Base(exePath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if name == base+".old" || (strings.HasPrefix(name, base+".") && strings.HasSuffix(name, ".old")) {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
}

func replaceAndRestart(exePath, tmpPath string) error {
	cleanupOldBinaries(exePath)

	oldPath := exePath + ".old"
	if err := os.Rename(exePath, oldPath); err != nil {
		// On Windows, a previously spawned `--tray` helper may still hold
		// sentinel-agent.exe.old mapped in memory, causing os.Rename to fail
		// with "Access is denied" when overwriting the existing .old file.
		// Fall back to a unique backup name so the update still succeeds.
		oldPath = fmt.Sprintf("%s.%d.old", exePath, time.Now().UnixNano())
		if err2 := os.Rename(exePath, oldPath); err2 != nil {
			return err
		}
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
