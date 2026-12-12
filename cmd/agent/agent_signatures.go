package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"sentinel/pkg/agent/collectors"
	"sentinel/pkg/agent/scanner"
	"sentinel/pkg/common"
)

var (
	scannerMu     sync.RWMutex
	activeScanner scanner.RuleEngine

	yaraScannedMu sync.Mutex
	yaraScanned   = make(map[string]time.Time)
)

type bundleMetadata struct {
	SHA256    string `json:"sha256"`
	RuleCount int    `json:"rule_count"`
	Verified  bool   `json:"verified"`
	UpdatedAt int64  `json:"updated_at"`
}

// initLocalSignatures loads any cached YARA rules from disk on startup.
func initLocalSignatures() {
	rulesDir := filepath.Join(stateDirectory(), "rules")
	meta := readBundleMeta(filepath.Join(rulesDir, "bundle.json"))

	sc := scanner.NewEngine(32 << 20)
	globalState.SetYARAEngine(sc.EngineName())
	loaded, _, err := sc.LoadDir(rulesDir)
	if err != nil || loaded == 0 {
		_ = sc.Close()
		globalState.SetSignatureInfo(0, meta.SHA256, meta.Verified, "empty", "")
		return
	}

	scannerMu.Lock()
	old := activeScanner
	activeScanner = sc
	scannerMu.Unlock()
	if old != nil {
		_ = old.Close()
	}

	globalState.SetSignatureInfo(loaded, meta.SHA256, meta.Verified, "ready", "")
	if loaded > 0 {
		go func() {
			// Give runSession a moment to connect the gRPC stream before startup sweep.
			time.Sleep(3 * time.Second)
			sweepRecentWatchedFiles(context.Background())
		}()
	}
	log.Printf("signatures: loaded %d cached YARA rules from %s (engine=%s)", loaded, rulesDir, sc.EngineName())
}

func startSignatureSyncLoop(ctx context.Context) {
	// Initial sync 5s after startup so collectors/stream initialize first.
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()

	syncInterval := 30 * time.Minute
	if raw := strings.TrimSpace(os.Getenv("SENTINEL_RULES_SYNC_INTERVAL")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d >= time.Minute {
			syncInterval = d
		}
	}

	statusTicker := time.NewTicker(60 * time.Second)
	defer statusTicker.Stop()

	rulesTicker := time.NewTicker(syncInterval)
	defer rulesTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			baseURL := resolvedHTTPURL()
			apiKey := os.Getenv("SENTINEL_API_KEY")
			if _, _, err := syncSignaturesNow(ctx, baseURL, apiKey); err != nil {
				log.Printf("signatures: sync failed: %v", err)
			}
			fetchServerSystemStatus(ctx, baseURL, apiKey)
		case <-rulesTicker.C:
			baseURL := resolvedHTTPURL()
			apiKey := os.Getenv("SENTINEL_API_KEY")
			if _, _, err := syncSignaturesNow(ctx, baseURL, apiKey); err != nil {
				log.Printf("signatures: sync failed: %v", err)
			}
		case <-statusTicker.C:
			fetchServerSystemStatus(ctx, resolvedHTTPURL(), os.Getenv("SENTINEL_API_KEY"))
		}
	}
}

func fetchServerSystemStatus(ctx context.Context, baseURL, apiKey string) {
	if baseURL == "" || apiKey == "" {
		return
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/api/v1/system/status", nil)
	if err != nil {
		return
	}
	req.Header.Set("X-API-Key", apiKey)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return
	}
	globalState.SetServerStatus(json.RawMessage(body))
}

func syncSignaturesNow(ctx context.Context, baseURL, apiKey string) (int, string, error) {
	if baseURL == "" {
		baseURL = resolvedHTTPURL()
	}
	if apiKey == "" {
		apiKey = os.Getenv("SENTINEL_API_KEY")
	}
	if baseURL == "" || apiKey == "" {
		err := fmt.Errorf("missing SENTINEL_HTTP_URL or SENTINEL_API_KEY")
		globalState.SetSignatureInfo(globalState.Snapshot().YARARuleCount, "", false, "unconfigured", err.Error())
		return 0, "", err
	}

	globalState.SetSignatureInfo(globalState.Snapshot().YARARuleCount, "", globalState.Snapshot().YARAVerified, "syncing", "")

	url := fmt.Sprintf("%s/api/v1/rules/yara/bundle?platform=%s", strings.TrimRight(baseURL, "/"), runtime.GOOS)
	reqCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		globalState.SetSignatureInfo(globalState.Snapshot().YARARuleCount, "", false, "error", err.Error())
		return 0, "", err
	}
	req.Header.Set("X-API-Key", apiKey)

	resp, err := (&http.Client{Timeout: 45 * time.Second}).Do(req)
	if err != nil {
		globalState.SetSignatureInfo(globalState.Snapshot().YARARuleCount, "", false, "error", err.Error())
		return 0, "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("bundle download status %d", resp.StatusCode)
		globalState.SetSignatureInfo(globalState.Snapshot().YARARuleCount, "", false, "error", err.Error())
		return 0, "", err
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		globalState.SetSignatureInfo(globalState.Snapshot().YARARuleCount, "", false, "error", err.Error())
		return 0, "", err
	}

	sum := sha256.Sum256(data)
	actualSHA := hex.EncodeToString(sum[:])
	headerSHA := strings.ToLower(strings.TrimSpace(resp.Header.Get("X-Bundle-SHA256")))
	if headerSHA != "" && headerSHA != actualSHA {
		err := fmt.Errorf("YARA bundle SHA-256 mismatch: got %s, want %s", actualSHA, headerSHA)
		globalState.SetSignatureInfo(globalState.Snapshot().YARARuleCount, "", false, "error", err.Error())
		return 0, "", err
	}

	verified := false
	if pubKey := strings.TrimSpace(os.Getenv("SENTINEL_VERIFY_PUBKEY")); pubKey != "" {
		sig := strings.TrimSpace(resp.Header.Get("X-Bundle-Signature"))
		if !common.VerifyEd25519(pubKey, data, sig) {
			err := fmt.Errorf("YARA bundle Ed25519 signature verification failed")
			globalState.SetSignatureInfo(globalState.Snapshot().YARARuleCount, "", false, "error", err.Error())
			return 0, "", err
		}
		verified = true
	}

	snap := globalState.Snapshot()
	if snap.YARABundleSHA256 == actualSHA && snap.YARARuleCount > 0 {
		globalState.SetSignatureInfo(snap.YARARuleCount, actualSHA, verified, "up_to_date", "")
		return snap.YARARuleCount, actualSHA, nil
	}

	rulesDir := filepath.Join(stateDirectory(), "rules")
	tmpDir := rulesDir + ".tmp"
	_ = os.RemoveAll(tmpDir)
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		globalState.SetSignatureInfo(snap.YARARuleCount, "", false, "error", err.Error())
		return 0, "", err
	}

	if err := extractYaraBundle(data, tmpDir); err != nil {
		_ = os.RemoveAll(tmpDir)
		globalState.SetSignatureInfo(snap.YARARuleCount, "", false, "error", err.Error())
		return 0, "", err
	}

	if runtime.GOOS == "windows" {
		probe := scanner.NewEngine(32 << 20)
		engName := probe.EngineName()
		_ = probe.Close()
		if engName != "yara-x" {
			ensureYaraXRuntime(ctx, baseURL, apiKey)
		}
	}

	sc := scanner.NewEngine(32 << 20)
	globalState.SetYARAEngine(sc.EngineName())
	loaded, skipped, err := sc.LoadDir(tmpDir)
	if err != nil {
		_ = sc.Close()
		_ = os.RemoveAll(tmpDir)
		globalState.SetSignatureInfo(snap.YARARuleCount, "", false, "error", err.Error())
		return 0, "", err
	}

	meta := bundleMetadata{
		SHA256:    actualSHA,
		RuleCount: loaded,
		Verified:  verified,
		UpdatedAt: time.Now().Unix(),
	}
	if rawMeta, mErr := json.MarshalIndent(meta, "", "  "); mErr == nil {
		_ = os.WriteFile(filepath.Join(tmpDir, "bundle.json"), rawMeta, 0o600)
	}

	_ = os.RemoveAll(rulesDir)
	if err := os.Rename(tmpDir, rulesDir); err != nil {
		_ = sc.Close()
		_ = os.RemoveAll(tmpDir)
		globalState.SetSignatureInfo(snap.YARARuleCount, "", false, "error", err.Error())
		return 0, "", err
	}

	scannerMu.Lock()
	wasEmpty := activeScanner == nil || !activeScanner.Enabled()
	old := activeScanner
	activeScanner = sc
	scannerMu.Unlock()
	if old != nil {
		_ = old.Close()
	}

	globalState.SetSignatureInfo(loaded, actualSHA, verified, "up_to_date", "")
	log.Printf("signatures: synced %d YARA rules (skipped %d) engine=%s sha256=%s", loaded, skipped, sc.EngineName(), actualSHA[:12])
	if wasEmpty && loaded > 0 {
		go sweepRecentWatchedFiles(context.Background())
	}
	return loaded, actualSHA, nil
}

// sweepRecentWatchedFiles scans recent files in watched drop directories once
// YARA signatures become active so files dropped before rule sync are caught.
func sweepRecentWatchedFiles(ctx context.Context) {
	for _, dir := range collectors.DefaultWatchDirs() {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() || !collectors.IsInterestingFile(entry.Name()) {
				continue
			}
			info, err := entry.Info()
			if err != nil || !info.Mode().IsRegular() || time.Since(info.ModTime()) > 24*time.Hour {
				continue
			}
			full := filepath.Join(dir, entry.Name())
			if ms := scanFileWithYARA(ctx, full, ""); len(ms) > 0 {
				recordAndPublishYARA("", full, "", info.Size(), 0, ms, nil)
			}
		}
	}
}

func extractYaraBundle(gzData []byte, destDir string) error {
	gr, err := gzip.NewReader(bytes.NewReader(gzData))
	if err != nil {
		return err
	}
	defer gr.Close()

	tr := tar.NewReader(gr)
	cleanDest := filepath.Clean(destDir)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		rel := filepath.Clean(filepath.FromSlash(hdr.Name))
		if filepath.IsAbs(rel) || strings.HasPrefix(rel, "..") {
			continue
		}
		ext := strings.ToLower(filepath.Ext(rel))
		if ext != ".yar" && ext != ".yara" {
			continue
		}
		target := filepath.Join(cleanDest, rel)
		if !isWithin(target, cleanDest) {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(f, io.LimitReader(tr, 32<<20))
		f.Close()
		if copyErr != nil {
			return copyErr
		}
	}
	return nil
}

func readBundleMeta(path string) bundleMetadata {
	data, err := os.ReadFile(path)
	if err != nil {
		return bundleMetadata{}
	}
	var m bundleMetadata
	_ = json.Unmarshal(data, &m)
	return m
}

func scanFileWithYARA(ctx context.Context, filePath, sha string) []scanner.Match {
	scannerMu.RLock()
	sc := activeScanner
	scannerMu.RUnlock()
	if sc == nil || !sc.Enabled() || filePath == "" {
		return nil
	}

	key := sha
	if key == "" {
		key = filePath
	}
	yaraScannedMu.Lock()
	if last, ok := yaraScanned[key]; ok && time.Since(last) < 10*time.Minute {
		yaraScannedMu.Unlock()
		return nil
	}
	if len(yaraScanned) > 4096 {
		yaraScanned = make(map[string]time.Time)
	}
	yaraScanned[key] = time.Now()
	yaraScannedMu.Unlock()

	matches, err := sc.ScanFile(ctx, filePath)
	if err != nil {
		return nil
	}
	return matches
}

// scanPathOnDemand scans a specific file or directory with the active YARA scanner.
func scanPathOnDemand(ctx context.Context, target string) (int, []LocalDetection, error) {
	scannerMu.RLock()
	sc := activeScanner
	scannerMu.RUnlock()
	if sc == nil || !sc.Enabled() {
		return 0, nil, fmt.Errorf("el motor YARA aún no tiene firmas cargadas; sincroniza las firmas primero")
	}

	var dirs []string
	if strings.TrimSpace(target) != "" {
		dirs = []string{strings.TrimSpace(target)}
	} else {
		dirs = collectors.DefaultWatchDirs()
	}

	scanned := 0
	var found []LocalDetection
	for _, root := range dirs {
		info, err := os.Stat(root)
		if err != nil {
			continue
		}
		if !info.IsDir() {
			scanned++
			if ms, _ := sc.ScanFile(ctx, root); len(ms) > 0 {
				found = append(found, recordAndPublishYARA("", root, "", info.Size(), 0, ms, nil)...)
			}
			continue
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() || scanned >= 400 {
				continue
			}
			full := filepath.Join(root, entry.Name())
			scanned++
			if ms, _ := sc.ScanFile(ctx, full); len(ms) > 0 {
				var sz int64
				if fi, e := entry.Info(); e == nil {
					sz = fi.Size()
				}
				found = append(found, recordAndPublishYARA("", full, "", sz, 0, ms, nil)...)
			}
		}
	}
	return scanned, found, nil
}

func recordYARAMatches(filePath, sha string, pid int32, matches []scanner.Match) []LocalDetection {
	var out []LocalDetection
	for _, m := range matches {
		sev := yaraMatchSeverity(m)
		threat := m.Meta["threat_name"]
		if threat == "" {
			threat = m.Rule
		}
		det := LocalDetection{
			ID:          fmt.Sprintf("yara_%s_%d", m.Rule, time.Now().UnixNano()),
			Timestamp:   time.Now().Unix(),
			Severity:    sev,
			Source:      "yara",
			RuleID:      "yara/" + m.Rule,
			Title:       "Detección YARA: " + threat,
			Description: fmt.Sprintf("El archivo %s coincidió con la firma %s", filePath, m.Rule),
			FilePath:    filePath,
			SHA256:      sha,
			Status:      "active",
		}
		if pid > 0 {
			det.PID = fmt.Sprintf("%d", pid)
		}
		globalState.AddDetection(det)
		out = append(out, det)
	}
	return out
}

func yaraMatchSeverity(m scanner.Match) string {
	raw := strings.ToLower(strings.TrimSpace(m.Meta["severity"]))
	switch raw {
	case "critical", "high", "medium", "low":
		return raw
	}
	if n, err := fmt.Sscanf(raw, "%d", new(int)); err == nil && n == 1 {
		var val int
		_, _ = fmt.Sscanf(raw, "%d", &val)
		if val >= 75 {
			return "critical"
		}
		if val >= 50 {
			return "high"
		}
		if val >= 25 {
			return "medium"
		}
	}
	return "high"
}

// ensureYaraXRuntime downloads yara_x_capi.dll from the server on Windows when
// the agent does not already have it locally, enabling automatic upgrade to
// YARA-X without reinstalling the agent binary.
func ensureYaraXRuntime(ctx context.Context, baseURL, apiKey string) {
	if runtime.GOOS != "windows" || baseURL == "" || apiKey == "" {
		return
	}
	pref := strings.ToLower(strings.TrimSpace(os.Getenv("SENTINEL_YARA_ENGINE")))
	if pref == "purego" || pref == "pure-go" {
		return
	}

	dest := filepath.Join(stateDirectory(), "lib", "yara_x_capi.dll")
	if info, err := os.Stat(dest); err == nil && info.Size() > 0 {
		return
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return
	}

	url := strings.TrimRight(baseURL, "/") + "/api/v1/deploy/lib/windows"
	reqCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return
	}
	req.Header.Set("X-API-Key", apiKey)
	resp, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			resp.Body.Close()
		}
		return
	}
	defer resp.Body.Close()

	tmp := dest + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return
	}
	h := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, 64<<20))
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(tmp)
		return
	}

	actualSHA := hex.EncodeToString(h.Sum(nil))
	if expectedSHA := strings.ToLower(strings.TrimSpace(resp.Header.Get("X-File-SHA256"))); expectedSHA != "" && expectedSHA != actualSHA {
		_ = os.Remove(tmp)
		log.Printf("signatures: yara_x_capi.dll SHA-256 mismatch: got %s, want %s", actualSHA, expectedSHA)
		return
	}

	if err := os.Rename(tmp, dest); err != nil {
		_ = os.Remove(tmp)
		return
	}
	log.Printf("signatures: downloaded yara_x_capi.dll (%s)", actualSHA[:12])
}
