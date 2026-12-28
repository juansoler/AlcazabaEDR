package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

//go:embed ui/index.html
var agentUIHTML string

const defaultLocalUIAddr = "127.0.0.1:18443"

func startLocalUIServer(ctx context.Context) {
	addr := strings.TrimSpace(os.Getenv("SENTINEL_AGENT_UI_ADDR"))
	if strings.EqualFold(addr, "off") || strings.EqualFold(addr, "false") {
		return
	}
	if addr == "" {
		addr = defaultLocalUIAddr
	}

	var tokenBytes [16]byte
	if _, err := rand.Read(tokenBytes[:]); err != nil {
		log.Printf("agent-ui: cannot generate local token: %v", err)
		return
	}
	localToken := hex.EncodeToString(tokenBytes[:])
	tokenFile := filepath.Join(stateDirectory(), "local_ui.token")
	_ = os.MkdirAll(filepath.Dir(tokenFile), 0o700)
	_ = os.WriteFile(tokenFile, []byte(localToken+"\n"), 0o600)

	lis, err := net.Listen("tcp", addr)
	if err != nil {
		log.Printf("agent-ui: cannot listen on %s: %v (local UI disabled)", addr, err)
		return
	}
	actualURL := "http://" + lis.Addr().String()
	globalState.SetLocalUIURL(actualURL)
	log.Printf("agent-ui: local endpoint console available at %s", actualURL)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		// Never leak the privileged SYSTEM/root action token to unauthenticated
		// local processes browsing GET /. Administrators read local_ui.token (0600).
		embeddedToken := ""
		if strings.EqualFold(os.Getenv("SENTINEL_LOCAL_UI_EMBED_TOKEN"), "true") {
			embeddedToken = localToken
		}
		rendered := strings.ReplaceAll(agentUIHTML, "__SENTINEL_LOCAL_TOKEN__", embeddedToken)
		_, _ = io.WriteString(w, rendered)
	})

	mux.HandleFunc("/local/api/status", func(w http.ResponseWriter, r *http.Request) {
		snap := globalState.Snapshot()
		if snap.ServerStatus == nil {
			fetchServerSystemStatus(r.Context(), resolvedHTTPURL(), os.Getenv("SENTINEL_API_KEY"))
			snap = globalState.Snapshot()
		}
		writeJSON(w, http.StatusOK, snap)
	})

	mux.HandleFunc("/local/api/detections", func(w http.ResponseWriter, r *http.Request) {
		localDets := globalState.GetDetections()
		serverAlerts := fetchHostServerAlerts(r.Context(), globalState.HostID())
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"local":         localDets,
			"server_alerts": serverAlerts,
		})
	})

	mux.HandleFunc("/local/api/quarantine", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"items": globalState.GetQuarantine(),
		})
	})

	mux.HandleFunc("/local/api/protection/pause", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			DurationMinutes int    `json:"duration_minutes"`
			Reason          string `json:"reason"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req)
		maxMin := globalState.MaxPauseMinutes()
		durMin := req.DurationMinutes
		if durMin <= 0 {
			durMin = 15
		}
		if durMin > maxMin {
			durMin = maxMin
		}
		reason := strings.TrimSpace(req.Reason)
		if reason == "" {
			reason = "Pausado por usuario autorizado desde la consola local"
		}
		until := globalState.PauseProtection(time.Duration(durMin)*time.Minute, reason)
		globalState.AddDetection(LocalDetection{
			Severity:    "info",
			Source:      "local_admin",
			RuleID:      "local/protection_paused",
			Title:       fmt.Sprintf("Protección pausada (%d min)", durMin),
			Description: reason,
			Status:      "mitigated",
		})
		notifyTrayRefresh()
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success":           true,
			"protection_paused": true,
			"paused_until":      until,
			"duration_minutes":  durMin,
			"message":           fmt.Sprintf("Protección pausada durante %d minutos", durMin),
		})
	})

	mux.HandleFunc("/local/api/protection/resume", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		globalState.ResumeProtection()
		globalState.AddDetection(LocalDetection{
			Severity:    "info",
			Source:      "local_admin",
			RuleID:      "local/protection_resumed",
			Title:       "Protección reanudada",
			Description: "Protección local reactivada desde la consola del equipo",
			Status:      "mitigated",
		})
		notifyTrayRefresh()
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success":           true,
			"protection_paused": false,
			"message":           "Protección local reanudada",
		})
	})

	mux.HandleFunc("/local/api/quarantine/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/local/api/quarantine/")
		if r.Method == http.MethodPost && strings.HasSuffix(rest, "/restore") {
			id := strings.TrimSuffix(rest, "/restore")
			var req struct {
				TargetPath     string `json:"target_path"`
				AddToAllowlist bool   `json:"add_to_allowlist"`
			}
			_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req)
			var restoredItem LocalQuarantineItem
			for _, item := range globalState.GetQuarantine() {
				if item.ID == id {
					restoredItem = item
					break
				}
			}
			res := restoreQuarantineLocal(id, "", req.TargetPath)
			if res.Success {
				if req.AddToAllowlist {
					if req.TargetPath != "" {
						_ = addToAllowlist(req.TargetPath)
					} else if restoredItem.OriginalPath != "" {
						_ = addToAllowlist(restoredItem.OriginalPath)
					}
					if restoredItem.SHA256 != "" {
						_ = addToAllowlist(restoredItem.SHA256)
					}
				}
				globalState.AddDetection(LocalDetection{
					Severity:    "info",
					Source:      "local_admin",
					RuleID:      "local/quarantine_restored",
					Title:       "Archivo restaurado desde cuarentena",
					Description: res.Message,
					FilePath:    restoredItem.OriginalPath,
					SHA256:      restoredItem.SHA256,
					Status:      "mitigated",
				})
				notifyTrayRefresh()
			}
			writeActionHTTP(w, res)
			return
		}
		if r.Method == http.MethodDelete && rest != "" && !strings.Contains(rest, "/") {
			res := deleteQuarantineLocal(rest, "")
			if res.Success {
				notifyTrayRefresh()
			}
			writeActionHTTP(w, res)
			return
		}
		http.NotFound(w, r)
	})

	mux.HandleFunc("/local/api/allowlist", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, map[string]interface{}{"entries": loadAllowlistEntries()})
		case http.MethodPost:
			var req struct {
				Value string `json:"value"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil || strings.TrimSpace(req.Value) == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "value is required"})
				return
			}
			res := addToAllowlist(strings.TrimSpace(req.Value))
			writeActionHTTP(w, res)
		case http.MethodDelete:
			var req struct {
				Value string `json:"value"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil || strings.TrimSpace(req.Value) == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "value is required"})
				return
			}
			if err := removeAllowlistEntry(strings.TrimSpace(req.Value)); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{"success": true, "message": "eliminado de la lista blanca"})
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/local/api/actions/terminate", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			PID             string `json:"pid"`
			QuarantineImage bool   `json:"quarantine_image"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil || strings.TrimSpace(req.PID) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "pid is required"})
			return
		}
		res := terminateTree(ActionParameters{
			TargetID:        strings.TrimSpace(req.PID),
			TargetType:      "process",
			QuarantineImage: req.QuarantineImage,
		})
		writeActionHTTP(w, res)
	})

	mux.HandleFunc("/local/api/actions/quarantine", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			FilePath string `json:"file_path"`
			Reason   string `json:"reason"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil || strings.TrimSpace(req.FilePath) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "file_path is required"})
			return
		}
		reason := strings.TrimSpace(req.Reason)
		if reason == "" {
			reason = "Cuarentena manual desde consola local del equipo"
		}
		res := quarantineFileWithMeta(req.FilePath, reason, "local_ui")
		writeActionHTTP(w, res)
	})

	mux.HandleFunc("/local/api/signatures/sync", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		count, sha, err := syncSignaturesNow(r.Context(), resolvedHTTPURL(), os.Getenv("SENTINEL_API_KEY"))
		fetchServerSystemStatus(r.Context(), resolvedHTTPURL(), os.Getenv("SENTINEL_API_KEY"))
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]interface{}{"success": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success":    true,
			"rule_count": count,
			"sha256":     sha,
			"message":    fmt.Sprintf("Sincronizadas %d reglas YARA", count),
		})
	})

	mux.HandleFunc("/local/api/update/check", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Apply bool `json:"apply"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&req)

		baseURL := resolvedHTTPURL()
		apiKey := os.Getenv("SENTINEL_API_KEY")
		if !req.Apply {
			info, err := fetchDeployInfo(r.Context(), &http.Client{Timeout: 10 * time.Second}, baseURL, apiKey)
			if err != nil {
				globalState.SetUpdateInfo("error", "", "", err.Error(), false)
				writeJSON(w, http.StatusBadGateway, map[string]interface{}{"success": false, "error": err.Error()})
				return
			}
			avail := info.Version != "" && info.Version != version
			globalState.SetUpdateInfo("checked", info.Version, "", "", avail)
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"success":          true,
				"current_version":  version,
				"latest_version":   info.Version,
				"update_available": avail,
			})
			return
		}

		updated, msg, err := checkAndApplyUpdate(r.Context(), &http.Client{Timeout: 60 * time.Second}, baseURL, apiKey, version, true, true)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]interface{}{"success": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success": true,
			"updated": updated,
			"message": msg,
		})
	})

	mux.HandleFunc("/local/api/scan", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Path string `json:"path"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req)
		scanned, matches, err := scanPathOnDemand(r.Context(), req.Path)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"success": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"success": true,
			"scanned": scanned,
			"matches": matches,
		})
	})

	handler := localSecurityMiddleware(localToken, mux)
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	if err := srv.Serve(lis); err != nil && err != http.ErrServerClosed {
		log.Printf("agent-ui: server error: %v", err)
	}
}

func isSafeLocalUIRoute(r *http.Request) bool {
	if r.Method != http.MethodPost || r.Header.Get("X-Sentinel-Local-UI") != "1" {
		return false
	}
	switch r.URL.Path {
	case "/local/api/protection/resume", "/local/api/signatures/sync", "/local/api/scan":
		return true
	case "/local/api/update/check":
		if r.Body == nil {
			return true
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 8<<10))
		if err != nil {
			return false
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		if len(bytes.TrimSpace(raw)) == 0 {
			return true
		}
		var req struct {
			Apply bool `json:"apply"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return false
		}
		return !req.Apply
	}
	return false
}

func localSecurityMiddleware(token string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.ToLower(r.Host)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if host != "127.0.0.1" && host != "localhost" && host != "[::1]" {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodPost || r.Method == http.MethodDelete || r.Method == http.MethodPut || r.Method == http.MethodPatch {
			gotToken := r.Header.Get("X-Sentinel-Local-Token")
			if gotToken != "" {
				gotSum := sha256.Sum256([]byte(gotToken))
				wantSum := sha256.Sum256([]byte(token))
				if token != "" && subtle.ConstantTimeCompare(gotSum[:], wantSum[:]) == 1 {
					next.ServeHTTP(w, r)
					return
				}
			}

			if isSafeLocalUIRoute(r) {
				next.ServeHTTP(w, r)
				return
			}

			if pw := r.Header.Get("X-Sentinel-Admin-Password"); pw != "" {
				if !globalState.AdminPasswordConfigured() {
					writeJSON(w, http.StatusUnauthorized, map[string]string{
						"error": "no hay contraseña de administrador configurada en el servidor",
					})
					return
				}
				ok, limited := globalState.VerifyAdminPassword(pw)
				if limited {
					writeJSON(w, http.StatusTooManyRequests, map[string]string{
						"error": "demasiados intentos fallidos; espera 60 segundos",
					})
					return
				}
				if !ok {
					writeJSON(w, http.StatusUnauthorized, map[string]string{
						"error": "contraseña de administrador incorrecta",
					})
					return
				}
				next.ServeHTTP(w, r)
				return
			}

			http.Error(w, "missing or invalid local token", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeActionHTTP(w http.ResponseWriter, res actionResult) {
	code := http.StatusOK
	if !res.Success {
		code = http.StatusBadRequest
	}
	writeJSON(w, code, map[string]interface{}{
		"success": res.Success,
		"message": res.Message,
	})
}

func fetchHostServerAlerts(ctx context.Context, hostID string) []map[string]interface{} {
	baseURL := resolvedHTTPURL()
	apiKey := os.Getenv("SENTINEL_API_KEY")
	if baseURL == "" || apiKey == "" || hostID == "" {
		return nil
	}
	reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	u := fmt.Sprintf("%s/api/v1/alerts?host_id=%s&limit=100", strings.TrimRight(baseURL, "/"), url.QueryEscape(hostID))
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("X-API-Key", apiKey)
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			resp.Body.Close()
		}
		return nil
	}
	defer resp.Body.Close()
	var body struct {
		Alerts []map[string]interface{} `json:"alerts"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&body) == nil {
		return body.Alerts
	}
	return nil
}

func removeAllowlistEntry(val string) error {
	allowlistFile := filepath.Join(stateDirectory(), "allowlist", "allowlist.txt")
	data, err := os.ReadFile(allowlistFile)
	if err != nil {
		return err
	}
	var kept []string
	for _, line := range strings.Split(string(data), "\n") {
		t := strings.TrimSpace(line)
		if t != "" && t != val {
			kept = append(kept, t)
		}
	}
	content := strings.Join(kept, "\n")
	if content != "" {
		content += "\n"
	}
	return os.WriteFile(allowlistFile, []byte(content), 0o600)
}
