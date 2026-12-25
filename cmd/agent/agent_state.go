package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"sentinel/pkg/agent/sysmgmt"
)

// LocalDetection records a threat or anomaly observed on this endpoint.
type LocalDetection struct {
	ID          string `json:"id"`
	Timestamp   int64  `json:"timestamp"`
	Severity    string `json:"severity"`
	Source      string `json:"source"` // "yara", "behavior", "server_alert"
	RuleID      string `json:"rule_id"`
	Title       string `json:"title"`
	Description string `json:"description"`
	FilePath    string `json:"file_path,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	ProcessName string `json:"process_name,omitempty"`
	PID         string `json:"pid,omitempty"`
	Status      string `json:"status"` // "active", "mitigated", "quarantined"
}

// LocalQuarantineItem records a file quarantined on this endpoint.
type LocalQuarantineItem struct {
	ID             string `json:"id"`
	OriginalPath   string `json:"original_path"`
	QuarantinePath string `json:"quarantine_path"`
	FileName       string `json:"file_name"`
	SHA256         string `json:"sha256"`
	FileSize       int64  `json:"file_size"`
	Reason         string `json:"reason"`
	AlertID        string `json:"alert_id,omitempty"`
	QuarantinedAt  int64  `json:"quarantined_at"`
}

// AgentSnapshot is the JSON view returned by the local agent UI (/local/api/status).
type AgentSnapshot struct {
	HostID             string          `json:"host_id"`
	Hostname           string          `json:"hostname"`
	OS                 string          `json:"os"`
	Arch               string          `json:"arch"`
	LocalIP            string          `json:"local_ip"`
	ServerGRPC         string          `json:"server_grpc"`
	ServerHTTP         string          `json:"server_http"`
	TLSEnabled         bool            `json:"tls_enabled"`
	Connected          bool            `json:"connected"`
	Status             string          `json:"status"`
	StartedAt          int64           `json:"started_at"`
	Uptime             string          `json:"uptime"`
	LastHeartbeat      int64           `json:"last_heartbeat"`
	LastHeartbeatRTTMs int64           `json:"last_heartbeat_rtt_ms"`
	EventsSent         int64           `json:"events_sent"`
	Isolated           bool            `json:"isolated"`
	Version            string          `json:"version"`
	BinarySHA256       string          `json:"binary_sha256"`
	LatestVersion      string          `json:"latest_version"`
	LatestSHA256       string          `json:"latest_sha256"`
	UpdateAvailable    bool            `json:"update_available"`
	AutoUpdateEnabled  bool            `json:"auto_update_enabled"`
	UpdateStatus       string          `json:"update_status"`
	LastUpdateCheck    int64           `json:"last_update_check"`
	LastUpdateError    string          `json:"last_update_error,omitempty"`
	YARARuleCount      int             `json:"yara_rule_count"`
	YARABundleSHA256   string          `json:"yara_bundle_sha256"`
	YARAVerified       bool            `json:"yara_verified"`
	YARALastSync       int64           `json:"yara_last_sync"`
	YARAStatus         string          `json:"yara_status"`
	YARAEngine         string          `json:"yara_engine,omitempty"`
	YARAError          string          `json:"yara_error,omitempty"`
	RulesDir           string          `json:"rules_dir"`
	DetectionsCount    int             `json:"detections_count"`
	QuarantineCount    int             `json:"quarantine_count"`
	AllowlistCount     int             `json:"allowlist_count"`
	VPatchActiveRules  int             `json:"vpatch_active_rules"`
	VPatchBlockedCount int64           `json:"vpatch_blocked_count"`
	PreventionMode     string          `json:"prevention_mode"`
	LocalUIURL         string          `json:"local_ui_url"`
	ServerStatus       json.RawMessage `json:"server_status,omitempty"`
	ServerStatusAt     int64           `json:"server_status_at,omitempty"`
}

type agentRuntimeState struct {
	mu                 sync.RWMutex
	hostID             string
	hostname           string
	localIP            string
	serverGRPC         string
	serverHTTP         string
	tlsEnabled         bool
	connected          bool
	status             string
	lastHeartbeat      int64
	lastHeartbeatRTTMs int64
	isolated           bool
	binarySHA256       string
	latestVersion      string
	latestSHA256       string
	updateAvailable    bool
	autoUpdateEnabled  bool
	updateStatus       string
	lastUpdateCheck    int64
	lastUpdateError    string
	yaraRuleCount      int
	yaraBundleSHA256   string
	yaraVerified       bool
	yaraLastSync       int64
	yaraStatus         string
	yaraEngine         string
	yaraError          string
	rulesDir           string
	preventionMode     string
	localUIURL         string
	serverStatus       json.RawMessage
	serverStatusAt     int64
	detections         []LocalDetection
	quarantine         []LocalQuarantineItem
	suspendedPIDs      map[uint32]bool
	vpatchActiveRules  int
	vpatchBlockedCount int64
}

var globalState = &agentRuntimeState{
	status:         "Starting",
	updateStatus:   "idle",
	yaraStatus:     "pending",
	preventionMode: "smart_quarantine",
	suspendedPIDs:  make(map[uint32]bool),
}

func initAgentState(hostID string) {
	hostname, _ := os.Hostname()
	binSHA := computeSelfSHA256()

	globalState.mu.Lock()
	globalState.hostID = hostID
	globalState.hostname = hostname
	globalState.localIP = detectLocalIP()
	globalState.serverGRPC = serverAddress()
	globalState.serverHTTP = resolvedHTTPURL()
	globalState.tlsEnabled = !strings.EqualFold(strings.TrimSpace(os.Getenv("SENTINEL_INSECURE")), "true")
	globalState.binarySHA256 = binSHA
	globalState.autoUpdateEnabled = os.Getenv("SENTINEL_AUTO_UPDATE") != "false" && os.Getenv("SENTINEL_API_KEY") != ""
	globalState.rulesDir = filepath.Join(stateDirectory(), "rules")
	if pm := strings.ToLower(strings.TrimSpace(os.Getenv("SENTINEL_PREVENTION_MODE"))); pm != "" {
		globalState.preventionMode = pm
	}
	globalState.mu.Unlock()

	globalState.loadDetections()
	globalState.loadQuarantine()
}

func resolvedHTTPURL() string {
	if raw := strings.TrimSpace(os.Getenv("SENTINEL_HTTP_URL")); raw != "" {
		return strings.TrimRight(raw, "/")
	}
	host, _, err := net.SplitHostPort(serverAddress())
	if err != nil || host == "" {
		host = "127.0.0.1"
	}
	return fmt.Sprintf("http://%s:8080", host)
}

func detectLocalIP() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if ipNet, ok := addr.(*net.IPNet); ok && !ipNet.IP.IsLoopback() {
				if v4 := ipNet.IP.To4(); v4 != nil {
					return v4.String()
				}
			}
		}
	}
	return ""
}

func computeSelfSHA256() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	f, err := os.Open(exe)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (s *agentRuntimeState) HostID() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.hostID
}

func (s *agentRuntimeState) SetConnected(connected bool, status string) {
	s.mu.Lock()
	s.connected = connected
	if status != "" {
		s.status = status
	}
	s.mu.Unlock()
}

func (s *agentRuntimeState) SetHeartbeat(rtt time.Duration) {
	s.mu.Lock()
	s.lastHeartbeat = time.Now().Unix()
	s.lastHeartbeatRTTMs = rtt.Milliseconds()
	s.mu.Unlock()
}

func (s *agentRuntimeState) SetIsolated(isolated bool) {
	s.mu.Lock()
	s.isolated = isolated
	s.mu.Unlock()
}

func (s *agentRuntimeState) SetLocalUIURL(url string) {
	s.mu.Lock()
	s.localUIURL = url
	s.mu.Unlock()
}

func (s *agentRuntimeState) SetUpdateInfo(status, latestVer, latestSHA, errMsg string, avail bool) {
	s.mu.Lock()
	if status != "" {
		s.updateStatus = status
	}
	if latestVer != "" {
		s.latestVersion = latestVer
	}
	if latestSHA != "" {
		s.latestSHA256 = latestSHA
	}
	s.updateAvailable = avail
	s.lastUpdateCheck = time.Now().Unix()
	s.lastUpdateError = errMsg
	s.mu.Unlock()
}

func (s *agentRuntimeState) SetSignatureInfo(count int, sha string, verified bool, status, errMsg string) {
	s.mu.Lock()
	s.yaraRuleCount = count
	if sha != "" {
		s.yaraBundleSHA256 = sha
	}
	s.yaraVerified = verified
	if status != "" {
		s.yaraStatus = status
	}
	s.yaraError = errMsg
	if errMsg == "" && count > 0 {
		s.yaraLastSync = time.Now().Unix()
	}
	s.mu.Unlock()
}

func (s *agentRuntimeState) SetYARAEngine(engine string) {
	s.mu.Lock()
	s.yaraEngine = engine
	s.mu.Unlock()
}

func (s *agentRuntimeState) SetServerStatus(raw json.RawMessage) {
	var parsed struct {
		PreventionMode string `json:"prevention_mode"`
	}
	_ = json.Unmarshal(raw, &parsed)
	s.mu.Lock()
	s.serverStatus = raw
	s.serverStatusAt = time.Now().Unix()
	if parsed.PreventionMode != "" {
		s.preventionMode = parsed.PreventionMode
	}
	s.mu.Unlock()
}

func (s *agentRuntimeState) SetVPatchStats(activeRules int, blockedCount int64) {
	s.mu.Lock()
	s.vpatchActiveRules = activeRules
	s.vpatchBlockedCount = blockedCount
	s.mu.Unlock()
}

func (s *agentRuntimeState) SetPreventionMode(mode string) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		return
	}
	s.mu.Lock()
	s.preventionMode = mode
	s.mu.Unlock()
}

func (s *agentRuntimeState) MarkPIDSuspended(pid uint32, suspended bool) {
	s.mu.Lock()
	if s.suspendedPIDs == nil {
		s.suspendedPIDs = make(map[uint32]bool)
	}
	if suspended {
		s.suspendedPIDs[pid] = true
	} else {
		delete(s.suspendedPIDs, pid)
	}
	s.mu.Unlock()
}

func (s *agentRuntimeState) suspendedPIDsStringLocked() string {
	if len(s.suspendedPIDs) == 0 {
		return ""
	}
	parts := make([]string, 0, len(s.suspendedPIDs))
	for pid := range s.suspendedPIDs {
		parts = append(parts, strconv.FormatUint(uint64(pid), 10))
	}
	return strings.Join(parts, ",")
}

func (s *agentRuntimeState) HeartbeatStatus() map[string]string {
	qm := sysmgmt.CollectQuickMetrics()
	s.mu.RLock()
	defer s.mu.RUnlock()
	return map[string]string{
		"status":                "running",
		"version":               version,
		"binary_sha256":         s.binarySHA256,
		"uptime":                time.Since(agentStartedAt).Round(time.Second).String(),
		"events_sent":           strconv.FormatInt(eventCount.Load(), 10),
		"isolated":              strconv.FormatBool(s.isolated),
		"signatures_count":      strconv.Itoa(s.yaraRuleCount),
		"signatures_sha256":     s.yaraBundleSHA256,
		"signatures_updated_at": strconv.FormatInt(s.yaraLastSync, 10),
		"signatures_status":     s.yaraStatus,
		"yara_engine":           s.yaraEngine,
		"update_status":         s.updateStatus,
		"update_error":          s.lastUpdateError,
		"quarantine_count":      strconv.Itoa(len(s.quarantine)),
		"detections_count":      strconv.Itoa(len(s.detections)),
		"vpatch_active_rules":   strconv.Itoa(s.vpatchActiveRules),
		"vpatch_blocked_count":  strconv.FormatInt(s.vpatchBlockedCount, 10),
		"prevention_mode":       s.preventionMode,
		"local_ip":              s.localIP,
		"cpu_percent":           strconv.FormatFloat(qm.CPUPercent, 'f', 1, 64),
		"mem_percent":           strconv.FormatFloat(qm.MemPercent, 'f', 1, 64),
		"mem_used_mb":           strconv.FormatUint(qm.MemUsedMB, 10),
		"mem_total_mb":          strconv.FormatUint(qm.MemTotalMB, 10),
		"disk_percent":          strconv.FormatFloat(qm.DiskPercent, 'f', 1, 64),
		"disk_used_gb":          strconv.FormatFloat(qm.DiskUsedGB, 'f', 1, 64),
		"disk_total_gb":         strconv.FormatFloat(qm.DiskTotalGB, 'f', 1, 64),
		"disk_io_percent":       strconv.FormatFloat(qm.DiskIOPercent, 'f', 1, 64),
		"disk_read_mbps":        strconv.FormatFloat(qm.DiskReadMBps, 'f', 1, 64),
		"disk_write_mbps":       strconv.FormatFloat(qm.DiskWriteMBps, 'f', 1, 64),
		"os_uptime_sec":         strconv.FormatUint(qm.OSUptimeSec, 10),
		"proc_count":            strconv.Itoa(qm.ProcessCount),
		"os_version":            qm.OSVersion,
		"cpu_cores":             strconv.Itoa(qm.CPUCores),
		"suspended_pids":        s.suspendedPIDsStringLocked(),
	}
}

func (s *agentRuntimeState) Snapshot() AgentSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return AgentSnapshot{
		HostID:             s.hostID,
		Hostname:           s.hostname,
		OS:                 runtime.GOOS,
		Arch:               runtime.GOARCH,
		LocalIP:            s.localIP,
		ServerGRPC:         s.serverGRPC,
		ServerHTTP:         s.serverHTTP,
		TLSEnabled:         s.tlsEnabled,
		Connected:          s.connected,
		Status:             s.status,
		StartedAt:          agentStartedAt.Unix(),
		Uptime:             time.Since(agentStartedAt).Round(time.Second).String(),
		LastHeartbeat:      s.lastHeartbeat,
		LastHeartbeatRTTMs: s.lastHeartbeatRTTMs,
		EventsSent:         eventCount.Load(),
		Isolated:           s.isolated,
		Version:            version,
		BinarySHA256:       s.binarySHA256,
		LatestVersion:      s.latestVersion,
		LatestSHA256:       s.latestSHA256,
		UpdateAvailable:    s.updateAvailable,
		AutoUpdateEnabled:  s.autoUpdateEnabled,
		UpdateStatus:       s.updateStatus,
		LastUpdateCheck:    s.lastUpdateCheck,
		LastUpdateError:    s.lastUpdateError,
		YARARuleCount:      s.yaraRuleCount,
		YARABundleSHA256:   s.yaraBundleSHA256,
		YARAVerified:       s.yaraVerified,
		YARALastSync:       s.yaraLastSync,
		YARAStatus:         s.yaraStatus,
		YARAEngine:         s.yaraEngine,
		YARAError:          s.yaraError,
		RulesDir:           s.rulesDir,
		DetectionsCount:    len(s.detections),
		QuarantineCount:    len(s.quarantine),
		AllowlistCount:     len(loadAllowlistEntries()),
		VPatchActiveRules:  s.vpatchActiveRules,
		VPatchBlockedCount: s.vpatchBlockedCount,
		PreventionMode:     s.preventionMode,
		LocalUIURL:         s.localUIURL,
		ServerStatus:       s.serverStatus,
		ServerStatusAt:     s.serverStatusAt,
	}
}

// --- Persistent local detections & quarantine -------------------------------

func (s *agentRuntimeState) detectionsPath() string {
	return filepath.Join(stateDirectory(), "detections.json")
}

func (s *agentRuntimeState) quarantineManifestPath() string {
	return filepath.Join(stateDirectory(), "quarantine_manifest.json")
}

func (s *agentRuntimeState) loadDetections() {
	data, err := os.ReadFile(s.detectionsPath())
	if err != nil {
		return
	}
	var items []LocalDetection
	if json.Unmarshal(data, &items) == nil {
		s.mu.Lock()
		s.detections = items
		s.mu.Unlock()
	}
}

func (s *agentRuntimeState) AddDetection(d LocalDetection) {
	if d.Timestamp == 0 {
		d.Timestamp = time.Now().Unix()
	}
	if d.ID == "" {
		d.ID = fmt.Sprintf("det_%d", time.Now().UnixNano())
	}
	if d.Status == "" {
		d.Status = "active"
	}
	s.mu.Lock()
	s.detections = append([]LocalDetection{d}, s.detections...)
	if len(s.detections) > 500 {
		s.detections = s.detections[:500]
	}
	copySlice := make([]LocalDetection, len(s.detections))
	copy(copySlice, s.detections)
	s.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(s.detectionsPath()), 0o700); err == nil {
		if raw, err := json.MarshalIndent(copySlice, "", "  "); err == nil {
			_ = os.WriteFile(s.detectionsPath(), raw, 0o600)
		}
	}
}

func (s *agentRuntimeState) GetDetections() []LocalDetection {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]LocalDetection, len(s.detections))
	copy(out, s.detections)
	return out
}

func (s *agentRuntimeState) loadQuarantine() {
	data, err := os.ReadFile(s.quarantineManifestPath())
	if err != nil {
		return
	}
	var items []LocalQuarantineItem
	if json.Unmarshal(data, &items) == nil {
		s.mu.Lock()
		s.quarantine = items
		s.mu.Unlock()
	}
}

func (s *agentRuntimeState) saveQuarantineLocked() {
	if err := os.MkdirAll(filepath.Dir(s.quarantineManifestPath()), 0o700); err != nil {
		return
	}
	if raw, err := json.MarshalIndent(s.quarantine, "", "  "); err == nil {
		_ = os.WriteFile(s.quarantineManifestPath(), raw, 0o600)
	}
}

func (s *agentRuntimeState) AddQuarantine(item LocalQuarantineItem) {
	s.mu.Lock()
	s.quarantine = append([]LocalQuarantineItem{item}, s.quarantine...)
	s.saveQuarantineLocked()
	s.mu.Unlock()
}

func (s *agentRuntimeState) GetQuarantine() []LocalQuarantineItem {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]LocalQuarantineItem, len(s.quarantine))
	copy(out, s.quarantine)
	return out
}

func (s *agentRuntimeState) FindAndRemoveQuarantine(id, qPath string) (LocalQuarantineItem, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, item := range s.quarantine {
		if (id != "" && item.ID == id) || (qPath != "" && item.QuarantinePath == qPath) {
			s.quarantine = append(s.quarantine[:i], s.quarantine[i+1:]...)
			s.saveQuarantineLocked()
			return item, true
		}
	}
	return LocalQuarantineItem{}, false
}
