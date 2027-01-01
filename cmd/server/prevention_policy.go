package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/common"
	pb "sentinel/pkg/common"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/response"
)

const (
	PreventionDetectOnly        = "detect_only"
	PreventionSmartQuarantine   = "smart_quarantine"
	PreventionStrictContainment = "strict_containment"
)

type PreventionPolicyState struct {
	Mode      string `json:"mode"`
	UpdatedAt int64  `json:"updated_at"`
}

type PreventionController struct {
	mu                       sync.RWMutex
	path                     string
	mode                     string
	updatedAt                int64
	recentMu                 sync.Mutex
	recentTargets            map[string]time.Time
	killHistory              map[string][]time.Time
	isolateHistory           []time.Time
	maxKillsPerHostPerMin    int
	maxIsolatesPerFleet10Min int
	autoQuarantined          atomic.Int64
	autoTerminated           atomic.Int64
	autoSuspended            atomic.Int64
	autoBlockedURLs          atomic.Int64
	autoBlockedEmails        atomic.Int64
}

func NewPreventionController(dataDir string) *PreventionController {
	defaultMode := strings.ToLower(strings.TrimSpace(os.Getenv("SENTINEL_PREVENTION_MODE")))
	if !isValidPreventionMode(defaultMode) {
		defaultMode = PreventionSmartQuarantine
	}
	p := &PreventionController{
		path:                     filepath.Join(dataDir, "prevention_policy.json"),
		mode:                     defaultMode,
		updatedAt:                time.Now().Unix(),
		recentTargets:            make(map[string]time.Time),
		killHistory:              make(map[string][]time.Time),
		maxKillsPerHostPerMin:    5,
		maxIsolatesPerFleet10Min: 3,
	}
	p.load()
	return p
}

// allowAutoContainment enforces a sliding-window blast-radius circuit breaker
// for automated terminations (per host/min) and host isolations (per fleet/10m).
func (p *PreventionController) allowAutoContainment(hostID, kind string) bool {
	now := time.Now()
	p.recentMu.Lock()
	defer p.recentMu.Unlock()
	switch kind {
	case "kill":
		cutoff := now.Add(-1 * time.Minute)
		var kept []time.Time
		for _, ts := range p.killHistory[hostID] {
			if ts.After(cutoff) {
				kept = append(kept, ts)
			}
		}
		if len(kept) >= p.maxKillsPerHostPerMin {
			p.killHistory[hostID] = kept
			log.Printf("CIRCUIT BREAKER: suppressed auto-terminate on %s (%d/%d in 1m)", hostID, len(kept), p.maxKillsPerHostPerMin)
			return false
		}
		p.killHistory[hostID] = append(kept, now)
		return true
	case "isolate":
		cutoff := now.Add(-10 * time.Minute)
		var kept []time.Time
		for _, ts := range p.isolateHistory {
			if ts.After(cutoff) {
				kept = append(kept, ts)
			}
		}
		if len(kept) >= p.maxIsolatesPerFleet10Min {
			p.isolateHistory = kept
			log.Printf("CIRCUIT BREAKER: suppressed fleet auto-isolate for %s (%d/%d in 10m)", hostID, len(kept), p.maxIsolatesPerFleet10Min)
			return false
		}
		p.isolateHistory = append(kept, now)
		return true
	default:
		return true
	}
}

func isValidPreventionMode(m string) bool {
	switch m {
	case PreventionDetectOnly, PreventionSmartQuarantine, PreventionStrictContainment:
		return true
	default:
		return false
	}
}

func (p *PreventionController) load() {
	data, err := os.ReadFile(p.path)
	if err != nil {
		return
	}
	var st PreventionPolicyState
	if json.Unmarshal(data, &st) == nil && isValidPreventionMode(st.Mode) {
		p.mu.Lock()
		p.mode = st.Mode
		if st.UpdatedAt > 0 {
			p.updatedAt = st.UpdatedAt
		}
		p.mu.Unlock()
	}
}

func (p *PreventionController) Mode() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.mode
}

func (p *PreventionController) SetMode(mode string) error {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if !isValidPreventionMode(mode) {
		return fmt.Errorf("invalid prevention mode %q", mode)
	}
	now := time.Now().Unix()
	p.mu.Lock()
	p.mode = mode
	p.updatedAt = now
	p.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(p.path), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(PreventionPolicyState{Mode: mode, UpdatedAt: now}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p.path, raw, 0o644)
}

func (p *PreventionController) Stats() map[string]interface{} {
	p.mu.RLock()
	mode := p.mode
	updatedAt := p.updatedAt
	p.mu.RUnlock()
	return map[string]interface{}{
		"mode":                mode,
		"updated_at":          updatedAt,
		"auto_quarantined":    p.autoQuarantined.Load(),
		"auto_terminated":     p.autoTerminated.Load(),
		"auto_suspended":      p.autoSuspended.Load(),
		"auto_blocked_urls":   p.autoBlockedURLs.Load(),
		"auto_blocked_emails": p.autoBlockedEmails.Load(),
	}
}

// reserveAutoTarget returns true if (hostID, target) was not acted on in the last 60s.
func (p *PreventionController) reserveAutoTarget(hostID, target string) bool {
	key := strings.ToLower(strings.TrimSpace(hostID) + "|" + strings.TrimSpace(target))
	now := time.Now()
	p.recentMu.Lock()
	defer p.recentMu.Unlock()
	if last, ok := p.recentTargets[key]; ok && now.Sub(last) < 60*time.Second {
		return false
	}
	if len(p.recentTargets) > 2048 {
		for k, ts := range p.recentTargets {
			if now.Sub(ts) >= 60*time.Second {
				delete(p.recentTargets, k)
			}
		}
	}
	p.recentTargets[key] = now
	return true
}

// isHighCertaintyFileAlert reports whether the alert comes from a deterministic
// malware signature or confirmed malicious file hash feed (never heuristic/LOLBin).
func isHighCertaintyFileAlert(alert detection.Alert) bool {
	switch strings.ToLower(strings.TrimSpace(alert.DetectionMethod)) {
	case "yara", "ioc", "file_reputation":
		return true
	}
	switch strings.ToLower(strings.TrimSpace(alert.Source)) {
	case "agent_yara", "threatfox", "virustotal", "malwarebazaar", "circl_hashlookup":
		return true
	}
	return strings.HasPrefix(strings.ToLower(alert.RuleID), "yara/") ||
		strings.HasPrefix(strings.ToLower(alert.RuleID), "threatfox/") ||
		strings.HasPrefix(strings.ToLower(alert.RuleID), "reputation/")
}

// isProtectedAutoQuarantinePath blocks auto-quarantine on OS, installed program,
// and Sentinel directories so a false positive can never break the system or apps.
func isProtectedAutoQuarantinePath(filePath string) bool {
	p := strings.TrimSpace(filePath)
	if p == "" {
		return true
	}
	winNorm := strings.ToLower(strings.ReplaceAll(p, "/", `\`))
	for _, prefix := range []string{
		`c:\windows\`,
		`c:\program files\`,
		`c:\program files (x86)\`,
		`c:\programdata\sentinel\`,
		`c:\programdata\microsoft\`,
	} {
		if strings.HasPrefix(winNorm, prefix) || winNorm == strings.TrimSuffix(prefix, `\`) {
			return true
		}
	}
	if strings.Contains(winNorm, `\windows\system32\`) || strings.Contains(winNorm, `\windows\syswow64\`) {
		return true
	}

	unixNorm := strings.ToLower(filepath.ToSlash(p))
	for _, prefix := range []string{
		"/bin/", "/sbin/", "/usr/", "/lib/", "/lib64/",
		"/boot/", "/etc/", "/proc/", "/sys/", "/dev/",
		"/opt/sentinel/", "/var/lib/sentinel/",
	} {
		if strings.HasPrefix(unixNorm, prefix) || unixNorm == strings.TrimSuffix(prefix, "/") {
			return true
		}
	}
	return false
}

var protectedAutoKillBinaries = map[string]bool{
	"system": true, "registry": true, "smss.exe": true, "csrss.exe": true,
	"wininit.exe": true, "winlogon.exe": true, "services.exe": true,
	"lsass.exe": true, "lsaiso.exe": true, "svchost.exe": true, "dwm.exe": true,
	"explorer.exe": true, "sentinel-agent.exe": true, "sentinel-agent": true,
	"powershell.exe": true, "pwsh.exe": true, "cmd.exe": true, "conhost.exe": true,
	"openconsole.exe": true, "systemd": true, "init": true, "sshd": true, "bash": true, "sh": true,
}

var protectedBrowserBinaries = map[string]bool{
	"chrome.exe": true, "msedge.exe": true, "firefox.exe": true, "brave.exe": true,
	"opera.exe": true, "iexplore.exe": true, "chromium": true, "firefox": true,
	"google-chrome": true, "safari": true,
}

var criticalSystemDaemons = map[string]bool{
	"system": true, "registry": true, "smss.exe": true, "csrss.exe": true,
	"wininit.exe": true, "winlogon.exe": true, "services.exe": true,
	"lsass.exe": true, "lsaiso.exe": true, "svchost.exe": true, "dwm.exe": true,
	"explorer.exe": true, "sentinel-agent.exe": true, "sentinel-agent": true,
	"systemd": true, "init": true, "sshd": true,
}

func isProtectedAutoTerminateProcess(nameOrPath string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(strings.TrimSpace(nameOrPath), `\`, "/")))
	if base == "" || base == "." {
		return true
	}
	return protectedAutoKillBinaries[base]
}

// isProtectedRuntimeGuardChild returns true only for core OS daemons and the
// agent itself. Unlike isProtectedAutoTerminateProcess, it intentionally
// allows Layer-3 Runtime Guard virtual patches to terminate forbidden RCE
// child shells (sh, bash, cmd.exe, powershell.exe, pwsh.exe) spawned by a
// protected service.
func isProtectedRuntimeGuardChild(nameOrPath string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(strings.TrimSpace(nameOrPath), `\`, "/")))
	if base == "" || base == "." {
		return true
	}
	return criticalSystemDaemons[base]
}

// canAutoContainBehaviorPID prevents automatic process termination or suspension
// when the endpoint reported an unattributed writer guess (pid_attributed=false)
// against a signed or installed system/application binary.
func canAutoContainBehaviorPID(alert detection.Alert, filePath string) bool {
	if alert.EventData == nil {
		return true
	}
	attr, hasAttr := alert.EventData["pid_attributed"].(bool)
	if !hasAttr || attr {
		return true
	}
	if signed, ok := alert.EventData["signed_valid"].(bool); ok && signed {
		return false
	}
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(filePath), "/", `\`))
	if norm == "" || isProtectedAutoQuarantinePath(filePath) {
		return false
	}
	for _, userDir := range []string{`\temp\`, `\tmp\`, `\downloads\`, `\public\`, `\appdata\`} {
		if strings.Contains(norm, userDir) {
			return true
		}
	}
	return false
}

// GetPreventionPolicy returns the active auto-prevention mode and counters.
func (rs *ResponseServer) GetPreventionPolicy(c *gin.Context) {
	if rs.prevention == nil {
		c.JSON(http.StatusOK, gin.H{"mode": PreventionDetectOnly})
		return
	}
	c.JSON(http.StatusOK, rs.prevention.Stats())
}

// UpdatePreventionPolicy updates and persists the auto-prevention mode,
// broadcasts the update to dashboards, and pushes it to connected agents.
func (rs *ResponseServer) UpdatePreventionPolicy(c *gin.Context) {
	var req struct {
		Mode string `json:"mode" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if rs.prevention == nil {
		rs.prevention = NewPreventionController("data")
	}
	if err := rs.prevention.SetMode(req.Mode); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	mode := rs.prevention.Mode()
	log.Printf("PREVENTION POLICY UPDATED: mode=%s by %s", mode, c.ClientIP())

	if rs.wsHub != nil {
		rs.wsHub.BroadcastEvent(map[string]interface{}{
			"kind": "policy_updated",
			"mode": mode,
		})
	}
	rs.pushPolicyToAllAgents(mode)

	c.JSON(http.StatusOK, rs.prevention.Stats())
}

func (rs *ResponseServer) pushPolicyToAllAgents(mode string) {
	if rs.streamManager == nil {
		return
	}
	for _, hostID := range rs.streamManager.ConnectedHosts() {
		raw, _ := json.Marshal(map[string]string{
			"target_id":   hostID,
			"target_type": "host",
			"mode":        mode,
		})
		_ = rs.streamManager.SendAction(hostID, &pb.Action{
			ActionId:   fmt.Sprintf("policy_%d", time.Now().UnixNano()),
			ActionType: "set_policy",
			Parameters: raw,
		})
	}
}

// EvaluateAutoPrevention inspects a newly published alert and dispatches an
// automatic containment action when the active prevention policy allows it.
func (rs *ResponseServer) EvaluateAutoPrevention(alert detection.Alert) bool {
	if rs == nil || rs.prevention == nil || alert.HostID == "" {
		return false
	}
	if rs.isDrillSafeSuppress != nil && rs.isDrillSafeSuppress(alert) {
		return false
	}
	// SSH connection alerts are visibility notifications for admins; never auto-kill SSH.
	if strings.HasPrefix(strings.ToLower(alert.RuleID), "ssh/") {
		return false
	}
	// Never execute destructive auto-containment on alerts imported from Wazuh SIEM
	// without an explicit human-approved response policy and verified EDR attribution.
	if strings.EqualFold(alert.Source, "wazuh") ||
		strings.EqualFold(alert.DetectionMethod, "siem") ||
		strings.HasPrefix(strings.ToLower(alert.RuleID), "wazuh/") {
		return false
	}
	mode := rs.prevention.Mode()
	if mode == PreventionDetectOnly {
		return false
	}

	var filePath, sha, pidStr, procName string
	if alert.EventData != nil {
		if v, ok := alert.EventData["file_path"]; ok && fmt.Sprintf("%v", v) != "" {
			filePath = fmt.Sprintf("%v", v)
		} else if v, ok := alert.EventData["path"]; ok && fmt.Sprintf("%v", v) != "" {
			filePath = fmt.Sprintf("%v", v)
		}
		if v, ok := alert.EventData["sha256"]; ok {
			sha = strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", v)))
		}
		if v, ok := alert.EventData["pid"]; ok {
			s := strings.TrimSpace(fmt.Sprintf("%v", v))
			if s != "" && s != "0" {
				pidStr = s
			}
		}
		if v, ok := alert.EventData["name"]; ok {
			procName = fmt.Sprintf("%v", v)
		} else if v, ok := alert.EventData["process_name"]; ok {
			procName = fmt.Sprintf("%v", v)
		}
	}
	if sha == "" && alert.IOCType == "file" {
		sha = strings.ToLower(strings.TrimSpace(alert.IOCValue))
	}

	var domainVal, urlVal, actionTaken string
	allowCtx := response.AllowContext{HostID: alert.HostID, ProcessName: procName, ProcessPath: filePath, SHA256: sha}
	if alert.EventData != nil {
		if v, ok := alert.EventData["command_line"]; ok {
			allowCtx.CommandLine = strings.TrimSpace(fmt.Sprintf("%v", v))
		}
		if v, ok := alert.EventData["domain"]; ok {
			domainVal = common.NormalizeDomain(fmt.Sprintf("%v", v))
		}
		if v, ok := alert.EventData["url"]; ok {
			urlVal = strings.TrimSpace(fmt.Sprintf("%v", v))
			allowCtx.RawURL = urlVal
			if domainVal == "" && urlVal != "" {
				_, domainVal, _ = common.NormalizeURL(urlVal)
			}
		}
		if v, ok := alert.EventData["action_taken"]; ok {
			actionTaken = strings.TrimSpace(fmt.Sprintf("%v", v))
		}
	}

	// Respect allowlist and known-good baseline before any automatic action.
	if sha != "" {
		if allowed, _ := rs.responseMgr.IsAllowedCtx("file_hash", sha, allowCtx); allowed {
			return false
		}
		if rs.knownHashes != nil && rs.knownHashes.IsKnownGood(sha) {
			return false
		}
	}
	if filePath != "" {
		if allowed, _ := rs.responseMgr.IsAllowedCtx("path", filePath, allowCtx); allowed {
			return false
		}
	}
	if procName != "" {
		if allowed, _ := rs.responseMgr.IsAllowedCtx("process_name", procName, allowCtx); allowed {
			return false
		}
	}
	if domainVal != "" {
		if allowed, _ := rs.responseMgr.IsAllowedCtx("domain", domainVal, allowCtx); allowed {
			return false
		}
	}
	if urlVal != "" {
		if allowed, _ := rs.responseMgr.IsAllowedCtx("url", urlVal, allowCtx); allowed {
			return false
		}
	}

	// 0a. Malicious URL / Domain alerts => block domain/URL on endpoint (never kill user browsers)
	isURLAlert := strings.EqualFold(alert.DetectionMethod, "url_reputation") ||
		strings.EqualFold(alert.DetectionMethod, "url_heuristic") ||
		strings.HasPrefix(strings.ToLower(alert.RuleID), "url_intel/") ||
		strings.HasPrefix(strings.ToLower(alert.RuleID), "url_heuristic/") ||
		((strings.EqualFold(alert.IOCType, "domain") || strings.EqualFold(alert.IOCType, "url")) && alert.Score >= 70)
	if isURLAlert && alert.Score >= 70 {
		if domainVal != "" && !common.IsSharedHostingDomain(domainVal) {
			if rs.prevention.reserveAutoTarget(alert.HostID, "url:"+domainVal) {
				if rs.dispatchAutoAction(alert, "block_domain", domainVal, "network", "", false) {
					rs.prevention.autoBlockedURLs.Add(1)
					return true
				}
			}
		} else if urlVal != "" {
			if rs.prevention.reserveAutoTarget(alert.HostID, "url:"+urlVal) {
				if rs.dispatchAutoAction(alert, "block_url", urlVal, "network", "", false) {
					rs.prevention.autoBlockedURLs.Add(1)
					return true
				}
			}
		}
		return false
	}

	// 0b. Malicious Email / Attachment alerts => quarantine file + block any malicious domains
	isEmailAlert := strings.EqualFold(alert.DetectionMethod, "email_inspection") ||
		strings.HasPrefix(strings.ToLower(alert.RuleID), "email/")
	if isEmailAlert && alert.Score >= 70 {
		acted := false
		if filePath != "" && actionTaken != "quarantined" && !isProtectedAutoQuarantinePath(filePath) {
			if rs.prevention.reserveAutoTarget(alert.HostID, "email_quar:"+filePath) {
				if rs.dispatchAutoAction(alert, "quarantine", filePath, "file", filePath, false) {
					rs.prevention.autoQuarantined.Add(1)
					acted = true
				}
			}
		}
		if alert.EventData != nil {
			if rawDoms, ok := alert.EventData["malicious_domains"].([]string); ok {
				for _, d := range rawDoms {
					if d != "" && !common.IsSharedHostingDomain(d) && rs.prevention.reserveAutoTarget(alert.HostID, "url:"+d) {
						if rs.dispatchAutoAction(alert, "block_domain", d, "network", "", false) {
							rs.prevention.autoBlockedURLs.Add(1)
							acted = true
						}
					}
				}
			} else if rawIface, ok := alert.EventData["malicious_domains"].([]interface{}); ok {
				for _, item := range rawIface {
					d := common.NormalizeDomain(fmt.Sprintf("%v", item))
					if d != "" && !common.IsSharedHostingDomain(d) && rs.prevention.reserveAutoTarget(alert.HostID, "url:"+d) {
						if rs.dispatchAutoAction(alert, "block_domain", d, "network", "", false) {
							rs.prevention.autoBlockedURLs.Add(1)
							acted = true
						}
					}
				}
			}
		}
		if acted || actionTaken == "quarantined" {
			rs.prevention.autoBlockedEmails.Add(1)
		}
		return acted
	}

	// 0c. Virtual Patching & CVE Shield alerts => contain offending RCE process or block attacker IP.
	if strings.HasPrefix(strings.ToLower(alert.RuleID), "vpatch/") {
		layer := ""
		actionTaken := ""
		clientIP := ""
		shieldKind := ""
		activityClass := ""
		parentName := ""
		autoBlockAttacker := false
		autoContain := false
		if alert.EventData != nil {
			if v, ok := alert.EventData["layer"].(string); ok {
				layer = strings.ToLower(strings.TrimSpace(v))
			}
			if v, ok := alert.EventData["action_taken"].(string); ok {
				actionTaken = strings.ToLower(strings.TrimSpace(v))
			}
			if v, ok := alert.EventData["client_ip"].(string); ok {
				clientIP = strings.TrimSpace(v)
			}
			if v, ok := alert.EventData["shield_kind"].(string); ok {
				shieldKind = strings.ToLower(strings.TrimSpace(v))
			}
			if v, ok := alert.EventData["activity_class"].(string); ok {
				activityClass = strings.ToLower(strings.TrimSpace(v))
			}
			if v, ok := alert.EventData["parent_name"].(string); ok {
				parentName = strings.ToLower(strings.TrimSpace(v))
			}
			if v, ok := alert.EventData["auto_block_attacker"].(bool); ok {
				autoBlockAttacker = v
			}
			if v, ok := alert.EventData["auto_contain"].(bool); ok {
				autoContain = v
			}
		}
		isLegitCompensating := shieldKind == "compensating_guard" && activityClass == "legitimate"
		isAutoShellParent := false
		if strings.HasPrefix(strings.ToLower(alert.RuleID), "vpatch/vp-auto-") {
			switch parentName {
			case "dash", "sh", "bash", "zsh", "ash", "ksh":
				isAutoShellParent = true
			}
		}
		acted := false
		if layer == "runtime_guard" && autoContain && !isLegitCompensating && !isAutoShellParent && pidStr != "" &&
			!isProtectedRuntimeGuardChild(procName) &&
			(filePath == "" || !isProtectedRuntimeGuardChild(filePath)) {
			if rs.prevention.reserveAutoTarget(alert.HostID, "vpatch_term:"+pidStr) {
				if rs.dispatchAutoAction(alert, "terminate", pidStr, "process", filePath, false) {
					rs.prevention.autoTerminated.Add(1)
					acted = true
				}
			}
		}
		if autoBlockAttacker && actionTaken == "blocked" && clientIP != "" && !strings.HasPrefix(clientIP, "127.") && clientIP != "::1" {
			if rs.prevention.reserveAutoTarget(alert.HostID, "vpatch_ip:"+clientIP) {
				if rs.dispatchAutoAction(alert, "block", clientIP, "network", "", false) {
					acted = true
				}
			}
		}
		if acted {
			return true
		}
	}

	// 1. High-certainty malware artifact (YARA, ThreatFox IOC, VirusTotal/MalwareBazaar/CIRCL)
	if isHighCertaintyFileAlert(alert) && filePath != "" && !isProtectedAutoQuarantinePath(filePath) {
		if !rs.prevention.reserveAutoTarget(alert.HostID, filePath) {
			// Already auto-quarantined moments ago by another engine on the same file: mark mitigated too.
			if rs.chClient != nil && alert.ID != "" {
				resText := "Auto-cuarentena aplicada por política inteligente"
				if err := rs.chClient.UpdateAlertStatus(context.Background(), alert.ID, "mitigated", resText); err == nil && rs.wsHub != nil {
					rs.wsHub.BroadcastEvent(map[string]interface{}{
						"kind":       "alert_updated",
						"alert_id":   alert.ID,
						"status":     "mitigated",
						"resolution": resText,
					})
				}
			}
			return false
		}

		actionType := "quarantine"
		targetID := filePath
		targetType := "file"
		quarImage := false
		if pidStr != "" && !isProtectedAutoTerminateProcess(procName) && !isProtectedAutoTerminateProcess(filePath) {
			actionType = "terminate"
			targetID = pidStr
			targetType = "process"
			quarImage = true
		}

		if rs.dispatchAutoAction(alert, actionType, targetID, targetType, filePath, quarImage) {
			rs.prevention.autoQuarantined.Add(1)
			return true
		}
		return false
	}

	// 2. Behavioral / Anti-ransomware tiered containment (score 65-84 => suspend; >=85 or canary => terminate + quarantine [+ isolate in strict]).
	isBehaviorOrPrecursor := strings.HasPrefix(strings.ToLower(alert.RuleID), "behavior/") ||
		strings.EqualFold(alert.RuleID, "seq-ransomware-precursor")
	if isBehaviorOrPrecursor {
		alreadySuspended := false
		if alert.EventData != nil {
			if v, ok := alert.EventData["auto_suspended"].(bool); ok && v {
				alreadySuspended = true
			}
		}
		isCanary := strings.EqualFold(alert.RuleID, "behavior/canary_hit")
		pidSafeToContain := canAutoContainBehaviorPID(alert, filePath)
		score := alert.Score
		if score >= 85 || isCanary {
			acted := false
			if pidStr != "" && pidSafeToContain && !isProtectedAutoTerminateProcess(procName) && !isProtectedAutoTerminateProcess(filePath) {
				if rs.prevention.allowAutoContainment(alert.HostID, "kill") && rs.prevention.reserveAutoTarget(alert.HostID, "beh_term:"+pidStr) {
					quarImage := filePath != "" && !isProtectedAutoQuarantinePath(filePath)
					if rs.dispatchAutoAction(alert, "terminate", pidStr, "process", filePath, quarImage) {
						rs.prevention.autoTerminated.Add(1)
						if quarImage {
							rs.prevention.autoQuarantined.Add(1)
						}
						acted = true
					}
				}
			}
			if mode == PreventionStrictContainment && rs.prevention.allowAutoContainment(alert.HostID, "isolate") && rs.prevention.reserveAutoTarget(alert.HostID, "isolate:"+alert.HostID) {
				if rs.dispatchAutoAction(alert, "isolate", alert.HostID, "host", "", false) {
					acted = true
				}
			}
			if acted {
				return true
			}
		} else if score >= 65 && pidStr != "" && pidSafeToContain && !alreadySuspended {
			if !isProtectedAutoTerminateProcess(procName) && !isProtectedAutoTerminateProcess(filePath) {
				if rs.prevention.reserveAutoTarget(alert.HostID, "beh_susp:"+pidStr) {
					if rs.dispatchAutoAction(alert, "suspend", pidStr, "process", filePath, false) {
						rs.prevention.autoSuspended.Add(1)
						return true
					}
				}
			}
		}
	}

	// 3. Strict containment mode: also auto-terminate critical behavioral/Sigma alerts on non-protected executables.
	if mode == PreventionStrictContainment && strings.EqualFold(alert.Severity, "critical") && pidStr != "" {
		baseProc := strings.ToLower(filepath.Base(strings.ReplaceAll(strings.TrimSpace(procName), `\`, "/")))
		if isProtectedAutoTerminateProcess(procName) || isProtectedAutoTerminateProcess(filePath) || protectedBrowserBinaries[baseProc] {
			return false
		}
		if !rs.prevention.allowAutoContainment(alert.HostID, "kill") || !rs.prevention.reserveAutoTarget(alert.HostID, "pid:"+pidStr) {
			return false
		}
		quarImage := filePath != "" && !isProtectedAutoQuarantinePath(filePath)
		if rs.dispatchAutoAction(alert, "terminate", pidStr, "process", filePath, quarImage) {
			rs.prevention.autoTerminated.Add(1)
			if quarImage {
				rs.prevention.autoQuarantined.Add(1)
			}
			return true
		}
	}

	return false
}

func (rs *ResponseServer) dispatchAutoAction(alert detection.Alert, actionType, targetID, targetType, filePath string, quarImage bool) bool {
	actionID := fmt.Sprintf("auto_%s_%d", actionType, time.Now().UnixNano())
	var notAfter int64
	if !alert.Timestamp.IsZero() {
		notAfter = alert.Timestamp.Unix() + int64(pidReuseTolerance/time.Second)
	}
	params := actionDispatchParams{
		AlertID:         alert.ID,
		TargetID:        targetID,
		TargetType:      targetType,
		FilePath:        filePath,
		NotAfter:        notAfter,
		QuarantineImage: quarImage,
	}
	reason := fmt.Sprintf("Auto-prevención (%s) ante alerta %s", rs.prevention.Mode(), alert.RuleID)
	now := time.Now()
	// Write-ahead audit record: persist BEFORE sending over gRPC so a fast
	// ReportActionResult callback never races ahead of SaveResponseAction.
	record := response.ResponseAction{
		ActionID:   actionID,
		AlertID:    alert.ID,
		HostID:     alert.HostID,
		ActionType: response.ResponseActionType(actionType),
		TargetID:   targetID,
		TargetType: targetType,
		Status:     "sent",
		Result:     "pending",
		ExecutedAt: &now,
		ExecutedBy: "auto_policy",
	}
	_ = rs.responseMgr.SaveResponseAction(record)

	status, msg := rs.dispatchAction(context.Background(), actionID, alert.HostID, actionType, params, reason, true, false)
	if status != "sent" {
		_ = rs.responseMgr.UpdateResponseAction(actionID, status, "error", msg)
	}

	if status == "sent" {
		log.Printf("AUTO-PREVENTION: dispatched %s on %s (host=%s alert=%s rule=%s)", actionType, targetID, alert.HostID, alert.ID, alert.RuleID)
		return true
	}
	log.Printf("AUTO-PREVENTION: could not dispatch %s on %s (host=%s): %s (%s)", actionType, targetID, alert.HostID, status, msg)
	return false
}
