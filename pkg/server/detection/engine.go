package detection

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	agenttrust "sentinel/pkg/agent/trust"
	"sentinel/pkg/common"
	pb "sentinel/pkg/common"
	"sentinel/pkg/server/pipeline"
	servertrust "sentinel/pkg/server/trust"
)

// MasterEngine runs the detection engines over an event and returns the
// alerts they produce. It holds no state about the events themselves: the
// pipeline owns scoring, deduplication and correlation.
//
// The engines are Sigma rules and IOC indicators from a threat-intelligence
// feed (for example ThreatFox file hashes). YARA rules in rules/ are
// file-content rules: evaluating them requires a real YARA scanner and file
// events, neither of which the agent produces yet. Matching their string
// literals against process command lines (as an earlier version did) is not
// YARA and produced meaningless alerts, so it was removed.
type MasterEngine struct {
	sigmaEngine      *DetectionEngine
	iocEngine        *IOCEngine
	urlMatcher       URLMatcher
	urlRep           URLReputationEvaluator
	enabled          bool
	sshAlertsEnabled bool
	mu               sync.RWMutex
}

func NewMasterEngine() *MasterEngine {
	sshEnabled := !strings.EqualFold(strings.TrimSpace(os.Getenv("SSH_ALERTS_ENABLED")), "false")
	return &MasterEngine{
		sigmaEngine:      NewDetectionEngine(),
		iocEngine:        NewIOCEngine(nil),
		enabled:          true,
		sshAlertsEnabled: sshEnabled,
	}
}

// SetSSHAlertsEnabled toggles real-time SSH inbound/outbound connection alerts.
func (m *MasterEngine) SetSSHAlertsEnabled(enabled bool) {
	m.mu.Lock()
	m.sshAlertsEnabled = enabled
	m.mu.Unlock()
}

// SSHAlertsEnabled reports whether real-time SSH connection alerts are active.
func (m *MasterEngine) SSHAlertsEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.sshAlertsEnabled
}

// Initialize loads the rule sets. A rule file that cannot be parsed is
// reported and skipped; it never prevents the server from starting, because
// partial detection is better than no detection.
func (m *MasterEngine) Initialize() error {
	return m.sigmaEngine.LoadSigmaRules()
}

// EvaluateEvent evaluates the event against every engine. Errors from one
// engine do not stop the others.
func (m *MasterEngine) EvaluateEvent(ctx context.Context, event *pb.Event, agentOS string) ([]Alert, error) {
	return m.EvaluateEventWithContext(ctx, event, agentOS, nil)
}

// EvaluateEventWithContext behaves like EvaluateEvent while forwarding optional
// pipeline-enriched attributes (e.g. parent_command_line) to Sigma.
func (m *MasterEngine) EvaluateEventWithContext(ctx context.Context, event *pb.Event, agentOS string, extra map[string]interface{}) ([]Alert, error) {
	m.mu.RLock()
	enabled := m.enabled
	sshEnabled := m.sshAlertsEnabled
	urlMatcher := m.urlMatcher
	urlRep := m.urlRep
	var hashMatcher FileIOCMatcher
	if m.iocEngine != nil && m.iocEngine.IsEnabled() {
		hashMatcher = m.iocEngine.matcher
	}
	m.mu.RUnlock()
	if !enabled || event == nil {
		return nil, nil
	}

	alerts, err := m.sigmaEngine.EvaluateEventWithContext(ctx, event, agentOS, extra)
	if err != nil {
		log.Printf("sigma engine: %v", err)
	}
	var allAlerts []Alert
	allAlerts = append(allAlerts, alerts...)
	// The IOC engine raises its own alerts independently of the rules.
	if m.iocEngine != nil && m.iocEngine.IsEnabled() {
		iocAlerts := m.iocEngine.EvaluateEvent(ctx, event)
		for _, i := range iocAlerts {
			allAlerts = append(allAlerts, i)
		}
	}
	// Agent-side YARA, FIM, Registry, Behavior, Virtual Patching, URL, and Email matches.
	allAlerts = append(allAlerts, evaluateAgentYARAHit(event)...)
	allAlerts = append(allAlerts, evaluateAgentFIMEvent(event)...)
	allAlerts = append(allAlerts, evaluateAgentRegistryEventWithContext(event, extra)...)
	allAlerts = append(allAlerts, evaluateAgentBehaviorEvent(event)...)
	allAlerts = append(allAlerts, evaluateAgentVPatchEvent(event)...)
	allAlerts = append(allAlerts, evaluateURLAndDNSEvent(ctx, event, urlMatcher, urlRep)...)
	allAlerts = append(allAlerts, evaluateAgentEmailEvent(event, urlMatcher, hashMatcher)...)
	if sshEnabled {
		allAlerts = append(allAlerts, evaluateSSHConnectionEvent(event)...)
	}
	return allAlerts, nil
}

func evaluateSSHConnectionEvent(event *pb.Event) []Alert {
	if event == nil || event.EventType != pb.EventType_EVENT_TYPE_NETWORK {
		return nil
	}
	netEv := event.GetNetwork()
	if netEv == nil {
		return nil
	}
	state := strings.ToUpper(strings.TrimSpace(netEv.State))
	switch state {
	case "LISTEN", "LISTENING",
		"FIN_WAIT_1", "FIN_WAIT_2", "CLOSE_WAIT",
		"LAST_ACK", "CLOSING", "CLOSED", "TIME_WAIT", "DELETE_TCB":
		return nil
	}
	remoteStr := strings.TrimSpace(netEv.RemoteAddress)
	if remoteStr == "" {
		return nil
	}
	addr, err := netip.ParseAddr(remoteStr)
	if err != nil || addr.IsLoopback() || addr.IsUnspecified() {
		return nil
	}

	isInbound := netEv.LocalPort == 22
	isOutbound := netEv.RemotePort == 22
	if !isInbound && !isOutbound {
		return nil
	}

	isCGNAT := netip.MustParsePrefix("100.64.0.0/10").Contains(addr.Unmap())
	isPublic := !addr.IsPrivate() && !addr.IsLinkLocalUnicast() && !isCGNAT
	sev := "medium"
	score := 55.0
	if isPublic {
		sev = "high"
		score = 75.0
	}

	proc := strings.TrimSpace(netEv.ProcessName)
	if proc == "" {
		proc = "unknown"
	}
	procLower := strings.ToLower(strings.ReplaceAll(proc, "/", `\`))
	if isOutbound && !isInbound && (strings.Contains(procLower, `\git\usr\bin\ssh.exe`) || strings.Contains(procLower, `\program files\git\`)) {
		sev = "low"
		score = 30.0
	}
	direction := "inbound"
	ruleID := "ssh/inbound_connection"
	title := fmt.Sprintf("Conexión SSH entrante detectada (%s -> %s:22)", remoteStr, event.HostId)
	desc := fmt.Sprintf("Se detectó una conexión SSH entrante desde %s:%d hacia %s:22 (estado=%s, proceso=%s, PID=%d).",
		remoteStr, netEv.RemotePort, event.HostId, state, proc, netEv.Pid)
	tags := []string{"ssh", "ssh_inbound", "attack.lateral_movement", "attack.t1021.004"}

	if isOutbound && !isInbound {
		direction = "outbound"
		ruleID = "ssh/outbound_connection"
		title = fmt.Sprintf("Conexión SSH saliente detectada (%s -> %s:22)", proc, remoteStr)
		desc = fmt.Sprintf("Se detectó una conexión SSH saliente desde %s (%s, PID=%d) hacia %s:22 (estado=%s).",
			event.HostId, proc, netEv.Pid, remoteStr, state)
		tags = []string{"ssh", "ssh_outbound", "attack.lateral_movement", "attack.t1021.004"}
	}

	return []Alert{{
		ID:          fmt.Sprintf("ssh_%s_%s_%d", direction, event.HostId, time.Now().UnixNano()),
		RuleID:      ruleID,
		RuleTitle:   title,
		Severity:    sev,
		Description: desc,
		HostID:      event.HostId,
		EventID:     event.EventId,
		Timestamp:   time.Now(),
		EventData: map[string]interface{}{
			"direction":      direction,
			"protocol":       netEv.Protocol,
			"local_address":  netEv.LocalAddress,
			"local_port":     int(netEv.LocalPort),
			"remote_address": remoteStr,
			"remote_port":    int(netEv.RemotePort),
			"state":          state,
			"pid":            int(netEv.Pid),
			"process_name":   proc,
			"public_ip":      isPublic,
		},
		Category:        "network",
		Tags:            tags,
		Status:          "new",
		Score:           score,
		DetectionMethod: "network_policy",
		DetectionType:   "ssh_connection",
		Engine:          "ssh_monitor",
		EngineVersion:   "1",
		Source:          "agent_network",
		IOCType:         "ip",
		IOCValue:        remoteStr,
	}}
}

func evaluateAgentVPatchEvent(event *pb.Event) []Alert {
	h := event.GetHash()
	if h == nil {
		return nil
	}
	payload, ok := common.DecodeVirtualPatchPayload(h.ProcessName)
	if !ok {
		return nil
	}
	sev := strings.ToLower(strings.TrimSpace(payload.Severity))
	switch sev {
	case "critical", "high", "medium", "low":
	default:
		sev = "high"
	}
	score := 75.0
	if payload.ActionTaken == "blocked" || payload.ActionTaken == "rate_limited" || payload.ActionTaken == "contained" {
		score = 90.0
	}
	title := fmt.Sprintf("Escudo Virtual [%s]: %s", strings.ToUpper(payload.ActionTaken), payload.RuleName)
	if payload.CVEID != "" {
		title = fmt.Sprintf("Escudo %s [%s]: %s", payload.CVEID, strings.ToUpper(payload.ActionTaken), payload.RuleName)
	}
	desc := fmt.Sprintf("Capa externa %s protegió el servicio frente a %s (origen %s, %s %s, patrón %s).",
		payload.Layer, payload.CVEID, payload.ClientIP, payload.Method, payload.Path, payload.PatternID)

	return []Alert{{
		ID:          fmt.Sprintf("vpatch_%s_%s_%d", payload.RuleID, event.HostId, time.Now().UnixNano()),
		RuleID:      "vpatch/" + payload.RuleID,
		RuleTitle:   title,
		Severity:    sev,
		Description: desc,
		HostID:      event.HostId,
		EventID:     event.EventId,
		Timestamp:   time.Now(),
		EventData: map[string]interface{}{
			"rule_id":             payload.RuleID,
			"cve_id":              payload.CVEID,
			"rule_name":           payload.RuleName,
			"layer":               payload.Layer,
			"action_taken":        payload.ActionTaken,
			"client_ip":           payload.ClientIP,
			"method":              payload.Method,
			"path":                payload.Path,
			"pattern_id":          payload.PatternID,
			"matched_snippet":     payload.MatchedSnippet,
			"upstream":            payload.Upstream,
			"port":                payload.Port,
			"process_name":        payload.ProcessName,
			"pid":                 payload.PID,
			"auto_block_attacker": payload.AutoBlockAttacker,
		},
		Category:        "virtual_patch",
		Tags:            []string{"virtual_patch", "cve_shield", "attack.initial_access", "attack.t1190"},
		Status:          "new",
		Score:           score,
		DetectionMethod: "virtual_patch",
		DetectionType:   "cve_shield",
		Engine:          "vpatch_shield",
		EngineVersion:   "1",
		Source:          "agent_vpatch",
		IOCType:         "ip",
		IOCValue:        payload.ClientIP,
	}}
}

func evaluateAgentYARAHit(event *pb.Event) []Alert {
	h := event.GetHash()
	if h == nil || !strings.HasPrefix(h.ProcessName, "yara:") {
		return nil
	}
	raw := strings.TrimPrefix(h.ProcessName, "yara:")
	parts := strings.SplitN(raw, "|", 3)
	rule := strings.TrimSpace(parts[0])
	if rule == "" {
		rule = "unknown"
	}
	severity := "high"
	if len(parts) >= 2 {
		switch strings.ToLower(strings.TrimSpace(parts[1])) {
		case "critical", "high", "medium", "low":
			severity = strings.ToLower(strings.TrimSpace(parts[1]))
		}
	}
	threatName := rule
	if len(parts) >= 3 && strings.TrimSpace(parts[2]) != "" {
		threatName = strings.TrimSpace(parts[2])
	}
	score := 85.0
	switch severity {
	case "critical":
		score = 95.0
	case "medium":
		score = 65.0
	case "low":
		score = 45.0
	}
	sha := pipeline.CanonicalSHA256(h.Sha256)
	return []Alert{{
		ID:          fmt.Sprintf("yara_%s_%s_%d", rule, event.HostId, time.Now().UnixNano()),
		RuleID:      "yara/" + rule,
		RuleTitle:   fmt.Sprintf("YARA Match: %s", threatName),
		Severity:    severity,
		Description: fmt.Sprintf("File %q (SHA-256 %s) matched YARA signature %s on host %q.", h.FilePath, sha, rule, event.HostId),
		HostID:      event.HostId,
		EventID:     event.EventId,
		Timestamp:   time.Now(),
		EventData: map[string]interface{}{
			"file_path":   h.FilePath,
			"path":        h.FilePath,
			"sha256":      sha,
			"file_size":   h.FileSize,
			"pid":         h.Pid,
			"yara_rule":   rule,
			"threat_name": threatName,
		},
		Category:        "file",
		Tags:            []string{"yara", "malware", "attack.execution", "attack.t1204.002"},
		Status:          "new",
		Score:           score,
		DetectionMethod: "yara",
		DetectionType:   "yara",
		Engine:          "yara",
		EngineVersion:   "1",
		Source:          "agent_yara",
		IOCType:         "file",
		IOCValue:        sha,
	}}
}

func evaluateAgentBehaviorEvent(event *pb.Event) []Alert {
	h := event.GetHash()
	if h == nil {
		return nil
	}
	payload, ok := common.DecodeBehaviorPayload(h.ProcessName)
	if !ok {
		return nil
	}
	sev := strings.ToLower(strings.TrimSpace(payload.Severity))
	switch sev {
	case "critical", "high", "medium", "low":
	default:
		sev = "high"
	}

	title := "Behavioral Anomaly Detected"
	desc := fmt.Sprintf("Behavioral anomaly %s from %q (PID %d, score %d).", payload.Kind, payload.ProcessName, payload.PID, payload.RiskScore)
	tags := []string{"behavior", "attack.impact"}
	switch payload.Kind {
	case common.BehaviorCanaryHit:
		title = "Ransomware Canary File Altered"
		desc = fmt.Sprintf("Decoy canary file altered by %q (PID %d) on host %q.", payload.ProcessName, payload.PID, event.HostId)
		tags = append(tags, "ransomware", "attack.t1486", "canary")
	case common.BehaviorEntropyBurst:
		title = "Ransomware Entropy Burst / Magic-Byte Destruction"
		desc = fmt.Sprintf("High-entropy encryption burst: %d files across %d dirs (avg ΔH=%.2f) by %q (PID %d).", payload.FilesAffected, payload.DirsAffected, payload.AvgEntropyDelta, payload.ProcessName, payload.PID)
		tags = append(tags, "ransomware", "attack.t1486", "entropy")
	case common.BehaviorMassRename:
		title = "Ransomware Mass File Rename Burst"
		desc = fmt.Sprintf("Mass rename of %d files across %d dirs by %q (PID %d).", payload.FilesAffected, payload.DirsAffected, payload.ProcessName, payload.PID)
		tags = append(tags, "ransomware", "attack.t1486")
	case common.BehaviorRansomNote:
		title = "Ransomware Note Creation Across Multiple Folders"
		desc = fmt.Sprintf("Ransom notes detected across %d directories by %q (PID %d).", payload.DirsAffected, payload.ProcessName, payload.PID)
		tags = append(tags, "ransomware", "attack.t1486")
	case common.BehaviorCPUAnomaly:
		title = "Sustained Anomalous Process CPU Usage"
		desc = fmt.Sprintf("Process %q (PID %d) sustained %.1f%% CPU (baseline %.1f%%) without maintenance window.", payload.ProcessName, payload.PID, payload.RateValue, payload.BaselineValue)
		tags = append(tags, "attack.t1496")
	case common.BehaviorDiskAnomaly:
		title = "Anomalous Process Disk Write Rate"
		desc = fmt.Sprintf("Process %q (PID %d) sustained %.1f MB/s disk write (baseline %.1f MB/s).", payload.ProcessName, payload.PID, payload.RateValue/(1<<20), payload.BaselineValue/(1<<20))
	case common.BehaviorDiskReadAnomaly:
		title = "Anomalous Process Disk Read Rate"
		desc = fmt.Sprintf("Process %q (PID %d) sustained %.1f MB/s disk read (baseline %.1f MB/s).", payload.ProcessName, payload.PID, payload.RateValue/(1<<20), payload.BaselineValue/(1<<20))
		tags = []string{"behavior", "exfiltration", "attack.collection", "attack.t1005"}
	case common.BehaviorNetExfilAnomaly:
		title = "Anomalous Process Outbound Network Rate"
		desc = fmt.Sprintf("Process %q (PID %d) sustained %.1f MB/s outbound traffic (baseline %.1f MB/s).", payload.ProcessName, payload.PID, payload.RateValue/(1<<20), payload.BaselineValue/(1<<20))
		tags = []string{"behavior", "exfiltration", "attack.exfiltration", "attack.t1041"}
	}

	evData := map[string]interface{}{
		"behavior_kind":     string(payload.Kind),
		"pid":               payload.PID,
		"pid_attributed":    payload.PIDAttributed,
		"process_name":      payload.ProcessName,
		"path":              payload.ProcessPath,
		"file_path":         payload.ProcessPath,
		"sha256":            payload.SHA256,
		"signed_valid":      payload.SignedValid,
		"signer":            payload.Signer,
		"risk_score":        payload.RiskScore,
		"files_affected":    payload.FilesAffected,
		"dirs_affected":     payload.DirsAffected,
		"avg_entropy_delta": payload.AvgEntropyDelta,
		"rate_value":        payload.RateValue,
		"baseline_value":    payload.BaselineValue,
		"auto_suspended":    payload.AutoSuspended,
		"matched_window_id": payload.MatchedWindowID,
		"sample_paths":      payload.SamplePaths,
		"reasons":           payload.Reasons,
	}

	return []Alert{{
		ID:              fmt.Sprintf("beh_%s_%s_%d", payload.Kind, event.HostId, time.Now().UnixNano()),
		RuleID:          "behavior/" + string(payload.Kind),
		RuleTitle:       title,
		Severity:        sev,
		Description:     desc,
		HostID:          event.HostId,
		EventID:         event.EventId,
		Timestamp:       time.Now(),
		EventData:       evData,
		Category:        "behavior",
		Tags:            tags,
		Status:          "new",
		Score:           float64(payload.RiskScore),
		DetectionMethod: "behavior",
		DetectionType:   "behavior",
		Engine:          "behavior_monitor",
		EngineVersion:   "2",
		Source:          "agent_behavior",
		IOCType:         "file",
		IOCValue:        payload.SHA256,
	}}
}

func isEphemeralSoftLandingTask(filePath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(filePath), "/", `\`))
	if !strings.Contains(norm, `\windows\system32\tasks\softlanding\s-1-5-21-`) {
		return false
	}
	for _, marker := range []string{
		`softlandingtriggertask-`,
		`softlandingdeferraltask-`,
		`actioncentertriggertask-`,
		`actioncenterdeferraltask-`,
	} {
		if strings.Contains(norm, marker) {
			return true
		}
	}
	return false
}

func evaluateAgentFIMEvent(event *pb.Event) []Alert {
	h := event.GetHash()
	if h == nil || !strings.HasPrefix(h.ProcessName, "fim:") {
		return nil
	}
	parts := strings.SplitN(strings.TrimPrefix(h.ProcessName, "fim:"), "|", 4)
	op := strings.TrimSpace(parts[0])
	if op == "" {
		op = "modified"
	}
	sev := "high"
	if len(parts) >= 2 {
		switch strings.ToLower(strings.TrimSpace(parts[1])) {
		case "critical", "high", "medium", "low":
			sev = strings.ToLower(strings.TrimSpace(parts[1]))
		}
	}

	if strings.EqualFold(op, "deleted") && isEphemeralSoftLandingTask(h.FilePath) {
		return nil
	}

	sha := pipeline.CanonicalSHA256(h.Sha256)
	evData := map[string]interface{}{
		"file_path": h.FilePath,
		"path":      h.FilePath,
		"operation": op,
		"sha256":    sha,
		"file_size": h.FileSize,
	}

	if len(parts) == 4 && strings.TrimSpace(parts[3]) != "" {
		var trustCtx agenttrust.FIMTrustContext
		if json.Unmarshal([]byte(parts[3]), &trustCtx) == nil {
			assessment := servertrust.AssessFIM(h.FilePath, op, &trustCtx)
			if assessment.SuppressAlert {
				return nil
			}
			if assessment.RecommendedSeverity != "" {
				sev = assessment.RecommendedSeverity
			}
			evData["stui_decision"] = assessment.Decision
			evData["stui_score"] = assessment.TrustScore
			if assessment.MatchedProfile != "" {
				evData["stui_profile"] = assessment.MatchedProfile
			}
			if len(assessment.Reasons) > 0 {
				evData["stui_reasons"] = assessment.Reasons
			}
			if trustCtx.Signature != nil {
				evData["stui_signature_valid"] = trustCtx.Signature.Valid
				evData["stui_publisher"] = trustCtx.Signature.Publisher
				evData["stui_product"] = trustCtx.Signature.ProductName
			}
		}
	}

	return []Alert{{
		ID:              fmt.Sprintf("fim_%s_%s_%d", op, event.HostId, time.Now().UnixNano()),
		RuleID:          "fim/" + op,
		RuleTitle:       fmt.Sprintf("File Integrity Change (%s): %s", op, h.FilePath),
		Severity:        sev,
		Description:     fmt.Sprintf("Critical monitored file %q was %s on host %q.", h.FilePath, op, event.HostId),
		HostID:          event.HostId,
		EventID:         event.EventId,
		Timestamp:       time.Now(),
		EventData:       evData,
		Category:        "file",
		Tags:            []string{"fim", "integrity", "attack.impact", "attack.t1565.001"},
		Status:          "new",
		Score:           severityScore(sev),
		DetectionMethod: "fim",
		DetectionType:   "integrity",
		Engine:          "fim",
		EngineVersion:   "1",
		Source:          "agent_fim",
		IOCType:         "file",
		IOCValue:        sha,
	}}
}

func evaluateAgentRegistryEvent(event *pb.Event) []Alert {
	return evaluateAgentRegistryEventWithContext(event, nil)
}

func evaluateAgentRegistryEventWithContext(event *pb.Event, extra map[string]interface{}) []Alert {
	h := event.GetHash()
	if h == nil || !strings.HasPrefix(h.ProcessName, "reg:") {
		return nil
	}
	parts := strings.SplitN(strings.TrimPrefix(h.ProcessName, "reg:"), "|", 4)
	op := strings.TrimSpace(parts[0])
	if op == "" {
		op = "set"
	}
	details := ""
	if len(parts) >= 3 {
		details = strings.TrimSpace(parts[2])
	}
	processName := ""
	if len(parts) >= 4 {
		processName = strings.TrimSpace(parts[3])
	}

	in := common.RegistryEventInput{
		Operation:       op,
		TargetObject:    h.FilePath,
		NewData:         details,
		TelemetrySource: "agent_registry",
		WriterPID:       int(h.Pid),
		WriterName:      processName,
	}
	if event.Timestamp > 0 {
		in.EventTime = time.Unix(event.Timestamp, 0)
	}
	var corr common.RegistryCorrelationContext
	if extra != nil {
		if v, ok := extra["activity_class"].(string); ok {
			in.ActivityClass = strings.TrimSpace(v)
		}
		if v, ok := extra["registry_value"].(string); ok {
			in.ValueName = strings.TrimSpace(v)
		}
		if v, ok := extra["old_data"].(string); ok {
			in.OldData = v
		}
		if v, ok := extra["new_data"].(string); ok && v != "" {
			in.NewData = v
		}
		if v, ok := extra["registry_view"].(string); ok {
			in.RegistryView = strings.TrimSpace(v)
		}
		if v, ok := extra["telemetry_source"].(string); ok && strings.TrimSpace(v) != "" {
			in.TelemetrySource = strings.TrimSpace(v)
		}
		if v, ok := extra["writer_image"].(string); ok {
			in.WriterImage = strings.TrimSpace(v)
		}
		if v, ok := extra["writer_sha256"].(string); ok {
			in.WriterSHA256 = strings.TrimSpace(v)
		}
		if v, ok := extra["writer_signature"].(string); ok {
			in.WriterSignature = strings.TrimSpace(v)
		}
		if v, ok := extra["writer_publisher"].(string); ok {
			in.WriterPublisher = strings.TrimSpace(v)
		}
		if v, ok := extra["writer_sid"].(string); ok {
			in.WriterSID = strings.TrimSpace(v)
		}
		if v, ok := extra["writer_user"].(string); ok {
			in.WriterUser = strings.TrimSpace(v)
		}
		if v, ok := extra["session_id"].(string); ok {
			in.SessionID = strings.TrimSpace(v)
		}
		if v, ok := extra["parent_image"].(string); ok {
			in.ParentImage = strings.TrimSpace(v)
		}
		if v, ok := extra["grandparent_image"].(string); ok {
			in.GrandparentImage = strings.TrimSpace(v)
		}
		if v, ok := extra["parent_pid"].(int); ok {
			in.ParentPID = v
		}
		if v, ok := extra["process_creation_time"].(time.Time); ok {
			in.ProcessCreationTime = v
		}
		if v, ok := extra["expected_creation_time"].(time.Time); ok {
			in.ExpectedCreateTime = v
		}
		if v, ok := extra["process_disappeared"].(bool); ok {
			in.ProcessDisappeared = v
		}
		if v, ok := extra["has_malicious_process"].(bool); ok {
			corr.HasMaliciousProcess = v
		}
		if v, ok := extra["has_suspicious_script"].(bool); ok {
			corr.HasSuspiciousScript = v
		}
		if v, ok := extra["has_defender_disabled"].(bool); ok {
			corr.HasDefenderDisabled = v
		}
		if v, ok := extra["has_exclusion_added"].(bool); ok {
			corr.HasExclusionAdded = v
		}
		if v, ok := extra["has_persistence_chain"].(bool); ok {
			corr.HasPersistenceChain = v
		}
		if v, ok := extra["has_unsigned_writer"].(bool); ok {
			corr.HasUnsignedWriter = v
		}
		if v, ok := extra["has_known_good_installer"].(bool); ok {
			corr.HasKnownGoodInstaller = v
		}
		if v, ok := extra["correlated_event_count"].(int); ok {
			corr.CorrelatedEventCount = v
		}
	}

	cls := common.ClassifyRegistryEvent(in)
	attr := common.VerifyRegistryAttribution(in)
	risk := common.AssessRegistryRisk(in, cls, attr, corr)

	if cls.SemanticCategory == common.RegCategoryWindowsInternal &&
		!corr.HasMaliciousProcess && !corr.HasDefenderDisabled && !corr.HasExclusionAdded && !corr.HasPersistenceChain &&
		(risk.Severity == "informational" || risk.Severity == "low") {
		return nil
	}

	title := fmt.Sprintf("Registry Modification (%s)", op)
	detectionType := cls.SemanticCategory
	switch {
	case risk.DefenseEvasion && cls.SemanticCategory == common.RegCategoryDefenderTampering:
		title = fmt.Sprintf("Windows Defender Registry Tampering (%s)", op)
		detectionType = "defense_evasion"
	case risk.Persistence:
		title = fmt.Sprintf("Registry Persistence Modification (%s)", op)
		detectionType = "persistence"
	case cls.SemanticCategory == common.RegCategoryPrivacyCapability || cls.SemanticCategory == common.RegCategoryPrivacyCapabilityCandidate:
		title = fmt.Sprintf("Registry Privacy/Capability Permission Change (%s)", op)
		detectionType = "privacy_capability"
	case cls.SemanticCategory == common.RegCategoryApplicationConfig:
		title = fmt.Sprintf("Registry Application Configuration Change (%s)", op)
		detectionType = "application_configuration"
	case cls.SemanticCategory == common.RegCategoryWindowsInternal:
		title = fmt.Sprintf("Registry Windows Internal State Change (%s)", op)
		detectionType = "windows_internal"
	}

	desc := fmt.Sprintf("Registry key %q (%s) was %s on host %q.", h.FilePath, cls.SemanticCategory, op, event.HostId)
	if processName != "" {
		if attr.AttributionVerified {
			desc = fmt.Sprintf("Registry key %q (%s) was %s by verified %q (PID %d) on host %q.", h.FilePath, cls.SemanticCategory, op, attr.ProcessIdentity, h.Pid, event.HostId)
		} else {
			desc = fmt.Sprintf("Registry key %q (%s) was %s (reported writer %q PID %d, unverified attribution) on host %q.", h.FilePath, cls.SemanticCategory, op, processName, h.Pid, event.HostId)
		}
	}

	// Preserve original telemetry alongside semantic classification, attribution
	// and separated risk scores.
	eventData := map[string]interface{}{
		"target_object":          h.FilePath,
		"normalized_path":        cls.NormalizedPath,
		"hive":                   cls.Hive,
		"operation":              op,
		"details":                details,
		"pid":                    h.Pid,
		"semantic_category":      cls.SemanticCategory,
		"behavior":               cls.Behavior,
		"persistence":            risk.Persistence,
		"defense_evasion":        risk.DefenseEvasion,
		"initial_severity":       cls.InitialSeverity,
		"requires_correlation":   risk.RequiresCorrelation,
		"requires_investigation": risk.RequiresInvestigation,
		"response_policy":        risk.ResponsePolicy,
		"response_rationale":     risk.ResponseRationale,
		"attribution_verified":   attr.AttributionVerified,
		"attribution_confidence": attr.AttributionConfidence,
		"process_identity":       attr.ProcessIdentity,
		"detection_confidence":   risk.DetectionConfidence,
		"correlation_confidence": risk.CorrelationConfidence,
		"mitre_evidence":         risk.MitreEvidence,
	}
	if risk.ThreatRiskScore != nil {
		eventData["threat_risk_score"] = *risk.ThreatRiskScore
	} else {
		eventData["threat_risk_score"] = nil
	}
	if processName != "" {
		eventData["process_name"] = processName
	}
	if in.ActivityClass != "" {
		eventData["activity_class"] = in.ActivityClass
	}
	if in.WriterImage != "" {
		eventData["writer_image"] = in.WriterImage
	}
	if in.WriterSHA256 != "" {
		eventData["writer_sha256"] = in.WriterSHA256
	}
	if in.WriterSignature != "" {
		eventData["writer_signature"] = in.WriterSignature
	}
	if in.WriterPublisher != "" {
		eventData["writer_publisher"] = in.WriterPublisher
	}
	if in.WriterSID != "" {
		eventData["writer_sid"] = in.WriterSID
	}
	if in.ParentImage != "" {
		eventData["parent_image"] = in.ParentImage
	}
	if in.GrandparentImage != "" {
		eventData["grandparent_image"] = in.GrandparentImage
	}
	if in.ValueName != "" {
		eventData["registry_value"] = in.ValueName
	}
	if in.OldData != "" {
		eventData["old_data"] = in.OldData
	}
	if in.NewData != "" {
		eventData["new_data"] = in.NewData
	}
	if in.RegistryView != "" {
		eventData["registry_view"] = in.RegistryView
	}
	if attr.PIDReused {
		eventData["pid_reused"] = true
	}

	tags := []string{"registry", cls.SemanticCategory}
	if risk.Persistence {
		tags = append(tags, "persistence", "attack.persistence")
	}
	if risk.DefenseEvasion {
		tags = append(tags, "defense_evasion", "attack.defense_evasion")
	}
	for _, me := range risk.MitreEvidence {
		tags = append(tags, "attack."+strings.ToLower(me.TechniqueID))
	}

	var score float64
	if risk.ThreatRiskScore != nil {
		score = float64(*risk.ThreatRiskScore)
	}
	var factors []ScoreFactor
	for _, f := range risk.Factors {
		factors = append(factors, ScoreFactor{
			Name:        f.Name,
			Weight:      float64(f.Delta),
			Description: f.Description,
		})
	}
	detConf := risk.DetectionConfidence
	attrConf := risk.AttributionConfidence
	corrConf := risk.CorrelationConfidence

	return []Alert{{
		ID:              fmt.Sprintf("reg_%s_%s_%d", op, event.HostId, time.Now().UnixNano()),
		RuleID:          "registry/" + op,
		RuleTitle:       title,
		Severity:        risk.Severity,
		Description:     desc,
		HostID:          event.HostId,
		EventID:         event.EventId,
		Timestamp:       time.Now(),
		EventData:       eventData,
		Category:        "registry",
		Tags:            tags,
		Status:          "new",
		Score:           score,
		MitreTechniques: risk.MitreTechniques,
		ScoreBreakdown: &ScoreBreakdown{
			BaseScore:             score,
			FinalScore:            score,
			DetectionConfidence:   &detConf,
			ThreatRiskScore:       risk.ThreatRiskScore,
			AttributionConfidence: &attrConf,
			CorrelationConfidence: &corrConf,
			Factors:               factors,
		},
		DetectionMethod: "registry",
		DetectionType:   detectionType,
		Engine:          "registry",
		EngineVersion:   "2",
		Source:          "agent_registry",
	}}
}

func (m *MasterEngine) GetEngineStats() map[string]interface{} {
	m.mu.RLock()
	urlEnabled := m.urlMatcher != nil
	m.mu.RUnlock()
	return map[string]interface{}{
		"sigma":       m.sigmaEngine.GetRuleStats(),
		"yara":        map[string]interface{}{"enabled": true, "source": "agent_bundle"},
		"ioc":         map[string]interface{}{"enabled": m.iocEngine != nil && m.iocEngine.IsEnabled()},
		"url_intel":   map[string]interface{}{"enabled": urlEnabled},
		"email_guard": map[string]interface{}{"enabled": true},
		"engines":     5,
		"enabled":     m.IsEnabled(),
	}
}

func (m *MasterEngine) Enable() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.enabled = true
	m.sigmaEngine.Enable()
	if m.iocEngine != nil {
		m.iocEngine.Enable()
	}
}

func (m *MasterEngine) Disable() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.enabled = false
	m.sigmaEngine.Disable()
	if m.iocEngine != nil {
		m.iocEngine.Disable()
	}
}

func (m *MasterEngine) IsEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.enabled
}

// SetFileIOCMatcher attaches the feed matcher used to raise IOC alerts.
func (m *MasterEngine) SetFileIOCMatcher(matcher FileIOCMatcher) *IOCEngine {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.iocEngine = NewIOCEngine(matcher)
	return m.iocEngine
}

// SetURLMatcher attaches the URL/domain threat-intel feed matcher.
func (m *MasterEngine) SetURLMatcher(matcher URLMatcher) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.urlMatcher = matcher
}

// SetURLReputationEngine attaches the full 0-100 URL reputation and scoring engine.
func (m *MasterEngine) SetURLReputationEngine(rep URLReputationEvaluator) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.urlRep = rep
}

// ReloadSigmaRules hot-reloads the Sigma rule corpus from disk without
// interrupting active event evaluation.
func (m *MasterEngine) ReloadSigmaRules() error {
	return m.sigmaEngine.LoadSigmaRules()
}

// SigmaRuleCount reports how many Sigma rules are loaded.
func (m *MasterEngine) SigmaRuleCount() int {
	return m.sigmaEngine.RuleCount()
}
