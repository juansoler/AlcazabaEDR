package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	pb "sentinel/pkg/common"
	"sentinel/pkg/server/enrichment"
	"sentinel/pkg/server/pipeline"
	"sentinel/pkg/server/wazuh"
)

const (
	maxCachedProcesses    = 20_000
	maxAlertEnrichments   = 5_000
	maxPendingInspections = 2_000
)

// ProcessContextSnapshot caches recent process telemetry per (host_id, pid) so
// network alerts can immediately attach command line, parent and user even if
// the process exits before an on-demand inspect_pid runs.
type ProcessContextSnapshot struct {
	PID         int       `json:"pid"`
	Name        string    `json:"name,omitempty"`
	Path        string    `json:"path,omitempty"`
	CommandLine string    `json:"command_line,omitempty"`
	ParentPID   int       `json:"parent_pid,omitempty"`
	ParentName  string    `json:"parent_name,omitempty"`
	ParentPath  string    `json:"parent_path,omitempty"`
	User        string    `json:"user,omitempty"`
	Hash        string    `json:"hash,omitempty"`
	SeenAt      time.Time `json:"seen_at"`
}

// InspectedParent describes one ancestor returned by the agent's inspect_pid action.
type InspectedParent struct {
	PID         int    `json:"pid"`
	Name        string `json:"name"`
	Exe         string `json:"exe,omitempty"`
	CommandLine string `json:"command_line,omitempty"`
}

// ProcessInspectionResult holds the live forensic snapshot returned by inspect_pid.
type ProcessInspectionResult struct {
	PID            int               `json:"pid"`
	Alive          bool              `json:"alive"`
	Name           string            `json:"name,omitempty"`
	Exe            string            `json:"exe,omitempty"`
	DeletedExe     bool              `json:"deleted_exe,omitempty"`
	CommandLine    string            `json:"command_line,omitempty"`
	CWD            string            `json:"cwd,omitempty"`
	User           string            `json:"user,omitempty"`
	ParentPID      int               `json:"parent_pid,omitempty"`
	ParentChain    []InspectedParent `json:"parent_chain,omitempty"`
	FDTargets      map[string]string `json:"fd_targets,omitempty"`
	StdinSocket    bool              `json:"stdin_socket,omitempty"`
	StdoutSocket   bool              `json:"stdout_socket,omitempty"`
	StderrSocket   bool              `json:"stderr_socket,omitempty"`
	StdioSocket    bool              `json:"stdio_socket,omitempty"`
	SHA256         string            `json:"sha256,omitempty"`
	SignedChecked  bool              `json:"signed_checked,omitempty"`
	SignedValid    bool              `json:"signed_valid,omitempty"`
	CatalogSigned  bool              `json:"catalog_signed,omitempty"`
	Signer         string            `json:"signer,omitempty"`
	ProductName    string            `json:"product_name,omitempty"`
	FileVersion    string            `json:"file_version,omitempty"`
	SignatureError string            `json:"signature_error,omitempty"`
}

// ContextScoreFactor explains one deterministic score adjustment.
type ContextScoreFactor struct {
	Name   string `json:"name"`
	Delta  int    `json:"delta"`
	Detail string `json:"detail"`
}

// AlertEnrichment stores automated triage evidence gathered for an alert.
type AlertEnrichment struct {
	AlertID        string                    `json:"alert_id"`
	RuleID         string                    `json:"rule_id,omitempty"`
	RemoteIP       string                    `json:"remote_ip,omitempty"`
	RemotePort     int                       `json:"remote_port,omitempty"`
	OriginalScore  int                       `json:"original_score,omitempty"`
	AdjustedScore  int                       `json:"adjusted_score,omitempty"`
	ActivityClass  string                    `json:"activity_class,omitempty"`
	VerdictHint    string                    `json:"verdict_hint,omitempty"` // "likely_fp" | "needs_review" | "likely_tp"
	Factors        []ContextScoreFactor      `json:"factors,omitempty"`
	IPReputation   *enrichment.IPReputation  `json:"ip_reputation,omitempty"`
	RDAP           *enrichment.RDAPInfo      `json:"rdap,omitempty"`
	WazuhContext   *wazuh.HostContextSummary `json:"wazuh_context,omitempty"`
	ProcessContext *ProcessContextSnapshot   `json:"process_context,omitempty"`
	ProcessInspect *ProcessInspectionResult  `json:"process_inspect,omitempty"`
	UpdatedAt      time.Time                 `json:"updated_at"`
}

type pendingInspect struct {
	alertID  string
	eventID  string
	queuedAt time.Time
}

// AlertEnrichmentStore holds bounded in-memory process snapshots, pending
// inspect_pid requests, and enriched alert records.
type AlertEnrichmentStore struct {
	mu          sync.RWMutex
	processes   map[string]ProcessContextSnapshot
	enrichments map[string]*AlertEnrichment
	byEventID   map[string]string // eventID -> alertID
	pending     map[string]pendingInspect
	rdapClient  *enrichment.RDAPClient
}

func NewAlertEnrichmentStore() *AlertEnrichmentStore {
	return &AlertEnrichmentStore{
		processes:   make(map[string]ProcessContextSnapshot),
		enrichments: make(map[string]*AlertEnrichment),
		byEventID:   make(map[string]string),
		pending:     make(map[string]pendingInspect),
		rdapClient:  enrichment.NewRDAPClient("", nil),
	}
}

func procCacheKey(hostID string, pid int) string {
	return fmt.Sprintf("%s|%d", hostID, pid)
}

func (s *AlertEnrichmentStore) RecordProcess(hostID string, p *pipeline.ProcessInfo) {
	if p == nil || p.PID <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.processes) >= maxCachedProcesses {
		cutoff := time.Now().Add(-30 * time.Minute)
		for k, v := range s.processes {
			if v.SeenAt.Before(cutoff) {
				delete(s.processes, k)
			}
		}
	}
	s.processes[procCacheKey(hostID, p.PID)] = ProcessContextSnapshot{
		PID:         p.PID,
		Name:        p.Name,
		Path:        p.Path,
		CommandLine: p.CommandLine,
		ParentPID:   p.PPID,
		ParentName:  p.ParentName,
		ParentPath:  p.ParentPath,
		User:        p.User,
		Hash:        p.Hash,
		SeenAt:      time.Now(),
	}
}

func (s *AlertEnrichmentStore) LookupProcess(hostID string, pid int) (ProcessContextSnapshot, bool) {
	if pid <= 0 {
		return ProcessContextSnapshot{}, false
	}
	s.mu.RLock()
	snap, ok := s.processes[procCacheKey(hostID, pid)]
	s.mu.RUnlock()
	return snap, ok
}

func (s *AlertEnrichmentStore) Ensure(alertID, eventID, ruleID, remoteIP string, remotePort, originalScore int) *AlertEnrichment {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.enrichments) >= maxAlertEnrichments {
		// Evict oldest entry best-effort.
		var oldestID string
		var oldestTime time.Time
		for id, e := range s.enrichments {
			if oldestID == "" || e.UpdatedAt.Before(oldestTime) {
				oldestID = id
				oldestTime = e.UpdatedAt
			}
		}
		if oldestID != "" {
			delete(s.enrichments, oldestID)
		}
	}
	e, ok := s.enrichments[alertID]
	if !ok {
		e = &AlertEnrichment{
			AlertID:       alertID,
			RuleID:        ruleID,
			RemoteIP:      remoteIP,
			RemotePort:    remotePort,
			OriginalScore: originalScore,
			AdjustedScore: originalScore,
			UpdatedAt:     time.Now(),
		}
		s.enrichments[alertID] = e
	}
	if eventID != "" {
		s.byEventID[eventID] = alertID
	}
	rescoreAlertEnrichment(e)
	return cloneEnrichment(e)
}

func (s *AlertEnrichmentStore) AttachProcessContext(alertID string, snap ProcessContextSnapshot) *AlertEnrichment {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.enrichments[alertID]
	if !ok {
		return nil
	}
	copySnap := snap
	e.ProcessContext = &copySnap
	e.UpdatedAt = time.Now()
	rescoreAlertEnrichment(e)
	return cloneEnrichment(e)
}

func (s *AlertEnrichmentStore) AttachIPReputation(alertID, eventID string, rep *enrichment.IPReputation) *AlertEnrichment {
	if rep == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	id := alertID
	if id == "" && eventID != "" {
		id = s.byEventID[eventID]
	}
	e, ok := s.enrichments[id]
	if !ok {
		return nil
	}
	e.IPReputation = rep
	e.UpdatedAt = time.Now()
	rescoreAlertEnrichment(e)
	return cloneEnrichment(e)
}

func (s *AlertEnrichmentStore) AttachRDAP(alertID string, info *enrichment.RDAPInfo) *AlertEnrichment {
	if info == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.enrichments[alertID]
	if !ok {
		return nil
	}
	e.RDAP = info
	e.UpdatedAt = time.Now()
	rescoreAlertEnrichment(e)
	return cloneEnrichment(e)
}

func (s *AlertEnrichmentStore) AttachWazuhContext(alertID string, ctx *wazuh.HostContextSummary) *AlertEnrichment {
	if ctx == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.enrichments[alertID]
	if !ok {
		return nil
	}
	copyVal := *ctx
	e.WazuhContext = &copyVal
	e.UpdatedAt = time.Now()
	return cloneEnrichment(e)
}

func (s *AlertEnrichmentStore) RegisterInspection(actionID, alertID, eventID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.pending) >= maxPendingInspections {
		cutoff := time.Now().Add(-5 * time.Minute)
		for id, p := range s.pending {
			if p.queuedAt.Before(cutoff) {
				delete(s.pending, id)
			}
		}
	}
	s.pending[actionID] = pendingInspect{alertID: alertID, eventID: eventID, queuedAt: time.Now()}
}

func (s *AlertEnrichmentStore) CompleteInspection(actionID string, success bool, rawMessage string) (*AlertEnrichment, bool) {
	s.mu.Lock()
	pend, ok := s.pending[actionID]
	if ok {
		delete(s.pending, actionID)
	}
	s.mu.Unlock()
	if !ok || !success || rawMessage == "" {
		return nil, ok
	}

	var parsed ProcessInspectionResult
	if err := json.Unmarshal([]byte(rawMessage), &parsed); err != nil {
		log.Printf("inspect_pid: invalid result payload for action %s: %v", actionID, err)
		return nil, true
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	e, exists := s.enrichments[pend.alertID]
	if !exists {
		return nil, true
	}
	e.ProcessInspect = &parsed
	e.UpdatedAt = time.Now()
	rescoreAlertEnrichment(e)
	return cloneEnrichment(e), true
}

func (s *AlertEnrichmentStore) Get(alertID string) *AlertEnrichment {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.enrichments[alertID]
	if !ok {
		return nil
	}
	return cloneEnrichment(e)
}

func cloneEnrichment(e *AlertEnrichment) *AlertEnrichment {
	if e == nil {
		return nil
	}
	cp := *e
	if len(e.Factors) > 0 {
		cp.Factors = append([]ContextScoreFactor(nil), e.Factors...)
	}
	return &cp
}

// rescoreAlertEnrichment computes a deterministic, explainable adjusted score
// and verdict hint without ever hiding the original rule score.
func rescoreAlertEnrichment(e *AlertEnrichment) {
	score := e.OriginalScore
	var factors []ContextScoreFactor

	var cmdline, exePath string
	var deletedExe, stdioSocket bool
	if e.ProcessInspect != nil && e.ProcessInspect.Alive {
		cmdline = e.ProcessInspect.CommandLine
		exePath = e.ProcessInspect.Exe
		deletedExe = e.ProcessInspect.DeletedExe
		stdioSocket = e.ProcessInspect.StdioSocket
	} else if e.ProcessContext != nil {
		cmdline = e.ProcessContext.CommandLine
		exePath = e.ProcessContext.Path
	}

	if stdioSocket {
		score += 30
		factors = append(factors, ContextScoreFactor{
			Name:   "stdio_socket_redirect",
			Delta:  +30,
			Detail: "stdin/stdout/stderr del proceso apuntan a un socket (indicador fuerte de reverse shell)",
		})
	}

	lowerCmd := strings.ToLower(cmdline)
	suspiciousCmd := strings.Contains(lowerCmd, "/dev/tcp/") || strings.Contains(lowerCmd, "/dev/udp/") ||
		strings.Contains(lowerCmd, "bash -i") || strings.Contains(lowerCmd, "sh -i") ||
		strings.Contains(lowerCmd, "nc -e") || strings.Contains(lowerCmd, "ncat -e")
	if suspiciousCmd {
		score += 25
		factors = append(factors, ContextScoreFactor{
			Name:   "suspicious_cmdline",
			Delta:  +25,
			Detail: "La línea de comandos contiene patrones típicos de shell inversa",
		})
	}

	lowerPath := strings.ToLower(exePath)
	normWinPath := strings.ReplaceAll(lowerPath, "/", `\`)
	if deletedExe || strings.HasPrefix(lowerPath, "/tmp/") || strings.HasPrefix(lowerPath, "/dev/shm/") {
		score += 20
		factors = append(factors, ContextScoreFactor{
			Name:   "suspicious_binary_location",
			Delta:  +20,
			Detail: "Ejecutable borrado en disco o ubicado en /tmp o /dev/shm",
		})
	}

	ipMalicious := e.IPReputation != nil && e.IPReputation.Score >= enrichment.MaliciousScore
	if e.ProcessInspect != nil && e.ProcessInspect.SignedChecked {
		if !e.ProcessInspect.SignedValid {
			score += 20
			factors = append(factors, ContextScoreFactor{
				Name:   "invalid_or_missing_signature",
				Delta:  +20,
				Detail: "El ejecutable no dispone de firma Authenticode o de catálogo válida",
			})
		} else if !stdioSocket && !suspiciousCmd && !ipMalicious {
			inWinSystem := strings.Contains(normWinPath, `\windows\system32\`) ||
				strings.Contains(normWinPath, `\windows\syswow64\`) ||
				strings.Contains(normWinPath, `\windows\winsxs\`) ||
				strings.Contains(normWinPath, `\windows\servicing\`)
			inProgramFiles := strings.Contains(normWinPath, `\program files\`) ||
				strings.Contains(normWinPath, `\program files (x86)\`)
			if pb.IsMicrosoftSigner(e.ProcessInspect.Signer) && inWinSystem {
				score -= 30
				factors = append(factors, ContextScoreFactor{
					Name:   "valid_microsoft_system_signature",
					Delta:  -30,
					Detail: fmt.Sprintf("Firma válida de Microsoft (%s) en ruta protegida del sistema", e.ProcessInspect.Signer),
				})
			} else if inProgramFiles {
				score -= 15
				factors = append(factors, ContextScoreFactor{
					Name:   "valid_authenticode_signature",
					Delta:  -15,
					Detail: fmt.Sprintf("Firma digital válida (%s) en Program Files", e.ProcessInspect.Signer),
				})
			}
		}
	}

	if e.IPReputation != nil {
		if e.IPReputation.Score >= enrichment.MaliciousScore {
			score += 25
			factors = append(factors, ContextScoreFactor{
				Name:   "ip_reputation_malicious",
				Delta:  +25,
				Detail: fmt.Sprintf("IP marcada como maliciosa (score %d)", e.IPReputation.Score),
			})
		} else if e.IPReputation.CommonService || e.IPReputation.KnownClean {
			score -= 25
			factors = append(factors, ContextScoreFactor{
				Name:   "ip_known_clean_service",
				Delta:  -25,
				Detail: "IP clasificada como servicio común legítimo o falso positivo conocido",
			})
		} else if len(e.IPReputation.Sources) > 0 && e.IPReputation.Score == 0 {
			score -= 10
			factors = append(factors, ContextScoreFactor{
				Name:   "ip_not_flagged",
				Delta:  -10,
				Detail: fmt.Sprintf("IP no reportada en %s", strings.Join(e.IPReputation.Sources, ", ")),
			})
		}
	}

	// Known noisy Sigma rule (Linux Reverse Shell Indicator, status: test) on HTTPS port 443.
	if e.RuleID == "83dcd9f6-9ca8-4af7-a16e-a1c7a6b51871" && e.RemotePort == 443 && !stdioSocket {
		score -= 15
		factors = append(factors, ContextScoreFactor{
			Name:   "noisy_rule_https_443",
			Delta:  -15,
			Detail: "Regla Sigma en estado test sin redirección stdio a socket hacia puerto 443 (HTTPS)",
		})
	}

	// Explicit live inspection confirming stdio descriptors do NOT point to a socket
	// weakens the classic reverse-shell hypothesis when no other strong indicator fires.
	if e.RuleID == "83dcd9f6-9ca8-4af7-a16e-a1c7a6b51871" &&
		e.ProcessInspect != nil && e.ProcessInspect.Alive && !e.ProcessInspect.StdioSocket &&
		!suspiciousCmd && !ipMalicious && !deletedExe {
		score -= 10
		factors = append(factors, ContextScoreFactor{
			Name:   "stdio_not_socket",
			Delta:  -10,
			Detail: "Inspección en vivo confirma que stdin/stdout/stderr no apuntan a un socket (stdio_socket=false)",
		})
	}

	// Pipeline classified the underlying event as legitimate activity.
	// For registry/* alerts, activity_class=legitimate is a contextual signal
	// only and must NOT reduce threat risk automatically without corroboration.
	invalidSig := e.ProcessInspect != nil && e.ProcessInspect.SignedChecked && !e.ProcessInspect.SignedValid
	if strings.EqualFold(e.ActivityClass, "legitimate") &&
		!suspiciousCmd && !ipMalicious && !deletedExe && !stdioSocket && !invalidSig {
		if strings.HasPrefix(e.RuleID, "registry/") {
			factors = append(factors, ContextScoreFactor{
				Name:   "activity_class_legitimate_contextual_only",
				Delta:  0,
				Detail: "activity_class=legitimate se registra como señal contextual en eventos de registro; no reduce el riesgo sin evidencia corroborante",
			})
		} else {
			score -= 20
			factors = append(factors, ContextScoreFactor{
				Name:   "activity_class_legitimate",
				Delta:  -20,
				Detail: "El pipeline clasificó el evento base como actividad legítima sin indicadores corroborantes de compromiso",
			})
		}
	}

	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	e.AdjustedScore = score
	e.Factors = factors

	switch {
	case score >= 75:
		e.VerdictHint = "likely_tp"
	case score <= 55:
		e.VerdictHint = "likely_fp"
	default:
		e.VerdictHint = "needs_review"
	}
}

// SetActivityClass records the pipeline's activity classification (e.g. "legitimate")
// on the alert enrichment record and recomputes the adjusted triage score.
func (s *AlertEnrichmentStore) SetActivityClass(alertID, cls string) {
	cls = strings.TrimSpace(cls)
	if alertID == "" || cls == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.enrichments[alertID]
	if !ok {
		return
	}
	e.ActivityClass = cls
	e.UpdatedAt = time.Now()
	rescoreAlertEnrichment(e)
}

// queueAutoInspect dispatches a read-only inspect_pid action to a connected agent
// when a high/critical alert includes a PID and auto-inspect is enabled.
func (s *Server) queueAutoInspect(hostID, alertID, eventID string, pid int, severity string) {
	if s.alertEnrichment == nil || s.streamManager == nil || pid <= 0 {
		return
	}
	if severity != "high" && severity != "critical" {
		return
	}
	if s.tiSettings != nil && !s.tiSettings.AutoInspectEnabled() {
		return
	}

	actionID := fmt.Sprintf("inspect_%d", time.Now().UnixNano())
	params, err := json.Marshal(map[string]string{
		"target_id": fmt.Sprintf("%d", pid),
		"pid":       fmt.Sprintf("%d", pid),
		"alert_id":  alertID,
	})
	if err != nil {
		return
	}
	s.alertEnrichment.RegisterInspection(actionID, alertID, eventID)
	err = s.streamManager.SendAction(hostID, &pb.Action{
		ActionId:   actionID,
		ActionType: "inspect_pid",
		Parameters: params,
		DryRun:     false,
		Reason:     "automated read-only triage context collection",
	})
	if err != nil {
		// Agent not connected or queue full; clear pending entry quietly.
		s.alertEnrichment.CompleteInspection(actionID, false, "")
	}
}

// queueRDAPLookup resolves RDAP and/or PTR metadata asynchronously and attaches it
// to the originating alert.
func (s *Server) queueRDAPLookup(alertID, ip string) {
	if s.alertEnrichment == nil || !enrichment.IsPublicIP(ip) {
		return
	}
	doRDAP, doRDNS := true, true
	if s.tiSettings != nil {
		doRDAP, doRDNS = s.tiSettings.RDAPOptions()
	}
	if !doRDAP && !doRDNS {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		info := s.alertEnrichment.rdapClient.Lookup(ctx, ip, doRDAP, doRDNS)
		if info != nil {
			s.alertEnrichment.AttachRDAP(alertID, info)
		}
	}()
}
