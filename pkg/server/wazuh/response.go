package wazuh

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
)

const maxAuditRecords = 500

// CoordinatedActionRequest describes a response action orchestrated across AlcazabaEDR and/or Wazuh.
type CoordinatedActionRequest struct {
	HostID         string   `json:"host_id"`
	WazuhAgentID   string   `json:"wazuh_agent_id,omitempty"`
	IncidentID     string   `json:"incident_id,omitempty"`
	AlertID        string   `json:"alert_id,omitempty"`
	TargetPlatform string   `json:"target_platform"` // "alcazaba" | "wazuh" | "both"
	Action         string   `json:"action"`          // terminate, quarantine, isolate, unisolate, block, wazuh_active_response
	TargetID       string   `json:"target_id"`
	TargetType     string   `json:"target_type"`
	WazuhCommand   string   `json:"wazuh_command,omitempty"`
	WazuhArguments []string `json:"wazuh_arguments,omitempty"`
	Reason         string   `json:"reason"`
	Confirmed      bool     `json:"confirmed"`
	SourcePlatform string   `json:"source_platform,omitempty"`
	RequestedBy    string   `json:"-"`
}

// ActionAuditRecord captures full traceability for every simulated or executed coordinated action.
type ActionAuditRecord struct {
	AuditID        string    `json:"audit_id"`
	IncidentID     string    `json:"incident_id,omitempty"`
	AlertID        string    `json:"alert_id,omitempty"`
	RequestedBy    string    `json:"requested_by"`
	SourcePlatform string    `json:"source_platform"`
	TargetPlatform string    `json:"target_platform"`
	HostID         string    `json:"host_id"`
	WazuhAgentID   string    `json:"wazuh_agent_id,omitempty"`
	Action         string    `json:"action"`
	TargetID       string    `json:"target_id"`
	DryRun         bool      `json:"dry_run"`
	Confirmed      bool      `json:"confirmed"`
	Status         string    `json:"status"` // "dry_run" | "completed" | "failed" | "duplicate" | "rejected"
	Message        string    `json:"message"`
	CreatedAt      time.Time `json:"created_at"`
}

// AlcazabaActionExecutor is the callback wired by cmd/server to ResponseServer.
type AlcazabaActionExecutor func(ctx context.Context, req CoordinatedActionRequest) (status, message string)

// ResponseCoordinator enforces dry-run defaults, confirmation, deduplication, and audit logging.
type ResponseCoordinator struct {
	mu           sync.Mutex
	recentKeys   map[string]time.Time
	auditLog     []ActionAuditRecord
	dedupWindow  time.Duration
	alcazabaExec AlcazabaActionExecutor
}

func NewResponseCoordinator() *ResponseCoordinator {
	return &ResponseCoordinator{
		recentKeys:  make(map[string]time.Time),
		dedupWindow: 60 * time.Second,
	}
}

func (rc *ResponseCoordinator) SetAlcazabaExecutor(fn AlcazabaActionExecutor) {
	rc.mu.Lock()
	rc.alcazabaExec = fn
	rc.mu.Unlock()
}

func (rc *ResponseCoordinator) Execute(ctx context.Context, cfg Config, mapper *HostMapper, req CoordinatedActionRequest) ActionAuditRecord {
	now := time.Now().UTC()
	req.TargetPlatform = strings.ToLower(strings.TrimSpace(req.TargetPlatform))
	if req.TargetPlatform == "" {
		req.TargetPlatform = "alcazaba"
	}
	req.Action = strings.ToLower(strings.TrimSpace(req.Action))
	req.HostID = strings.TrimSpace(req.HostID)
	req.WazuhAgentID = strings.TrimSpace(req.WazuhAgentID)
	if req.SourcePlatform == "" {
		req.SourcePlatform = "alcazaba_ui"
	}
	if req.RequestedBy == "" {
		req.RequestedBy = "operator"
	}

	if req.WazuhAgentID == "" && mapper != nil && req.HostID != "" {
		req.WazuhAgentID = mapper.LookupWazuhAgentID(req.HostID)
	}

	rec := ActionAuditRecord{
		AuditID:        fmt.Sprintf("wact_%d", now.UnixNano()),
		IncidentID:     req.IncidentID,
		AlertID:        req.AlertID,
		RequestedBy:    req.RequestedBy,
		SourcePlatform: req.SourcePlatform,
		TargetPlatform: req.TargetPlatform,
		HostID:         req.HostID,
		WazuhAgentID:   req.WazuhAgentID,
		Action:         req.Action,
		TargetID:       req.TargetID,
		DryRun:         !req.Confirmed,
		Confirmed:      req.Confirmed,
		CreatedAt:      now,
	}

	if req.HostID == "" && req.WazuhAgentID == "" {
		rec.Status = "rejected"
		rec.Message = "unambiguous host_id or wazuh_agent_id is required"
		return rc.record(rec)
	}
	if req.Action == "" {
		rec.Status = "rejected"
		rec.Message = "action is required"
		return rc.record(rec)
	}

	// Default simulation mode for all destructive or remote actions.
	if !req.Confirmed {
		rec.Status = "dry_run"
		rec.Message = fmt.Sprintf("Simulation (dry-run): %s on target %q (host=%s, wazuh_agent=%s, platform=%s). Set confirmed=true to execute.",
			req.Action, req.TargetID, req.HostID, req.WazuhAgentID, req.TargetPlatform)
		return rc.record(rec)
	}

	// Prevent duplicate dispatches inside the dedup window.
	dedupKey := strings.ToLower(fmt.Sprintf("%s|%s|%s|%s|%s", req.TargetPlatform, req.HostID, req.WazuhAgentID, req.Action, req.TargetID))
	if !rc.reserveKey(dedupKey, now) {
		rec.Status = "duplicate"
		rec.Message = "duplicate action suppressed within 60s safety window"
		return rc.record(rec)
	}

	var statuses []string
	var messages []string
	failed := false

	if req.TargetPlatform == "alcazaba" || req.TargetPlatform == "both" {
		rc.mu.Lock()
		execFn := rc.alcazabaExec
		rc.mu.Unlock()
		if execFn == nil {
			failed = true
			messages = append(messages, "alcazaba: executor not wired")
		} else {
			st, msg := execFn(ctx, req)
			statuses = append(statuses, "alcazaba="+st)
			messages = append(messages, "alcazaba: "+msg)
			if st != "completed" && st != "sent" {
				failed = true
			}
		}
	}

	if req.TargetPlatform == "wazuh" || req.TargetPlatform == "both" {
		if !cfg.ActiveResponseEnabled {
			failed = true
			messages = append(messages, "wazuh: active response is disabled in integration settings")
		} else if !cfg.ManagerEnabled || strings.TrimSpace(cfg.ManagerURL) == "" {
			failed = true
			messages = append(messages, "wazuh: manager API is not configured")
		} else if req.WazuhAgentID == "" {
			failed = true
			messages = append(messages, "wazuh: no mapped wazuh_agent_id for this host")
		} else {
			cmd := strings.TrimSpace(req.WazuhCommand)
			if cmd == "" {
				cmd = defaultWazuhCommand(req.Action)
			}
			if cmd == "" {
				failed = true
				messages = append(messages, fmt.Sprintf("wazuh: no compatible active response command for action %q", req.Action))
			} else {
				mc, err := NewManagerClient(cfg)
				if err != nil {
					failed = true
					messages = append(messages, "wazuh: "+err.Error())
				} else {
					msg, err := mc.ExecuteActiveResponse(ctx, req.WazuhAgentID, cmd, req.WazuhArguments, false)
					if err != nil {
						failed = true
						messages = append(messages, "wazuh: "+RedactSecrets(err.Error(), cfg.ManagerPassword))
					} else {
						statuses = append(statuses, "wazuh=completed")
						messages = append(messages, "wazuh: "+msg)
					}
				}
			}
		}
	}

	if failed {
		rec.Status = "failed"
	} else {
		rec.Status = "completed"
	}
	if len(statuses) > 0 {
		rec.Message = strings.Join(messages, " | ")
	} else {
		rec.Message = strings.Join(messages, " | ")
	}
	return rc.record(rec)
}

func (rc *ResponseCoordinator) reserveKey(key string, now time.Time) bool {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if last, ok := rc.recentKeys[key]; ok && now.Sub(last) < rc.dedupWindow {
		return false
	}
	if len(rc.recentKeys) > 1024 {
		for k, ts := range rc.recentKeys {
			if now.Sub(ts) >= rc.dedupWindow {
				delete(rc.recentKeys, k)
			}
		}
	}
	rc.recentKeys[key] = now
	return true
}

func (rc *ResponseCoordinator) record(rec ActionAuditRecord) ActionAuditRecord {
	rc.mu.Lock()
	rc.auditLog = append([]ActionAuditRecord{rec}, rc.auditLog...)
	if len(rc.auditLog) > maxAuditRecords {
		rc.auditLog = rc.auditLog[:maxAuditRecords]
	}
	rc.mu.Unlock()
	return rec
}

func (rc *ResponseCoordinator) ListAudit() []ActionAuditRecord {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	out := make([]ActionAuditRecord, len(rc.auditLog))
	copy(out, rc.auditLog)
	return out
}

func defaultWazuhCommand(action string) string {
	switch action {
	case "block":
		return "firewall-drop0"
	case "wazuh_active_response":
		return ""
	default:
		return ""
	}
}
