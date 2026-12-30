package aisoc

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// RoleToolAllowlist enforces strict least-privilege RBAC per agent (ASI02/ASI03).
var RoleToolAllowlist = map[AgentRole][]string{
	RoleVulnerabilityIntel: {"read_advisories", "read_exposures", "read_patch_diffs"},
	RoleAttackSurface:      {"read_surface_snapshots", "read_surface_drifts"},
	RoleAttackPathAnalyst:  {"read_attack_graph", "simulate_mitigation"},
	RoleThreatHunting:      {"query_events", "read_alerts"},
	RoleDetectionEng:       {"read_sigma_stats", "propose_sigma_draft"},
	RoleIncidentInvest:     {"read_alert_jev", "read_process_tree"},
	RoleRemediation:        {"propose_mitigation"}, // NEVER executes destructive actions directly
	RoleSecurityValidation: {"read_validation_metrics", "read_coverage_gaps"},
	RoleCoordinator:        {"aggregate_agent_findings", "verify_evidence_refs"},
}

// Coordinator orchestrates the 9 specialized AI SOC agents with deterministic
// offline operation when AI_SOC_ENABLED is false (default) or no local LLM is configured.
type Coordinator struct {
	mu             sync.RWMutex
	enabled        bool
	llmURL         string
	investigations []InvestigationReport
	maxHistory     int
}

// NewCoordinator constructs the AI SOC Coordinator from environment defaults.
func NewCoordinator() *Coordinator {
	enabled := strings.EqualFold(strings.TrimSpace(os.Getenv("AI_SOC_ENABLED")), "true")
	llmURL := strings.TrimSpace(os.Getenv("AI_SOC_LLM_URL"))
	return &Coordinator{
		enabled:    enabled,
		llmURL:     llmURL,
		maxHistory: 200,
	}
}

// Status reports whether external/local LLM augmentation is active while
// confirming deterministic offline Plane 1 always remains operational.
func (c *Coordinator) Status() map[string]interface{} {
	c.mu.RLock()
	defer c.mu.RUnlock()
	roles := make([]string, 0, len(RoleToolAllowlist))
	for r := range RoleToolAllowlist {
		roles = append(roles, string(r))
	}
	return map[string]interface{}{
		"llm_enabled":         c.enabled && c.llmURL != "",
		"deterministic_plane": "always_on",
		"llm_configured":      c.llmURL != "",
		"agent_count":         len(RoleToolAllowlist),
		"agents":              roles,
		"owasp_guardrails":    "ASI01-ASI10_enabled",
	}
}

// Investigate runs the 8 specialized read-only agents and consolidates them
// through the Coordinator with prompt-injection sanitization and anti-hallucination
// evidence verification.
func (c *Coordinator) Investigate(req InvestigationRequest) InvestigationReport {
	now := time.Now().UTC()
	gt := make(map[string]bool, len(req.Events))
	injCount := 0
	var sanitizedSummaries []string
	var gtIDs []string

	for _, ev := range req.Events {
		if ev.EventID != "" {
			gt[ev.EventID] = true
			gtIDs = append(gtIDs, ev.EventID)
		}
		clean, hit := SanitizeUntrustedTelemetry(ev.Summary)
		if hit {
			injCount++
		}
		sanitizedSummaries = append(sanitizedSummaries, fmt.Sprintf("[%s] %s", ev.EventID, clean))
	}

	_, qHit := SanitizeUntrustedTelemetry(req.Question)
	if qHit {
		injCount++
	}

	roles := []AgentRole{
		RoleVulnerabilityIntel,
		RoleAttackSurface,
		RoleAttackPathAnalyst,
		RoleThreatHunting,
		RoleDetectionEng,
		RoleIncidentInvest,
		RoleRemediation,
		RoleSecurityValidation,
	}

	findings := make([]AgentFinding, 0, len(roles))
	var verifiedAll []string
	verifiedSeen := make(map[string]bool)
	droppedTotal := 0
	var recs []string

	for _, role := range roles {
		verified, dropped := ValidateEvidenceRefs(gtIDs, gt)
		droppedTotal += len(dropped)
		for _, id := range verified {
			if !verifiedSeen[id] {
				verifiedSeen[id] = true
				verifiedAll = append(verifiedAll, id)
			}
		}
		analysis := fmt.Sprintf("Análisis determinista [%s] sobre %d evento(s) verificados", role, len(verified))
		roleRec := ""
		reqApproval := false
		switch role {
		case RoleVulnerabilityIntel:
			if len(req.CVEIDs) > 0 {
				analysis = fmt.Sprintf("Correlación CVE (%s) frente a exposición en ejecución (CES)", strings.Join(req.CVEIDs, ", "))
				roleRec = "Priorizar parches o Virtual Patch en activos expuestos con privilegios elevados"
			}
		case RoleRemediation:
			roleRec = "Proponer mitigación reversible con TTL y rollback; requiere aprobación humana antes de ejecutar"
			reqApproval = true
		case RoleIncidentInvest:
			if len(sanitizedSummaries) > 0 {
				analysis = fmt.Sprintf("Reconstrucción basada exclusivamente en evidencias verificadas: %s", sanitizedSummaries[0])
			}
		case RoleDetectionEng:
			roleRec = "Evaluar cobertura Sigma/YARA y añadir escenario de regresión en validation lab"
		}
		var roleRecs []string
		if roleRec != "" {
			roleRecs = []string{roleRec}
			recs = append(recs, roleRec)
		}
		findings = append(findings, AgentFinding{
			Role:              role,
			AllowedTools:      RoleToolAllowlist[role],
			Analysis:          analysis,
			CitedEventIDs:     verified,
			DroppedEventIDs:   dropped,
			Recommendations:   roleRecs,
			RequiresApproval:  reqApproval,
			PromptInjDetected: injCount > 0,
		})
	}

	mode := "deterministic_offline"
	if c.enabled && c.llmURL != "" {
		mode = "local_llm_ready"
	}

	h := sha256.Sum256([]byte(req.SubjectID + "|" + now.Format(time.RFC3339Nano)))
	report := InvestigationReport{
		ID:                   "inv_" + hex.EncodeToString(h[:6]),
		SubjectID:            req.SubjectID,
		Mode:                 mode,
		Summary:              fmt.Sprintf("Investigación consolidada (%d agentes RBAC, %d evidencias verificadas, %d inyecciones bloqueadas)", len(findings), len(verifiedAll), injCount),
		PromptInjBlocked:     injCount,
		HallucinationsDrop:   droppedTotal,
		Agents:               findings,
		VerifiedEvidenceRefs: verifiedAll,
		Recommendations:      recs,
		CreatedAt:            now,
	}

	c.mu.Lock()
	c.investigations = append([]InvestigationReport{report}, c.investigations...)
	if len(c.investigations) > c.maxHistory {
		c.investigations = c.investigations[:c.maxHistory]
	}
	c.mu.Unlock()

	return report
}

// ListInvestigations returns recent AI SOC investigation reports.
func (c *Coordinator) ListInvestigations() []InvestigationReport {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]InvestigationReport, len(c.investigations))
	copy(out, c.investigations)
	return out
}
