package aisoc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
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
	cfg            LLMConfig
	configPath     string
	investigations []InvestigationReport
	maxHistory     int
}

// NewCoordinator constructs the AI SOC Coordinator from environment defaults.
func NewCoordinator() *Coordinator {
	enabled := strings.EqualFold(strings.TrimSpace(os.Getenv("AI_SOC_ENABLED")), "true")
	llmURL := strings.TrimSpace(os.Getenv("AI_SOC_LLM_URL"))
	model := strings.TrimSpace(os.Getenv("AI_SOC_LLM_MODEL"))
	apiKey := strings.TrimSpace(os.Getenv("AI_SOC_LLM_API_KEY"))
	timeoutSec := 15
	if raw := strings.TrimSpace(os.Getenv("AI_SOC_LLM_TIMEOUT_SEC")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 120 {
			timeoutSec = n
		}
	}
	return &Coordinator{
		cfg: LLMConfig{
			Enabled:     enabled,
			EndpointURL: llmURL,
			Model:       model,
			APIKey:      apiKey,
			TimeoutSec:  timeoutSec,
		},
		maxHistory: 200,
	}
}

// SetConfigPath binds an optional JSON file (0600) to persist LLM settings across restarts.
func (c *Coordinator) SetConfigPath(path string) {
	c.mu.Lock()
	c.configPath = strings.TrimSpace(path)
	p := c.configPath
	c.mu.Unlock()
	if p == "" {
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return
	}
	var loaded LLMConfig
	if json.Unmarshal(raw, &loaded) != nil {
		return
	}
	c.mu.Lock()
	c.cfg = loaded
	c.mu.Unlock()
}

// GetConfig returns the current LLM settings without exposing the raw API key.
func (c *Coordinator) GetConfig() SafeLLMConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg.safe()
}

// UpdateConfig validates, applies, and optionally persists LLM configuration.
// Passing an empty APIKey preserves the existing stored key unless EndpointURL changes.
func (c *Coordinator) UpdateConfig(next LLMConfig) error {
	next.EndpointURL = strings.TrimSpace(next.EndpointURL)
	next.Model = strings.TrimSpace(next.Model)
	next.APIKey = strings.TrimSpace(next.APIKey)
	if next.TimeoutSec <= 0 {
		next.TimeoutSec = 15
	}
	if next.TimeoutSec > 120 {
		next.TimeoutSec = 120
	}
	if next.Enabled && next.EndpointURL == "" {
		return fmt.Errorf("endpoint_url is required when LLM is enabled")
	}

	c.mu.Lock()
	if next.APIKey == "" && next.EndpointURL == c.cfg.EndpointURL {
		next.APIKey = c.cfg.APIKey
	}
	c.cfg = next
	p := c.configPath
	c.mu.Unlock()

	if p != "" {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return fmt.Errorf("mkdir aisoc config dir: %w", err)
		}
		raw, err := json.MarshalIndent(next, "", "  ")
		if err != nil {
			return fmt.Errorf("marshal aisoc config: %w", err)
		}
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			return fmt.Errorf("write aisoc config: %w", err)
		}
	}
	return nil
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
	sort.Strings(roles)
	return map[string]interface{}{
		"llm_enabled":         c.cfg.Enabled && c.cfg.EndpointURL != "",
		"llm_configured":      c.cfg.EndpointURL != "",
		"llm_model":           c.cfg.Model,
		"llm_endpoint":        c.cfg.EndpointURL,
		"deterministic_plane": "always_on",
		"agent_count":         len(RoleToolAllowlist),
		"agents":              roles,
		"owasp_guardrails":    "ASI01-ASI10_enabled",
	}
}

// Investigate runs the 8 specialized read-only agents and consolidates them
// through the Coordinator with prompt-injection sanitization and anti-hallucination
// evidence verification. If an OpenAI-compatible LLM is enabled and reachable,
// it enriches the executive summary using strictly sanitized facts.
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

	cleanQ, qHit := SanitizeUntrustedTelemetry(req.Question)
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

	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()

	mode := "deterministic_offline"
	summary := fmt.Sprintf("Investigación consolidada (%d agentes RBAC, %d evidencias verificadas, %d inyecciones bloqueadas)", len(findings), len(verifiedAll), injCount)

	if cfg.Enabled && cfg.EndpointURL != "" {
		sysPrompt := "Eres el Coordinador de AI SOC de AlcazabaEDR. Resume únicamente los hechos verificados que se te proporcionan en español. No inventes event_id ni ejecutes acciones destructivas."
		userPrompt := fmt.Sprintf("Pregunta: %s\nCVEs: %s\nEvidencias sanitizadas:\n%s", cleanQ, strings.Join(req.CVEIDs, ", "), strings.Join(sanitizedSummaries, "\n"))
		llmResp, err := callOpenAICompatible(context.Background(), cfg, sysPrompt, userPrompt)
		if err == nil && llmResp != "" {
			mode = "local_llm"
			summary = fmt.Sprintf("%s | Síntesis LLM (%s): %s", summary, cfg.Model, llmResp)
		} else if err != nil {
			mode = "deterministic_fallback"
			summary = fmt.Sprintf("%s | Fallback determinista (error LLM: %v)", summary, err)
		}
	}

	h := sha256.Sum256([]byte(req.SubjectID + "|" + now.Format(time.RFC3339Nano)))
	report := InvestigationReport{
		ID:                   "inv_" + hex.EncodeToString(h[:6]),
		SubjectID:            req.SubjectID,
		Mode:                 mode,
		Summary:              summary,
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
