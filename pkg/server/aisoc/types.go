package aisoc

import "time"

// AgentRole identifies each specialized RBAC-scoped AI SOC agent.
type AgentRole string

const (
	RoleVulnerabilityIntel AgentRole = "vulnerability_intelligence"
	RoleAttackSurface      AgentRole = "attack_surface"
	RoleAttackPathAnalyst  AgentRole = "attack_path_analyst"
	RoleThreatHunting      AgentRole = "threat_hunting"
	RoleDetectionEng       AgentRole = "detection_engineering"
	RoleIncidentInvest     AgentRole = "incident_investigation"
	RoleRemediation        AgentRole = "remediation"
	RoleSecurityValidation AgentRole = "security_validation"
	RoleCoordinator        AgentRole = "ai_soc_coordinator"
)

// GroundTruthEvent represents an immutable observed event/alert fed into an investigation.
type GroundTruthEvent struct {
	EventID  string `json:"event_id"`
	HostID   string `json:"host_id"`
	Summary  string `json:"summary"`
	Severity string `json:"severity"`
}

// InvestigationRequest is the read-only input handed to the multi-agent Coordinator.
type InvestigationRequest struct {
	SubjectID string             `json:"subject_id"`
	Question  string             `json:"question"`
	Events    []GroundTruthEvent `json:"events"`
	CVEIDs    []string           `json:"cve_ids,omitempty"`
}

// AgentFinding is the scoped output of a single specialized agent.
type AgentFinding struct {
	Role              AgentRole `json:"role"`
	AllowedTools      []string  `json:"allowed_tools"`
	Analysis          string    `json:"analysis"`
	CitedEventIDs     []string  `json:"cited_event_ids"`
	DroppedEventIDs   []string  `json:"dropped_event_ids,omitempty"`
	Recommendations   []string  `json:"recommendations"`
	RequiresApproval  bool      `json:"requires_approval"`
	PromptInjDetected bool      `json:"prompt_injection_detected,omitempty"`
}

// InvestigationReport is the Coordinator's consolidated, evidence-verified result.
type InvestigationReport struct {
	ID                   string         `json:"id"`
	SubjectID            string         `json:"subject_id"`
	Mode                 string         `json:"mode"` // deterministic_offline | local_llm
	Summary              string         `json:"summary"`
	PromptInjBlocked     int            `json:"prompt_injections_blocked"`
	HallucinationsDrop   int            `json:"hallucinations_dropped"`
	Agents               []AgentFinding `json:"agents"`
	VerifiedEvidenceRefs []string       `json:"verified_evidence_refs"`
	Recommendations      []string       `json:"recommendations"`
	CreatedAt            time.Time      `json:"created_at"`
}
