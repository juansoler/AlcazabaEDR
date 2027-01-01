package identity

import (
	"context"
	"time"
)

// IdentityEvent is a normalized authentication, Kerberos, MFA, or privilege event.
type IdentityEvent struct {
	ID            string    `json:"id"`
	Provider      string    `json:"provider"` // ad | entra | okta | gworkspace
	EventCode     string    `json:"event_code,omitempty"`
	Action        string    `json:"action"` // login_success | login_fail | krb_tgs | krb_asrep | ad_replication | mfa_deny | mfa_approve | role_grant
	User          string    `json:"user"`
	SourceIP      string    `json:"source_ip,omitempty"`
	TargetSPN     string    `json:"target_spn,omitempty"`
	Encryption    string    `json:"encryption,omitempty"` // e.g. 0x17 (RC4)
	GrantedRole   string    `json:"granted_role,omitempty"`
	Lat           float64   `json:"lat,omitempty"`
	Lon           float64   `json:"lon,omitempty"`
	HasGeo        bool      `json:"has_geo,omitempty"`
	ReplicationID string    `json:"replication_id,omitempty"`
	Timestamp     time.Time `json:"timestamp"`
}

// IdentityAlert represents a high-signal ITDR detection.
type IdentityAlert struct {
	ID          string    `json:"id"`
	RuleID      string    `json:"rule_id"`
	Title       string    `json:"title"`
	Severity    string    `json:"severity"` // medium | high | critical
	User        string    `json:"user"`
	Provider    string    `json:"provider"`
	SourceIP    string    `json:"source_ip,omitempty"`
	MITRE       string    `json:"mitre"`
	Description string    `json:"description"`
	Timestamp   time.Time `json:"timestamp"`
}

// IdentityRiskProfile tracks cumulative per-user risk across identity providers.
type IdentityRiskProfile struct {
	User          string    `json:"user"`
	RiskScore     int       `json:"risk_score"` // 0..100
	AlertsCount   int       `json:"alerts_count"`
	LastAlertRule string    `json:"last_alert_rule,omitempty"`
	LastIP        string    `json:"last_ip,omitempty"`
	SessionRevoke bool      `json:"session_revoked,omitempty"`
	MFARequired   bool      `json:"mfa_required,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// IdentityResponder connects ITDR to Entra ID / Okta / AD session control APIs.
type IdentityResponder interface {
	RevokeSession(ctx context.Context, user string) error
	DisableAccount(ctx context.Context, user string) error
	RequireMFA(ctx context.Context, user string) error
}
