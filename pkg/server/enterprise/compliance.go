package enterprise

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"
)

// Tenant isolates MSSP / multi-org fleets with per-tenant host quotas.
type Tenant struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	MaxHosts  int       `json:"max_hosts"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
}

// TenantManager manages multi-tenant organizations.
type TenantManager struct {
	mu      sync.RWMutex
	tenants map[string]Tenant
}

// NewTenantManager initializes a TenantManager with the default root tenant.
func NewTenantManager() *TenantManager {
	return &TenantManager{
		tenants: map[string]Tenant{
			"default": {ID: "default", Name: "Default Organization", MaxHosts: 10000, Enabled: true, CreatedAt: time.Now().UTC()},
		},
	}
}

// Upsert validates and creates/updates a tenant.
func (tm *TenantManager) Upsert(t Tenant) (Tenant, error) {
	if strings.TrimSpace(t.Name) == "" {
		return Tenant{}, errors.New("tenant name is required")
	}
	if t.ID == "" {
		sum := sha256.Sum256([]byte(t.Name + time.Now().Format(time.RFC3339Nano)))
		t.ID = "ten_" + hex.EncodeToString(sum[:5])
	}
	if t.MaxHosts <= 0 {
		t.MaxHosts = 100
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now().UTC()
	}
	tm.mu.Lock()
	defer tm.mu.Unlock()
	tm.tenants[t.ID] = t
	return t, nil
}

// List returns all tenants sorted by ID.
func (tm *TenantManager) List() []Tenant {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	out := make([]Tenant, 0, len(tm.tenants))
	for _, t := range tm.tenants {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ComplianceSignals reflects live platform security controls used for scoring.
type ComplianceSignals struct {
	MTLSEnabled      bool `json:"mtls_enabled"`
	SigningEnabled   bool `json:"signing_enabled"`
	AntiTamperActive bool `json:"anti_tamper_active"`
	RollbackEnabled  bool `json:"rollback_enabled"`
	AuditChainIntact bool `json:"audit_chain_intact"`
	ITDREnabled      bool `json:"itdr_enabled"`
	SIEMEnabled      bool `json:"siem_enabled"`
	SOAREnabled      bool `json:"soar_enabled"`
	MFAEnabled       bool `json:"mfa_enabled"`
	PostgresEnabled  bool `json:"postgres_enabled"`
}

// FrameworkScore reports automated readiness for a regulatory framework.
type FrameworkScore struct {
	Framework string   `json:"framework"` // ISO 27001 | ENS Alto | NIS2 | SOC2 | PCI-DSS
	Score     int      `json:"score"`     // 0..100
	Passed    int      `json:"passed"`
	Total     int      `json:"total"`
	Gaps      []string `json:"gaps,omitempty"`
}

// EvaluateCompliance computes automated compliance scorecards from live signals.
func EvaluateCompliance(s ComplianceSignals) []FrameworkScore {
	type check struct {
		ok  bool
		gap string
	}
	eval := func(name string, checks []check) FrameworkScore {
		passed := 0
		var gaps []string
		for _, c := range checks {
			if c.ok {
				passed++
			} else {
				gaps = append(gaps, c.gap)
			}
		}
		score := 0
		if len(checks) > 0 {
			score = passed * 100 / len(checks)
		}
		return FrameworkScore{Framework: name, Score: score, Passed: passed, Total: len(checks), Gaps: gaps}
	}

	return []FrameworkScore{
		eval("ISO 27001", []check{
			{s.MTLSEnabled, "Enable mTLS transport encryption"},
			{s.AuditChainIntact, "Ensure hash-chained audit integrity"},
			{s.SIEMEnabled, "Enable S-KQL SIEM monitoring"},
			{s.ITDREnabled, "Enable Identity Threat Detection (ITDR)"},
			{s.MFAEnabled, "Enable TOTP MFA enforcement"},
			{s.RollbackEnabled, "Enable ransomware rollback vault"},
		}),
		eval("ENS (Alto)", []check{
			{s.MTLSEnabled, "Cifrado mutuo mTLS obligatorio"},
			{s.SigningEnabled, "Activar firma criptográfica Ed25519"},
			{s.AntiTamperActive, "Activar protección anti-tamper"},
			{s.AuditChainIntact, "Integridad de cadena de auditoría"},
			{s.SIEMEnabled, "Correlación y hunting SIEM activo"},
			{s.SOAREnabled, "Respuesta automatizada SOAR con cuatro ojos"},
		}),
		eval("NIS2", []check{
			{s.SIEMEnabled, "Continuous detection & logging"},
			{s.SOAREnabled, "Rapid incident containment playbooks"},
			{s.RollbackEnabled, "Business continuity / ransomware rollback"},
			{s.ITDREnabled, "Supply-chain & identity protection"},
			{s.SigningEnabled, "Cryptographic update verification"},
		}),
		eval("SOC2", []check{
			{s.AuditChainIntact, "Immutable audit trail"},
			{s.MFAEnabled, "Strong access controls / MFA"},
			{s.MTLSEnabled, "Encrypted transit (mTLS)"},
			{s.PostgresEnabled, "Durable metadata persistence"},
			{s.AntiTamperActive, "Endpoint integrity monitoring"},
		}),
		eval("PCI-DSS", []check{
			{s.MTLSEnabled, "Strong cryptography in transit"},
			{s.AuditChainIntact, "Tamper-evident audit logs"},
			{s.AntiTamperActive, "File & agent integrity protection"},
			{s.SIEMEnabled, "Centralized log review"},
			{s.MFAEnabled, "Multi-factor authentication"},
		}),
	}
}
