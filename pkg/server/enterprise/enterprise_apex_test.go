package enterprise

import (
	"strings"
	"testing"
	"time"
)

func TestAuditChain_DetectsTampering(t *testing.T) {
	chain := NewHashChainedAuditLog()
	chain.Append("admin", "isolate", "WKSTN-01", "confirmed")
	chain.Append("analyst", "rollback", "WKSTN-01", "10 files")

	if ok, broken := chain.VerifyChain(); !ok || broken != 0 {
		t.Fatalf("expected intact audit chain, got ok=%v broken=%d", ok, broken)
	}

	// Simulate retroactive database tampering on entry #1.
	chain.entries[0].Action = "allow"
	if ok, broken := chain.VerifyChain(); ok || broken != 1 {
		t.Fatalf("expected tamper detection at seq 1, got ok=%v broken=%d", ok, broken)
	}
}

func TestMFAAndOIDC(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil || secret == "" {
		t.Fatalf("GenerateTOTPSecret failed: %v", err)
	}
	now := time.Now()
	code, err := ComputeTOTPCode(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyTOTPCode(secret, code, now) {
		t.Fatalf("expected valid TOTP code verification")
	}
	if VerifyTOTPCode(secret, "000000", now.Add(10*time.Minute)) {
		t.Fatalf("unexpected verification of expired code")
	}

	req, err := BuildOIDCPKCEAuthURL("https://idp.example.com/authorize", "sentinel-ui", "https://edr.example.com/cb")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(req.AuthURL, "code_challenge_method=S256") || req.CodeVerifier == "" {
		t.Fatalf("invalid PKCE auth request: %+v", req)
	}
}

func TestComplianceAndTenants(t *testing.T) {
	tm := NewTenantManager()
	_, err := tm.Upsert(Tenant{Name: "Acme Corp", MaxHosts: 500, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(tm.List()) != 2 {
		t.Fatalf("expected 2 tenants (default + Acme)")
	}
	scores := EvaluateCompliance(ComplianceSignals{
		MTLSEnabled: true, SigningEnabled: true, AntiTamperActive: true,
		RollbackEnabled: true, AuditChainIntact: true, ITDREnabled: true,
		SIEMEnabled: true, SOAREnabled: true, MFAEnabled: true, PostgresEnabled: true,
	})
	for _, s := range scores {
		if s.Score != 100 {
			t.Fatalf("expected 100%% for %s, got %d%% (gaps: %v)", s.Framework, s.Score, s.Gaps)
		}
	}
}
