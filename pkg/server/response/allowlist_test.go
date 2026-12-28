package response

import (
	"path/filepath"
	"testing"
	"time"
)

func newTestAllowlistManager(t *testing.T, entries ...AllowlistEntry) *ResponseManager {
	t.Helper()
	rm := NewResponseManager(t.TempDir())
	for _, e := range entries {
		e.Enabled = true
		if err := rm.AddToAllowlist(e); err != nil {
			t.Fatalf("AddToAllowlist(%s): %v", e.Value, err)
		}
	}
	return rm
}

// El caso de uso real: tarea legítima de rclone hacia S3 marcada como falso
// positivo acotado. Otro proceso hacia el mismo dominio (exfiltración) o el
// mismo proceso hacia otro bucket NO quedan permitidos.
func TestIsAllowedCtx_ScopedDomainProcessBucket(t *testing.T) {
	rm := newTestAllowlistManager(t, AllowlistEntry{
		EntryType:   "domain",
		Value:       "s3.eu-north-1.amazonaws.com",
		Description: "dokploy backup rclone",
		ProcessName: "rclone",
		URLPrefix:   "https://s3.eu-north-1.amazonaws.com/backups-bucket/",
		HostID:      "debian13",
	})

	legit := AllowContext{
		ProcessName: "rclone",
		HostID:      "debian13",
		RawURL:      "https://s3.eu-north-1.amazonaws.com/backups-bucket/2026/12/full.tar.zst",
	}

	if ok, _ := rm.IsAllowedCtx("domain", "s3.eu-north-1.amazonaws.com", legit); !ok {
		t.Fatal("expected legit rclone upload on debian13 to backups-bucket to be allowed")
	}
	// Nombre base: el contexto puede traer la ruta completa del binario.
	legitWithFullPath := legit
	legitWithFullPath.ProcessName = "/usr/local/bin/rclone"
	if ok, _ := rm.IsAllowedCtx("domain", "s3.eu-north-1.amazonaws.com", legitWithFullPath); !ok {
		t.Fatal("expected basename process match (rclone) to be allowed")
	}

	// Otro proceso (exfiltración) hacia el mismo dominio: NO permitido.
	if ok, _ := rm.IsAllowedCtx("domain", "s3.eu-north-1.amazonaws.com", AllowContext{
		ProcessName: "curl",
		HostID:      "debian13",
		RawURL:      "https://s3.eu-north-1.amazonaws.com/backups-bucket/stolen.db",
	}); ok {
		t.Fatal("expected different process (curl) to NOT be allowed")
	}

	// Mismo proceso, bucket distinto: NO permitido.
	if ok, _ := rm.IsAllowedCtx("domain", "s3.eu-north-1.amazonaws.com", AllowContext{
		ProcessName: "rclone",
		HostID:      "debian13",
		RawURL:      "https://s3.eu-north-1.amazonaws.com/other-bucket/stolen.db",
	}); ok {
		t.Fatal("expected different bucket to NOT be allowed")
	}

	// Mismo proceso y bucket, otro endpoint: NO permitido.
	if ok, _ := rm.IsAllowedCtx("domain", "s3.eu-north-1.amazonaws.com", AllowContext{
		ProcessName: "rclone",
		HostID:      "win11",
		RawURL:      "https://s3.eu-north-1.amazonaws.com/backups-bucket/full.tar.zst",
	}); ok {
		t.Fatal("expected different host to NOT be allowed")
	}

	// Contexto vacío (llamadores legacy): una entrada acotada nunca se
	// degrada a coincidencia amplia.
	if ok, _ := rm.IsAllowed("domain", "s3.eu-north-1.amazonaws.com"); ok {
		t.Fatal("scoped entry must not match legacy zero-context lookup")
	}
}

func TestIsAllowedCtx_AccessKeyCondition(t *testing.T) {
	rm := newTestAllowlistManager(t, AllowlistEntry{
		EntryType:   "domain",
		Value:       "s3.eu-north-1.amazonaws.com",
		ProcessName: "rclone",
		AccessKey:   "AKIAIOSFODNN7EXAMPLE",
	})

	// La access key aparece en la línea de comandos (config inline de rclone).
	if ok, _ := rm.IsAllowedCtx("domain", "s3.eu-north-1.amazonaws.com", AllowContext{
		ProcessName: "rclone",
		CommandLine: "rclone copy /data :s3,provider=AWS,access_key_id=AKIAIOSFODNN7EXAMPLE,secret_access_key=xxx:backups-bucket",
	}); !ok {
		t.Fatal("expected command line containing access key to be allowed")
	}

	// La access key aparece en la URL presignada.
	if ok, _ := rm.IsAllowedCtx("url", "https://s3.eu-north-1.amazonaws.com/backups-bucket/f?X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20261212%2Feu-north-1%2Fs3%2Faws4_request", AllowContext{
		ProcessName: "rclone",
	}); !ok {
		t.Fatal("expected presigned URL containing access key to be allowed")
	}

	// Sin la access key en el contexto: NO permitido aunque el proceso case.
	if ok, _ := rm.IsAllowedCtx("domain", "s3.eu-north-1.amazonaws.com", AllowContext{
		ProcessName: "rclone",
		CommandLine: "rclone copy /data backups:",
	}); ok {
		t.Fatal("expected missing access key to NOT be allowed")
	}
}

func TestIsAllowedCtx_Expiry(t *testing.T) {
	exp := time.Now().Add(-time.Minute)
	rm := newTestAllowlistManager(t, AllowlistEntry{
		EntryType: "domain",
		Value:     "expired.example",
		ExpiresAt: &exp,
	})
	if ok, _ := rm.IsAllowed("domain", "expired.example"); ok {
		t.Fatal("expected expired entry to NOT match")
	}

	future := time.Now().Add(time.Hour)
	rm2 := newTestAllowlistManager(t, AllowlistEntry{
		EntryType: "domain",
		Value:     "valid.example",
		ExpiresAt: &future,
	})
	if ok, _ := rm2.IsAllowed("domain", "valid.example"); !ok {
		t.Fatal("expected non-expired entry to match")
	}
}

func TestIsAllowedCtx_URLScopedEntryRequiresPrefix(t *testing.T) {
	rm := newTestAllowlistManager(t, AllowlistEntry{
		EntryType: "domain",
		Value:     "s3.eu-north-1.amazonaws.com",
		URLPrefix: "https://s3.eu-north-1.amazonaws.com/backups-bucket/",
	})
	// Dentro del prefijo: permitido (el propio valor consultado sirve de
	// RawURL cuando el llamador no aporta uno más completo).
	if ok, _ := rm.IsAllowedCtx("url", "https://s3.eu-north-1.amazonaws.com/backups-bucket/a/b", AllowContext{}); !ok {
		t.Fatal("expected URL within prefix to be allowed")
	}
	if ok, _ := rm.IsAllowedCtx("url", "https://s3.eu-north-1.amazonaws.com/elsewhere/x", AllowContext{
		RawURL: "https://s3.eu-north-1.amazonaws.com/elsewhere/x",
	}); ok {
		t.Fatal("expected URL outside prefix to NOT be allowed")
	}
}

func TestProcessNameMatches_Basename(t *testing.T) {
	if !processNameMatches(filepath.Join("usr", "local", "bin", "rclone"), "rclone") {
		t.Fatal("expected basename match")
	}
	if !processNameMatches("RCLONE", "rclone") {
		t.Fatal("expected case-insensitive match")
	}
	if processNameMatches("rclone-config", "rclone") {
		t.Fatal("did not expect prefix-only match")
	}
}

func TestShouldSuppressAlert_ScopedExclusionsAndSafetyGuardrails(t *testing.T) {
	rm := NewResponseManager(t.TempDir())
	exp := time.Now().Add(2 * time.Hour)

	// 1. Add two distinct scoped exclusions for the same indicator on different hosts
	if err := rm.AddToAllowlist(AllowlistEntry{
		EntryType:   "file_hash",
		Value:       "2222222222222222222222222222222222222222222222222222222222222222",
		Description: "Nightly log rotation on SRV-LOG-01",
		HostID:      "SRV-LOG-01",
		ProcessName: "powershell.exe",
		ExpiresAt:   &exp,
	}); err != nil {
		t.Fatal(err)
	}
	if err := rm.AddToAllowlist(AllowlistEntry{
		EntryType:   "file_hash",
		Value:       "2222222222222222222222222222222222222222222222222222222222222222",
		Description: "Nightly log rotation on SRV-LOG-02",
		HostID:      "SRV-LOG-02",
		ProcessName: "pwsh.exe",
		ExpiresAt:   &exp,
	}); err != nil {
		t.Fatal(err)
	}
	entries, err := rm.LoadAllowlist()
	if err != nil || len(entries) != 2 {
		t.Fatalf("expected 2 distinct scoped entries to coexist, got %d (err=%v)", len(entries), err)
	}

	// Matching host + process + hash -> suppressed
	if ok, _ := rm.ShouldSuppressAlert("edr-001", "high", AllowContext{
		HostID:      "SRV-LOG-01",
		ProcessName: "powershell.exe",
		SHA256:      "2222222222222222222222222222222222222222222222222222222222222222",
	}); !ok {
		t.Fatal("expected matching scoped exclusion to suppress alert")
	}

	// Different host -> NOT suppressed
	if ok, _ := rm.ShouldSuppressAlert("edr-001", "high", AllowContext{
		HostID:      "WS-FINANCE-09",
		ProcessName: "powershell.exe",
		SHA256:      "2222222222222222222222222222222222222222222222222222222222222222",
	}); ok {
		t.Fatal("scoped exclusion must NOT apply to a different host")
	}

	// 2. Guardrail: unscoped process_name entry must NEVER suppress alerts
	if err := rm.AddToAllowlist(AllowlistEntry{
		EntryType:   "process_name",
		Value:       "powershell.exe",
		Description: "Dangerously broad unscoped process exclusion",
	}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := rm.ShouldSuppressAlert("edr-001", "high", AllowContext{
		HostID:      "WS-01",
		ProcessName: "powershell.exe",
	}); ok {
		t.Fatal("unscoped process_name exclusion must be rejected by safety guardrail")
	}
}

func TestGenerateScoreBreakdown_SumsToExactScore(t *testing.T) {
	parts := GenerateScoreBreakdown(85, "ransomware", []string{"sha256:abc", "ip:198.51.100.10"})
	sum := 0
	weightSum := 0
	for _, p := range parts {
		sum += p.Value
		weightSum += p.Weight
	}
	if sum != 85 || weightSum != 100 {
		t.Fatalf("expected breakdown values=85 and weights=100, got sum=%d weights=%d (%+v)", sum, weightSum, parts)
	}
}

func TestShouldSuppressAlert_MeshAgentNetworkRuleScope(t *testing.T) {
	const ruleID = "83dcd9f6-9ca8-4af7-a16e-a1c7a6b51871"
	rm := newTestAllowlistManager(t, AllowlistEntry{
		EntryType:   "ip",
		Value:       "57.129.98.79",
		RemotePort:  443,
		HostID:      "debian13",
		RuleID:      ruleID,
		ProcessName: "bash",
		ParentName:  "meshagent",
		Description: "MeshAgent legitimate shell session to MeshCentral",
	})

	matching := AllowContext{
		HostID:      "debian13",
		RuleID:      ruleID,
		ProcessName: "/usr/bin/bash",
		ParentName:  "/usr/local/mesh_services/meshagent/meshagent",
		RemoteIP:    "57.129.98.79",
		RemotePort:  443,
	}
	if ok, _ := rm.ShouldSuppressAlert(ruleID, "critical", matching); !ok {
		t.Fatal("expected exact meshagent -> bash -> 57.129.98.79:443 match to suppress")
	}

	// Different parent (e.g. sshd or empty): must NOT suppress.
	diffParent := matching
	diffParent.ParentName = "sshd"
	if ok, _ := rm.ShouldSuppressAlert(ruleID, "critical", diffParent); ok {
		t.Fatal("expected different parent (sshd) to NOT suppress")
	}
	emptyParent := matching
	emptyParent.ParentName = ""
	if ok, _ := rm.ShouldSuppressAlert(ruleID, "critical", emptyParent); ok {
		t.Fatal("expected empty parent to NOT suppress")
	}

	// Different port: must NOT suppress.
	diffPort := matching
	diffPort.RemotePort = 4444
	if ok, _ := rm.ShouldSuppressAlert(ruleID, "critical", diffPort); ok {
		t.Fatal("expected different port (4444) to NOT suppress")
	}

	// Different host: must NOT suppress.
	diffHost := matching
	diffHost.HostID = "win11"
	if ok, _ := rm.ShouldSuppressAlert(ruleID, "critical", diffHost); ok {
		t.Fatal("expected different host to NOT suppress")
	}

	// Different IP: must NOT suppress.
	diffIP := matching
	diffIP.RemoteIP = "1.2.3.4"
	if ok, _ := rm.ShouldSuppressAlert(ruleID, "critical", diffIP); ok {
		t.Fatal("expected different IP to NOT suppress")
	}

	// Different rule: must NOT suppress.
	if ok, _ := rm.ShouldSuppressAlert("other-rule", "critical", matching); ok {
		t.Fatal("expected different rule to NOT suppress")
	}

	// Scoped entry_type="rule" with parent_name + process_name + host_id.
	rmRule := newTestAllowlistManager(t, AllowlistEntry{
		EntryType:   "rule",
		Value:       ruleID,
		HostID:      "debian13",
		ProcessName: "bash",
		ParentName:  "meshagent",
	})
	if ok, _ := rmRule.ShouldSuppressAlert(ruleID, "critical", matching); !ok {
		t.Fatal("expected scoped rule exclusion to suppress matching alert")
	}
	if ok, _ := rmRule.ShouldSuppressAlert(ruleID, "critical", diffParent); ok {
		t.Fatal("expected scoped rule exclusion to NOT suppress different parent")
	}
	if ok, _ := rmRule.ShouldSuppressAlert(ruleID, "critical", diffHost); ok {
		t.Fatal("expected scoped rule exclusion to NOT suppress different host")
	}
}
