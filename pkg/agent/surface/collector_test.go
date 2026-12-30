package surface

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanSecretExposureMeta_NeverStoresValues(t *testing.T) {
	dir := t.TempDir()
	secretVal := "SUPER_SECRET_TOKEN_VALUE_12345"
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("API_KEY="+secretVal+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	findings := ScanSecretExposureMeta(dir)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].SecretKind != "dotenv" || findings[0].SHA256Prefix == "" {
		t.Fatalf("unexpected finding: %+v", findings[0])
	}
	if strings.Contains(findings[0].SHA256Prefix, secretVal) {
		t.Fatal("secret value leaked into fingerprint")
	}
}

func TestDiscoverMCPConfigs_ExtractsMetadataWithoutEnvSecrets(t *testing.T) {
	dir := t.TempDir()
	cfg := `{"mcpServers":{"filesystem":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem"],"env":{"API_TOKEN":"must-not-leak"}}}}`
	if err := os.WriteFile(filepath.Join(dir, "mcp.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	entries := DiscoverMCPConfigs(dir)
	if len(entries) != 1 || entries[0].Name != "filesystem" || entries[0].Kind != "mcp_server" {
		t.Fatalf("unexpected entries: %+v", entries)
	}
	if len(entries[0].RiskFlags) < 2 {
		t.Fatalf("expected has_env_vars and dynamic_runtime flags, got %v", entries[0].RiskFlags)
	}
}
