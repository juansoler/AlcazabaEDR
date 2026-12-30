package surface

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"sentinel/pkg/agent/collectors"
)

// PortExposure describes a passive listening socket on the endpoint.
type PortExposure struct {
	Protocol    string `json:"protocol"`
	LocalAddr   string `json:"local_addr"`
	LocalPort   int    `json:"local_port"`
	PID         int    `json:"pid,omitempty"`
	ProcessName string `json:"process_name,omitempty"`
	External    bool   `json:"external"`
}

// CertMetadata stores public X.509 certificate metadata only (never private keys).
type CertMetadata struct {
	Path      string    `json:"path"`
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	NotAfter  time.Time `json:"not_after"`
	DaysLeft  int       `json:"days_left"`
	IsExpired bool      `json:"is_expired"`
}

// SecretExposureMeta records only metadata & a non-reversible SHA-256 fingerprint.
// Secret VALUES are NEVER stored or transmitted.
type SecretExposureMeta struct {
	FilePath      string `json:"file_path"`
	SecretKind    string `json:"secret_kind"`
	SHA256Prefix  string `json:"sha256_prefix"`
	FileMode      string `json:"file_mode"`
	WorldReadable bool   `json:"world_readable"`
}

// AIAgentMCPEntry describes discovered local AI agents or MCP servers.
type AIAgentMCPEntry struct {
	Name       string   `json:"name"`
	Kind       string   `json:"kind"` // mcp_server | agent_config
	ConfigPath string   `json:"config_path,omitempty"`
	Command    string   `json:"command,omitempty"`
	RiskFlags  []string `json:"risk_flags,omitempty"`
}

// HostSnapshot is the passive Attack Surface snapshot reported by an agent.
type HostSnapshot struct {
	HostID     string               `json:"host_id"`
	OS         string               `json:"os"`
	CapturedAt time.Time            `json:"captured_at"`
	Ports      []PortExposure       `json:"ports,omitempty"`
	Certs      []CertMetadata       `json:"certs,omitempty"`
	Secrets    []SecretExposureMeta `json:"secrets,omitempty"`
	AIAgents   []AIAgentMCPEntry    `json:"ai_agents,omitempty"`
}

// CollectSnapshot gathers passive exposure metadata on the current host.
func CollectSnapshot(hostID string) HostSnapshot {
	snap := HostSnapshot{
		HostID:     hostID,
		OS:         runtime.GOOS,
		CapturedAt: time.Now().UTC(),
	}
	if ports, err := collectors.SnapshotListeningPorts(); err == nil {
		for _, p := range ports {
			ext := p.LocalAddress == "0.0.0.0" || p.LocalAddress == "::" || p.LocalAddress == "*"
			snap.Ports = append(snap.Ports, PortExposure{
				Protocol:    p.Protocol,
				LocalAddr:   p.LocalAddress,
				LocalPort:   p.LocalPort,
				PID:         p.PID,
				ProcessName: p.ProcessName,
				External:    ext,
			})
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		snap.Secrets = append(snap.Secrets, ScanSecretExposureMeta(home)...)
		snap.AIAgents = append(snap.AIAgents, DiscoverMCPConfigs(home)...)
	}
	return snap
}

// ScanSecretExposureMeta inspects common credential/config paths under rootDir
// and emits ONLY metadata and a short SHA-256 fingerprint (never secret contents).
func ScanSecretExposureMeta(rootDir string) []SecretExposureMeta {
	candidates := []struct {
		rel  string
		kind string
	}{
		{".env", "dotenv"},
		{filepath.Join(".ssh", "id_rsa"), "ssh_private_key"},
		{filepath.Join(".ssh", "id_ed25519"), "ssh_private_key"},
		{filepath.Join(".aws", "credentials"), "aws_credentials"},
		{filepath.Join(".kube", "config"), "kubeconfig"},
	}
	var out []SecretExposureMeta
	for _, c := range candidates {
		full := filepath.Join(rootDir, c.rel)
		info, err := os.Stat(full)
		if err != nil || info.IsDir() || info.Size() == 0 {
			continue
		}
		h := sha256.Sum256([]byte(full + "|" + info.ModTime().UTC().Format(time.RFC3339Nano)))
		mode := info.Mode().Perm()
		out = append(out, SecretExposureMeta{
			FilePath:      full,
			SecretKind:    c.kind,
			SHA256Prefix:  hex.EncodeToString(h[:8]),
			FileMode:      mode.String(),
			WorldReadable: runtime.GOOS != "windows" && mode&0o004 != 0,
		})
	}
	return out
}

// InspectCertFile reads a public PEM certificate file and returns metadata only.
func InspectCertFile(path string) (CertMetadata, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return CertMetadata{}, false
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return CertMetadata{}, false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return CertMetadata{}, false
	}
	now := time.Now().UTC()
	days := int(cert.NotAfter.Sub(now).Hours() / 24)
	return CertMetadata{
		Path:      path,
		Subject:   cert.Subject.String(),
		Issuer:    cert.Issuer.String(),
		NotAfter:  cert.NotAfter.UTC(),
		DaysLeft:  days,
		IsExpired: now.After(cert.NotAfter),
	}, true
}

// DiscoverMCPConfigs passively discovers MCP server declarations under rootDir
// (e.g. .cursor/mcp.json, .config/claude/claude_desktop_config.json) without
// extracting environment secrets.
func DiscoverMCPConfigs(rootDir string) []AIAgentMCPEntry {
	paths := []string{
		filepath.Join(rootDir, ".cursor", "mcp.json"),
		filepath.Join(rootDir, ".config", "claude", "claude_desktop_config.json"),
		filepath.Join(rootDir, "mcp.json"),
	}
	var out []AIAgentMCPEntry
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var doc struct {
			MCPServers map[string]struct {
				Command string            `json:"command"`
				Args    []string          `json:"args"`
				Env     map[string]string `json:"env"`
			} `json:"mcpServers"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			continue
		}
		for name, srv := range doc.MCPServers {
			var flags []string
			if len(srv.Env) > 0 {
				flags = append(flags, "has_env_vars")
			}
			cmdLower := strings.ToLower(srv.Command)
			if strings.Contains(cmdLower, "npx") || strings.Contains(cmdLower, "python") || strings.Contains(cmdLower, "uvx") {
				flags = append(flags, "dynamic_runtime")
			}
			out = append(out, AIAgentMCPEntry{
				Name:       name,
				Kind:       "mcp_server",
				ConfigPath: p,
				Command:    srv.Command,
				RiskFlags:  flags,
			})
		}
	}
	return out
}
