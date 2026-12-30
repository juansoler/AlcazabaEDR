package surface

import (
	"testing"

	agentsurface "sentinel/pkg/agent/surface"
)

func TestEngine_DetectsPortSecretAndMCPDrift(t *testing.T) {
	eng := NewEngine()
	base := agentsurface.HostSnapshot{
		HostID: "web-01",
		OS:     "linux",
		Ports:  []agentsurface.PortExposure{{Protocol: "tcp", LocalPort: 443, External: true}},
	}
	if got := eng.IngestSnapshot(base); len(got) != 0 {
		t.Fatalf("expected no drift on initial baseline, got %d", len(got))
	}
	next := agentsurface.HostSnapshot{
		HostID: "web-01",
		OS:     "linux",
		Ports: []agentsurface.PortExposure{
			{Protocol: "tcp", LocalPort: 443, External: true},
			{Protocol: "tcp", LocalPort: 8080, ProcessName: "node", External: true},
		},
		Secrets: []agentsurface.SecretExposureMeta{
			{FilePath: "/srv/app/.env", SecretKind: "dotenv", SHA256Prefix: "deadbeef", WorldReadable: true},
		},
		AIAgents: []agentsurface.AIAgentMCPEntry{
			{Name: "shell-mcp", Kind: "mcp_server", Command: "npx", RiskFlags: []string{"dynamic_runtime"}},
		},
	}
	drifts := eng.IngestSnapshot(next)
	if len(drifts) != 3 {
		t.Fatalf("expected 3 drift events (port, secret, mcp), got %d: %+v", len(drifts), drifts)
	}
}
