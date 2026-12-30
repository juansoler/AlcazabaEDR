package surface

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	agentsurface "sentinel/pkg/agent/surface"
)

// DriftEvent represents a detected change in a host's attack surface.
type DriftEvent struct {
	ID         string                 `json:"id"`
	HostID     string                 `json:"host_id"`
	DriftType  string                 `json:"drift_type"`
	Severity   string                 `json:"severity"`
	Summary    string                 `json:"summary"`
	Detail     map[string]interface{} `json:"detail,omitempty"`
	DetectedAt time.Time              `json:"detected_at"`
}

// Engine tracks passive attack surface snapshots per host and computes drift
// and shadow-IT deltas (new listening ports, exposed secret metadata, new MCP
// servers, expiring certificates).
type Engine struct {
	mu        sync.RWMutex
	snapshots map[string]agentsurface.HostSnapshot
	drifts    []DriftEvent
	maxDrifts int
}

// NewEngine creates an Attack Surface Intelligence engine.
func NewEngine() *Engine {
	return &Engine{
		snapshots: make(map[string]agentsurface.HostSnapshot),
		maxDrifts: 1000,
	}
}

// IngestSnapshot saves a host snapshot and returns any newly detected DriftEvents.
func (e *Engine) IngestSnapshot(snap agentsurface.HostSnapshot) []DriftEvent {
	if snap.HostID == "" {
		return nil
	}
	if snap.CapturedAt.IsZero() {
		snap.CapturedAt = time.Now().UTC()
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	prev, hasPrev := e.snapshots[snap.HostID]
	e.snapshots[snap.HostID] = snap

	var events []DriftEvent
	now := snap.CapturedAt

	if hasPrev {
		prevPorts := make(map[string]bool, len(prev.Ports))
		for _, p := range prev.Ports {
			prevPorts[fmt.Sprintf("%s:%d", p.Protocol, p.LocalPort)] = true
		}
		for _, p := range snap.Ports {
			k := fmt.Sprintf("%s:%d", p.Protocol, p.LocalPort)
			if !prevPorts[k] {
				sev := "medium"
				if p.External {
					sev = "high"
				}
				events = append(events, newDrift(snap.HostID, "new_port", sev,
					fmt.Sprintf("Nuevo puerto en escucha %s (%s, externo=%v)", k, p.ProcessName, p.External),
					map[string]interface{}{"protocol": p.Protocol, "port": p.LocalPort, "process": p.ProcessName, "external": p.External}, now))
			}
		}

		prevSecrets := make(map[string]bool, len(prev.Secrets))
		for _, s := range prev.Secrets {
			prevSecrets[s.FilePath] = true
		}
		for _, s := range snap.Secrets {
			if !prevSecrets[s.FilePath] {
				sev := "high"
				if s.WorldReadable {
					sev = "critical"
				}
				events = append(events, newDrift(snap.HostID, "new_secret_exposure", sev,
					fmt.Sprintf("Nueva exposición de secreto (%s) en %s", s.SecretKind, s.FilePath),
					map[string]interface{}{"kind": s.SecretKind, "path": s.FilePath, "fingerprint": s.SHA256Prefix, "world_readable": s.WorldReadable}, now))
			}
		}

		prevMCP := make(map[string]bool, len(prev.AIAgents))
		for _, a := range prev.AIAgents {
			prevMCP[a.Name+"|"+a.ConfigPath] = true
		}
		for _, a := range snap.AIAgents {
			if !prevMCP[a.Name+"|"+a.ConfigPath] {
				events = append(events, newDrift(snap.HostID, "new_mcp_server", "medium",
					fmt.Sprintf("Nuevo servidor MCP / agente IA descubierto: %s", a.Name),
					map[string]interface{}{"name": a.Name, "command": a.Command, "risk_flags": a.RiskFlags}, now))
			}
		}
	}

	if len(events) > 0 {
		e.drifts = append(events, e.drifts...)
		if len(e.drifts) > e.maxDrifts {
			e.drifts = e.drifts[:e.maxDrifts]
		}
	}
	return events
}

// ListSnapshots returns all latest host snapshots.
func (e *Engine) ListSnapshots() []agentsurface.HostSnapshot {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]agentsurface.HostSnapshot, 0, len(e.snapshots))
	for _, s := range e.snapshots {
		out = append(out, s)
	}
	return out
}

// ListDrifts returns recent drift events, optionally filtered by hostID.
func (e *Engine) ListDrifts(hostID string) []DriftEvent {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var out []DriftEvent
	for _, d := range e.drifts {
		if hostID != "" && d.HostID != hostID {
			continue
		}
		out = append(out, d)
	}
	return out
}

func newDrift(hostID, kind, sev, summary string, detail map[string]interface{}, ts time.Time) DriftEvent {
	h := sha256.Sum256([]byte(hostID + "|" + kind + "|" + summary + "|" + ts.Format(time.RFC3339Nano)))
	return DriftEvent{
		ID:         "drf_" + hex.EncodeToString(h[:8]),
		HostID:     hostID,
		DriftType:  kind,
		Severity:   sev,
		Summary:    summary,
		Detail:     detail,
		DetectedAt: ts,
	}
}
