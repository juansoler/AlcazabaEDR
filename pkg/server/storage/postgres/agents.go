package postgres

import (
	"context"
	"fmt"
	"time"
)

// Agent is one registered endpoint, as persisted in the registry.
type Agent struct {
	HostID          string            `json:"host_id"`
	Hostname        string            `json:"hostname"`
	OS              string            `json:"os"`
	Arch            string            `json:"arch"`
	Version         string            `json:"version"`
	IP              string            `json:"ip"`
	Metadata        map[string]string `json:"metadata"`
	FirstSeenAt     time.Time         `json:"first_seen_at"`
	LastHeartbeatAt *time.Time        `json:"last_heartbeat_at"`
}

// UpsertAgent records a registration: the first one creates the row, later
// ones refresh the facts that may change (hostname, version, address) and
// the heartbeat time. first_seen_at is never rewritten.
func (c *Client) UpsertAgent(ctx context.Context, agent Agent) error {
	if agent.HostID == "" {
		return fmt.Errorf("postgres: an agent needs a host_id")
	}
	metadata := agent.Metadata
	if metadata == nil {
		metadata = map[string]string{}
	}
	const query = `
		INSERT INTO agents (host_id, hostname, os, arch, version, ip, metadata, last_heartbeat_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, now())
		ON CONFLICT (host_id) DO UPDATE SET
			hostname          = EXCLUDED.hostname,
			os                = EXCLUDED.os,
			arch              = EXCLUDED.arch,
			version           = EXCLUDED.version,
			ip                = EXCLUDED.ip,
			metadata          = EXCLUDED.metadata,
			last_heartbeat_at = now()`
	if _, err := c.pool.Exec(ctx, query,
		agent.HostID, agent.Hostname, agent.OS, agent.Arch, agent.Version, agent.IP, metadata); err != nil {
		return fmt.Errorf("postgres: registering agent %s: %w", agent.HostID, err)
	}
	return nil
}

// TouchAgent records a heartbeat. metadata replaces the stored one when it
// is not nil. An agent that never registered is not created here: a
// heartbeat without a registration is not a registration.
func (c *Client) TouchAgent(ctx context.Context, hostID string, metadata map[string]string) error {
	const query = `
		UPDATE agents SET
			last_heartbeat_at = now(),
			metadata          = COALESCE($2, metadata)
		WHERE host_id = $1`
	if _, err := c.pool.Exec(ctx, query, hostID, metadata); err != nil {
		return fmt.Errorf("postgres: heartbeat of agent %s: %w", hostID, err)
	}
	return nil
}

// ListAgents returns the registered agents, oldest registration first.
func (c *Client) ListAgents(ctx context.Context) ([]Agent, error) {
	rows, err := c.pool.Query(ctx, `
		SELECT host_id, hostname, os, arch, version, ip, metadata, first_seen_at, last_heartbeat_at
		FROM agents ORDER BY first_seen_at, host_id`)
	if err != nil {
		return nil, fmt.Errorf("postgres: listing agents: %w", err)
	}
	defer rows.Close()

	var agents []Agent
	for rows.Next() {
		var agent Agent
		if err := rows.Scan(&agent.HostID, &agent.Hostname, &agent.OS, &agent.Arch, &agent.Version,
			&agent.IP, &agent.Metadata, &agent.FirstSeenAt, &agent.LastHeartbeatAt); err != nil {
			return nil, fmt.Errorf("postgres: listing agents: %w", err)
		}
		agents = append(agents, agent)
	}
	return agents, rows.Err()
}
