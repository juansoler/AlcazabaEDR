package storyline

import "time"

// ExternalSignal represents a normalized non-ClickHouse signal (ITDR, Cloud, K8s, Wazuh)
// that can be stitched into a unified Incident Storyline.
type ExternalSignal struct {
	ID          string    `json:"id"`
	Domain      string    `json:"domain"` // endpoint | network | identity | cloud | wazuh
	HostID      string    `json:"host_id,omitempty"`
	User        string    `json:"user,omitempty"`
	RemoteIP    string    `json:"remote_ip,omitempty"`
	ProcessName string    `json:"process_name,omitempty"`
	SHA256      string    `json:"sha256,omitempty"`
	Title       string    `json:"title"`
	Severity    string    `json:"severity"`
	MITRE       []string  `json:"mitre,omitempty"`
	Timestamp   time.Time `json:"timestamp"`
}

// Node represents an entity in the Storyline causal graph.
type Node struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"` // host | process | user | ip | file | alert
	Label string `json:"label"`
}

// Edge represents a causal or relational link between two Storyline nodes.
type Edge struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Label string `json:"label"`
}

// BlastRadius summarizes the scope of impacted assets.
type BlastRadius struct {
	Hosts     int `json:"hosts"`
	Users     int `json:"users"`
	Processes int `json:"processes"`
	RemoteIPs int `json:"remote_ips"`
}

// Storyline collapses multiple correlated alerts/signals across domains into
// a single human-readable incident graph and executive narrative.
type Storyline struct {
	StorylineID     string      `json:"storyline_id"`
	Title           string      `json:"title"`
	Severity        string      `json:"severity"`
	RiskScore       int         `json:"risk_score"` // 0..100
	RootCause       string      `json:"root_cause"`
	Domains         []string    `json:"domains"`
	KillChainStages []string    `json:"kill_chain_stages"`
	MitreTechniques []string    `json:"mitre_techniques"`
	BlastRadius     BlastRadius `json:"blast_radius"`
	Nodes           []Node      `json:"nodes"`
	Edges           []Edge      `json:"edges"`
	AlertIDs        []string    `json:"alert_ids"`
	FirstSeen       time.Time   `json:"first_seen"`
	LastSeen        time.Time   `json:"last_seen"`
	Narrative       string      `json:"narrative"`
}
