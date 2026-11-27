package providers

import (
	"context"
	"time"
)

type EventType string

const (
	EventTypeProcess    EventType = "process"
	EventTypeNetwork    EventType = "network"
	EventTypeAuth       EventType = "auth"
	EventTypeFile       EventType = "file"
	EventTypeRegistry   EventType = "registry"
	EventTypeDNS        EventType = "dns"
	EventTypeService    EventType = "service"
	EventTypePowerShell EventType = "powershell"
	EventTypeUnknown    EventType = "unknown"
)

type TimeRange struct {
	From time.Time
	To   time.Time
}

type SearchQuery struct {
	Providers  []string
	HostName   string
	EventTypes []EventType
	TimeRange  TimeRange
	Query      string
	Limit      int
	Offset     int
}

type TelemetryEvent struct {
	ID                 string                 `json:"id"`
	Timestamp          time.Time              `json:"timestamp"`
	HostName           string                 `json:"host_name"`
	HostID             string                 `json:"host_id"`
	UserName           string                 `json:"user_name"`
	EventType          EventType              `json:"event_type"`
	EventAction        string                 `json:"event_action"`
	ProcessName        string                 `json:"process_name"`
	ProcessCommandLine string                 `json:"process_command_line"`
	SourceIP           string                 `json:"source_ip"`
	DestinationIP      string                 `json:"destination_ip"`
	DestinationPort    int                    `json:"destination_port"`
	Provider           string                 `json:"provider"`
	Raw                map[string]interface{} `json:"raw"`
}

type ProcessEvent struct {
	PID         int       `json:"pid"`
	Name        string    `json:"name"`
	Path        string    `json:"path"`
	CommandLine string    `json:"command_line"`
	ParentName  string    `json:"parent_name"`
	ParentPID   int       `json:"parent_pid"`
	User        string    `json:"user"`
	Timestamp   time.Time `json:"timestamp"`
}

type NetworkEvent struct {
	Protocol      string    `json:"protocol"`
	LocalAddress  string    `json:"local_address"`
	LocalPort     int       `json:"local_port"`
	RemoteAddress string    `json:"remote_address"`
	RemotePort    int       `json:"remote_port"`
	State         string    `json:"state"`
	ProcessName   string    `json:"process_name"`
	Timestamp     time.Time `json:"timestamp"`
}

type AuthEvent struct {
	EventType string    `json:"event_type"`
	Username  string    `json:"username"`
	SourceIP  string    `json:"source_ip"`
	Success   bool      `json:"success"`
	LogonType int       `json:"logon_type"`
	Timestamp time.Time `json:"timestamp"`
}

type SecurityAlert struct {
	ID          string                 `json:"id"`
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	Severity    string                 `json:"severity"`
	RiskScore   int                    `json:"risk_score"`
	Status      string                 `json:"status"`
	HostName    string                 `json:"host_name"`
	Timestamp   time.Time              `json:"timestamp"`
	Raw         map[string]interface{} `json:"raw"`
}

type Host struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Hostname   string    `json:"hostname"`
	IP         string    `json:"ip"`
	OSName     string    `json:"os_name"`
	OSVersion  string    `json:"os_version"`
	Provider   string    `json:"provider"`
	LastSeenAt time.Time `json:"last_seen_at"`
	RiskScore  int       `json:"risk_score"`
}

type TelemetryProvider interface {
	SearchEvents(ctx context.Context, query SearchQuery) ([]TelemetryEvent, error)
	GetHostEvents(ctx context.Context, hostID string, tr TimeRange) ([]TelemetryEvent, error)
	GetProcessEvents(ctx context.Context, hostID string, tr TimeRange) ([]ProcessEvent, error)
	GetNetworkEvents(ctx context.Context, hostID string, tr TimeRange) ([]NetworkEvent, error)
	GetAuthEvents(ctx context.Context, hostID string, tr TimeRange) ([]AuthEvent, error)
	GetSecurityAlerts(ctx context.Context, tr TimeRange) ([]SecurityAlert, error)
	GetHosts(ctx context.Context) ([]Host, error)
	Health(ctx context.Context) error
}
