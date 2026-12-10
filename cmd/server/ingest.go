package main

import (
	"fmt"
	"strings"
	"time"

	pb "sentinel/pkg/common"
)

// simulatedEvent is the JSON shape accepted by POST /api/v1/events. It exists
// so the attack simulator and manual tests can inject an event without an
// agent. It carries telemetry only: the server decides the score and the
// alerts, so a client cannot declare its own event malicious.
type simulatedEvent struct {
	EventID   string             `json:"event_id"`
	HostID    string             `json:"host_id"`
	EventType string             `json:"event_type"`
	Timestamp int64              `json:"timestamp"`
	Process   *simulatedProcess  `json:"process"`
	Network   *simulatedNetwork  `json:"network"`
	Hash      *simulatedHash     `json:"hash"`
	Resource  *simulatedResource `json:"resource"`
}

type simulatedHash struct {
	FilePath    string `json:"file_path"`
	SHA256      string `json:"sha256"`
	FileSize    int64  `json:"file_size"`
	ProcessName string `json:"process_name"`
	PID         int32  `json:"pid"`
}

type simulatedResource struct {
	PID         int32   `json:"pid"`
	ProcessName string  `json:"process_name"`
	CPUPercent  float64 `json:"cpu_percent"`
	MemoryBytes int64   `json:"memory_bytes"`
	ThreadCount int32   `json:"thread_count"`
	HandleCount int64   `json:"handle_count"`
}

type simulatedProcess struct {
	PID         int32  `json:"pid"`
	Name        string `json:"name"`
	Path        string `json:"path"`
	CommandLine string `json:"command_line"`
	ParentName  string `json:"parent_name"`
	ParentPath  string `json:"parent_path"`
	ParentPID   int32  `json:"parent_pid"`
	User        string `json:"user"`
	Hash        string `json:"hash"`
	SessionID   int32  `json:"session_id"`
}

type simulatedNetwork struct {
	Protocol      string `json:"protocol"`
	LocalAddress  string `json:"local_address"`
	LocalPort     int32  `json:"local_port"`
	RemoteAddress string `json:"remote_address"`
	RemotePort    int32  `json:"remote_port"`
	State         string `json:"state"`
	PID           int32  `json:"pid"`
	ProcessName   string `json:"process_name"`
}

func (e *simulatedEvent) toProto() (*pb.Event, error) {
	eventType := strings.ToLower(strings.TrimSpace(e.EventType))
	hostID := strings.TrimSpace(e.HostID)
	if hostID == "" {
		hostID = "simulator"
	}

	timestamp := e.Timestamp
	if timestamp == 0 {
		timestamp = time.Now().Unix()
	}
	eventID := e.EventID
	if eventID == "" {
		eventID = fmt.Sprintf("sim-%d", time.Now().UnixNano())
	}

	event := &pb.Event{
		EventId:   eventID,
		HostId:    hostID,
		Timestamp: timestamp,
	}

	switch eventType {
	case "process", "process_creation", "event_type_process":
		if e.Process == nil {
			return nil, fmt.Errorf("a process event needs a \"process\" object")
		}
		if strings.TrimSpace(e.Process.Name) == "" {
			return nil, fmt.Errorf("the process needs a name")
		}
		event.EventType = pb.EventType_EVENT_TYPE_PROCESS
		event.EventData = &pb.Event_Process{Process: &pb.ProcessEvent{
			Pid:         e.Process.PID,
			Name:        e.Process.Name,
			Path:        e.Process.Path,
			CommandLine: e.Process.CommandLine,
			ParentName:  e.Process.ParentName,
			ParentPath:  e.Process.ParentPath,
			ParentPid:   e.Process.ParentPID,
			User:        e.Process.User,
			Hash:        e.Process.Hash,
			SessionId:   e.Process.SessionID,
			Timestamp:   timestamp,
		}}

	case "network", "network_connection", "event_type_network":
		if e.Network == nil {
			return nil, fmt.Errorf("a network event needs a \"network\" object")
		}
		event.EventType = pb.EventType_EVENT_TYPE_NETWORK
		event.EventData = &pb.Event_Network{Network: &pb.NetworkEvent{
			Protocol:      e.Network.Protocol,
			LocalAddress:  e.Network.LocalAddress,
			LocalPort:     e.Network.LocalPort,
			RemoteAddress: e.Network.RemoteAddress,
			RemotePort:    e.Network.RemotePort,
			State:         e.Network.State,
			Pid:           e.Network.PID,
			ProcessName:   e.Network.ProcessName,
			Timestamp:     timestamp,
		}}

	case "hash", "event_type_hash":
		if e.Hash == nil {
			return nil, fmt.Errorf("a hash event needs a \"hash\" object")
		}
		event.EventType = pb.EventType_EVENT_TYPE_HASH
		event.EventData = &pb.Event_Hash{Hash: &pb.HashEvent{
			FilePath:    e.Hash.FilePath,
			Sha256:      e.Hash.SHA256,
			FileSize:    e.Hash.FileSize,
			ProcessName: e.Hash.ProcessName,
			Pid:         e.Hash.PID,
			Timestamp:   timestamp,
		}}

	case "resource", "event_type_resource":
		if e.Resource == nil {
			return nil, fmt.Errorf("a resource event needs a \"resource\" object")
		}
		event.EventType = pb.EventType_EVENT_TYPE_RESOURCE
		event.EventData = &pb.Event_Resource{Resource: &pb.ResourceEvent{
			Pid:         e.Resource.PID,
			ProcessName: e.Resource.ProcessName,
			CpuPercent:  e.Resource.CPUPercent,
			MemoryBytes: e.Resource.MemoryBytes,
			ThreadCount: e.Resource.ThreadCount,
			HandleCount: e.Resource.HandleCount,
			Timestamp:   timestamp,
		}}

	default:
		return nil, fmt.Errorf("unsupported event_type %q (use process, network, hash, or resource)", e.EventType)
	}

	return event, nil
}
