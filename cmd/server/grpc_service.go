package main

import (
	"context"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "sentinel/pkg/common"
	"sentinel/pkg/server/actions"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/pipeline"
	"sentinel/pkg/server/storage"
)

// AgentInfo describes a registered agent.
type AgentInfo struct {
	HostID        string            `json:"host_id"`
	Hostname      string            `json:"hostname"`
	OS            string            `json:"os"`
	Arch          string            `json:"arch"`
	Version       string            `json:"version"`
	IP            string            `json:"ip"`
	Status        string            `json:"status"`
	LastHeartbeat int64             `json:"last_heartbeat"`
	RegisteredAt  int64             `json:"registered_at"`
	Metadata      map[string]string `json:"metadata"`
}

// AgentStreamManager tracks active bidirectional gRPC streams per agent
// so actions can be pushed to connected agents.
type AgentStreamManager struct {
	streams map[string]pb.AgentService_StreamServer
	mu      sync.RWMutex
}

func NewAgentStreamManager() *AgentStreamManager {
	return &AgentStreamManager{
		streams: make(map[string]pb.AgentService_StreamServer),
	}
}

func (m *AgentStreamManager) RegisterStream(hostID string, stream pb.AgentService_StreamServer) {
	m.mu.Lock()
	m.streams[hostID] = stream
	m.mu.Unlock()
	log.Printf("Registered gRPC stream for agent: %s", hostID)
}

func (m *AgentStreamManager) UnregisterStream(hostID string) {
	m.mu.Lock()
	delete(m.streams, hostID)
	m.mu.Unlock()
	log.Printf("Unregistered gRPC stream for agent: %s", hostID)
}

func (m *AgentStreamManager) GetStream(hostID string) (pb.AgentService_StreamServer, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	stream, ok := m.streams[hostID]
	return stream, ok
}

func (m *AgentStreamManager) SendAction(hostID string, action *pb.Action) error {
	m.mu.RLock()
	stream, ok := m.streams[hostID]
	m.mu.RUnlock()

	if !ok {
		return fmt.Errorf("no active stream for agent: %s", hostID)
	}

	return stream.Send(action)
}

func (m *AgentStreamManager) ConnectedHosts() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	keys := make([]string, 0, len(m.streams))
	for k := range m.streams {
		keys = append(keys, k)
	}
	return keys
}

func (m *AgentStreamManager) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.streams)
}

// Server implements the AgentService gRPC service.
type Server struct {
	pb.UnimplementedAgentServiceServer
	chClient        *storage.ClickHouseClient
	detectionEngine *detection.MasterEngine
	actionManager   *actions.ActionManager
	wsHub           *WebSocketHub
	streamManager   *AgentStreamManager
	agentsMu        sync.RWMutex
	agents          map[string]*AgentInfo
	eventPipeline   *pipeline.Pipeline
	eventCount      atomic.Int64
}

func (s *Server) Stream(stream pb.AgentService_StreamServer) error {
	// Get host ID from first event
	event, err := stream.Recv()
	if err != nil {
		log.Printf("Stream error (initial recv): %v", err)
		return err
	}

	hostID := event.HostId
	log.Printf("Agent connected: %s", hostID)

	// Register stream
	s.streamManager.RegisterStream(hostID, stream)

	// Ensure cleanup on exit
	defer func() {
		s.streamManager.UnregisterStream(hostID)
		log.Printf("Agent disconnected: %s", hostID)
	}()

	// Process the first event
	s.processEvent(event)

	// Continue processing events
	for {
		event, err := stream.Recv()
		if err != nil {
			log.Printf("Stream ended for %s: %v", hostID, err)
			return err
		}

		s.processEvent(event)
	}
}

func (s *Server) processEvent(event *pb.Event) {
	// Aggregate counting instead of per-event logging to keep overhead low
	// under high event rates.
	if n := s.eventCount.Add(1); n%1000 == 0 {
		log.Printf("Events processed: %d", n)
	}

	normalizedEvent := s.processEventThroughPipeline(event)

	if normalizedEvent != nil && s.eventPipeline.ShouldAlert(normalizedEvent) {
		incident := pipeline.NewIncidentFromEvent(normalizedEvent, nil)

		log.Printf("ALERT: %s (Score: %d, Severity: %s)", incident.Title, incident.Score, incident.Severity)

		s.wsHub.BroadcastAlert(incident)

		storageAlert := &storage.AlertRecord{
			AlertID:       incident.ID,
			HostID:        incident.HostID,
			Severity:      incident.Severity,
			Title:         incident.Title,
			Description:   incident.Description,
			DetectionType: string(normalizedEvent.Type),
			RuleID:        incident.ID,
			Score:         int32(incident.Score),
			Timestamp:     normalizedEvent.Timestamp,
			Status:        "new",
		}
		if err := s.chClient.StoreAlert(context.Background(), storageAlert); err != nil {
			log.Printf("Failed to store alert: %v", err)
		}
	}

	if err := s.chClient.StoreEvent(context.Background(), event); err != nil {
		log.Printf("Failed to store event: %v", err)
	}
}

func (s *Server) processEventThroughPipeline(pbEvent *pb.Event) *pipeline.NormalizedEvent {
	rawEvent := &pipeline.RawEvent{
		Type:      pipeline.EventType(pbEvent.EventType.String()),
		Timestamp: time.Unix(pbEvent.Timestamp, 0),
		HostID:    pbEvent.HostId,
	}

	switch ed := pbEvent.EventData.(type) {
	case *pb.Event_Process:
		proc := ed.Process
		rawEvent.ProcessName = proc.Name
		rawEvent.ProcessPath = proc.Path
		rawEvent.ProcessID = int(proc.Pid)
		rawEvent.CommandLine = proc.CommandLine
		rawEvent.User = proc.User
	case *pb.Event_Network:
		net := ed.Network
		rawEvent.SrcIP = net.LocalAddress
		rawEvent.DstIP = net.RemoteAddress
		rawEvent.SrcPort = int(net.LocalPort)
		rawEvent.DstPort = int(net.RemotePort)
		rawEvent.Protocol = net.Protocol
	}

	normalized, _, err := s.eventPipeline.ProcessEvent(context.Background(), rawEvent)
	if err != nil {
		log.Printf("Pipeline processing error: %v", err)
		return nil
	}

	return normalized
}

func (s *Server) SendEvents(stream pb.AgentService_SendEventsServer) error {
	eventCount := 0
	for {
		event, err := stream.Recv()
		if err != nil {
			log.Printf("SendEvents stream ended after %d events: %v", eventCount, err)
			break
		}

		eventCount++
		if err := s.chClient.StoreEvent(context.Background(), event); err != nil {
			log.Printf("Failed to store event: %v", err)
		}
	}

	return stream.SendAndClose(&pb.SendEventsResponse{
		EventsReceived: int32(eventCount),
		Status:         "ok",
	})
}

// GetActions is deprecated: actions are pushed to agents through the
// bidirectional Stream RPC. It is kept in the proto for compatibility.
func (s *Server) GetActions(req *pb.AgentRegistration, stream pb.AgentService_GetActionsServer) error {
	return status.Error(codes.Unimplemented,
		"GetActions is deprecated; actions are delivered via the bidirectional Stream RPC")
}

func (s *Server) Register(ctx context.Context, req *pb.AgentRegistration) (*pb.RegisterResponse, error) {
	log.Printf("Registering agent: %s (%s)", req.HostId, req.Hostname)

	s.agentsMu.Lock()
	s.agents[req.HostId] = &AgentInfo{
		HostID:        req.HostId,
		Hostname:      req.Hostname,
		OS:            req.Os,
		Arch:          req.Arch,
		Version:       req.Version,
		Status:        "online",
		LastHeartbeat: time.Now().Unix(),
		RegisteredAt:  time.Now().Unix(),
		Metadata:      req.Metadata,
	}
	s.agentsMu.Unlock()

	return &pb.RegisterResponse{
		Success:       true,
		Message:       "Agent registered successfully",
		ServerVersion: version,
	}, nil
}

func (s *Server) SendHeartbeat(ctx context.Context, req *pb.Heartbeat) (*pb.HeartbeatResponse, error) {
	s.agentsMu.Lock()
	if agent, ok := s.agents[req.HostId]; ok {
		agent.LastHeartbeat = time.Now().Unix()
		agent.Status = "online"
		if req.Status != nil {
			agent.Metadata["heartbeat_status"] = req.Status["status"]
		}
	}
	s.agentsMu.Unlock()

	return &pb.HeartbeatResponse{
		Success:   true,
		Timestamp: time.Now().Unix(),
	}, nil
}
