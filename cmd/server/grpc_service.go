package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"sentinel/pkg/common"
	pb "sentinel/pkg/common"
	"sentinel/pkg/server/actions"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/enrichment"
	"sentinel/pkg/server/ingest"
	"sentinel/pkg/server/pipeline"
	"sentinel/pkg/server/reputation"
	"sentinel/pkg/server/storage"
	"sentinel/pkg/server/storage/postgres"
	"sentinel/pkg/server/wazuh"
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

type managedAgentStream struct {
	stream pb.AgentService_StreamServer
	sendMu sync.Mutex
}

// AgentStreamManager tracks active bidirectional gRPC streams per agent
// so actions can be pushed to connected agents safely from concurrent goroutines.
type AgentStreamManager struct {
	streams map[string]*managedAgentStream
	mu      sync.RWMutex
}

func NewAgentStreamManager() *AgentStreamManager {
	return &AgentStreamManager{
		streams: make(map[string]*managedAgentStream),
	}
}

func (m *AgentStreamManager) RegisterStream(hostID string, stream pb.AgentService_StreamServer) {
	m.mu.Lock()
	if m.streams == nil {
		m.streams = make(map[string]*managedAgentStream)
	}
	m.streams[hostID] = &managedAgentStream{stream: stream}
	m.mu.Unlock()
	log.Printf("Registered gRPC stream for agent: %s", hostID)
}

func (m *AgentStreamManager) UnregisterStream(hostID string) {
	m.mu.Lock()
	delete(m.streams, hostID)
	m.mu.Unlock()
	log.Printf("Unregistered gRPC stream for agent: %s", hostID)
}

func (m *AgentStreamManager) UnregisterStreamIfMatch(hostID string, stream pb.AgentService_StreamServer) {
	m.mu.Lock()
	if cur, ok := m.streams[hostID]; ok && cur.stream == stream {
		delete(m.streams, hostID)
	}
	m.mu.Unlock()
	log.Printf("Unregistered gRPC stream for agent: %s", hostID)
}

func (m *AgentStreamManager) GetStream(hostID string) (pb.AgentService_StreamServer, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	entry, ok := m.streams[hostID]
	if !ok || entry == nil {
		return nil, false
	}
	return entry.stream, true
}

func (m *AgentStreamManager) SendAction(hostID string, action *pb.Action) error {
	m.mu.RLock()
	entry, ok := m.streams[hostID]
	m.mu.RUnlock()

	if !ok || entry == nil {
		return fmt.Errorf("no active stream for agent: %s", hostID)
	}

	entry.sendMu.Lock()
	defer entry.sendMu.Unlock()
	return entry.stream.Send(action)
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
	eventWriter     *storage.EventWriter
	detectionEngine *detection.MasterEngine
	actionManager   *actions.ActionManager
	wsHub           *WebSocketHub
	streamManager   *AgentStreamManager
	agentsMu        sync.RWMutex
	agents          map[string]*AgentInfo
	eventPipeline   *pipeline.Pipeline
	eventCount      atomic.Int64
	threatIntel     *enrichment.ThreatIntelWorker
	knownHashes     *detection.KnownHashStore
	hashReputation  *reputation.Service
	findingsMu      sync.Mutex
	findings        map[string]time.Time // host|address -> when it was last reported

	// ingest is the single processing path of every event, whichever RPC
	// carried it. alertService is the single path from a detection to the
	// operator. pg is the metadata store; nil in the development mode
	// without PostgreSQL.
	ingest            *ingest.Service
	alertService      *detection.AlertService
	alertEnrichment   *AlertEnrichmentStore
	tiSettings        *ThreatIntelSettingsManager
	pg                *postgres.Client
	onActionRes       func(*pb.ActionResult)
	onAlert           func(detection.Alert)
	shouldExclude     func(detection.Alert) bool
	onHeartbeat       func(hostID string, status map[string]string)
	onStreamConnected func(hostID string)
	sysStatus         *SystemStatusProvider
	maintenanceServer *MaintenanceServer
	uebaServer        *UEBAServer
	protectionServer  *ProtectionServer
	vpatchServer      *VPatchServer
	predictiveServer  *PredictiveServer
	apexServer        *ApexServer
	appControlServer  *AppControlServer
	updateManager     *UpdateManager
	endpointAuth      *EndpointAuthManager
	userManager       *UserManager
	wazuhManager      *wazuh.Manager
}

const agentOfflineTimeoutSeconds = 90

func effectiveAgentStatus(agent *AgentInfo, streamConnected bool, now int64) string {
	if streamConnected {
		return "online"
	}
	if agent != nil && agent.LastHeartbeat > 0 && now-agent.LastHeartbeat <= agentOfflineTimeoutSeconds {
		return "online"
	}
	return "offline"
}

func extractPeerIP(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if !ok || p.Addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(p.Addr.String())
	if err != nil {
		return p.Addr.String()
	}
	return host
}

// verifyAgentIdentity ensures that hostID is non-empty and, when an agent
// connects with a per-host mTLS certificate (CN != "sentinel-agent"), the
// claimed hostID matches the certificate CN. When GRPC_REQUIRE_PER_HOST_CERT=true
// is set, shared "sentinel-agent" certificates are rejected.
func verifyAgentIdentity(ctx context.Context, hostID string) error {
	if strings.TrimSpace(hostID) == "" {
		return status.Error(codes.InvalidArgument, "host_id is required")
	}
	p, ok := peer.FromContext(ctx)
	if !ok || p.AuthInfo == nil {
		return nil
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(tlsInfo.State.VerifiedChains) == 0 || len(tlsInfo.State.VerifiedChains[0]) == 0 {
		return nil
	}
	cn := tlsInfo.State.VerifiedChains[0][0].Subject.CommonName
	if cn == "" || cn == "sentinel-agent" {
		if os.Getenv("GRPC_REQUIRE_PER_HOST_CERT") == "true" {
			return status.Errorf(codes.PermissionDenied, "shared agent certificate rejected under GRPC_REQUIRE_PER_HOST_CERT")
		}
		return nil
	}
	if cn != hostID {
		return status.Errorf(codes.PermissionDenied, "host_id %q does not match mTLS certificate CN %q", hostID, cn)
	}
	return nil
}

// processEvent hands the event to the ingest service and, when an alert was
// published for it, feeds the threat intel worker with its remote address.
func (s *Server) processEvent(ctx context.Context, event *pb.Event) {
	// Aggregate counting instead of per-event logging to keep overhead low
	// under high event rates.
	if n := s.eventCount.Add(1); n%1000 == 0 {
		log.Printf("Events processed: %d", n)
	}

	if s.appControlServer != nil && event != nil {
		if h := event.GetHash(); h != nil && strings.HasPrefix(h.ProcessName, common.AppControlPrefix) {
			if ev, ok := common.DecodeAppControlEvent(h.ProcessName); ok {
				if ev.HostID == "" {
					ev.HostID = event.HostId
				}
				s.appControlServer.HandleAgentEvent(ctx, s, ev)
				return
			}
		}
	}

	result := s.ingest.Process(ctx, event)

	if s.predictiveServer != nil && event != nil && strings.HasPrefix(event.EventId, "drill_") {
		s.predictiveServer.ObserveLiveDrillEvent(event, result)
	}

	// Keep a bounded cache of recent processes per (host, pid) so network alerts
	// can attach cmdline, parent and user even if the process exits quickly.
	if s.alertEnrichment != nil && result.Normalized != nil && result.Normalized.Process != nil {
		s.alertEnrichment.RecordProcess(event.HostId, result.Normalized.Process)
	}

	// Automated triage enrichment: attach cached process context, query RDAP/rDNS,
	// queue IP reputation (which attaches clean and malicious results alike to the
	// alert), and dispatch read-only inspect_pid on high/critical alerts with a PID.
	if result.Alerted() && result.Normalized != nil {
		var remoteIP string
		var remotePort int
		var pid int
		if result.Normalized.Network != nil {
			remoteIP = result.Normalized.Network.DstIP
			remotePort = result.Normalized.Network.DstPort
			pid = result.Normalized.Network.PID
		} else if result.Normalized.Process != nil {
			pid = result.Normalized.Process.PID
		} else if result.Normalized.Hash != nil {
			pid = result.Normalized.Hash.PID
		}
		for _, alert := range result.Alerts {
			if s.alertEnrichment != nil {
				s.alertEnrichment.Ensure(alert.ID, event.EventId, alert.RuleID, remoteIP, remotePort, int(alert.Score))
				if cls, ok := alert.EventData["activity_class"].(string); ok && cls != "" {
					s.alertEnrichment.SetActivityClass(alert.ID, cls)
				}
				if pid > 0 {
					if snap, ok := s.alertEnrichment.LookupProcess(event.HostId, pid); ok {
						s.alertEnrichment.AttachProcessContext(alert.ID, snap)
					}
				}
				if remoteIP != "" {
					s.queueRDAPLookup(alert.ID, remoteIP)
				}
				if s.wazuhManager != nil {
					if wCtx, ok := s.wazuhManager.Cache.Get(event.HostId); ok {
						s.alertEnrichment.AttachWazuhContext(alert.ID, wCtx)
					}
				}
			}
			if remoteIP != "" {
				s.queueThreatIntelWithAlert(event.HostId, event.EventId, alert.ID, remoteIP)
			}
			if pid > 0 {
				s.queueAutoInspect(event.HostId, alert.ID, event.EventId, pid, alert.Severity)
			}
		}
	}

	if s.hashReputation != nil && result.Normalized != nil && !result.Duplicate {
		var sha, path string
		if result.Normalized.Process != nil && result.Normalized.Process.Hash != "" {
			sha = result.Normalized.Process.Hash
			path = result.Normalized.Process.Path
		} else if result.Normalized.Hash != nil && result.Normalized.Hash.SHA256 != "" {
			sha = result.Normalized.Hash.SHA256
			path = result.Normalized.Hash.FilePath
		}
		if sha != "" && (s.knownHashes == nil || !s.knownHashes.IsKnownGood(sha)) {
			s.hashReputation.Enqueue(reputation.LookupRequest{
				HostID:   event.HostId,
				EventID:  event.EventId,
				FilePath: path,
				SHA256:   sha,
			})
		}
		if result.Normalized.Hash != nil {
			if mailRes, ok := common.DecodeEmailPayload(result.Normalized.Hash.ProcessName); ok {
				for _, att := range mailRes.Attachments {
					if att.SHA256 != "" && (s.knownHashes == nil || !s.knownHashes.IsKnownGood(att.SHA256)) {
						s.hashReputation.Enqueue(reputation.LookupRequest{
							HostID:   event.HostId,
							EventID:  event.EventId,
							FilePath: mailRes.FilePath + ":" + att.Filename,
							SHA256:   att.SHA256,
						})
					}
					for _, ih := range att.InnerHashes {
						if ih != "" && (s.knownHashes == nil || !s.knownHashes.IsKnownGood(ih)) {
							s.hashReputation.Enqueue(reputation.LookupRequest{
								HostID:   event.HostId,
								EventID:  event.EventId,
								FilePath: mailRes.FilePath + ":" + att.Filename,
								SHA256:   ih,
							})
						}
					}
				}
			}
		}
	}
}

// publishAlert sends an alert through the alert service: it is persisted
// first and broadcast only if it was stored. Allowlists are enforced here as
// well so out-of-band alerts (TI, hash reputation, UEBA, fleet, protection)
// honor the same operator exclusions as ingested alerts.
func (s *Server) publishAlert(ctx context.Context, alert *detection.Alert) {
	if alert == nil {
		return
	}
	if s.shouldExclude != nil && s.shouldExclude(*alert) {
		return
	}
	published, err := s.alertService.Publish(ctx, alert)
	if err != nil {
		log.Printf("alert service: %v", err)
		return
	}
	if published && s.onAlert != nil {
		go s.onAlert(*alert)
	}
}

func (s *Server) Stream(stream pb.AgentService_StreamServer) error {
	var hostID string
	var initialEvent *pb.Event

	// Prefer immediate host identification from gRPC metadata so idle agents
	// can receive live actions (e.g. software_inventory) before their first event.
	if md, ok := metadata.FromIncomingContext(stream.Context()); ok {
		if vals := md.Get("x-host-id"); len(vals) > 0 {
			hostID = strings.TrimSpace(vals[0])
		}
	}

	if hostID == "" {
		// Legacy fallback: wait for the first event to discover hostID.
		event, err := stream.Recv()
		if err != nil {
			log.Printf("Stream error (initial recv): %v", err)
			return err
		}
		hostID = event.HostId
		initialEvent = event
	}
	log.Printf("Agent connected: %s", hostID)

	// With per-host mTLS certificates the claimed host_id must match the
	// certificate CN; with the shared agent certificate this is a no-op.
	if err := verifyAgentIdentity(stream.Context(), hostID); err != nil {
		log.Printf("Stream rejected for %s: %v", hostID, err)
		return err
	}

	// Register stream
	s.streamManager.RegisterStream(hostID, stream)
	if s.onStreamConnected != nil {
		go s.onStreamConnected(hostID)
	}

	s.agentsMu.Lock()
	if agent, ok := s.agents[hostID]; ok {
		agent.Status = "online"
		if agent.IP == "" {
			if ip := extractPeerIP(stream.Context()); ip != "" {
				agent.IP = ip
			}
		}
	}
	s.agentsMu.Unlock()
	if s.wsHub != nil {
		s.wsHub.BroadcastEvent(map[string]interface{}{
			"kind":    "agent_updated",
			"host_id": hostID,
			"status":  "online",
		})
	}

	// Ensure cleanup on exit without clobbering a newer reconnected stream.
	defer func() {
		s.streamManager.UnregisterStreamIfMatch(hostID, stream)
		_, stillConnected := s.streamManager.GetStream(hostID)
		if !stillConnected {
			s.agentsMu.Lock()
			if agent, ok := s.agents[hostID]; ok {
				agent.Status = "offline"
			}
			s.agentsMu.Unlock()
			if s.wsHub != nil {
				s.wsHub.BroadcastEvent(map[string]interface{}{
					"kind":    "agent_updated",
					"host_id": hostID,
					"status":  "offline",
				})
			}
		}
		log.Printf("Agent disconnected: %s", hostID)
	}()

	// Process the first event if the legacy path received one (skip handshakes).
	if initialEvent != nil && !strings.HasPrefix(initialEvent.GetEventId(), "stream-hello-") {
		s.processEvent(stream.Context(), initialEvent)
	}

	// Continue processing events; reject cross-host spoofing on the bound stream.
	for {
		event, err := stream.Recv()
		if err != nil {
			log.Printf("Stream ended for %s: %v", hostID, err)
			return err
		}
		if strings.HasPrefix(event.GetEventId(), "stream-hello-") {
			continue
		}
		if event.GetHostId() != hostID {
			log.Printf("SECURITY: dropping spoofed event host_id=%q on stream bound to %q", event.GetHostId(), hostID)
			continue
		}

		s.processEvent(stream.Context(), event)
	}
}

// agentOS returns the operating system the agent reported at registration.
// An empty value means "unknown", and rules are then not filtered by product.
func (s *Server) agentOS(hostID string) string {
	s.agentsMu.RLock()
	defer s.agentsMu.RUnlock()
	if agent, ok := s.agents[hostID]; ok {
		return agent.OS
	}
	return ""
}

// isHostProtectionPaused reports whether the agent's latest heartbeat
// metadata indicates that protection is currently paused (and its pause
// deadline has not elapsed).
func (s *Server) isHostProtectionPaused(hostID string) bool {
	s.agentsMu.RLock()
	defer s.agentsMu.RUnlock()
	agent, ok := s.agents[hostID]
	if !ok || agent.Metadata == nil {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(agent.Metadata["protection_paused"]), "true") {
		return false
	}
	if untilStr := strings.TrimSpace(agent.Metadata["paused_until"]); untilStr != "" {
		if until, err := strconv.ParseInt(untilStr, 10, 64); err == nil && until > 0 && time.Now().Unix() >= until {
			return false
		}
	}
	return true
}

func (s *Server) SendEvents(stream pb.AgentService_SendEventsServer) error {
	eventCount := 0
	var boundHostID string
	for {
		event, err := stream.Recv()
		if err != nil {
			log.Printf("SendEvents stream ended after %d events: %v", eventCount, err)
			break
		}
		if boundHostID == "" {
			if err := verifyAgentIdentity(stream.Context(), event.GetHostId()); err != nil {
				return err
			}
			boundHostID = event.GetHostId()
		} else if event.GetHostId() != boundHostID {
			log.Printf("SECURITY: dropping spoofed SendEvents host_id=%q on stream bound to %q", event.GetHostId(), boundHostID)
			continue
		}

		eventCount++
		// Same path as Stream: normalization, detection, alerting, storage.
		s.processEvent(stream.Context(), event)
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
	if err := verifyAgentIdentity(ctx, req.GetHostId()); err != nil {
		return nil, err
	}
	log.Printf("Registering agent: %s (%s)", req.HostId, req.Hostname)

	ip := extractPeerIP(ctx)
	if req.Metadata != nil {
		if localIP := strings.TrimSpace(req.Metadata["local_ip"]); localIP != "" && (ip == "" || ip == "127.0.0.1" || ip == "::1") {
			ip = localIP
		}
	}

	s.agentsMu.Lock()
	s.agents[req.HostId] = &AgentInfo{
		HostID:        req.HostId,
		Hostname:      req.Hostname,
		OS:            req.Os,
		Arch:          req.Arch,
		Version:       req.Version,
		IP:            ip,
		Status:        "online",
		LastHeartbeat: time.Now().Unix(),
		RegisteredAt:  time.Now().Unix(),
		Metadata:      req.Metadata,
	}
	s.agentsMu.Unlock()

	// The registry is persisted so that it survives a restart. A database
	// failure is logged and never refuses a registration: the in-memory
	// registry keeps working.
	if s.pg != nil {
		persistCtx, cancel := context.WithTimeout(ctx, registryTimeout)
		err := s.pg.UpsertAgent(persistCtx, postgres.Agent{
			HostID: req.HostId, Hostname: req.Hostname, OS: req.Os,
			Arch: req.Arch, Version: req.Version, IP: ip, Metadata: req.Metadata,
		})
		cancel()
		if err != nil {
			log.Printf("postgres: registering agent %s: %v", req.HostId, err)
		}
	}

	if s.wsHub != nil {
		s.wsHub.BroadcastEvent(map[string]interface{}{
			"kind":    "agent_updated",
			"host_id": req.HostId,
			"status":  "online",
		})
	}

	return &pb.RegisterResponse{
		Success:       true,
		Message:       "Agent registered successfully",
		ServerVersion: version,
	}, nil
}

// registryTimeout bounds one metadata write of the agent registry.
const registryTimeout = 3 * time.Second

func (s *Server) SendHeartbeat(ctx context.Context, req *pb.Heartbeat) (*pb.HeartbeatResponse, error) {
	if err := verifyAgentIdentity(ctx, req.GetHostId()); err != nil {
		return nil, err
	}
	s.agentsMu.Lock()
	if agent, ok := s.agents[req.HostId]; ok {
		agent.LastHeartbeat = time.Now().Unix()
		agent.Status = "online"
		if agent.IP == "" {
			if ip := extractPeerIP(ctx); ip != "" {
				agent.IP = ip
			}
		}
		if req.Status != nil {
			if v := strings.TrimSpace(req.Status["version"]); v != "" {
				agent.Version = v
			}
			// Metadata is nil when the agent registered without metadata;
			// writing into it used to panic and kill the server.
			if agent.Metadata == nil {
				agent.Metadata = make(map[string]string, len(req.Status))
			}
			for key, value := range req.Status {
				agent.Metadata[key] = value
			}
		}
	}
	s.agentsMu.Unlock()

	if s.onHeartbeat != nil && req != nil && req.Status != nil {
		s.onHeartbeat(req.HostId, req.Status)
	}

	if s.pg != nil {
		persistCtx, cancel := context.WithTimeout(ctx, registryTimeout)
		err := s.pg.TouchAgent(persistCtx, req.HostId, req.Status)
		cancel()
		if err != nil {
			log.Printf("postgres: heartbeat of agent %s: %v", req.HostId, err)
		}
	}

	return &pb.HeartbeatResponse{
		Success:   true,
		Timestamp: time.Now().Unix(),
	}, nil
}

func (s *Server) ReportActionResult(ctx context.Context, req *pb.ActionResult) (*pb.HeartbeatResponse, error) {
	if req != nil {
		if s.alertEnrichment != nil && strings.HasPrefix(req.ActionId, "inspect_") {
			msg := string(req.Result)
			if msg == "" {
				msg = req.ErrorMessage
			}
			s.alertEnrichment.CompleteInspection(req.ActionId, req.Success, msg)
			return &pb.HeartbeatResponse{
				Success:   true,
				Timestamp: time.Now().Unix(),
			}, nil
		}
		log.Printf("Action result from agent: action_id=%s success=%v err=%q", req.ActionId, req.Success, req.ErrorMessage)
		if s.onActionRes != nil {
			s.onActionRes(req)
		}
	}
	return &pb.HeartbeatResponse{
		Success:   true,
		Timestamp: time.Now().Unix(),
	}, nil
}
