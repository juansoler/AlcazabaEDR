package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io/ioutil"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"

	pb "sentinel/pkg/common"
	"sentinel/pkg/server/actions"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/storage"
)

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool {
		return true
	},
}

type WebSocketHub struct {
	clients    map[*websocket.Conn]bool
	broadcast  chan []byte
	register   chan *websocket.Conn
	unregister chan *websocket.Conn
	mu         sync.Mutex
}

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

func NewWebSocketHub() *WebSocketHub {
	return &WebSocketHub{
		clients:    make(map[*websocket.Conn]bool),
		broadcast:  make(chan []byte, 256),
		register:   make(chan *websocket.Conn),
		unregister: make(chan *websocket.Conn),
	}
}

func (h *WebSocketHub) Run() {
	for {
		select {
		case client := <-h.register:
			h.mu.Lock()
			h.clients[client] = true
			h.mu.Unlock()
			log.Printf("WebSocket client connected. Total clients: %d", len(h.clients))

		case client := <-h.unregister:
			h.mu.Lock()
			if _, ok := h.clients[client]; ok {
				delete(h.clients, client)
				client.Close()
			}
			h.mu.Unlock()
			log.Printf("WebSocket client disconnected. Total clients: %d", len(h.clients))

		case message := <-h.broadcast:
			h.mu.Lock()
			for client := range h.clients {
				err := client.WriteMessage(websocket.TextMessage, message)
				if err != nil {
					client.Close()
					delete(h.clients, client)
				}
			}
			h.mu.Unlock()
		}
	}
}

func (h *WebSocketHub) BroadcastAlert(alert interface{}) {
	msg, _ := json.Marshal(map[string]interface{}{
		"type":    "alert",
		"payload": alert,
	})
	select {
	case h.broadcast <- msg:
	default:
		log.Println("WebSocket broadcast buffer full")
	}
}

func (h *WebSocketHub) BroadcastEvent(event interface{}) {
	msg, _ := json.Marshal(map[string]interface{}{
		"type":    "event",
		"payload": event,
	})
	select {
	case h.broadcast <- msg:
	default:
		log.Println("WebSocket broadcast buffer full")
	}
}

type Server struct {
	pb.UnimplementedAgentServiceServer
	chClient        *storage.ClickHouseClient
	detectionEngine *detection.MasterEngine
	actionManager   *actions.ActionManager
	wsHub           *WebSocketHub
	agentsMu        sync.RWMutex
	agents          map[string]*AgentInfo
}

func (s *Server) Stream(stream pb.AgentService_StreamServer) error {
	eventCount := 0
	for {
		event, err := stream.Recv()
		if err != nil {
			log.Printf("Stream error: %v", err)
			return err
		}

		eventCount++
		log.Printf("Received event #%d: %s from %s", eventCount, event.EventType.String(), event.HostId)

		// Store event in ClickHouse
		if err := s.chClient.StoreEvent(context.Background(), event); err != nil {
			log.Printf("Failed to store event: %v", err)
		}

		// Run detection
		alerts, err := s.detectionEngine.EvaluateEvent(context.Background(), event)
		if err != nil {
			log.Printf("Detection error: %v", err)
		} else if len(alerts) > 0 {
			log.Printf("Generated %d alerts from event", len(alerts))
		}

		// Send test action
		testAction := &pb.Action{
			ActionId:   fmt.Sprintf("test-action-%d", time.Now().Unix()),
			ActionType: "test",
			Parameters: []byte{},
			DryRun:     true,
			Reason:     "test response",
		}

		if err := stream.Send(testAction); err != nil {
			log.Printf("Send error: %v", err)
			return err
		}
	}
}

func (s *Server) SendEvents(stream pb.AgentService_SendEventsServer) error {
	eventCount := 0
	for {
		event, err := stream.Recv()
		if err != nil {
			log.Printf("SendEvents stream ended: %v", err)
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

func (s *Server) GetActions(req *pb.AgentRegistration, stream pb.AgentService_GetActionsServer) error {
	log.Printf("Agent registration: %+v", req)

	action := &pb.Action{
		ActionId:   "dummy-action",
		ActionType: "collect",
		Parameters: []byte{},
		DryRun:     true,
		Reason:     "test action",
	}

	return stream.Send(action)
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
		ServerVersion: "1.0.0",
	}, nil
}

func (s *Server) SendHeartbeat(ctx context.Context, req *pb.Heartbeat) (*pb.HeartbeatResponse, error) {
	log.Printf("Heartbeat from %s", req.HostId)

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

func loadServerTLSConfig() (*tls.Config, error) {
	certsDir := "certs"

	// Load server certificate
	serverCert, err := tls.LoadX509KeyPair(
		filepath.Join(certsDir, "server.crt"),
		filepath.Join(certsDir, "server.key"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to load server certificate: %w", err)
	}

	// Load CA certificate
	caCert, err := ioutil.ReadFile(filepath.Join(certsDir, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("failed to read CA certificate: %w", err)
	}

	certPool := x509.NewCertPool()
	if !certPool.AppendCertsFromPEM(caCert) {
		return nil, fmt.Errorf("failed to parse CA certificate")
	}

	return &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    certPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "grpc-exp"},
	}, nil
}

func main() {
	log.Println("Starting Sentinel Server with Detection Engine and mTLS...")

	// Initialize ClickHouse client
	chClient, err := storage.NewClickHouseClient("tcp://clickhouse:9000?username=sentinel&password=sentinel&database=sentinel")
	if err != nil {
		log.Fatalf("Failed to connect to ClickHouse: %v", err)
	}
	defer chClient.Close()

	log.Println("Connected to ClickHouse successfully")

	// Initialize detection engine
	detectionEngine := detection.NewMasterEngine()
	if err := detectionEngine.Initialize(); err != nil {
		log.Fatalf("Failed to initialize detection engine: %v", err)
	}

	// Initialize action manager
	actionManager := actions.NewActionManager()

	// Initialize WebSocket hub
	wsHub := NewWebSocketHub()
	go wsHub.Run()

	// Try to load mTLS certificates
	tlsEnabled := false
	var tlsConfig *tls.Config
	tlsConfig, err = loadServerTLSConfig()
	if err != nil {
		log.Printf("Warning: Failed to load TLS certificates (%v). Using insecure mode.", err)
		log.Println("To enable TLS, run: go run scripts/generate_certs.go")
	} else {
		tlsEnabled = true
		log.Println("mTLS certificates loaded successfully")
	}

	// Create gRPC listener
	var lis net.Listener
	if tlsEnabled {
		lis, err = tls.Listen("tcp", "0.0.0.0:50051", tlsConfig)
	} else {
		lis, err = net.Listen("tcp", "0.0.0.0:50051")
	}
	if err != nil {
		log.Fatalf("Failed to listen: %v", err)
	}
	log.Printf("gRPC listener ready on 0.0.0.0:50051 (TLS: %v)", tlsEnabled)

	// Create gRPC server
	grpcServer := grpc.NewServer()
	server := &Server{
		chClient:        chClient,
		detectionEngine: detectionEngine,
		actionManager:   actionManager,
		wsHub:           wsHub,
		agents:          make(map[string]*AgentInfo),
	}
	pb.RegisterAgentServiceServer(grpcServer, server)

	reflection.Register(grpcServer)

	// Start gRPC server
	go func() {
		log.Println("gRPC server starting on 0.0.0.0:50051")
		if err := grpcServer.Serve(lis); err != nil {
			log.Fatalf("gRPC server failed: %v", err)
		}
	}()

	// HTTP API
	router := gin.Default()

	// Configure CORS using official middleware
	config := cors.Config{
		AllowOrigins:     []string{"http://localhost:3002", "http://localhost:3000"},
		AllowMethods:     []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowHeaders:     []string{"Origin", "Content-Type", "Accept", "Authorization"},
		ExposeHeaders:    []string{"Content-Length"},
		AllowCredentials: true,
		MaxAge:           12 * time.Hour,
	}
	router.Use(cors.New(config))

	log.Println("CORS middleware configured")

	router.GET("/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"status":     "ok",
			"grpc":       "running",
			"clickhouse": "connected",
			"detection":  "enabled",
			"tls":        tlsEnabled,
		})
	})

	api := router.Group("/api/v1")
	{
		api.GET("/stats", func(c *gin.Context) {
			ctx := c.Request.Context()

			eventCount, _ := chClient.GetEventCount(ctx)
			alertStats, _ := chClient.GetAlertStats(ctx)

			server.agentsMu.RLock()
			agentCount := len(server.agents)
			server.agentsMu.RUnlock()

			criticalAlerts := alertStats["critical"]
			highAlerts := alertStats["high"]
			mediumAlerts := alertStats["medium"]
			lowAlerts := alertStats["low"]

			c.JSON(http.StatusOK, gin.H{
				"agents_connected": agentCount,
				"events_processed": eventCount,
				"alerts_generated": criticalAlerts + highAlerts + mediumAlerts + lowAlerts,
				"critical_alerts":  criticalAlerts,
				"high_alerts":      highAlerts,
				"medium_alerts":    mediumAlerts,
				"low_alerts":       lowAlerts,
				"detection_engines": map[string]interface{}{
					"enabled": true,
					"engines": 3,
				},
				"tls_enabled": tlsEnabled,
			})
		})

		api.GET("/events", func(c *gin.Context) {
			ctx := c.Request.Context()
			hostID := c.Query("host_id")
			limit := 50

			events, err := chClient.GetRecentEvents(ctx, hostID, limit)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}

			c.JSON(http.StatusOK, gin.H{
				"events": events,
				"count":  len(events),
			})
		})

		api.GET("/alerts", func(c *gin.Context) {
			ctx := c.Request.Context()
			hostID := c.Query("host_id")
			limit := 50

			alerts, err := chClient.GetRecentAlerts(ctx, hostID, limit)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}

			c.JSON(http.StatusOK, gin.H{
				"alerts": alerts,
				"count":  len(alerts),
			})
		})

		api.GET("/agents", func(c *gin.Context) {
			server.agentsMu.RLock()
			agents := make([]*AgentInfo, 0, len(server.agents))
			for _, agent := range server.agents {
				agents = append(agents, agent)
			}
			server.agentsMu.RUnlock()

			c.JSON(http.StatusOK, gin.H{
				"agents": agents,
				"count":  len(agents),
			})
		})
	}

	router.GET("/api/v1/ws/alerts", func(c *gin.Context) {
		conn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
		if err != nil {
			log.Printf("WebSocket upgrade failed: %v", err)
			return
		}
		wsHub.register <- conn

		go func() {
			for {
				_, _, err := conn.ReadMessage()
				if err != nil {
					wsHub.unregister <- conn
					break
				}
			}
		}()
	})

	go func() {
		log.Println("HTTP server starting on port 8080")
		if err := router.Run(":8080"); err != nil {
			log.Printf("HTTP server error: %v", err)
		}
	}()

	log.Println("Sentinel Server started successfully")
	log.Println("HTTP API: http://localhost:8080")
	log.Println("gRPC API: localhost:50051")

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	log.Println("Shutting down server...")
	grpcServer.GracefulStop()
	log.Println("Server stopped")
}
