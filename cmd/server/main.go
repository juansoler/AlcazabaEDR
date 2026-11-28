package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"

	pb "sentinel/pkg/common"
	"sentinel/pkg/server/actions"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/pipeline"
	"sentinel/pkg/server/storage"
)

func loadServerTLSConfig() (*tls.Config, error) {
	certsDir := getEnv("MTLS_CERT_DIR", "certs")

	// Load server certificate
	serverCert, err := tls.LoadX509KeyPair(
		filepath.Join(certsDir, "server.crt"),
		filepath.Join(certsDir, "server.key"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to load server certificate: %w", err)
	}

	// Load CA certificate
	caCert, err := os.ReadFile(filepath.Join(certsDir, "ca.crt"))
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

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

// version is injected at build time via -ldflags "-X main.version=x.y.z".
var version = "dev"

func main() {
	log.Printf("Starting Sentinel Server %s with Detection Engine and mTLS...", version)

	// Read configuration from environment variables with defaults
	clickhouseDSN := getEnv("CLICKHOUSE_DSN", "tcp://clickhouse:9000?username=sentinel&password=sentinel&database=sentinel")
	grpcPort := getEnv("GRPC_PORT", "50051")
	httpPort := getEnv("HTTP_PORT", "8080")
	grpcInsecure := getEnv("GRPC_INSECURE", "false") == "true"

	// Initialize ClickHouse client
	chClient, err := storage.NewClickHouseClient(clickhouseDSN)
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

	// Initialize event pipeline
	eventPipeline := pipeline.NewPipeline(pipeline.NewDefaultEnrichmentConfig())
	log.Println("Event pipeline initialized with layered filtering")

	// Initialize action manager
	actionManager := actions.NewActionManager()

	// Initialize WebSocket hub
	wsHub := NewWebSocketHub()
	go wsHub.Run()

	// API key for the HTTP/WebSocket API
	apiKey := loadAPIKey()

	// Load mTLS certificates. Secure by default: if certificates are
	// missing, the server refuses to start unless GRPC_INSECURE=true is
	// set explicitly for local development.
	tlsConfig, err := loadServerTLSConfig()
	tlsEnabled := err == nil
	if err != nil {
		if !grpcInsecure {
			log.Fatalf("Failed to load TLS certificates: %v. "+
				"Run 'go run scripts/generate_certs.go' or set GRPC_INSECURE=true for local development only.", err)
		}
		log.Printf("WARNING: GRPC_INSECURE=true - gRPC running WITHOUT mTLS (%v)", err)
		log.Println("This mode is for local development only. Do not use in production.")
	} else {
		log.Println("mTLS certificates loaded successfully")
	}

	// Create gRPC listener
	var lis net.Listener
	grpcAddr := "0.0.0.0:" + grpcPort
	if tlsEnabled {
		lis, err = tls.Listen("tcp", grpcAddr, tlsConfig)
	} else {
		lis, err = net.Listen("tcp", grpcAddr)
	}
	if err != nil {
		log.Fatalf("Failed to listen: %v", err)
	}
	log.Printf("gRPC listener ready on %s (TLS: %v)", grpcAddr, tlsEnabled)

	// Create gRPC server
	grpcServer := grpc.NewServer()
	streamManager := NewAgentStreamManager()
	server := &Server{
		chClient:        chClient,
		detectionEngine: detectionEngine,
		actionManager:   actionManager,
		wsHub:           wsHub,
		streamManager:   streamManager,
		agents:          make(map[string]*AgentInfo),
		eventPipeline:   eventPipeline,
	}
	pb.RegisterAgentServiceServer(grpcServer, server)

	reflection.Register(grpcServer)

	// Start gRPC server
	go func() {
		log.Printf("gRPC server starting on %s", grpcAddr)
		if err := grpcServer.Serve(lis); err != nil {
			log.Fatalf("gRPC server failed: %v", err)
		}
	}()

	// HTTP API
	router := gin.Default()

	// Configure CORS using official middleware
	corsOrigins := getEnv("CORS_ORIGINS", "http://localhost:3002,http://localhost:3000")
	allowedOrigins := strings.Split(corsOrigins, ",")
	corsConfig := cors.Config{
		AllowOrigins:     allowedOrigins,
		AllowMethods:     []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowHeaders:     []string{"Origin", "Content-Type", "Accept", "Authorization", "X-API-Key"},
		ExposeHeaders:    []string{"Content-Length"},
		AllowCredentials: true,
		MaxAge:           12 * time.Hour,
	}
	router.Use(cors.New(corsConfig))

	log.Println("CORS middleware configured")

	// Threat response endpoints (quarantine, allowlist, actions)
	responseServer := NewResponseServer(chClient, "data", streamManager)

	// Agent deployment endpoints (install scripts, binaries, certs)
	deployDir := getEnv("DEPLOY_DIR", "deploy")
	certsDir := getEnv("MTLS_CERT_DIR", "certs")
	deployServer := NewDeployServer(deployDir, certsDir, grpcPort, tlsEnabled)

	registerRoutes(router, server, chClient, streamManager, wsHub, responseServer, deployServer, apiKey, allowedOrigins, tlsEnabled)

	go func() {
		log.Println("HTTP server starting on port " + httpPort)
		if err := router.Run(":" + httpPort); err != nil && err != http.ErrServerClosed {
			log.Printf("HTTP server error: %v", err)
		}
	}()

	log.Println("Sentinel Server started successfully")
	log.Println("HTTP API: http://localhost:" + httpPort)
	log.Println("gRPC API: localhost:" + grpcPort)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	log.Println("Shutting down server...")
	grpcServer.GracefulStop()
	log.Println("Server stopped")
}
