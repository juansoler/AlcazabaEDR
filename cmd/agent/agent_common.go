package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"google.golang.org/grpc/credentials"
)

// version is injected at build time via -ldflags "-X main.version=x.y.z".
var version = "dev"

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

// serverAddress returns the gRPC address of the server. Configurable via
// SENTINEL_SERVER (host:port) so install scripts can point the agent at
// the right server without rebuilding.
func serverAddress() string {
	return getEnv("SENTINEL_SERVER", "127.0.0.1:50051")
}

func getHostID() string {
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "unknown"
	}
	return fmt.Sprintf("%s-%d", hostname, time.Now().Unix()%10000)
}

// ActionParameters holds the JSON parameters sent from the server
type ActionParameters struct {
	TargetID   string `json:"target_id"`
	TargetType string `json:"target_type"`
	AlertID    string `json:"alert_id"`
}

// loadAgentTLSCredentials loads the mTLS client credentials from
// SENTINEL_CERT_DIR (default "certs"): agent.crt, agent.key and ca.crt.
func loadAgentTLSCredentials() (credentials.TransportCredentials, error) {
	certsDir := getEnv("SENTINEL_CERT_DIR", "certs")

	agentCert, err := tls.LoadX509KeyPair(
		filepath.Join(certsDir, "agent.crt"),
		filepath.Join(certsDir, "agent.key"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to load agent certificate: %w", err)
	}

	caCert, err := os.ReadFile(filepath.Join(certsDir, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("failed to read CA certificate: %w", err)
	}

	certPool := x509.NewCertPool()
	if !certPool.AppendCertsFromPEM(caCert) {
		return nil, fmt.Errorf("failed to parse CA certificate")
	}

	return credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{agentCert},
		RootCAs:      certPool,
		ServerName:   "sentinel-server",
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "grpc-exp"},
	}), nil
}
