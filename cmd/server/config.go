package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"sentinel/pkg/server/ingest"
)

// Config is the server configuration. It is read from the environment once
// and validated before anything starts, so a misconfiguration is a start-up
// error and never a surprise at runtime. Secrets (the API key, the DSNs)
// are read here and never logged.
type Config struct {
	GRPCPort      string
	HTTPPort      string
	GRPCInsecure  bool
	ClickHouseDSN string
	CORSOrigins   []string
	MTLSCertDir   string
	DeployDir     string

	// EventTimeout bounds the processing of one ingested event.
	EventTimeout time.Duration

	// PostgresDSN is empty in the explicit development mode without
	// PostgreSQL; when set, the database is required and the server refuses
	// to start if it cannot migrate it.
	PostgresDSN      string
	PostgresMaxConns int32

	// ThreatFox IOC feed: disabled by default. When enabled, the feed is
	// downloaded in the background and matched against the file hashes the
	// agents report; no data about the endpoint leaves the server.
	ThreatFoxEnabled bool
	ThreatFoxRefresh time.Duration
	AbuseCHAuthKey   string

	// EnableTestAPI exposes /api/v1/test/action; disabled in production by default.
	EnableTestAPI bool
}

// loadConfig reads and validates the configuration from the environment.
func loadConfig() (Config, error) {
	cfg := Config{
		GRPCPort:      getEnv("GRPC_PORT", "50051"),
		HTTPPort:      getEnv("HTTP_PORT", "8080"),
		GRPCInsecure:  getEnv("GRPC_INSECURE", "false") == "true",
		ClickHouseDSN: getEnv("CLICKHOUSE_DSN", "tcp://clickhouse:9000?username=sentinel&password=sentinel&database=sentinel"),
		CORSOrigins:   splitAndTrim(getEnv("CORS_ORIGINS", "http://localhost:3002,http://localhost:3000")),
		MTLSCertDir:   getEnv("MTLS_CERT_DIR", "certs"),
		DeployDir:     getEnv("DEPLOY_DIR", "deploy"),
		EventTimeout:  getEnvDuration("SENTINEL_EVENT_TIMEOUT", ingest.DefaultEventTimeout),

		PostgresDSN:      strings.TrimSpace(os.Getenv("POSTGRES_DSN")),
		PostgresMaxConns: int32(getEnvInt("POSTGRES_MAX_CONNS", 10)),

		ThreatFoxEnabled: getEnv("THREATFOX_ENABLED", "false") == "true",
		ThreatFoxRefresh: getEnvDuration("THREATFOX_REFRESH", time.Hour),
		AbuseCHAuthKey:   strings.TrimSpace(os.Getenv("ABUSECH_AUTH_KEY")),
		EnableTestAPI:    getEnv("SENTINEL_ENABLE_TEST_API", "false") == "true",
	}
	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c Config) validate() error {
	for name, port := range map[string]string{"GRPC_PORT": c.GRPCPort, "HTTP_PORT": c.HTTPPort} {
		value, err := strconv.Atoi(port)
		if err != nil || value < 1 || value > 65535 {
			return fmt.Errorf("%s must be a port number between 1 and 65535, got %q", name, port)
		}
	}
	if len(c.CORSOrigins) == 0 {
		return fmt.Errorf("CORS_ORIGINS must list at least one origin")
	}
	if c.EventTimeout <= 0 || c.EventTimeout > time.Minute {
		return fmt.Errorf("SENTINEL_EVENT_TIMEOUT must be between 0 and 1m, got %s", c.EventTimeout)
	}
	if c.PostgresMaxConns < 1 || c.PostgresMaxConns > 100 {
		return fmt.Errorf("POSTGRES_MAX_CONNS must be between 1 and 100, got %d", c.PostgresMaxConns)
	}
	if c.ThreatFoxEnabled && (c.ThreatFoxRefresh <= 0 || c.ThreatFoxRefresh > 24*time.Hour) {
		return fmt.Errorf("THREATFOX_REFRESH must be between 0 and 24h when enabled, got %s", c.ThreatFoxRefresh)
	}
	return nil
}

func splitAndTrim(value string) []string {
	var parts []string
	for _, part := range strings.Split(value, ",") {
		if part = strings.TrimSpace(part); part != "" {
			parts = append(parts, part)
		}
	}
	return parts
}

func getEnvDuration(key string, def time.Duration) time.Duration {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return def
	}
	duration, err := time.ParseDuration(value)
	if err != nil {
		return def
	}
	return duration
}

func getEnvInt(key string, def int) int {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return def
	}
	number, err := strconv.Atoi(value)
	if err != nil {
		return def
	}
	return number
}
