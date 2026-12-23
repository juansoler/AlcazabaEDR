package main

import (
	"encoding/json"
	"testing"
	"time"

	"sentinel/pkg/server/detection"
)

// The metadata column is a bounded, valid JSON document: it is evidence, not
// an arbitrary blob, and it can never grow without limit.
func TestBoundedMetadata(t *testing.T) {
	alert := &detection.Alert{
		ID: "a1", RuleID: "rule-1", Tags: []string{"attack.execution"},
		MitreTechniques: []string{"T1059.001 - PowerShell"},
		Indicators:      []string{"203.0.113.7"},
		EventData: map[string]interface{}{
			"factors":        map[string]interface{}{"lookalike": "imitates svchost"},
			"correlation_id": "abc123",
		},
	}

	metadata := boundedMetadata(alert)
	var decoded map[string]interface{}
	if err := json.Unmarshal([]byte(metadata), &decoded); err != nil {
		t.Fatalf("metadata is not valid JSON: %q (%v)", metadata, err)
	}
	if decoded["correlation_id"] != "abc123" {
		t.Fatalf("metadata = %v", decoded)
	}
	// The techniques are part of the evidence the alert keeps.
	mitre, ok := decoded["mitre_techniques"].([]interface{})
	if !ok || len(mitre) != 1 || mitre[0] != "T1059.001 - PowerShell" {
		t.Fatalf("mitre_techniques = %v", decoded["mitre_techniques"])
	}

	// An alert with nothing to say produces an empty document, not null.
	if got := boundedMetadata(&detection.Alert{}); got != "{}" {
		t.Fatalf("empty metadata = %q, want {}", got)
	}
}

func TestBoundedMetadata_IsBounded(t *testing.T) {
	huge := make([]string, 0, 1000)
	for i := 0; i < 1000; i++ {
		huge = append(huge, string(make([]byte, 64)))
	}
	alert := &detection.Alert{Tags: huge, Indicators: huge}

	metadata := boundedMetadata(alert)
	if len(metadata) > maxAlertMetadataBytes {
		t.Fatalf("metadata is %d bytes, the limit is %d", len(metadata), maxAlertMetadataBytes)
	}
	var decoded map[string]interface{}
	if err := json.Unmarshal([]byte(metadata), &decoded); err != nil {
		t.Fatalf("truncated metadata is not valid JSON: %v", err)
	}
}

func TestConfigValidation(t *testing.T) {
	valid := Config{
		GRPCPort: "50051", HTTPPort: "8080", CORSOrigins: []string{"http://localhost:3002"},
		EventTimeout: 5 * time.Second, PostgresMaxConns: 10,
	}
	if err := valid.validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}

	tests := map[string]func(*Config){
		"bad grpc port":       func(c *Config) { c.GRPCPort = "not-a-port" },
		"grpc port too large": func(c *Config) { c.GRPCPort = "70000" },
		"no cors origins":     func(c *Config) { c.CORSOrigins = nil },
		"zero event timeout":  func(c *Config) { c.EventTimeout = 0 },
		"huge event timeout":  func(c *Config) { c.EventTimeout = time.Hour },
		"zero max conns":      func(c *Config) { c.PostgresMaxConns = 0 },
	}
	for name, mutate := range tests {
		cfg := valid
		mutate(&cfg)
		if err := cfg.validate(); err == nil {
			t.Errorf("%s: expected a validation error", name)
		}
	}
}

func TestLoadConfigFromEnv(t *testing.T) {
	t.Setenv("GRPC_PORT", "50052")
	t.Setenv("HTTP_PORT", "8081")
	t.Setenv("GRPC_INSECURE", "true")
	t.Setenv("CORS_ORIGINS", " http://a , http://b ")
	t.Setenv("SENTINEL_EVENT_TIMEOUT", "2s")
	t.Setenv("POSTGRES_DSN", "postgresql://sentinel:x@localhost:5432/sentinel")
	t.Setenv("POSTGRES_MAX_CONNS", "4")

	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GRPCPort != "50052" || cfg.HTTPPort != "8081" || !cfg.GRPCInsecure ||
		len(cfg.CORSOrigins) != 2 || cfg.CORSOrigins[0] != "http://a" ||
		cfg.EventTimeout != 2*time.Second || cfg.PostgresMaxConns != 4 ||
		cfg.PostgresDSN == "" {
		t.Fatalf("config = %+v", cfg)
	}

	// An invalid value is a start-up error, not a silent default.
	t.Setenv("GRPC_PORT", "nope")
	if _, err := loadConfig(); err == nil {
		t.Fatal("an invalid GRPC_PORT must fail the start-up")
	}
}
