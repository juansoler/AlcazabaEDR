package main

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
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
// SENTINEL_SERVER (host:port) so install scripts can point the agent at the
// right server without rebuilding.
func serverAddress() string {
	return getEnv("SENTINEL_SERVER", "127.0.0.1:50051")
}

// --- identity ---------------------------------------------------------------

var agentIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{3,63}$`)

// agentIDFile is where the agent identity is persisted.
func agentIDFile() string {
	if path := strings.TrimSpace(os.Getenv("SENTINEL_AGENT_ID_FILE")); path != "" {
		return path
	}
	return filepath.Join(stateDirectory(), "agent.id")
}

// loadAgentID returns the stable identity of this endpoint. The ID is
// generated once, stored on disk and reused across restarts and upgrades, so
// events, alerts and policies stay attached to the same agent. Deriving it
// from the current time (as earlier versions did) made every restart look
// like a new agent.
func loadAgentID() string {
	if id := strings.ToLower(strings.TrimSpace(os.Getenv("SENTINEL_AGENT_ID"))); agentIDPattern.MatchString(id) {
		return id
	}

	path := agentIDFile()
	if data, err := os.ReadFile(path); err == nil {
		if id := strings.TrimSpace(string(data)); agentIDPattern.MatchString(id) {
			return id
		}
	}

	id := newAgentID()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err == nil {
		if err := os.WriteFile(path, []byte(id+"\n"), 0o600); err != nil {
			log.Printf("WARNING: cannot persist the agent ID in %s: %v", path, err)
		}
	} else {
		log.Printf("WARNING: cannot create %s: %v", filepath.Dir(path), err)
	}
	if _, err := os.Stat(path); err != nil {
		log.Printf("WARNING: the agent ID (%s) is not persisted; the agent will get a new identity on the next start", id)
	}
	return id
}

// newAgentID builds "<hostname-slug>-<random>" from the machine name and six
// random bytes. Randomness, not a machine identifier, guarantees uniqueness:
// cloned VMs share their machine-id but must remain distinct agents.
func newAgentID() string {
	var buf [6]byte
	if _, err := rand.Read(buf[:]); err != nil {
		log.Fatalf("cannot generate the agent ID: %v", err)
	}
	hostname, _ := os.Hostname()
	return slugifyHostname(hostname) + "-" + hex.EncodeToString(buf[:])
}

func slugifyHostname(hostname string) string {
	lower := strings.ToLower(hostname)
	var b strings.Builder
	dash := false
	for _, r := range lower {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	slug := strings.Trim(b.String(), "-")
	if len(slug) > 24 {
		slug = strings.Trim(slug[:24], "-")
	}
	if slug == "" {
		slug = "host"
	}
	return slug
}

// --- transport --------------------------------------------------------------

// loadTransportCredentials builds the credentials for the server connection.
//
// The agent never degrades TLS on its own: a missing or broken certificate is
// an error. The only way to run without TLS is to set SENTINEL_INSECURE=true
// explicitly, which must match a server started with GRPC_INSECURE=true.
func loadTransportCredentials() (credentials.TransportCredentials, error) {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("SENTINEL_INSECURE")), "true") {
		log.Println("WARNING: SENTINEL_INSECURE=true - connecting to the server WITHOUT TLS (development only)")
		return insecure.NewCredentials(), nil
	}

	certsDir := getEnv("SENTINEL_CERT_DIR", "certs")

	agentCert, err := tls.LoadX509KeyPair(
		filepath.Join(certsDir, "agent.crt"),
		filepath.Join(certsDir, "agent.key"),
	)
	if err != nil {
		return nil, fmt.Errorf("loading agent certificate from %s: %w", certsDir, err)
	}

	caCert, err := os.ReadFile(filepath.Join(certsDir, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("reading CA certificate from %s: %w", certsDir, err)
	}

	certPool := x509.NewCertPool()
	if !certPool.AppendCertsFromPEM(caCert) {
		return nil, fmt.Errorf("cannot parse %s: no certificate found", filepath.Join(certsDir, "ca.crt"))
	}

	return credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{agentCert},
		RootCAs:      certPool,
		ServerName:   "sentinel-server",
		MinVersion:   tls.VersionTLS12,
	}), nil
}
