package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

func main() {
	fmt.Println("Generating mTLS certificates for Sentinel EDR...")

	certsDir := "certs"
	if err := os.MkdirAll(certsDir, 0700); err != nil {
		log.Fatalf("Failed to create certificates directory: %v", err)
	}

	// Generate CA certificate
	caCert, caKey, err := generateCA()
	if err != nil {
		log.Fatalf("Failed to generate CA: %v", err)
	}

	if err := saveCertificate(filepath.Join(certsDir, "ca.crt"), caCert); err != nil {
		log.Fatalf("Failed to save CA certificate: %v", err)
	}

	if err := savePrivateKey(filepath.Join(certsDir, "ca.key"), caKey); err != nil {
		log.Fatalf("Failed to save CA private key: %v", err)
	}

	// Generate server certificate
	serverCert, serverKey, err := generateServerCertificate(caCert, caKey)
	if err != nil {
		log.Fatalf("Failed to generate server certificate: %v", err)
	}

	if err := saveCertificate(filepath.Join(certsDir, "server.crt"), serverCert); err != nil {
		log.Fatalf("Failed to save server certificate: %v", err)
	}

	if err := savePrivateKey(filepath.Join(certsDir, "server.key"), serverKey); err != nil {
		log.Fatalf("Failed to save server private key: %v", err)
	}

	// Generate agent certificate
	agentCert, agentKey, err := generateAgentCertificate(caCert, caKey)
	if err != nil {
		log.Fatalf("Failed to generate agent certificate: %v", err)
	}

	if err := saveCertificate(filepath.Join(certsDir, "agent.crt"), agentCert); err != nil {
		log.Fatalf("Failed to save agent certificate: %v", err)
	}

	if err := savePrivateKey(filepath.Join(certsDir, "agent.key"), agentKey); err != nil {
		log.Fatalf("Failed to save agent private key: %v", err)
	}

	// Generate TLS configurations
	generateTLSConfig(certsDir, caCert, serverCert, serverKey, agentCert, agentKey)

	fmt.Println("✓ Certificates generated successfully!")
	fmt.Printf("  Certificate files in: %s/\n", certsDir)
	fmt.Println("\n  Files: ca.crt, ca.key, server.crt, server.key, agent.crt, agent.key")
}

func generateCA() (*x509.Certificate, *ecdsa.PrivateKey, error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate CA private key: %w", err)
	}

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:         "Sentinel EDR CA",
			Organization:       []string{"Sentinel Security"},
			OrganizationalUnit: []string{"Security Operations"},
			Country:            []string{"US"},
			Province:           []string{"California"},
			Locality:           []string{"San Francisco"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create CA certificate: %w", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse CA certificate: %w", err)
	}

	return cert, privateKey, nil
}

func generateServerCertificate(caCert *x509.Certificate, caKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate server private key: %w", err)
	}

	template := x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject: pkix.Name{
			CommonName:         "sentinel-server",
			Organization:       []string{"Sentinel Security"},
			OrganizationalUnit: []string{"Security Operations"},
			Country:            []string{"US"},
			Province:           []string{"California"},
			Locality:           []string{"San Francisco"},
		},
		DNSNames:    []string{"localhost", "sentinel-server", "*.sentinel.local"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		NotBefore:   time.Now(),
		NotAfter:    time.Now().AddDate(5, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, caCert, &privateKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create server certificate: %w", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse server certificate: %w", err)
	}

	return cert, privateKey, nil
}

func generateAgentCertificate(caCert *x509.Certificate, caKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate agent private key: %w", err)
	}

	template := x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject: pkix.Name{
			CommonName:         "sentinel-agent",
			Organization:       []string{"Sentinel Security"},
			OrganizationalUnit: []string{"Endpoint Detection"},
			Country:            []string{"US"},
			Province:           []string{"California"},
			Locality:           []string{"San Francisco"},
		},
		DNSNames:    []string{"sentinel-agent", "*.agent.sentinel.local"},
		NotBefore:   time.Now(),
		NotAfter:    time.Now().AddDate(2, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, caCert, &privateKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create agent certificate: %w", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse agent certificate: %w", err)
	}

	return cert, privateKey, nil
}

func saveCertificate(filename string, cert *x509.Certificate) error {
	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	return pem.Encode(file, &pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	})
}

func savePrivateKey(filename string, key *ecdsa.PrivateKey) error {
	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	keyBytes, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}

	return pem.Encode(file, &pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: keyBytes,
	})
}

func generateTLSConfig(certsDir string, caCert *x509.Certificate, serverCert *x509.Certificate, serverKey *ecdsa.PrivateKey, agentCert *x509.Certificate, agentKey *ecdsa.PrivateKey) {
	// Server TLS config
	serverTLS := map[string]interface{}{
		"cert_file":           filepath.Join(certsDir, "server.crt"),
		"key_file":            filepath.Join(certsDir, "server.key"),
		"ca_file":             filepath.Join(certsDir, "ca.crt"),
		"require_client_cert": true,
		"min_version":         "TLS12",
	}

	serverConfigJSON, _ := json.MarshalIndent(serverTLS, "", "  ")
	os.WriteFile(filepath.Join(certsDir, "server_tls.json"), serverConfigJSON, 0600)

	// Agent TLS config
	agentTLS := map[string]interface{}{
		"cert_file":   filepath.Join(certsDir, "agent.crt"),
		"key_file":    filepath.Join(certsDir, "agent.key"),
		"ca_file":     filepath.Join(certsDir, "ca.crt"),
		"server_name": "sentinel-server",
		"min_version": "TLS12",
	}

	agentConfigJSON, _ := json.MarshalIndent(agentTLS, "", "  ")
	os.WriteFile(filepath.Join(certsDir, "agent_tls.json"), agentConfigJSON, 0600)

	// Create TLS certificate objects for in-memory use
	serverTLSCert, _ := tls.X509KeyPair(serverCert.Raw, encodePrivateKey(serverKey))
	agentTLSCert, _ := tls.X509KeyPair(agentCert.Raw, encodePrivateKey(agentKey))

	// Pool for CA cert
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	fmt.Println("✓ TLS configuration files generated")
	_ = serverTLSCert
	_ = agentTLSCert
	_ = caPool
}

func encodePrivateKey(key *ecdsa.PrivateKey) []byte {
	keyBytes, _ := x509.MarshalECPrivateKey(key)
	return keyBytes
}
