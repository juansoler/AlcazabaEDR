#!/bin/bash
set -e

CERTS_DIR="${1:-./certs}"
mkdir -p "$CERTS_DIR"

cd "$CERTS_DIR"

echo "Generating CA certificate..."
openssl genrsa -out ca-key.pem 4096
openssl req -new -x509 -days 365 -key ca-key.pem -out ca-cert.pem \
    -subj "/CN=Sentinel CA/O=Sentinel EDR"

echo "Generating server certificate..."
openssl genrsa -out server-key.pem 4096
openssl req -new -key server-key.pem -out server.csr \
    -subj "/CN=server/O=Sentinel Server"
openssl x509 -req -days 365 -in server.csr -CA ca-cert.pem -CAkey ca-key.pem \
    -CAcreateserial -out server-cert.pem

echo "Generating agent certificate..."
openssl genrsa -out agent-key.pem 4096
openssl req -new -key agent-key.pem -out agent.csr \
    -subj "/CN=agent/O=Sentinel Agent"
openssl x509 -req -days 365 -in agent.csr -CA ca-cert.pem -CAkey ca-key.pem \
    -CAcreateserial -out agent-cert.pem

rm -f *.csr *.srl

chmod 600 *-key.pem
chmod 644 *-cert.pem

echo "Certificates generated in $CERTS_DIR"
echo "  CA Certificate: ca-cert.pem"
echo "  Server Certificate: server-cert.pem"
echo "  Agent Certificate: agent-cert.pem"
