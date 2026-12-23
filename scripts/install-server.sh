#!/usr/bin/env bash
set -euo pipefail

# Instalador automático de Sentinel EDR Server + UI + ClickHouse + PostgreSQL en Docker.
# Uso:
#   curl -fsSL https://raw.githubusercontent.com/juansoler/AlcazabaEDR/main/scripts/install-server.sh | bash

DEFAULT_HOME="${HOME:-}"
if [[ -z "$DEFAULT_HOME" ]]; then
  DEFAULT_HOME="$(getent passwd "$(id -u)" 2>/dev/null | cut -d: -f6 || true)"
fi
if [[ -z "$DEFAULT_HOME" ]]; then
  if [[ "$(id -u)" -eq 0 ]]; then
    DEFAULT_HOME="/root"
  else
    DEFAULT_HOME="/tmp"
  fi
fi

REPO_URL="${SENTINEL_REPO_URL:-https://github.com/juansoler/AlcazabaEDR.git}"
INSTALL_DIR="${SENTINEL_SERVER_DIR:-$DEFAULT_HOME/sentinel-edr}"

for cmd in git docker; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Error: se requiere '$cmd' instalado." >&2
    exit 1
  fi
done

if ! docker compose version >/dev/null 2>&1; then
  echo "Error: se requiere Docker Compose v2 ('docker compose')." >&2
  exit 1
fi

if [[ -d "$INSTALL_DIR/.git" ]]; then
  echo "[*] Actualizando repositorio existente en $INSTALL_DIR..."
  git -C "$INSTALL_DIR" pull --ff-only
else
  echo "[*] Clonando Sentinel EDR en $INSTALL_DIR..."
  git clone --depth 1 "$REPO_URL" "$INSTALL_DIR"
fi

cd "$INSTALL_DIR"

if [[ ! -f .env ]]; then
  echo "[*] Generando .env con claves aleatorias seguras..."
  cp .env.example .env
  API_KEY="$(openssl rand -hex 24 2>/dev/null || tr -dc 'a-f0-9' </dev/urandom | head -c 48)"
  CH_PASS="$(openssl rand -hex 16 2>/dev/null || tr -dc 'a-f0-9' </dev/urandom | head -c 32)"
  PG_PASS="$(openssl rand -hex 16 2>/dev/null || tr -dc 'a-f0-9' </dev/urandom | head -c 32)"

  sed -i "s|^SENTINEL_API_KEY=.*|SENTINEL_API_KEY=${API_KEY}|" .env
  sed -i "s|^CLICKHOUSE_PASSWORD=.*|CLICKHOUSE_PASSWORD=${CH_PASS}|" .env
  if grep -q '^POSTGRES_PASSWORD=' .env; then
    sed -i "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=${PG_PASS}|" .env
  else
    echo "POSTGRES_PASSWORD=${PG_PASS}" >> .env
  fi
fi

if [[ ! -f certs/ca.crt || ! -f certs/server.crt ]]; then
  echo "[*] Generando certificados mTLS en certs/..."
  if command -v go >/dev/null 2>&1; then
    go run scripts/generate_certs.go
  elif [[ -x scripts/generate-certs.sh ]]; then
    bash scripts/generate-certs.sh
  else
    docker run --rm -v "$PWD:/app" -w /app golang:1.24-alpine go run scripts/generate_certs.go
  fi
fi

echo "[*] Construyendo y arrancando contenedores..."
docker compose up -d --build

echo ""
echo "[+] Sentinel EDR Server desplegado correctamente."
echo "    Dashboard UI: http://localhost:3002"
echo "    API REST:     http://localhost:8080/health"
echo "    gRPC mTLS:    0.0.0.0:50051"
grep -E '^SENTINEL_API_KEY=' .env || true
