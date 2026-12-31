#!/usr/bin/env bash

# Copyright (c) 2026 AlcazabaEDR / Sentinel EDR
# License: MIT | https://github.com/juansoler/AlcazabaEDR
# Source: https://github.com/juansoler/AlcazabaEDR
#
# Payload script executed inside a Debian 12 LXC container.
# Compatible with community-scripts/ProxmoxVE (when FUNCTIONS_FILE_PATH is set)
# and standalone execution (inside any Debian/Ubuntu LXC).

set -euo pipefail

if [[ -n "${FUNCTIONS_FILE_PATH:-}" ]]; then
  source /dev/stdin <<<"$FUNCTIONS_FILE_PATH"
  color
  verb_ip6
  catch_errors
  setting_up_container
  network_check
  update_os
else
  msg_info() { echo -e "\n[*] $1..."; }
  msg_ok() { echo -e "[+] $1"; }
  msg_error() { echo -e "[!] $1" >&2; }
  export DEBIAN_FRONTEND=noninteractive
  msg_info "Actualizando sistema operativo"
  apt-get update -qq
  apt-get upgrade -y -qq
  msg_ok "Sistema operativo actualizado"
fi

REPO_URL="${SENTINEL_REPO_URL:-https://github.com/juansoler/AlcazabaEDR.git}"
INSTALL_DIR="${SENTINEL_INSTALL_DIR:-/opt/alcazaba-edr}"

msg_info "Instalando dependencias base"
apt-get install -y -qq ca-certificates curl git gnupg openssl
msg_ok "Dependencias base instaladas"

if ! command -v docker >/dev/null 2>&1; then
  msg_info "Instalando Docker Engine y Docker Compose v2"
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/debian/gpg | gpg --dearmor --yes -o /etc/apt/keyrings/docker.gpg
  chmod a+r /etc/apt/keyrings/docker.gpg

  . /etc/os-release
  CODENAME="${VERSION_CODENAME:-bookworm}"
  DISTRO="${ID:-debian}"
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/${DISTRO} ${CODENAME} stable" \
    > /etc/apt/sources.list.d/docker.list

  apt-get update -qq
  apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
  systemctl enable --now docker
  msg_ok "Docker Engine y Docker Compose v2 instalados"
else
  msg_ok "Docker ya estaba instalado"
fi

if [[ -d "${INSTALL_DIR}/.git" ]]; then
  msg_info "Actualizando repositorio en ${INSTALL_DIR}"
  git -C "${INSTALL_DIR}" pull --ff-only
  msg_ok "Repositorio actualizado"
else
  msg_info "Clonando AlcazabaEDR en ${INSTALL_DIR}"
  git clone --depth 1 "${REPO_URL}" "${INSTALL_DIR}"
  msg_ok "Repositorio clonado"
fi

cd "${INSTALL_DIR}"

CONTAINER_IP="$(ip -4 -o addr show scope global eth0 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1 || true)"
if [[ -z "$CONTAINER_IP" ]]; then
  CONTAINER_IP="$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -n 1 || true)"
fi
CONTAINER_IP="${CONTAINER_IP:-127.0.0.1}"

if [[ ! -f .env ]]; then
  msg_info "Generando archivo .env con claves seguras"
  cp .env.example .env

  API_KEY="$(openssl rand -hex 24)"
  CH_PASS="$(openssl rand -hex 16)"
  PG_PASS="$(openssl rand -hex 16)"
  UPDATE_WEBHOOK_TOKEN="$(openssl rand -hex 24)"

  sed -i "s|^SENTINEL_API_KEY=.*|SENTINEL_API_KEY=${API_KEY}|" .env
  sed -i "s|^CLICKHOUSE_PASSWORD=.*|CLICKHOUSE_PASSWORD=${CH_PASS}|" .env
  sed -i "s|^CLICKHOUSE_DSN=.*|CLICKHOUSE_DSN=tcp://clickhouse:9000?username=sentinel\&password=${CH_PASS}\&database=sentinel|" .env
  if grep -q '^POSTGRES_PASSWORD=' .env; then
    sed -i "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=${PG_PASS}|" .env
  else
    echo "POSTGRES_PASSWORD=${PG_PASS}" >> .env
  fi
  if grep -q '^SENTINEL_UPDATE_WEBHOOK_TOKEN=' .env; then
    sed -i "s|^SENTINEL_UPDATE_WEBHOOK_TOKEN=.*|SENTINEL_UPDATE_WEBHOOK_TOKEN=${UPDATE_WEBHOOK_TOKEN}|" .env
  else
    echo "SENTINEL_UPDATE_WEBHOOK_TOKEN=${UPDATE_WEBHOOK_TOKEN}" >> .env
  fi
  sed -i "s|^POSTGRES_DSN=.*|POSTGRES_DSN=postgresql://sentinel:${PG_PASS}@postgres:5432/sentinel|" .env
  sed -i "s|^CORS_ORIGINS=.*|CORS_ORIGINS=http://${CONTAINER_IP}:3002,http://localhost:3002,http://localhost:3000|" .env
  sed -i "s|^NEXT_PUBLIC_API_URL=.*|NEXT_PUBLIC_API_URL=http://${CONTAINER_IP}:8080/api/v1|" .env
  sed -i "s|^NEXT_PUBLIC_WS_URL=.*|NEXT_PUBLIC_WS_URL=ws://${CONTAINER_IP}:8080/api/v1/ws|" .env
  sed -i "s|^NEXT_PUBLIC_API_KEY=.*|NEXT_PUBLIC_API_KEY=${API_KEY}|" .env
  msg_ok "Archivo .env configurado para IP ${CONTAINER_IP}"
fi

if [[ ! -f certs/ca.crt || ! -f certs/server.crt ]]; then
  msg_info "Generando certificados mTLS"
  docker run --rm -v "${INSTALL_DIR}:/app" -w /app golang:1.24-alpine go run scripts/generate_certs.go
  msg_ok "Certificados mTLS generados"
fi

# Ensure existing installations also have a webhook token for 1-click UI updates.
if ! grep -q '^SENTINEL_UPDATE_WEBHOOK_TOKEN=.\+' .env; then
  UPDATE_WEBHOOK_TOKEN="$(openssl rand -hex 24)"
  if grep -q '^SENTINEL_UPDATE_WEBHOOK_TOKEN=' .env; then
    sed -i "s|^SENTINEL_UPDATE_WEBHOOK_TOKEN=.*|SENTINEL_UPDATE_WEBHOOK_TOKEN=${UPDATE_WEBHOOK_TOKEN}|" .env
  else
    echo "SENTINEL_UPDATE_WEBHOOK_TOKEN=${UPDATE_WEBHOOK_TOKEN}" >> .env
  fi
fi

# Unprivileged LXC containers cannot raise RLIMIT_NOFILE (rlimit type 7) via runc.
if [[ ! -f docker-compose.override.yml ]]; then
  msg_info "Configurando compatibilidad de ulimits para LXC no privilegiado"
  cat > docker-compose.override.yml <<'EOF'
services:
  clickhouse:
    ulimits: !reset {}
EOF
  msg_ok "Archivo docker-compose.override.yml creado"
fi

if [[ -f docker-compose.ghcr.yml ]]; then
  msg_info "Descargando y arrancando stack AlcazabaEDR (GHCR + actualización 1-clic con Watchtower)"
  docker compose -f docker-compose.yml -f docker-compose.ghcr.yml -f docker-compose.override.yml up -d
else
  msg_info "Construyendo y arrancando stack AlcazabaEDR (puede tardar varios minutos)"
  docker compose up -d --build
fi
# Ensure the persistent /data volume is writable by the non-root sentinel user (uid 10001).
docker compose exec -T -u root server chown -R 10001:10001 /data >/dev/null 2>&1 || true
msg_ok "Stack AlcazabaEDR iniciado"

if command -v motd_ssh >/dev/null 2>&1; then
  motd_ssh
fi
if command -v customize >/dev/null 2>&1; then
  customize
fi

if [[ -n "${FUNCTIONS_FILE_PATH:-}" ]]; then
  msg_info "Limpiando paquetes temporales"
  apt-get -y autoremove -qq
  apt-get -y autoclean -qq
  msg_ok "Limpieza completada"
fi

SAVED_KEY="$(grep '^SENTINEL_API_KEY=' .env | cut -d= -f2- || true)"
echo ""
echo "================================================================"
echo "  AlcazabaEDR / Sentinel EDR instalado correctamente en LXC"
echo "================================================================"
echo "  Dashboard UI: http://${CONTAINER_IP}:3002"
echo "  API REST:     http://${CONTAINER_IP}:8080/health"
echo "  gRPC mTLS:    ${CONTAINER_IP}:50051"
echo "  API Key:      ${SAVED_KEY}"
echo "  Directorio:   ${INSTALL_DIR}"
echo "================================================================"
