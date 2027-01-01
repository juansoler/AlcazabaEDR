#!/usr/bin/env bash

# Copyright (c) 2026 AlcazabaEDR / Sentinel EDR
# License: MIT | https://github.com/juansoler/AlcazabaEDR
#
# Configura de forma interactiva la red/IP usada por AlcazabaEDR en un LXC
# (por ejemplo, para publicar por NetBird, Tailscale, WireGuard, LAN o ambas).
#
# Uso dentro del LXC:
#   bash /opt/alcazaba-edr/proxmox/configure-network.sh
#
# Uso desde el host Proxmox:
#   pct exec <CTID> -- bash /opt/alcazaba-edr/proxmox/configure-network.sh

set -euo pipefail

INSTALL_DIR="${SENTINEL_INSTALL_DIR:-/opt/alcazaba-edr}"
UI_PORT="${UI_PORT:-3002}"
API_PORT="${API_PORT:-8080}"
GRPC_PORT="${GRPC_PORT:-50051}"
SCHEME="http"
BIND_MODE=""
SKIP_RESTART=0

msg_info() { echo -e "\n[*] $1..."; }
msg_ok() { echo -e "[+] $1"; }
msg_warn() { echo -e "[!] $1" >&2; }
msg_error() { echo -e "[ERROR] $1" >&2; }

usage() {
  cat <<EOF
Uso: $(basename "$0") [opciones]

Configura de forma interactiva la IP/dominio de acceso para AlcazabaEDR
(CORS_ORIGINS, NEXT_PUBLIC_API_URL, NEXT_PUBLIC_WS_URL y, opcionalmente,
el enlace de puertos en docker-compose.override.yml).

Opciones:
  --dir <ruta>      Directorio de instalación (por defecto: ${INSTALL_DIR})
  --ui-port <num>   Puerto de la UI (por defecto: ${UI_PORT})
  --api-port <num>  Puerto de la API REST/WS (por defecto: ${API_PORT})
  --grpc-port <num> Puerto gRPC mTLS (por defecto: ${GRPC_PORT})
  --https           Usar https/wss en las URLs generadas
  --no-restart      Actualizar archivos sin reiniciar Docker Compose
  -h, --help        Mostrar esta ayuda
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dir)
      INSTALL_DIR="${2:-}"
      shift 2
      ;;
    --ui-port)
      UI_PORT="${2:-}"
      shift 2
      ;;
    --api-port)
      API_PORT="${2:-}"
      shift 2
      ;;
    --grpc-port)
      GRPC_PORT="${2:-}"
      shift 2
      ;;
    --https)
      SCHEME="https"
      shift
      ;;
    --no-restart)
      SKIP_RESTART=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      msg_error "Opción desconocida: $1"
      usage
      exit 1
      ;;
  esac
done

for cmd in ip docker awk grep sed; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    msg_error "Comando requerido no encontrado: $cmd"
    exit 1
  fi
done

ENV_FILE="${INSTALL_DIR}/.env"
if [[ ! -f "$ENV_FILE" ]]; then
  msg_error "No se encontró ${ENV_FILE}. Comprueba la ruta con --dir."
  exit 1
fi

read_env_value() {
  local key="$1"
  grep -E "^${key}=" "$ENV_FILE" | tail -n 1 | cut -d= -f2- || true
}

upsert_env_value() {
  local key="$1"
  local value="$2"
  local escaped
  escaped="$(printf '%s' "$value" | sed -e 's/[&|\\]/\\&/g')"
  if grep -qE "^${key}=" "$ENV_FILE"; then
    sed -i "s|^${key}=.*|${key}=${escaped}|" "$ENV_FILE"
  else
    printf '\n%s=%s\n' "$key" "$value" >> "$ENV_FILE"
  fi
}

describe_iface() {
  local iface="$1"
  case "$iface" in
    wt*) echo "NetBird" ;;
    tailscale*) echo "Tailscale" ;;
    wg*) echo "WireGuard" ;;
    tun*|tap*) echo "VPN/TUN" ;;
    eth*|ens*|enp*|eno*) echo "LAN" ;;
    *) echo "Red" ;;
  esac
}

detect_interfaces() {
  IFACE_NAMES=()
  IFACE_IPS=()
  IFACE_LABELS=()

  while read -r iface ip_addr; do
    [[ -z "$iface" || -z "$ip_addr" ]] && continue
    case "$iface" in
      lo|docker*|br-*|veth*|cni*|flannel*|virbr*) continue ;;
    esac
    IFACE_NAMES+=("$iface")
    IFACE_IPS+=("$ip_addr")
    IFACE_LABELS+=("$(describe_iface "$iface")")
  done < <(ip -4 -o addr show scope global 2>/dev/null | awk '{sub(/\/.*/, "", $4); print $2, $4}')
}

join_unique_origins() {
  local result=""
  local item
  for item in "$@"; do
    [[ -z "$item" ]] && continue
    case ",${result}," in
      *",${item},"*) ;;
      *)
        if [[ -z "$result" ]]; then
          result="$item"
        else
          result="${result},${item}"
        fi
        ;;
    esac
  done
  printf '%s' "$result"
}

WS_SCHEME="ws"
if [[ "$SCHEME" == "https" ]]; then
  WS_SCHEME="wss"
fi

# Leer puertos configurados en .env si existen
ENV_HTTP_PORT="$(read_env_value "HTTP_PORT")"
ENV_GRPC_PORT="$(read_env_value "GRPC_PORT")"
if [[ -n "$ENV_HTTP_PORT" && "$API_PORT" == "8080" ]]; then
  API_PORT="$ENV_HTTP_PORT"
fi
if [[ -n "$ENV_GRPC_PORT" && "$GRPC_PORT" == "50051" ]]; then
  GRPC_PORT="$ENV_GRPC_PORT"
fi

detect_interfaces

echo "================================================================"
echo "  AlcazabaEDR — Configurador interactivo de red"
echo "================================================================"
echo "  Directorio: ${INSTALL_DIR}"
echo "  Configuración actual:"
echo "    CORS_ORIGINS        = $(read_env_value "CORS_ORIGINS")"
echo "    NEXT_PUBLIC_API_URL = $(read_env_value "NEXT_PUBLIC_API_URL")"
echo "    NEXT_PUBLIC_WS_URL  = $(read_env_value "NEXT_PUBLIC_WS_URL")"
echo ""
echo "Interfaces IPv4 detectadas:"

CUSTOM_OPTION=$(( ${#IFACE_IPS[@]} + 1 ))
if [[ ${#IFACE_IPS[@]} -eq 0 ]]; then
  echo "  (No se detectaron interfaces IPv4 activas)"
else
  for i in "${!IFACE_IPS[@]}"; do
    printf "  [%d] %-16s %-15s (%s)\n" "$((i + 1))" "${IFACE_IPS[$i]}" "${IFACE_NAMES[$i]}" "${IFACE_LABELS[$i]}"
  done
fi
printf "  [%d] Introducir IP o dominio manualmente\n" "$CUSTOM_OPTION"
echo ""

PRIMARY_HOST=""
while [[ -z "$PRIMARY_HOST" ]]; do
  read -r -p "Selecciona la IP/host principal para el navegador y API [1-${CUSTOM_OPTION}]: " CHOICE
  if [[ "$CHOICE" =~ ^[0-9]+$ ]]; then
    if (( CHOICE >= 1 && CHOICE <= ${#IFACE_IPS[@]} )); then
      PRIMARY_HOST="${IFACE_IPS[$((CHOICE - 1))]}"
    elif (( CHOICE == CUSTOM_OPTION )); then
      read -r -p "Introduce la IP o dominio (ej. 100.80.1.10 o edr.tudominio.local): " CUSTOM_HOST
      CUSTOM_HOST="$(printf '%s' "$CUSTOM_HOST" | tr -d '[:space:]')"
      if [[ -n "$CUSTOM_HOST" ]]; then
        PRIMARY_HOST="$CUSTOM_HOST"
      fi
    fi
  fi
  if [[ -z "$PRIMARY_HOST" ]]; then
    msg_warn "Selección no válida. Inténtalo de nuevo."
  fi
done

echo ""
echo "¿Qué orígenes quieres permitir en CORS / WebSocket (CORS_ORIGINS)?"
echo "  [1] Solo ${PRIMARY_HOST} (más localhost)"
echo "  [2] Todas las interfaces detectadas + ${PRIMARY_HOST} (recomendado si usas LAN y VPN)"
echo "  [3] Introducir lista adicional de IPs/dominios"
read -r -p "Opción [2]: " CORS_CHOICE
CORS_CHOICE="${CORS_CHOICE:-2}"

ORIGIN_LIST=("${SCHEME}://${PRIMARY_HOST}:${UI_PORT}")

case "$CORS_CHOICE" in
  1)
    ;;
  2)
    for ip_addr in "${IFACE_IPS[@]}"; do
      ORIGIN_LIST+=("${SCHEME}://${ip_addr}:${UI_PORT}")
    done
    ;;
  3)
    read -r -p "IPs/dominios adicionales separados por coma (ej. 192.168.1.135,edr.local): " EXTRA_HOSTS
    IFS=',' read -r -a EXTRA_ARR <<< "$EXTRA_HOSTS"
    for h in "${EXTRA_ARR[@]}"; do
      h="$(printf '%s' "$h" | tr -d '[:space:]')"
      [[ -z "$h" ]] && continue
      if [[ "$h" == http://* || "$h" == https://* ]]; then
        ORIGIN_LIST+=("$h")
      else
        ORIGIN_LIST+=("${SCHEME}://${h}:${UI_PORT}")
      fi
    done
    ;;
  *)
    msg_warn "Opción no reconocida; se usarán todas las interfaces detectadas."
    for ip_addr in "${IFACE_IPS[@]}"; do
      ORIGIN_LIST+=("${SCHEME}://${ip_addr}:${UI_PORT}")
    done
    ;;
esac

ORIGIN_LIST+=("http://localhost:${UI_PORT}" "http://localhost:3000")
NEW_CORS_ORIGINS="$(join_unique_origins "${ORIGIN_LIST[@]}")"
NEW_API_URL="${SCHEME}://${PRIMARY_HOST}:${API_PORT}/api/v1"
NEW_WS_URL="${WS_SCHEME}://${PRIMARY_HOST}:${API_PORT}/api/v1/ws"

echo ""
echo "¿Cómo quieres publicar los puertos Docker (${UI_PORT}, ${API_PORT}, ${GRPC_PORT})?"
echo "  [1] Todas las interfaces (0.0.0.0) — recomendado para VPN/NetBird y evitar fallos al arrancar"
echo "  [2] Enlazar estrictamente a ${PRIMARY_HOST} (solo accesible desde esa IP)"
read -r -p "Opción [1]: " BIND_CHOICE
BIND_CHOICE="${BIND_CHOICE:-1}"
if [[ "$BIND_CHOICE" == "2" ]]; then
  BIND_MODE="strict"
  msg_warn "Si ${PRIMARY_HOST} pertenece a una VPN (ej. wt0), asegúrate de que esté levantada antes de Docker."
else
  BIND_MODE="all"
fi

echo ""
echo "Resumen de cambios:"
echo "  CORS_ORIGINS        = ${NEW_CORS_ORIGINS}"
echo "  NEXT_PUBLIC_API_URL = ${NEW_API_URL}"
echo "  NEXT_PUBLIC_WS_URL  = ${NEW_WS_URL}"
if [[ "$BIND_MODE" == "strict" ]]; then
  echo "  Bind de puertos     = Solo ${PRIMARY_HOST} (${UI_PORT}, ${API_PORT}, ${GRPC_PORT})"
else
  echo "  Bind de puertos     = 0.0.0.0 (controlar acceso con firewall / NetBird ACLs)"
fi
echo ""

read -r -p "¿Aplicar estos cambios? [s/N]: " CONFIRM
if [[ ! "$CONFIRM" =~ ^[sSyY]$ ]]; then
  echo "Cancelado. No se ha modificado ningún archivo."
  exit 0
fi

TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
ENV_BACKUP="${ENV_FILE}.bak.${TIMESTAMP}"
cp -a "$ENV_FILE" "$ENV_BACKUP"
msg_ok "Copia de seguridad guardada en ${ENV_BACKUP}"

upsert_env_value "CORS_ORIGINS" "$NEW_CORS_ORIGINS"
upsert_env_value "NEXT_PUBLIC_API_URL" "$NEW_API_URL"
upsert_env_value "NEXT_PUBLIC_WS_URL" "$NEW_WS_URL"
msg_ok "Archivo ${ENV_FILE} actualizado"

OVERRIDE_FILE="${INSTALL_DIR}/docker-compose.override.yml"
if [[ "$BIND_MODE" == "strict" ]]; then
  if [[ -f "$OVERRIDE_FILE" ]]; then
    cp -a "$OVERRIDE_FILE" "${OVERRIDE_FILE}.bak.${TIMESTAMP}"
    msg_ok "Copia de seguridad guardada en ${OVERRIDE_FILE}.bak.${TIMESTAMP}"
  fi
  cat > "$OVERRIDE_FILE" <<EOF
services:
  clickhouse:
    ulimits: !reset {}
  server:
    ports: !override
      - "${PRIMARY_HOST}:${GRPC_PORT}:50051"
      - "${PRIMARY_HOST}:${API_PORT}:8080"
  ui:
    ports: !override
      - "${PRIMARY_HOST}:${UI_PORT}:3000"
EOF
  msg_ok "Archivo ${OVERRIDE_FILE} configurado con enlace estricto a ${PRIMARY_HOST}"
fi

cd "$INSTALL_DIR"

COMPOSE_ARGS=(-f docker-compose.yml)
USING_GHCR=0
if [[ -f docker-compose.ghcr.yml ]]; then
  COMPOSE_ARGS+=(-f docker-compose.ghcr.yml)
  USING_GHCR=1
fi
if [[ -f docker-compose.override.yml ]]; then
  COMPOSE_ARGS+=(-f docker-compose.override.yml)
fi

if [[ "$SKIP_RESTART" -eq 1 ]]; then
  msg_warn "Se omitió el reinicio de Docker Compose (--no-restart)."
else
  msg_info "Aplicando cambios con Docker Compose"
  if [[ "$USING_GHCR" -eq 1 ]]; then
    docker compose "${COMPOSE_ARGS[@]}" up -d
  else
    msg_warn "No se encontró docker-compose.ghcr.yml; reconstruyendo imagen UI para aplicar NEXT_PUBLIC_*"
    docker compose "${COMPOSE_ARGS[@]}" up -d --build ui server
  fi
  msg_ok "Contenedores actualizados"

  if command -v curl >/dev/null 2>&1; then
    msg_info "Comprobando salud de la API (${SCHEME}://${PRIMARY_HOST}:${API_PORT}/health)"
    HEALTH_OK=0
    for _ in $(seq 1 10); do
      if curl -fsS --max-time 3 "${SCHEME}://${PRIMARY_HOST}:${API_PORT}/health" >/dev/null 2>&1; then
        HEALTH_OK=1
        break
      fi
      sleep 2
    done
    if [[ "$HEALTH_OK" -eq 1 ]]; then
      msg_ok "API accesible correctamente en ${SCHEME}://${PRIMARY_HOST}:${API_PORT}/health"
    else
      msg_warn "No se pudo verificar ${SCHEME}://${PRIMARY_HOST}:${API_PORT}/health todavía. Revisa firewall/NetBird o logs con: docker compose logs -f server"
    fi
  fi
fi

echo ""
echo "================================================================"
echo "  Configuración de red aplicada"
echo "================================================================"
echo "  Dashboard UI: ${SCHEME}://${PRIMARY_HOST}:${UI_PORT}"
echo "  API REST:     ${SCHEME}://${PRIMARY_HOST}:${API_PORT}/health"
echo "  gRPC mTLS:    ${PRIMARY_HOST}:${GRPC_PORT}"
echo "  Backup .env:  ${ENV_BACKUP}"
echo ""
echo "  Si necesitas revertir:"
echo "    cp ${ENV_BACKUP} ${ENV_FILE}"
echo "    docker compose ${COMPOSE_ARGS[*]} up -d"
echo "================================================================"
