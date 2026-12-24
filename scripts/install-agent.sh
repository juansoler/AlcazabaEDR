#!/usr/bin/env bash
set -euo pipefail

# Instalador automático de Sentinel EDR Agent para Linux (systemd).
# Uso desde servidor Sentinel:
#   curl -fsSL https://raw.githubusercontent.com/juansoler/AlcazabaEDR/main/scripts/install-agent.sh | sudo SENTINEL_SERVER_URL=http://<IP>:8080 SENTINEL_API_KEY=<KEY> bash
# Uso desde GitHub Releases:
#   curl -fsSL https://raw.githubusercontent.com/juansoler/AlcazabaEDR/main/scripts/install-agent.sh | sudo SENTINEL_SERVER=<IP>:50051 bash

REPO="${SENTINEL_REPO:-juansoler/AlcazabaEDR}"
VERSION="${SENTINEL_VERSION:-latest}"
SERVER_URL="${SENTINEL_SERVER_URL:-}"
API_KEY="${SENTINEL_API_KEY:-}"
GRPC_ADDR="${SENTINEL_SERVER:-127.0.0.1:50051}"
INSECURE="${SENTINEL_INSECURE:-false}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server-url) SERVER_URL="$2"; shift 2 ;;
    --api-key)    API_KEY="$2"; shift 2 ;;
    --grpc)       GRPC_ADDR="$2"; shift 2 ;;
    --version)    VERSION="$2"; shift 2 ;;
    --insecure)   INSECURE="true"; shift ;;
    *) echo "Opción desconocida: $1" >&2; exit 1 ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "Error: ejecuta este script con sudo o como root." >&2
  exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  *) echo "Arquitectura no soportada actualmente: $ARCH (se requiere amd64/x86_64)" >&2; exit 1 ;;
esac

# Si hay ServerURL + ApiKey, usar el instalador dinámico del servidor (incluye mTLS y auto-registro)
if [[ -n "$SERVER_URL" && -n "$API_KEY" ]]; then
  SERVER_URL="${SERVER_URL%/}"
  echo "[*] Descargando instalador oficial desde ${SERVER_URL}..."
  curl -fsSL "${SERVER_URL}/api/v1/deploy/agent.sh?api_key=${API_KEY}" | bash
  exit 0
fi

echo "[*] Instalando Sentinel EDR Agent desde GitHub (${REPO}, versión: ${VERSION})..."
if [[ "$VERSION" == "latest" ]]; then
  VERSION="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | grep -oE '"tag_name":\s*"[^"]+"' | head -n1 | cut -d'"' -f4)"
fi

ASSET="sentinel-agent-linux-${ARCH}"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
TMP_BIN="$(mktemp)"
TMP_SUMS="$(mktemp)"
trap 'rm -f "$TMP_BIN" "$TMP_SUMS"' EXIT

curl -fsSL "${BASE_URL}/${ASSET}" -o "$TMP_BIN"
curl -fsSL "${BASE_URL}/checksums.txt" -o "$TMP_SUMS"

EXPECTED_SHA="$(grep -E "\s+${ASSET}$" "$TMP_SUMS" | awk '{print $1}' | head -n1)"
if [[ -z "$EXPECTED_SHA" ]]; then
  echo "Error: no se encontró checksum para ${ASSET} en checksums.txt" >&2
  exit 1
fi
ACTUAL_SHA="$(sha256sum "$TMP_BIN" | awk '{print $1}')"
if [[ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]]; then
  echo "Error: fallo de verificación SHA-256 (esperado: $EXPECTED_SHA, obtenido: $ACTUAL_SHA)" >&2
  exit 1
fi
echo "[+] Checksum SHA-256 verificado: $ACTUAL_SHA"

install -d -m 0755 /opt/sentinel /etc/sentinel/certs /var/lib/sentinel
install -m 0755 "$TMP_BIN" /opt/sentinel/sentinel-agent

cat >/etc/sentinel/agent.env <<EOF
SENTINEL_SERVER=${GRPC_ADDR}
SENTINEL_CERT_DIR=/etc/sentinel/certs
SENTINEL_INSECURE=${INSECURE}
EOF
chmod 0600 /etc/sentinel/agent.env

cat >/etc/systemd/system/sentinel-agent.service <<'EOF'
[Unit]
Description=Sentinel EDR Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/sentinel/agent.env
WorkingDirectory=/var/lib/sentinel
ExecStart=/opt/sentinel/sentinel-agent
Restart=always
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable sentinel-agent
systemctl restart sentinel-agent

echo "[+] Sentinel EDR Agent (${VERSION}) instalado y activo en systemd."
echo "    Estado: systemctl status sentinel-agent"
echo "    Logs:   journalctl -u sentinel-agent -f"
