#!/usr/bin/env bash
set -euo pipefail

# Instalador autónomo de AlcazabaEDR / Sentinel EDR en un contenedor LXC de Proxmox VE 8+.
# No requiere que el script esté publicado previamente en community-scripts/ProxmoxVE.
# Puede ejecutarse directamente desde la shell del nodo Proxmox o desde ProxMenux.
#
# Uso:
#   bash -c "$(curl -fsSL https://raw.githubusercontent.com/juansoler/AlcazabaEDR/main/proxmox/install-proxmox-lxc.sh)"
#
# Variables opcionales (modo no interactivo):
#   CTID, CT_HOSTNAME, RAM, CORES, DISK, BRIDGE, IP_CONFIG, STORAGE, TEMPLATE_STORAGE

RAW_BASE="${SENTINEL_RAW_BASE:-https://raw.githubusercontent.com/juansoler/AlcazabaEDR/main}"
INSTALL_SCRIPT_URL="${SENTINEL_LXC_INSTALL_URL:-${RAW_BASE}/proxmox/install/alcazaba-edr-install.sh}"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Error: este script debe ejecutarse como root en el nodo Proxmox VE." >&2
  exit 1
fi

for cmd in pveversion pveam pct pvesh pvesm; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Error: comando '$cmd' no encontrado. Ejecuta este script en un host Proxmox VE." >&2
    exit 1
  fi
done

DEFAULT_CTID="$(pvesh get /cluster/nextid)"
CTID="${CTID:-$DEFAULT_CTID}"
# Avoid bash's built-in HOSTNAME env var (which equals the Proxmox host name, e.g. "pve")
CT_HOSTNAME="${CT_HOSTNAME:-alcazaba-edr}"
RAM="${RAM:-4096}"
CORES="${CORES:-4}"
DISK="${DISK:-32}"
BRIDGE="${BRIDGE:-vmbr0}"
IP_CONFIG="${IP_CONFIG:-dhcp}"

if [[ -z "${STORAGE:-}" ]]; then
  STORAGE="$(pvesm status -content rootdir 2>/dev/null | awk 'NR>1 && $2=="active" {print $1; exit}')"
  STORAGE="${STORAGE:-local-lvm}"
fi

if [[ -z "${TEMPLATE_STORAGE:-}" ]]; then
  TEMPLATE_STORAGE="$(pvesm status -content vztmpl 2>/dev/null | awk 'NR>1 && $2=="active" {print $1; exit}')"
  TEMPLATE_STORAGE="${TEMPLATE_STORAGE:-local}"
fi

if [[ -t 0 && -z "${NON_INTERACTIVE:-}" ]]; then
  echo "=== AlcazabaEDR / Sentinel EDR - Instalador LXC para Proxmox VE ==="
  read -r -p "ID del contenedor [${CTID}]: " INPUT_CTID
  CTID="${INPUT_CTID:-$CTID}"

  read -r -p "Hostname [${CT_HOSTNAME}]: " INPUT_HOST
  CT_HOSTNAME="${INPUT_HOST:-$CT_HOSTNAME}"

  read -r -p "vCPUs [${CORES}]: " INPUT_CORES
  CORES="${INPUT_CORES:-$CORES}"

  read -r -p "RAM en MB [${RAM}]: " INPUT_RAM
  RAM="${INPUT_RAM:-$RAM}"

  read -r -p "Disco en GB [${DISK}]: " INPUT_DISK
  DISK="${INPUT_DISK:-$DISK}"

  read -r -p "Storage para el contenedor [${STORAGE}]: " INPUT_STORAGE
  STORAGE="${INPUT_STORAGE:-$STORAGE}"

  read -r -p "Storage para plantilla LXC [${TEMPLATE_STORAGE}]: " INPUT_TPL_STORAGE
  TEMPLATE_STORAGE="${INPUT_TPL_STORAGE:-$TEMPLATE_STORAGE}"

  read -r -p "Bridge de red [${BRIDGE}]: " INPUT_BRIDGE
  BRIDGE="${INPUT_BRIDGE:-$BRIDGE}"

  read -r -p "IP (dhcp o CIDR/GW, ej: 192.168.1.50/24,gw=192.168.1.1) [${IP_CONFIG}]: " INPUT_IP
  IP_CONFIG="${INPUT_IP:-$IP_CONFIG}"
fi

if pct status "$CTID" >/dev/null 2>&1; then
  echo "Error: ya existe un contenedor con CTID=${CTID}." >&2
  exit 1
fi

echo "[*] Buscando plantilla Debian 12 en ${TEMPLATE_STORAGE}..."
pveam update >/dev/null
TEMPLATE_NAME="$(pveam available --section system | awk '/debian-12-standard_.*_amd64\.tar\.zst/ {print $2}' | tail -n 1)"
if [[ -z "$TEMPLATE_NAME" ]]; then
  echo "Error: no se encontró la plantilla Debian 12 standard en pveam." >&2
  exit 1
fi

if ! pveam list "$TEMPLATE_STORAGE" | grep -q "$TEMPLATE_NAME"; then
  echo "[*] Descargando plantilla ${TEMPLATE_NAME}..."
  pveam download "$TEMPLATE_STORAGE" "$TEMPLATE_NAME"
fi

echo "[*] Creando contenedor LXC ${CTID} (${CT_HOSTNAME})..."
pct create "$CTID" "${TEMPLATE_STORAGE}:vztmpl/${TEMPLATE_NAME}" \
  --hostname "$CT_HOSTNAME" \
  --cores "$CORES" \
  --memory "$RAM" \
  --swap 2048 \
  --rootfs "${STORAGE}:${DISK}" \
  --net0 "name=eth0,bridge=${BRIDGE},ip=${IP_CONFIG}" \
  --unprivileged 1 \
  --features nesting=1,keyctl=1 \
  --onboot 1 \
  --start 0 \
  --tags "security;edr;xdr;siem"

echo "[*] Arrancando contenedor ${CTID}..."
pct start "$CTID"

echo "[*] Esperando a que el contenedor obtenga IPv4 y resolución DNS..."
CT_IP=""
for _ in $(seq 1 45); do
  CT_IP="$(pct exec "$CTID" -- ip -4 -o addr show scope global eth0 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1 || true)"
  if [[ -n "$CT_IP" ]] && pct exec "$CTID" -- getent hosts deb.debian.org >/dev/null 2>&1; then
    break
  fi
  sleep 2
done

if [[ -z "$CT_IP" ]]; then
  echo "Error: el contenedor no obtuvo una dirección IPv4 a tiempo. Comprueba el DHCP en el bridge '${BRIDGE}'." >&2
  exit 1
fi

if ! pct exec "$CTID" -- getent hosts deb.debian.org >/dev/null 2>&1; then
  echo "Error: el contenedor tiene IPv4 (${CT_IP}), pero no puede resolver DNS (deb.debian.org)." >&2
  echo "       Comprueba /etc/resolv.conf en el contenedor o configura nameserver en Proxmox." >&2
  exit 1
fi
echo "[+] Contenedor ${CTID} activo con IPv4: ${CT_IP}"

echo "[*] Ejecutando instalador de AlcazabaEDR dentro del contenedor..."
pct exec "$CTID" -- bash -c "apt-get update -qq && apt-get install -y -qq curl && curl -fsSL '${INSTALL_SCRIPT_URL}' | bash"

echo ""
echo "[+] Despliegue finalizado en Proxmox LXC ${CTID} (${CT_HOSTNAME})."
echo "    Para entrar al contenedor: pct enter ${CTID}"
echo "    Para ver los logs:         pct exec ${CTID} -- bash -c 'cd /opt/alcazaba-edr && docker compose logs -f server'"
