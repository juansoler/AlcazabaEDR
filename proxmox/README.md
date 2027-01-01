# Despliegue en Proxmox VE (LXC) — ProxMenux y Community Scripts

Esta carpeta contiene todo lo necesario para instalar **AlcazabaEDR / Sentinel EDR** en un contenedor **LXC no privilegiado (Debian 12)** sobre **Proxmox VE 8+**, con soporte para:

- Script autónomo directo en el host Proxmox (`install-proxmox-lxc.sh`).
- Integración con **ProxMenux** (`https://proxmenux.com`).
- Scripts compatibles con **community-scripts/ProxmoxVE** (`ct/`, `install/`, `json/`).

---

## Requisitos recomendados del LXC

| Recurso | Mínimo | Recomendado |
|---|---|---|
| vCPU | 2 | **4** |
| RAM | 3072 MB | **4096 MB** (ClickHouse + PostgreSQL + Server + UI) |
| Disco | 20 GB | **32 GB** |
| SO | Debian 12 (Bookworm) | Debian 12 (Bookworm) |
| Features | `nesting=1,keyctl=1` | `nesting=1,keyctl=1` (necesario para Docker dentro de LXC) |

### Puertos expuestos

| Puerto | Servicio |
|---|---|
| `3002` | Dashboard Web (Next.js) |
| `8080` | API REST y WebSocket (`/health`, `/api/v1/*`) |
| `50051` | gRPC mTLS para agentes |

---

## Opción 1: Instalación rápida en Proxmox VE (One-Liner)

Ejecuta este comando en la **Shell del nodo Proxmox** como `root`. El script creará automáticamente el contenedor LXC Debian 12 no privilegiado con `nesting=1,keyctl=1`, instalará Docker Engine + Docker Compose v2, clonará el repositorio, generará `.env` con claves aleatorias configuradas con la IP real del LXC, creará los certificados mTLS y arrancará todo el stack:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/juansoler/AlcazabaEDR/main/proxmox/install-proxmox-lxc.sh)"
```

También admite ejecución no interactiva con variables de entorno:

```bash
NON_INTERACTIVE=1 CTID=250 CT_HOSTNAME=alcazaba-edr CORES=4 RAM=4096 DISK=32 BRIDGE=vmbr0 IP_CONFIG=dhcp \
  bash -c "$(curl -fsSL https://raw.githubusercontent.com/juansoler/AlcazabaEDR/main/proxmox/install-proxmox-lxc.sh)"
```

---

## Opción 2: Instalación usando ProxMenux (`https://proxmenux.com`)

1. Si aún no tienes **ProxMenux** instalado en tu nodo Proxmox VE 8+:
   ```bash
   bash -c "$(wget -qLO - https://raw.githubusercontent.com/MacRimi/ProxMenux/main/install_proxmenux.sh)"
   ```
2. Abre el menú interactivo ejecutando `menu` en la terminal de Proxmox.
3. Desde el menú de **LXC / Docker / Community Scripts**, crea un contenedor **Debian 12 con Docker** (asegurando que tenga al menos **4 vCPU, 4 GB RAM, 32 GB disco** y las opciones `nesting=1,keyctl=1` activadas).
4. Una vez creado el LXC, instala AlcazabaEDR dentro del contenedor ejecutando desde el nodo Proxmox (sustituye `<CTID>` por el ID de tu contenedor):
   ```bash
   pct exec <CTID> -- bash -c "apt-get update -qq && apt-get install -y -qq curl && curl -fsSL https://raw.githubusercontent.com/juansoler/AlcazabaEDR/main/proxmox/install/alcazaba-edr-install.sh | bash"
   ```

> **Alternativa directa**: también puedes usar la **Opción 1** desde la consola de Proxmox y después monitorizar y gestionar el LXC creado (CPU, RAM, red, backups, notificaciones) desde **ProxMenux Monitor** (`http://<IP_PROXMOX>:8008`).

---

## Opción 3: Community Scripts (`community-scripts/ProxmoxVE`)

Los archivos siguen exactamente la estructura estándar del proyecto [`community-scripts/ProxmoxVE`](https://github.com/community-scripts/ProxmoxVE):

- [`ct/alcazaba-edr.sh`](./ct/alcazaba-edr.sh) — Definición del contenedor LXC (`var_cpu`, `var_ram`, `var_disk`, `var_os`, `var_version`, `var_unprivileged`, `update_script`).
- [`install/alcazaba-edr-install.sh`](./install/alcazaba-edr-install.sh) — Script de aprovisionamiento que se ejecuta dentro del LXC (compatible tanto con `FUNCTIONS_FILE_PATH` de `build.func` como en modo autónomo).
- [`json/alcazaba-edr.json`](./json/alcazaba-edr.json) — Manifiesto de metadatos para el frontend de community-scripts (`frontend/public/json/alcazaba-edr.json`).

### Cómo enviar la contribución a `community-scripts/ProxmoxVE`

1. Haz fork de `https://github.com/community-scripts/ProxmoxVE`.
2. Copia estos tres archivos en las rutas equivalentes del fork:
   - `ct/alcazaba-edr.sh`
   - `install/alcazaba-edr-install.sh`
   - `frontend/public/json/alcazaba-edr.json`
3. Prueba la creación y actualización del LXC en un nodo Proxmox VE real y verifica que el `var_tags` y `categories` coinciden con las convenciones vigentes del repositorio.
4. Abre un Pull Request en `community-scripts/ProxmoxVE`.

---

## Mantenimiento y actualización

```bash
# Ver la API Key generada
pct exec <CTID> -- grep '^SENTINEL_API_KEY=' /opt/alcazaba-edr/.env

# Ver estado de los contenedores Docker
pct exec <CTID> -- bash -c "cd /opt/alcazaba-edr && docker compose ps"

# Ver logs del servidor
pct exec <CTID> -- bash -c "cd /opt/alcazaba-edr && docker compose logs -f server"

# Actualizar AlcazabaEDR (con GHCR + actualización 1-clic desde la UI)
pct exec <CTID> -- bash -c "cd /opt/alcazaba-edr && git pull --ff-only && docker compose -f docker-compose.yml -f docker-compose.ghcr.yml -f docker-compose.override.yml pull && docker compose -f docker-compose.yml -f docker-compose.ghcr.yml -f docker-compose.override.yml up -d"

# Cambiar la red/IP de acceso (p. ej. publicar por NetBird, Tailscale, WireGuard o LAN)
pct exec <CTID> -- bash /opt/alcazaba-edr/proxmox/configure-network.sh
```
