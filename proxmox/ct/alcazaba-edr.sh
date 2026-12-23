#!/usr/bin/env bash
source <(curl -fsSL https://raw.githubusercontent.com/community-scripts/ProxmoxVE/main/misc/build.func)
# Copyright (c) 2026 AlcazabaEDR / Sentinel EDR
# License: MIT | https://github.com/juansoler/AlcazabaEDR
# Source: https://github.com/juansoler/AlcazabaEDR

APP="AlcazabaEDR"
var_tags="${var_tags:-security;edr;xdr;siem}"
var_cpu="${var_cpu:-4}"
var_ram="${var_ram:-4096}"
var_disk="${var_disk:-32}"
var_os="${var_os:-debian}"
var_version="${var_version:-12}"
var_unprivileged="${var_unprivileged:-1}"

header_info "$APP"
variables
color
catch_errors

function update_script() {
  header_info
  check_container_storage
  check_container_resources
  if [[ ! -d /opt/alcazaba-edr ]]; then
    msg_error "No ${APP} installation found in /opt/alcazaba-edr!"
    exit
  fi
  msg_info "Updating ${APP}"
  cd /opt/alcazaba-edr
  git pull --ff-only
  docker compose up -d --build
  msg_ok "Updated ${APP}"
  exit
}

start
build_container
description

# Enable nesting and keyctl required for Docker inside an unprivileged LXC.
pct set "$CTID" -features nesting=1,keyctl=1 >/dev/null 2>&1 || true

msg_ok "Completed Successfully!\n"
echo -e "${CREATING}${GN}${APP} setup has been successfully initialized!${CL}"
echo -e "${INFO}${YW} Dashboard UI:${CL} ${BGN}http://${IP}:3002${CL}"
echo -e "${INFO}${YW} API Health:  ${CL} ${BGN}http://${IP}:8080/health${CL}"
echo -e "${INFO}${YW} gRPC mTLS:   ${CL} ${BGN}${IP}:50051${CL}"
echo -e "${INFO}${YW} API Key:     ${CL} ${BGN}pct exec ${CTID} -- grep '^SENTINEL_API_KEY=' /opt/alcazaba-edr/.env${CL}"
