#!/usr/bin/env bash
set -euo pipefail

WAZUH_HOME="${WAZUH_HOME:-/var/ossec}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STAMP="$(date +%Y%m%d-%H%M%S)"
OSSEC_CONF="${WAZUH_HOME}/etc/ossec.conf"

if [[ ! -d "${WAZUH_HOME}" ]]; then
  echo "ERROR: Wazuh directory not found at ${WAZUH_HOME}" >&2
  exit 1
fi

echo "1) Creating backup of ossec.conf..."
if [[ -f "${OSSEC_CONF}" ]]; then
  cp -p "${OSSEC_CONF}" "${OSSEC_CONF}.bak.${STAMP}"
  echo "   Backup created: ${OSSEC_CONF}.bak.${STAMP}"
fi

echo "2) Installing custom-alcazaba integration scripts..."
install -o root -g wazuh -m 0750 "${SCRIPT_DIR}/custom-alcazaba" "${WAZUH_HOME}/integrations/custom-alcazaba"
install -o root -g wazuh -m 0750 "${SCRIPT_DIR}/custom-alcazaba.py" "${WAZUH_HOME}/integrations/custom-alcazaba.py"

echo "3) Installing AlcazabaEDR decoders and rules (IDs 100500-100599)..."
install -o root -g wazuh -m 0640 "${SCRIPT_DIR}/alcazaba_decoders.xml" "${WAZUH_HOME}/etc/decoders/alcazaba_decoders.xml"
install -o root -g wazuh -m 0640 "${SCRIPT_DIR}/alcazaba_rules.xml" "${WAZUH_HOME}/etc/rules/alcazaba_rules.xml"

echo "4) Done. Review ${SCRIPT_DIR}/ossec.conf.snippet.xml and merge manually into ${OSSEC_CONF}."
echo "   Then validate with: ${WAZUH_HOME}/bin/wazuh-analysisd -t"
echo "   And restart Wazuh Manager: systemctl restart wazuh-manager"
