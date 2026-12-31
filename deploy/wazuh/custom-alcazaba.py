#!/usr/bin/env python3
"""
Wazuh Integrator custom script for AlcazabaEDR.
Forwards Wazuh JSON alerts in real time to POST /api/v1/ingest/wazuh using
dedicated token authentication, optional HMAC-SHA256 signing, TLS verification,
and exponential backoff retries. Never logs secrets.

Install in /var/ossec/integrations/custom-alcazaba.py (mode 0750, root:wazuh)
alongside the wrapper /var/ossec/integrations/custom-alcazaba.
"""

import hashlib
import hmac
import json
import os
import sys
import time
import urllib.error
import urllib.request
import ssl

TIMEOUT_SEC = 10
RETRY_DELAYS = (0, 1, 3)


def is_alcazaba_origin(alert: dict) -> bool:
    if alert.get("alcazaba_origin") is True:
        return True
    data = alert.get("data") or {}
    if isinstance(data, dict) and (
        data.get("alcazaba_origin") is True
        or str(data.get("integration", "")).lower() == "alcazaba_edr"
    ):
        return True
    groups = (alert.get("rule") or {}).get("groups") or []
    if any(str(g).lower() == "alcazaba_edr" for g in groups):
        return True
    dec = str((alert.get("decoder") or {}).get("name", "")).lower()
    if dec.startswith("alcazaba"):
        return True
    try:
        rid = int((alert.get("rule") or {}).get("id", 0))
        if 100500 <= rid <= 100599:
            return True
    except (ValueError, TypeError):
        pass
    return False


def main() -> int:
    if len(sys.argv) < 4:
        sys.stderr.write("usage: custom-alcazaba.py <alert_file> <api_token> <hook_url>\n")
        return 1

    alert_file = sys.argv[1]
    api_token = sys.argv[2].strip()
    hook_url = sys.argv[3].strip()
    hmac_secret = os.environ.get("ALCAZABA_WAZUH_HMAC_SECRET", "").strip()
    ca_file = os.environ.get("ALCAZABA_CA_FILE", "").strip()

    with open(alert_file, "r", encoding="utf-8") as fh:
        raw = fh.read().strip()

    if not raw:
        return 0

    try:
        alert_obj = json.loads(raw)
    except json.JSONDecodeError as exc:
        sys.stderr.write(f"custom-alcazaba: invalid JSON alert: {exc}\n")
        return 1

    if is_alcazaba_origin(alert_obj):
        # Anti-loop protection on the Wazuh Manager side as well.
        return 0

    payload = raw.encode("utf-8")
    ts = str(int(time.time()))
    headers = {
        "Content-Type": "application/json",
        "X-Wazuh-Token": api_token,
        "X-Wazuh-Timestamp": ts,
        "User-Agent": "wazuh-integrator-alcazaba/1.0",
    }
    if hmac_secret:
        mac = hmac.new(
            hmac_secret.encode("utf-8"),
            f"{ts}.".encode("utf-8") + payload,
            hashlib.sha256,
        ).hexdigest()
        headers["X-Wazuh-Signature"] = f"sha256={mac}"

    ssl_ctx = ssl.create_default_context(cafile=ca_file if ca_file else None)

    last_err = None
    for delay in RETRY_DELAYS:
        if delay:
            time.sleep(delay)
        req = urllib.request.Request(hook_url, data=payload, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT_SEC, context=ssl_ctx) as resp:
                if 200 <= resp.status < 300:
                    return 0
                last_err = f"HTTP {resp.status}"
        except urllib.error.HTTPError as exc:
            last_err = f"HTTP {exc.code}"
            if 400 <= exc.code < 500 and exc.code != 429:
                break
        except Exception as exc:
            last_err = str(exc)

    sys.stderr.write(f"custom-alcazaba: failed to deliver alert: {last_err}\n")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
