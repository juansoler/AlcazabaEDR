#!/usr/bin/env bash
set -euo pipefail

INCLUDE_RL="false"
if [ "${1:-}" = "--reversinglabs" ]; then
    INCLUDE_RL="true"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
FORGE_DIR="$REPO_ROOT/rules/yara/yaraforge"
TMP_DIR="$(mktemp -d /tmp/sentinel_yara_sync.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

FORGE_URL="https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"
echo "Downloading YARA Forge Core from $FORGE_URL ..."
curl -fsSL -o "$TMP_DIR/yara-forge-rules-core.zip" "$FORGE_URL"
unzip -qo "$TMP_DIR/yara-forge-rules-core.zip" -d "$TMP_DIR/forge"

SRC_FILE="$TMP_DIR/forge/packages/core/yara-rules-core.yar"
if [ ! -f "$SRC_FILE" ]; then
    echo "ERROR: expected $SRC_FILE inside yara-forge-rules-core.zip" >&2
    exit 1
fi

mkdir -p "$FORGE_DIR"
cp -f "$SRC_FILE" "$FORGE_DIR/yara-rules-core.yar"
RULE_COUNT="$(grep -Ec '^[[:space:]]*((private|global)[[:space:]]+)*rule[[:space:]]+[A-Za-z0-9_]+' "$FORGE_DIR/yara-rules-core.yar" || true)"
SIZE_BYTES="$(wc -c < "$FORGE_DIR/yara-rules-core.yar")"
echo "Updated $FORGE_DIR/yara-rules-core.yar ($RULE_COUNT rules, $SIZE_BYTES bytes)"

if [ "$INCLUDE_RL" = "true" ]; then
    RL_URL="https://github.com/reversinglabs/reversinglabs-yara-rules/archive/refs/heads/develop.zip"
    echo "Downloading ReversingLabs YARA rules from $RL_URL ..."
    curl -fsSL -o "$TMP_DIR/reversinglabs.zip" "$RL_URL"
    unzip -qo "$TMP_DIR/reversinglabs.zip" -d "$TMP_DIR/rl"

    RL_DEST="$REPO_ROOT/rules/windows/reversinglabs"
    rm -rf "$RL_DEST"
    mkdir -p "$RL_DEST"
    find "$TMP_DIR/rl" -type f \( -name '*.yar' -o -name '*.yara' \) -exec cp -f {} "$RL_DEST/" \;
    RL_COUNT="$(find "$RL_DEST" -type f | wc -l)"
    echo "Copied $RL_COUNT ReversingLabs rule files to $RL_DEST"
fi
