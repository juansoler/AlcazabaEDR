#!/usr/bin/env bash
set -euo pipefail

ARCH="${1:-amd64}"
VERSION="${YARAX_VERSION:-v1.25.0}"
COPY_DEPLOY="${COPY_DEPLOY:-false}"
if [ "${2:-}" = "--deploy" ]; then
    COPY_DEPLOY="true"
fi

case "$ARCH" in
    amd64)
        FILE="yara-x-capi-${VERSION}-x86_64-pc-windows-msvc.zip"
        EXPECTED_SHA="62a4072ffea85875f3df15a7c7dca1a115b4bc4db0fd54896e11bd8efa6881c1"
        ;;
    arm64)
        FILE="yara-x-capi-${VERSION}-aarch64-pc-windows-msvc.zip"
        EXPECTED_SHA="39ccf6e429a391b348fbe491fb416ecf9b5793589b41442b9b483ffa802a4806"
        ;;
    *)
        echo "Unsupported arch: $ARCH (use amd64 or arm64)" >&2
        exit 1
        ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
DEST_DIR="$REPO_ROOT/third_party/yarax/windows-$ARCH"
TMP_ZIP="$(mktemp "/tmp/${FILE}.XXXXXX")"
trap 'rm -f "$TMP_ZIP"' EXIT

URL="https://github.com/VirusTotal/yara-x/releases/download/${VERSION}/${FILE}"
echo "Downloading $URL ..."
curl -fsSL -o "$TMP_ZIP" "$URL"

if [ "$VERSION" = "v1.25.0" ]; then
    ACTUAL_SHA="$(sha256sum "$TMP_ZIP" | awk '{print $1}')"
    if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
        echo "SHA-256 mismatch for $FILE: got $ACTUAL_SHA, expected $EXPECTED_SHA" >&2
        exit 1
    fi
fi

mkdir -p "$DEST_DIR"
unzip -qo "$TMP_ZIP" -d "$DEST_DIR"
echo "Extracted YARA-X C-API ($VERSION/$ARCH) to $DEST_DIR"

if [ "$COPY_DEPLOY" = "true" ]; then
    mkdir -p "$REPO_ROOT/deploy"
    cp -f "$DEST_DIR/yara_x_capi.dll" "$REPO_ROOT/deploy/yara_x_capi.dll"
    echo "Copied yara_x_capi.dll to $REPO_ROOT/deploy"
fi
