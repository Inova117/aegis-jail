#!/usr/bin/env sh
set -eu

# AEGIS (`aegis-run`) — 1-Line Verified Binary Installer (Static Linux x86_64/ARM64 + macOS x86_64/Apple Silicon)
# Usage:
#   curl -fsSL https://aegisjail.dev/get.sh | sh
#   AEGIS_VERSION=v3.0.1 AEGIS_INSTALL_DIR=~/.local/bin sh get.sh

REPO="Inova117/aegis-jail"
VERSION="${AEGIS_VERSION:-v3.0.1}"
INSTALL_DIR="${AEGIS_INSTALL_DIR:-$HOME/.local/bin}"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Linux)
    case "$ARCH" in
      x86_64|amd64) TARGET="x86_64-unknown-linux-musl" ;;
      aarch64|arm64) TARGET="aarch64-unknown-linux-musl" ;;
      *)
        echo "Unsupported Linux architecture: $ARCH" >&2
        exit 1
        ;;
    esac
    ;;
  Darwin)
    case "$ARCH" in
      arm64|aarch64) TARGET="aarch64-apple-darwin" ;;
      x86_64) TARGET="x86_64-apple-darwin" ;;
      *)
        echo "Unsupported macOS architecture: $ARCH" >&2
        exit 1
        ;;
    esac
    ;;
  *)
    echo "Unsupported OS: $OS (supports Linux x86_64/ARM64 and macOS x86_64/Apple Silicon)" >&2
    exit 1
    ;;
esac

ASSET="aegis-run-${VERSION}-${TARGET}"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "[1/4] Downloading ${ASSET} from GitHub Release ${VERSION}..."
curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

echo "[2/4] Verifying SHA-256 cryptographic checksum..."
EXPECTED_HASH="$(grep "  ${ASSET}\$" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}')"
if [ -z "$EXPECTED_HASH" ]; then
  echo "ERROR: Checksum entry for ${ASSET} not found in SHA256SUMS.txt" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_HASH="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_HASH="$(shasum -a 256 "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
else
  echo "ERROR: Neither sha256sum nor shasum found to verify download integrity" >&2
  exit 1
fi

if [ "$EXPECTED_HASH" != "$ACTUAL_HASH" ]; then
  echo "ERROR: SHA-256 mismatch! Expected ${EXPECTED_HASH}, got ${ACTUAL_HASH}" >&2
  exit 1
fi
echo "      SHA-256 OK: ${ACTUAL_HASH}"

echo "[3/4] Installing to ${INSTALL_DIR}/aegis-run..."
mkdir -p "$INSTALL_DIR"
cp "${TMP_DIR}/${ASSET}" "${INSTALL_DIR}/aegis-run"
chmod +x "${INSTALL_DIR}/aegis-run"

echo "[4/4] Probing host OS kernel security capabilities..."
"${INSTALL_DIR}/aegis-run" probe

echo ""
echo "Installed successfully: ${INSTALL_DIR}/aegis-run"
case ":$PATH:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Add to PATH:  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
echo ""
echo "Quick start:"
echo "  aegis-run audit-mcp                          # Scan local Cursor/Claude/VS Code MCP configs"
echo "  aegis-run --allow-read ./repo --deny-net -- python3 agent.py"
echo "  aegis-run server --bind 127.0.0.1:8787 --org-key my-secret"
