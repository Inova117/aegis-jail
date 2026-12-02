#!/usr/bin/env bash
set -euo pipefail

# Build and install `aegis-run` locally into ~/.local/bin (no sudo required).
INSTALL_DIR="${AEGIS_INSTALL_DIR:-$HOME/.local/bin}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if ! command -v cargo >/dev/null 2>&1; then
  echo "Error: cargo (Rust toolchain) not found. Install via https://rustup.rs" >&2
  exit 1
fi

echo "[1/3] Building zero-dependency release binary (LTO + strip)..."
(cd "$SCRIPT_DIR" && cargo build --release)

mkdir -p "$INSTALL_DIR"
cp "$SCRIPT_DIR/target/release/aegis-run" "$INSTALL_DIR/aegis-run"
chmod +x "$INSTALL_DIR/aegis-run"

echo "[2/3] Installed: $INSTALL_DIR/aegis-run ($(du -h "$INSTALL_DIR/aegis-run" | awk '{print $1}'))"
echo "[3/3] Probing host Linux kernel..."
"$INSTALL_DIR/aegis-run" probe

if [[ ":$PATH:" != *":$INSTALL_DIR:"* ]]; then
  echo ""
  echo "Tip: add $INSTALL_DIR to your PATH:"
  echo "  export PATH=\"$INSTALL_DIR:\$PATH\""
fi
