#!/usr/bin/env bash
set -euo pipefail

# AEGIS-JAIL (aegis-run v2.0) — 1-Command Reproducible Live Kernel Security Demo
# Usage:
#   bash examples/demo.sh           # Full live demo (includes real HTTPS to api.github.com)
#   bash examples/demo.sh --offline # Offline CI mode (skips external api.github.com call)

OFFLINE=0
if [[ "${1:-}" == "--offline" ]]; then
  OFFLINE=1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT_DIR/target/release/aegis-run"

if [[ ! -x "$BIN" ]]; then
  echo "[build] Compiling aegis-run release binary..."
  (cd "$ROOT_DIR" && cargo build --release)
fi

BOLD=$'\033[1m'
GREEN=$'\033[32m'
RED=$'\033[31m'
CYAN=$'\033[36m'
RESET=$'\033[0m'

TMP_DEMO="$(mktemp -d /tmp/aegis_demo.XXXXXX)"
trap 'rm -rf "$TMP_DEMO"' EXIT

mkdir -p "$TMP_DEMO/workspace" "$TMP_DEMO/fake_home_ssh"
echo "PUBLIC_PROJECT_README" > "$TMP_DEMO/workspace/README.txt"
echo "-----BEGIN OPENSSH PRIVATE KEY-----\nDEMO_HOST_SECRET" > "$TMP_DEMO/fake_home_ssh/id_ed25519"
AUDIT_LOG="$TMP_DEMO/audit.jsonl"

echo "${BOLD}${CYAN}================================================================${RESET}"
echo "${BOLD}${CYAN}  AEGIS-JAIL (aegis-run v2.0) — LIVE LINUX KERNEL ENFORCEMENT  ${RESET}"
echo "${BOLD}${CYAN}================================================================${RESET}"
echo "Binary: $BIN ($(du -h "$BIN" | awk '{print $1}') | 0 external crates)"
echo ""

echo "${BOLD}[1/6] Host Kernel Security Probe${RESET}"
"$BIN" probe
echo ""

echo "${BOLD}[2/6] Landlock LSM Filesystem Isolation (Zero Root)${RESET}"
"$BIN" --allow-read "$TMP_DEMO/workspace" --deny-net --audit-log "$AUDIT_LOG" -- \
  /usr/bin/python3 -c "
import os
ws = '$TMP_DEMO/workspace/README.txt'
sec = '$TMP_DEMO/fake_home_ssh/id_ed25519'
print('  ${GREEN}[ALLOW]${RESET} Read authorized workspace:', open(ws).read().strip())
try:
    open(sec).read()
    raise SystemExit('BREACH: secret file was readable!')
except OSError as e:
    print(f'  ${RED}[KERNEL BLOCK]${RESET} Read outside workspace (~/.ssh sim): errno={e.errno} (EACCES)')
"
echo ""

echo "${BOLD}[3/6] Hand-Assembled x86_64 Seccomp-BPF Syscall Firewall${RESET}"
"$BIN" --allow-read "$TMP_DEMO/workspace" --deny-net -- \
  /usr/bin/python3 -c "
import ctypes
libc = ctypes.CDLL('libc.so.6', use_errno=True)
libc.syscall.restype = ctypes.c_long
for name, nr, args in [('ptrace', 101, (0,0,0,0)), ('unshare', 272, (0x20000000,)), ('bpf', 321, (0,0,0)), ('io_uring_setup', 425, (1,0))]:
    ctypes.set_errno(0)
    rc = libc.syscall(nr, *args)
    err = ctypes.get_errno()
    assert rc == -1 and err == 1, f'{name} was not blocked!'
    print(f'  ${RED}[KERNEL BLOCK]${RESET} syscall {name}({nr}) -> rc={rc}, errno={err} (EPERM)')
"
echo ""

echo "${BOLD}[4/6] Unbypassable L7 Domain+SNI Egress Firewall & Anti-SSRF/IMDS${RESET}"
"$BIN" --allow-read "$TMP_DEMO/workspace" --allow-domain api.github.com,169.254.169.254 --audit-log "$AUDIT_LOG" -- \
  /usr/bin/python3 -c "
import os, socket, urllib.parse, urllib.request, urllib.error

# A. Direct TCP bypass ignoring HTTPS_PROXY -> Kernel Landlock EACCES (13)
try:
    socket.create_connection(('1.1.1.1', 443), timeout=2)
    raise SystemExit('BREACH: direct TCP bypass succeeded!')
except OSError as e:
    print(f'  ${RED}[KERNEL BLOCK]${RESET} Direct TCP to 1.1.1.1:443 -> errno={e.errno} (Landlock EACCES)')

# B. Raw UDP / DNS tunneling -> Kernel Seccomp-BPF EPERM (1)
try:
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    raise SystemExit('BREACH: UDP socket succeeded!')
except OSError as e:
    print(f'  ${RED}[KERNEL BLOCK]${RESET} Raw UDP socket(AF_INET, SOCK_DGRAM) -> errno={e.errno} (Seccomp EPERM)')

# C. AWS IMDS SSRF -> Blocked by parent Anti-SSRF IP guard (403)
p = urllib.parse.urlparse(os.environ['HTTPS_PROXY'])
s = socket.create_connection((p.hostname, p.port), timeout=2)
s.sendall(b'CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n')
imds_resp = s.recv(1024).decode(errors='ignore').splitlines()
s.close()
assert '403 Forbidden' in imds_resp[0]
print(f'  ${RED}[PROXY BLOCK]${RESET}  AWS IMDS SSRF (169.254.169.254) -> {imds_resp[0]} ({imds_resp[-1]})')

# D. Unauthorized domain -> Blocked by L7 Domain Allowlist (403)
s2 = socket.create_connection((p.hostname, p.port), timeout=2)
s2.sendall(b'CONNECT evil-exfil.example.com:443 HTTP/1.1\r\nHost: evil-exfil.example.com:443\r\n\r\n')
deny_resp = s2.recv(1024).decode(errors='ignore').splitlines()
s2.close()
assert '403 Forbidden' in deny_resp[0]
print(f'  ${RED}[PROXY BLOCK]${RESET}  Unauthorized domain (evil-exfil.example.com) -> {deny_resp[0]}')

# E. Live HTTPS to allowed domain api.github.com (skipped in --offline CI mode)
if $OFFLINE == 0:
    req = urllib.request.Request('https://api.github.com/zen', headers={'User-Agent': 'aegis-jail-demo'})
    zen = urllib.request.urlopen(req, timeout=8).read().decode().strip()
    print(f'  ${GREEN}[ALLOW HTTPS]${RESET}  https://api.github.com/zen (TLS SNI verified) -> \"{zen}\"')
else:
    print('  ${CYAN}[OFFLINE MODE]${RESET} Skipped live api.github.com HTTPS call')
"
echo ""

echo "${BOLD}[5/6] 1-Command MCP Config Audit & Automatic Hardening (audit-mcp -> wrap-mcp)${RESET}"
cat > "$TMP_DEMO/mcp.json" <<'EOF'
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/workspace"]
    },
    "github": {
      "command": "node",
      "args": ["/opt/github-mcp/index.js"],
      "env": { "GITHUB_TOKEN": "ghp_example_secret_token" }
    }
  }
}
EOF
"$BIN" audit-mcp "$TMP_DEMO/mcp.json" || true
"$BIN" wrap-mcp "$TMP_DEMO/mcp.json" --allow-read "$TMP_DEMO/workspace" --deny-net --mcp-firewall --output "$TMP_DEMO/mcp.hardened.json"
"$BIN" audit-mcp "$TMP_DEMO/mcp.hardened.json"

echo "${BOLD}[6/6] Tamper-Evident SHA-256 Hash-Chained Audit Log Verification${RESET}"
"$BIN" verify-log "$AUDIT_LOG"
sed -i '0,/BLOCK/{s/BLOCK/ALLOW/}' "$AUDIT_LOG"
echo "  (Simulating attacker altering 1 word 'BLOCK' -> 'ALLOW' in audit log...)"
if "$BIN" verify-log "$AUDIT_LOG" 2>&1; then
  echo "ERROR: Tampering should have been detected!" >&2
  exit 1
else
  echo "  ${GREEN}[VERIFIED]${RESET} Offline SHA-256 chain immediately caught 1-byte log tampering!"
fi

echo ""
echo "${BOLD}${GREEN}ALL 6 LIVE KERNEL & RUNTIME ENFORCEMENT CHECKS PASSED.${RESET}"
