# AEGIS-JAIL (`aegis-run` v3.0)

[![CI — Live Cross-Platform Kernel Enforcement](https://github.com/Inova117/aegis-jail/actions/workflows/ci.yml/badge.svg)](https://github.com/Inova117/aegis-jail/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20crates-brightgreen.svg)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20x86__64%20%7C%20Linux%20ARM64%20%7C%20macOS%20Apple%20Silicon-informational)](https://github.com/Inova117/aegis-jail/releases)

**Zero-Dependency Pure-Rust Cross-Platform Kernel Sandbox (Linux Landlock+Seccomp / macOS XNU Seatbelt), Unbypassable L7 Domain/SNI Egress Firewall & MCP JSON-RPC 2.0 Proxy for AI Agents.**

No Docker daemon. No VM overhead. No root privileges (`CAP_SYS_ADMIN` not required). Zero third-party Rust crates. Single **592 KB** native binary with **~1.6 ms** measured startup overhead.

![AEGIS-JAIL Live Linux Kernel Enforcement Demo](assets/aegis-jail-demo.gif)

---

## Why `aegis-run` Exists

When you connect an MCP server (`npx @...`, `uvx ...`, `python3 server.py`) or an AI coding agent to **Claude Desktop**, **Cursor**, **Windsurf**, or **T3 Code**, that untrusted process runs with **your full OS user privileges**:

- Full read access to `~/.ssh`, `~/.aws/credentials`, `~/.kube/config`, `.env` files, and browser cookies.
- Unrestricted outbound TCP/UDP access to exfiltrate source code or credentials (or hit `169.254.169.254` cloud IMDS).
- Full access to `AWS_SECRET_ACCESS_KEY`, `OPENAI_API_KEY`, `GITHUB_TOKEN`, and `SSH_AUTH_SOCK` from your environment.
- Unchecked JSON-RPC 2.0 `tools/list` metadata (vulnerable to tool-poisoning prompt injections, invisible Unicode Tag steganography, and mid-session schema rug-pulls).

`aegis-run` wraps **any** MCP server or AI agent command in **7 deterministic, kernel-enforced isolation layers** before `execve()` ever runs:

```text
  MCP Client (Claude / Cursor / T3 Code / CI)
                      │
                      ▼  (JSON-RPC 2.0 over stdio)
  ┌─────────────────────────────────────────────────────────────────┐
  │  Layer 7: Rust Streaming MCP Firewall (`--mcp-firewall`)        │
  │   • tools/list poisoning & Unicode Tag (\uE0000..7F) blocking   │
  │   • SHA-256 mid-session schema rug-pull pinning                 │
  │   • --allow-tool / --deny-tool capability enforcement           │
  │   • Base64 / Hex / URL / Zero-Width / Session-Taint DLP         │
  │   • SHA-256 hash-chained tamper-evident JSONL audit log         │
  └─────────────────────────────────────────────────────────────────┘
                      │
                      ▼  fork() ──▶ pre_exec() ──▶ execve()
  ┌─────────────────────────────────────────────────────────────────┐
  │  Layer 1: Clean Env Secret Stripping (`AWS_*`, `*_API_KEY`...)  │
  │  Layer 2: Unprivileged User+Net Namespace (`CLONE_NEWNET`)      │
  │  Layer 3: `RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`, CPU/Mem caps    │
  │  Layer 4: Linux Landlock LSM (ABI v1–v8)                        │
  │           • Path-beneath FS allowlist (denies ~/.ssh, ~/.aws)   │
  │           • ABI v4+ Kernel TCP port lock (`EACCES=13`)          │
  │           • ABI v6+ Abstract Unix Socket & Signal scoping       │
  │  Layer 5: Hand-Assembled x86_64 Seccomp-BPF Syscall Firewall    │
  │           • Verifies `AUDIT_ARCH_X86_64` (kills compat32/x32)   │
  │           • Denies 30 high-risk syscalls (`ptrace`, `bpf`,      │
  │             `io_uring_*`, `unshare`, `mount`, `keyctl` -> EPERM)│
  │           • Blocks UDP (`SOCK_DGRAM`), `SOCK_RAW`, & IPv6 when  │
  │             `--allow-domain` is active (kills DNS/UDP tunnels!) │
  │  Layer 6: Unbypassable L7 Domain + TLS SNI Egress Proxy         │
  │           • Landlock locks child TCP ONLY to local proxy port   │
  │           • Parses real TLS 1.2/1.3 ClientHello SNI extension   │
  │           • Drops spoofed SNI before opening upstream socket    │
  │           • Anti-SSRF/IMDS: blocks 169.254.0.0/16 & RFC1918 IPs │
  └─────────────────────────────────────────────────────────────────┘
                      │
                      ▼
       Untrusted MCP Server / Node.js / Python / Agent Subprocess
```

---

## Measured Numbers (Real Hardware, Linux `7.0.11` x86_64)

| Metric | Measured Result |
| :--- | :--- |
| **External Cargo Crates** | `0` (100% pure Rust `std` + direct Linux syscalls) |
| **Release Binary Size (`--release` + LTO + strip)** | `591 KB` |
| **Bare `/bin/true` Latency (20-run avg)** | `0.54 ms` |
| **`aegis-run --allow-read /tmp --deny-net -- /bin/true`** | `2.14 ms` |
| **Measured Kernel Sandbox Overhead** | **`1.59 ms`** (~100x faster than Docker/VM cold start) |
| **Root Privileges Required** | **None** (works unprivileged via `PR_SET_NO_NEW_PRIVS`) |
| **Live Kernel & Network Integration Suite** | **12/12 Passing in 0.06s** (real `EACCES=13` & `EPERM=1`) |

---

## Quick Start

### 1. 1-Line Install (Linux x86_64, Linux ARM64, macOS)

```bash
# Downloads official release binary & verifies SHA-256 automatically (no sudo / no Rust needed)
curl -fsSL https://aegisjail.dev/get.sh | sh
```

Or build from source & run the 60-second live kernel demo:

```bash
# Build & run all 6 live kernel enforcement demos in one command
bash examples/demo.sh

# Or install locally from source into ~/.local/bin (no sudo required)
bash install.sh
```

Or build manually:

```bash
cargo build --release
./target/release/aegis-run probe
```

### 2. Unbypassable L7 Domain Allowlist (Zero Root, Zero Docker)

Allow an AI agent to call **ONLY** `api.github.com` and `*.anthropic.com`:

```bash
./target/release/aegis-run \
  --allow-read ./workspace \
  --allow-domain api.github.com,*.anthropic.com \
  --audit-log ./egress-audit.jsonl \
  -- /usr/bin/python3 agent.py
```

What happens inside the child process:
- `https://api.github.com/zen` -> **200 OK** (TLS ClientHello SNI verified + parent DNS SSRF-checked).
- `https://example.com` -> **403 Forbidden** (`EGRESS_DOMAIN_DENIED`).
- `CONNECT 169.254.169.254:80` -> **403 Forbidden** (`EGRESS_SSRF_BLOCKED`).
- `CONNECT api.github.com:443` with spoofed TLS SNI `evil.com` -> **Dropped before upstream** (`EGRESS_TLS_SNI_MISMATCH`).
- Direct TCP `socket.connect(("1.1.1.1", 443))` bypassing `HTTPS_PROXY` -> **Linux Kernel `EACCES (errno=13)`**.
- Raw UDP/DNS `socket(AF_INET, SOCK_DGRAM)` -> **Linux Kernel `EPERM (errno=1)`**.

### 3. Harden Your Existing Claude Desktop / Cursor / T3 Code MCP Config in 5 Seconds

Audit unsandboxed MCP servers and plaintext credential env vars:

```bash
./target/release/aegis-run audit-mcp ~/.cursor/mcp.json
```

Idempotently wrap every local stdio MCP server with kernel isolation + MCP firewall (creates a `.aegis.bak` backup automatically):

```bash
./target/release/aegis-run wrap-mcp ~/.cursor/mcp.json \
  --allow-read /home/user/projects/my-repo \
  --deny-net \
  --mcp-firewall \
  --audit-log /home/user/.aegis/mcp-audit.jsonl \
  --in-place
```

### 5. Enterprise Control Plane & Live SOC Dashboard (`aegis-run server`)

Run a self-hosted, zero-dependency Control Plane to push **HMAC-SHA256 signed org policies** and aggregate live kernel blocks + Shadow-MCP discoveries across your developer fleet:

```bash
# Start the Enterprise Control Plane + live SOC Web Dashboard
./target/release/aegis-run server \
  --bind 127.0.0.1:8787 \
  --org-name "Acme Security" \
  --org-key "org-secret-key" \
  --allow-domain api.github.com,*.anthropic.com \
  --deny-tool exec_shell \
  --ledger ./fleet-ledger.jsonl

# Any endpoint verifies the HMAC-SHA256 policy signature & streams telemetry live
./target/release/aegis-run \
  --control-plane http://127.0.0.1:8787 \
  --org-key "org-secret-key" \
  --allow-read ./workspace \
  -- /usr/bin/python3 agent.py

# Stream Shadow-MCP risk discovery from developer laptops straight into the SOC dashboard
./target/release/aegis-run audit-mcp ~/.cursor/mcp.json \
  --control-plane http://127.0.0.1:8787 \
  --org-key "org-secret-key"
```

Open `http://127.0.0.1:8787/` for the live fleet dashboard, signed policy editor, and 1-click SOC2 SHA-256 ledger export:

![AEGIS Enterprise Control Plane](./docs/control-plane.png)

### 6. Offline Cryptographic Audit Log Verification

Every sandbox launch, L7 egress decision, TLS SNI mismatch, and MCP firewall block is recorded in a FIPS 180-4 SHA-256 hash-chained JSONL log. Altering 1 byte breaks verification:

```bash
./target/release/aegis-run verify-log /home/user/.aegis/mcp-audit.jsonl
```

---

## Run the Live Linux Kernel Integration Suite

Every test in [`tests/kernel_enforcement.rs`](tests/kernel_enforcement.rs) executes the compiled `aegis-run` binary and asserts real Linux kernel enforcement (zero mocks):

```bash
cargo test --release -- --nocapture
```

All 12 live tests verified against the host kernel:
1. `test_landlock_fs_read_isolation` — Workspace read succeeds; host secret file fails with kernel `EACCES (13)`.
2. `test_landlock_fs_write_isolation` — `--allow-rw` write succeeds; `--allow-read` write fails with kernel `EACCES (13)`.
3. `test_airgapped_deny_net_blocks_sockets` — `socket(AF_INET)` fails with kernel Seccomp-BPF `EPERM (1)`.
4. `test_landlock_abi_v4_tcp_port_allowlist` — Local TCP `connect()` succeeds on `--allow-tcp-port` and fails with kernel `EACCES (13)` on another open port.
5. `test_seccomp_bpf_blocks_dangerous_syscalls` — Raw `syscall()` for `ptrace (101)`, `unshare (272)`, `bpf (321)`, and `io_uring_setup (425)` all return `-1` with kernel `EPERM (1)`.
6. `test_clean_env_strips_secrets` — Strips `AWS_SECRET_ACCESS_KEY`, `OPENAI_API_KEY`, `GITHUB_TOKEN` while preserving `--pass-env`.
7. `test_e2e_jailed_mcp_server_firewall_and_tamper_evident_audit` — Full jailed MCP server proving kernel `EACCES`/`EPERM`, repeat clean `tools/list` pass, mid-session SHA-256 rug-pull block (`-32001`), Unicode Tag `\udb40\udc..` stego block, `--deny-tool` block, Base64/Hex/Session-Taint exfiltration block, and tamper-evident `verify-log` detection.
8. `test_l7_domain_proxy_unbypassable_kernel_lock_and_http_allow_block` — Direct TCP bypass (`EACCES=13`), UDP bypass (`EPERM=1`), IPv6 bypass (`EPERM=1`), allowed L7 HTTP (`200 OK`), and unauthorized domain (`403 Forbidden`).
9. `test_l7_proxy_blocks_aws_imds_ssrf_and_loopback_by_default` — Blocks `169.254.169.254` (AWS IMDS) and `localhost` SSRF (`403 EGRESS_SSRF_BLOCKED`).
10. `test_l7_proxy_detects_tls_client_hello_sni_spoofing` — Parses raw binary TLS ClientHello SNI, drops spoofed SNI before ever connecting upstream, allows matching SNI.
11. `test_audit_mcp_and_idempotent_wrap_mcp` — Audits real `mcp.json`, hardens all local servers, verifies idempotency (never double-wraps) and preservation of remote servers / `env`.
12. `test_real_startup_latency_benchmark` — Measures exact wall-clock overhead vs bare `/bin/true`.

---

## Honest Threat Model & Roadmap

**What `aegis-run` v2.0 deterministically blocks today:**
- Compromised or prompt-injected MCP servers / AI agents reading unauthorized host files (`~/.ssh`, `~/.aws`, `~/.kube`, `/etc/shadow`, arbitrary `$HOME`).
- Unauthorized writes outside `--allow-rw` directories.
- Direct TCP/UDP/IPv6 exfiltration (`--deny-net`), unauthorized TCP ports (`--allow-tcp-port`), unauthorized L7 domains (`--allow-domain`), AWS/GCP/Azure IMDS SSRF (`169.254.169.254`), RFC1918 lateral movement, and TLS ClientHello SNI spoofing.
- Kernel/container escape syscalls (`ptrace`, `bpf`, `io_uring_*`, `unshare`, `setns`, `mount`, `kexec_load`, `process_vm_*`, `keyctl`, compat32/x32 ABI confusion).
- Environment credential harvesting (`AWS_*`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GITHUB_TOKEN`, `SSH_AUTH_SOCK`, etc.).
- MCP protocol-level tool poisoning, invisible Unicode Tag steganography, mid-session tool schema rug-pulls, unauthorized tool calls, and covert Base64/Hex/URL/Zero-Width secret exfiltration.

**Current technical boundaries & roadmap:**
- **Platforms Verified Live in CI:** **Linux `x86_64`** (Landlock ABI v1–v8 + `x86_64` Seccomp-BPF), **Linux `aarch64` / ARM64** (Landlock + `aarch64` Seccomp-BPF), and **macOS Apple Silicon (`aarch64-apple-darwin`)** (Apple XNU Seatbelt `Sandbox.kext` deny-by-default SBPL + L7 Domain/SNI Proxy + MCP Firewall). Planned: Windows `AppContainer`.
- **Proxy-Aware Clients:** `--allow-domain` enforces the network boundary in the OS kernel (direct TCP/UDP bypasses fail with `EACCES`/`EPERM`) and injects `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`. Clients that ignore standard proxy env vars cannot bypass the jail, though they must honor `HTTPS_PROXY` to reach allowed domains.
- **Enterprise Control Plane:** Signed policy bundles, fleet-wide Shadow-MCP discovery & posture aggregation, and SIEM/OpenTelemetry audit streaming.

---

## Repository Layout

- [`src/kernel/landlock.rs`](src/kernel/landlock.rs) — Direct Linux Landlock LSM syscalls (`444/445/446`), dynamic ABI v1–v8 probing, FS/TCP/IPC rules.
- [`src/kernel/seccomp.rs`](src/kernel/seccomp.rs) — Hand-assembled `x86_64` cBPF bytecode program (`Allow`, `DenyAll`, `ProxyTcpIpv4Only`).
- [`src/kernel/namespaces.rs`](src/kernel/namespaces.rs) — Unprivileged `CLONE_NEWUSER | CLONE_NEWNET` airgap setup.
- [`src/kernel/rlimits.rs`](src/kernel/rlimits.rs) — `RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`, memory/CPU/nproc caps.
- [`src/egress_proxy.rs`](src/egress_proxy.rs) — Pure-Rust L7 HTTP/HTTPS CONNECT proxy, TLS ClientHello SNI parser, dual-stack Anti-SSRF/IMDS validator.
- [`src/mcp_firewall.rs`](src/mcp_firewall.rs) — Pure-Rust streaming JSON-RPC 2.0 MCP firewall, Unicode surrogate unescaper, SHA-256 schema pinning, and session taint DLP.
- [`src/mcp_config.rs`](src/mcp_config.rs) — Pure-Rust JSON AST parser/serializer + `audit-mcp` & idempotent `wrap-mcp`.
- [`src/audit_log.rs`](src/audit_log.rs) — Pure-Rust FIPS 180-4 SHA-256 hash-chained JSONL audit logger + offline tamper verifier.
- [`src/runner.rs`](src/runner.rs) — `pre_exec` irreversible kernel enforcement pipeline + proxy & MCP bridge orchestration.
- [`tests/kernel_enforcement.rs`](tests/kernel_enforcement.rs) — 12 live Linux kernel, L7 SNI/SSRF, MCP firewall, and latency tests.
