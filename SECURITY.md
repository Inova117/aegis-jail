# Security Policy

## Supported Platforms & Kernel Matrix

`aegis-jail` (`aegis-run`) enforces security boundaries directly inside the Linux kernel via `PR_SET_NO_NEW_PRIVS`, Landlock LSM, hand-assembled `x86_64` Seccomp-BPF, and unprivileged User+Network namespaces.

| Platform / Kernel | Kernel Isolation Primitive | Capabilities Enforced |
| :--- | :--- | :--- |
| **Linux 5.13 – 6.6 (`x86_64`, `aarch64`)** | Landlock ABI v1–v3 + Seccomp-BPF | Filesystem path-beneath allowlisting, `Seccomp-BPF` (30 syscalls + arch guard), `CLONE_NEWNET` airgap, `RLIMIT_CORE=0`, MCP firewall |
| **Linux 6.7 – 6.11 (`x86_64`, `aarch64`)** | Landlock ABI v4–v5 + Seccomp-BPF | All of the above **+** kernel TCP connect/bind port ACL (`--allow-tcp-port`) **+** unbypassable L7 Domain+SNI proxy lock (`--allow-domain`) |
| **Linux 6.12+ (`x86_64`, `aarch64`)** | Landlock ABI v6+ + Seccomp-BPF | All of the above **+** Abstract Unix Socket & Signal IPC scoping (`LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET \| LANDLOCK_SCOPE_SIGNAL`) |
| **macOS 14+ (`aarch64` Apple Silicon & `x86_64`)** | Apple XNU Seatbelt (`Sandbox.kext` SBPL) | Deny-by-default FS isolation (`EPERM=1`), airgapped `--deny-net`, TCP port ACLs, unbypassable L7 Domain+SNI proxy lock (`localhost:<proxy>`), `RLIMIT_CORE=0`, MCP firewall |

Run `aegis-run probe` on any host to inspect the active kernel ABI and enforcement capabilities.

## Reporting a Vulnerability

If you discover a sandbox escape, Seccomp-BPF bypass, Landlock ruleset flaw, SSRF/SNI bypass in the L7 egress proxy, or MCP firewall evasion:

1. **Do not open a public issue** with an unpatched exploit.
2. Use GitHub Private Vulnerability Reporting (**Security → Advisories → Report a vulnerability**) or contact the maintainers directly with:
   - Output of `uname -a` and `aegis-run probe`
   - Minimal reproduction command and expected vs. observed kernel errno / behavior
3. We aim to acknowledge reports within **48 hours** and release a verified fix with a regression test in `tests/kernel_enforcement.rs`.

## Scope & Defensive Posture

`aegis-jail` is strictly a defensive isolation and runtime verification tool. Every security guarantee is validated continuously in CI against live Linux kernels — never mocked.
