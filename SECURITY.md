# Security Policy

## Supported Platforms & Kernel Matrix

`aegis-jail` (`aegis-run`) enforces security boundaries directly inside the Linux kernel via `PR_SET_NO_NEW_PRIVS`, Landlock LSM, hand-assembled `x86_64` Seccomp-BPF, and unprivileged User+Network namespaces.

| Linux Kernel Version | Landlock ABI | Capabilities Enforced |
| :--- | :--- | :--- |
| **5.13 – 6.6** | ABI v1–v3 | Filesystem path-beneath allowlisting, `Seccomp-BPF` (30 syscalls + arch guard), `CLONE_NEWNET` airgap, `RLIMIT_CORE=0`, MCP firewall |
| **6.7 – 6.11** | ABI v4–v5 | All of the above **+** kernel TCP connect/bind port ACL (`--allow-tcp-port`) **+** unbypassable L7 Domain+SNI proxy lock (`--allow-domain`) |
| **6.12+** | ABI v6+ | All of the above **+** Abstract Unix Socket & Signal IPC scoping (`LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET \| LANDLOCK_SCOPE_SIGNAL`) |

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
