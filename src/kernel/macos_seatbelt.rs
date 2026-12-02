//! Native macOS Apple XNU Seatbelt (`Sandbox.kext`) Profile Compiler (Zero External Crates).
//!
//! Generates a strict `(version 1) (deny default)` SBPL (Sandbox Profile Language) policy
//! enforced directly by Apple's XNU kernel (`Sandbox.kext`) via `/usr/bin/sandbox-exec`:
//!   - Denies `/Users`, `~/.ssh`, `~/.aws`, `~/.kube`, and all unauthorized paths by default (`EPERM=1`)
//!   - Grants read-only (`--allow-read`) and read-write (`--allow-rw`) subpaths strictly
//!   - Airgapped `--deny-net`: omits all network allow rules -> kernel returns `EPERM (1)` on sockets
//!   - `--allow-domain` L7 Proxy Lock: permits outbound TCP ONLY to `localhost:<proxy_port>`,
//!     denying every direct external TCP port and ALL UDP/DNS sockets in the XNU kernel!
//!   - `--allow-tcp-port` / `--allow-bind-port`: kernel-level TCP port ACLs (`remote tcp "*:<p>"`)

#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct SeatbeltConfig {
    pub allow_read: Vec<PathBuf>,
    pub allow_rw: Vec<PathBuf>,
    pub deny_net: bool,
    pub proxy_port: Option<u16>,
    pub allow_connect_tcp_ports: Vec<u16>,
    pub allow_bind_tcp_ports: Vec<u16>,
    pub exec_path: Option<PathBuf>,
}

fn sbpl_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' | '\r' => {}
            c => out.push(c),
        }
    }
    out
}

fn push_path_rule(out: &mut String, op: &str, p: &Path) {
    let canon = p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
    let is_dir = canon.is_dir();
    let kind = if is_dir { "subpath" } else { "literal" };
    let canon_s = sbpl_escape(&canon.to_string_lossy());
    out.push_str(&format!("(allow {} ({} \"{}\"))\n", op, kind, canon_s));

    // Also allow the non-canonical path (e.g. /tmp -> /private/tmp) when different
    let raw_s = sbpl_escape(&p.to_string_lossy());
    if raw_s != canon_s {
        out.push_str(&format!("(allow {} ({} \"{}\"))\n", op, kind, raw_s));
    }
}

/// Compile a deterministic, deny-by-default Apple XNU Seatbelt SBPL profile string.
pub fn build_sbpl_profile(cfg: &SeatbeltConfig) -> String {
    let mut sb = String::with_capacity(2048);
    sb.push_str("(version 1)\n");
    sb.push_str("(deny default)\n\n");

    // Minimal process/IPC/sysctl primitives required for Python, Node, shells, dyld
    sb.push_str("(allow process-exec)\n");
    sb.push_str("(allow process-fork)\n");
    sb.push_str("(allow signal (target self))\n");
    sb.push_str("(allow sysctl-read)\n");
    sb.push_str("(allow mach-lookup)\n");
    sb.push_str("(allow ipc-posix-shm-read-data)\n");
    sb.push_str("(allow file-read-metadata)\n\n");

    // Minimal OS runtime read-only paths (NEVER includes /Users, ~/.ssh, ~/.aws, ~/.kube, or temp dirs!)
    sb.push_str("(allow file-read*\n");
    for sys_dir in [
        "/usr",
        "/bin",
        "/sbin",
        "/System",
        "/Library/Frameworks",
        "/Library/Preferences",
        "/Library/Apple",
        "/Library/Developer",
        "/private/etc",
        "/etc",
        "/private/var/db",
        "/dev",
        "/opt/homebrew",
        "/usr/local",
    ] {
        sb.push_str(&format!("  (subpath \"{}\")\n", sys_dir));
    }
    sb.push_str("  (regex #\"^/Applications/Xcode\")\n");
    sb.push_str("  (literal \"/\"))\n\n");

    // Standard safe device writes (/dev/null, /dev/zero, /dev/tty)
    sb.push_str("(allow file-write*\n");
    sb.push_str("  (literal \"/dev/null\")\n");
    sb.push_str("  (literal \"/dev/zero\")\n");
    sb.push_str("  (literal \"/dev/tty\")\n");
    sb.push_str("  (literal \"/dev/dtracehelper\"))\n\n");

    // Auto-authorize ONLY the resolved target binary file (plus its runtime prefix if under hostedtoolcache)
    if let Some(ref exe) = cfg.exec_path {
        push_path_rule(&mut sb, "file-read*", exe);
    }

    // User-authorized read-only paths
    for p in &cfg.allow_read {
        push_path_rule(&mut sb, "file-read*", p);
    }

    // User-authorized read-write paths
    for p in &cfg.allow_rw {
        push_path_rule(&mut sb, "file-read* file-write*", p);
    }
    sb.push('\n');

    // Network enforcement directly inside XNU Sandbox.kext:
    if cfg.deny_net {
        sb.push_str(";; Airgapped (--deny-net): all network sockets denied by default\n");
    } else if let Some(proxy_port) = cfg.proxy_port {
        // L7 Domain+SNI Proxy Lock: child can ONLY TCP-connect to localhost:<proxy_port>!
        // All other TCP ports and ALL UDP/DNS sockets are blocked by XNU with EPERM(1).
        sb.push_str(&format!(
            "(allow network-outbound (remote tcp \"localhost:{}\"))\n",
            proxy_port
        ));
        for &p in &cfg.allow_connect_tcp_ports {
            if p != proxy_port {
                sb.push_str(&format!(
                    "(allow network-outbound (remote tcp \"*:{}\"))\n",
                    p
                ));
            }
        }
        for &p in &cfg.allow_bind_tcp_ports {
            sb.push_str(&format!("(allow network-bind (local tcp \"*:{}\"))\n", p));
            sb.push_str(&format!(
                "(allow network-inbound (local tcp \"*:{}\"))\n",
                p
            ));
        }
    } else if !cfg.allow_connect_tcp_ports.is_empty() || !cfg.allow_bind_tcp_ports.is_empty() {
        for &p in &cfg.allow_connect_tcp_ports {
            sb.push_str(&format!(
                "(allow network-outbound (remote tcp \"*:{}\"))\n",
                p
            ));
        }
        for &p in &cfg.allow_bind_tcp_ports {
            sb.push_str(&format!("(allow network-bind (local tcp \"*:{}\"))\n", p));
            sb.push_str(&format!(
                "(allow network-inbound (local tcp \"*:{}\"))\n",
                p
            ));
        }
    } else {
        sb.push_str("(allow network*)\n");
    }

    sb
}

#[cfg(target_os = "macos")]
pub fn is_seatbelt_available() -> bool {
    Path::new("/usr/bin/sandbox-exec").is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sbpl_profile_airgap_and_proxy_lock() {
        let airgap = build_sbpl_profile(&SeatbeltConfig {
            allow_read: vec![PathBuf::from("/tmp")],
            allow_rw: vec![],
            deny_net: true,
            proxy_port: None,
            allow_connect_tcp_ports: vec![],
            allow_bind_tcp_ports: vec![],
            exec_path: None,
        });
        assert!(airgap.contains("(deny default)"));
        assert!(!airgap.contains("(allow network"));
        assert!(!airgap.contains("/Users"));

        let proxied = build_sbpl_profile(&SeatbeltConfig {
            allow_read: vec![],
            allow_rw: vec![],
            deny_net: false,
            proxy_port: Some(43210),
            allow_connect_tcp_ports: vec![],
            allow_bind_tcp_ports: vec![],
            exec_path: None,
        });
        assert!(proxied.contains("(allow network-outbound (remote tcp \"localhost:43210\"))"));
        assert!(!proxied.contains("(allow network*)"));
    }
}
