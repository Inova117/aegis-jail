//! Kernel-Enforced Process Launcher & Live MCP JSON-RPC 2.0 Stdio Firewall Bridge.
//!
//! Enforces the exact irreversible Linux Kernel hardening sequence inside `pre_exec`
//! (after `fork()`, BEFORE `execve()` of the untrusted MCP server / AI agent):
//!   1. Unprivileged User+Network Namespace (`CLONE_NEWUSER | CLONE_NEWNET`) if `--deny-net`
//!   2. Resource Limits (`RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`, optional memory/proc/cpu caps)
//!   3. Linux Landlock LSM (`FS` path-beneath + ABI v4+ TCP ports + ABI v6+ IPC/Signal scope)
//!   4. Hand-assembled x86_64 Seccomp-BPF Syscall Firewall (applied LAST!)

use std::env;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;

use crate::audit_log::AuditLogger;
use crate::egress_proxy::{start_egress_proxy, EgressProxyConfig};
use crate::kernel::landlock::enforce_landlock;
use crate::kernel::namespaces::enter_airgapped_network_namespace;
use crate::kernel::rlimits::enforce_rlimits;
use crate::kernel::seccomp::{enforce_seccomp, SeccompNetMode};
use crate::mcp_firewall::{McpFirewall, McpFirewallConfig};
use crate::policy::SandboxPolicy;

pub fn execute_sandboxed(policy: &SandboxPolicy) -> Result<i32, String> {
    if policy.command.is_empty() {
        return Err("No command specified after `--`".to_string());
    }

    let audit = Arc::new(AuditLogger::new(policy.audit_log.as_deref())?);
    let prog = &policy.command[0];
    let args = &policy.command[1..];

    // Optional Layer 5b: Start parent-side L7 Domain/SNI/Anti-SSRF Egress Proxy
    let proxy_handle = if policy.uses_domain_proxy() {
        let handle = start_egress_proxy(
            EgressProxyConfig {
                allow_domains: policy.allow_domains.clone(),
                allow_loopback: policy.allow_loopback,
            },
            Arc::clone(&audit),
        )?;
        Some(handle)
    } else {
        None
    };
    let proxy_port = proxy_handle.as_ref().map(|h| h.port);

    audit.record(
        "SANDBOX_LAUNCH",
        "ENFORCED",
        prog,
        &format!(
            "landlock={} seccomp={} deny_net={} l7_proxy_port={:?} clean_env={} mcp_firewall={}",
            policy.enforce_landlock,
            policy.enforce_seccomp,
            policy.deny_net,
            proxy_port,
            policy.clean_env,
            policy.mcp_firewall
        ),
    );

    let mut cmd = Command::new(prog);
    cmd.args(args);

    // Layer 1: Clean Environment Secret Stripping
    if policy.clean_env {
        cmd.env_clear();
        for (k, v) in env::vars() {
            if !policy.should_strip_env(&k) {
                cmd.env(k, v);
            }
        }
    }

    // Force HTTP/HTTPS libraries in the child through our Landlock-locked local L7 egress proxy
    if let Some(p) = proxy_port {
        let proxy_url = format!("http://127.0.0.1:{}", p);
        cmd.env("HTTP_PROXY", &proxy_url);
        cmd.env("HTTPS_PROXY", &proxy_url);
        cmd.env("http_proxy", &proxy_url);
        cmd.env("https_proxy", &proxy_url);
        cmd.env("ALL_PROXY", &proxy_url);
        cmd.env("all_proxy", &proxy_url);
        cmd.env("AEGIS_EGRESS_PROXY", &proxy_url);
        cmd.env_remove("NO_PROXY");
        cmd.env_remove("no_proxy");
    }

    if policy.mcp_firewall {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
    } else {
        cmd.stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
    }

    // Clone configs to move into `pre_exec` (runs inside child process before `execve`)
    let deny_net = policy.deny_net;
    let rlimits = policy.rlimits.clone();
    let do_landlock = policy.enforce_landlock;
    let mut ll_cfg = policy.to_landlock_config(proxy_port);
    // Auto-authorize read+exec for ONLY the resolved target binary file so binaries outside
    // `/usr`/`/bin` (e.g. user-local `node` or `.venv/bin/python`) can `execve()` without
    // exposing `/home`, `~/.ssh`, or sibling files.
    if let Some(exec_path) = resolve_executable_path(prog) {
        if !ll_cfg.allow_read.contains(&exec_path) {
            ll_cfg.allow_read.push(exec_path);
        }
    }
    let do_seccomp = policy.enforce_seccomp;
    let seccomp_net_mode = if deny_net {
        SeccompNetMode::DenyAll
    } else if proxy_port.is_some() {
        SeccompNetMode::ProxyTcpIpv4Only
    } else {
        SeccompNetMode::Allow
    };

    unsafe {
        cmd.pre_exec(move || {
            // Layer 2: Unprivileged Airgapped Network Namespace (best-effort if kernel userns restricted,
            //          backed up deterministically by Landlock TCP deny + Seccomp AF_INET deny!)
            if deny_net {
                let _ = enter_airgapped_network_namespace();
            }

            // Layer 3: Kernel Resource Limits + Anti-Memory-Dump (PR_SET_DUMPABLE=0, RLIMIT_CORE=0)
            enforce_rlimits(&rlimits)
                .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;

            // Layer 4: Linux Landlock LSM (FS + TCP Port + IPC/Signal Scope)
            if do_landlock {
                enforce_landlock(&ll_cfg)
                    .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
            }

            // Layer 5: Hand-Assembled x86_64 Seccomp-BPF Syscall Firewall (MUST BE LAST!)
            if do_seccomp {
                enforce_seccomp(seccomp_net_mode)
                    .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
            }

            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn sandboxed process '{}': {}", prog, e))?;

    if !policy.mcp_firewall {
        let status = child
            .wait()
            .map_err(|e| format!("Failed waiting on child: {}", e))?;
        drop(proxy_handle);
        let code = status.code().unwrap_or(1);
        audit.record(
            "SANDBOX_EXIT",
            "EXITED",
            prog,
            &format!("exit_code={}", code),
        );
        return Ok(code);
    }

    // Layer 6: Live Streaming Rust MCP JSON-RPC 2.0 Firewall Bridge
    let child_stdin = child.stdin.take().ok_or("Missing child stdin pipe")?;
    let child_stdout = child.stdout.take().ok_or("Missing child stdout pipe")?;

    let fw = Arc::new(McpFirewall::new(McpFirewallConfig {
        allow_tools: policy.allow_tools.clone(),
        deny_tools: policy.deny_tools.clone(),
    }));

    let parent_stdout_lock = Arc::new(std::sync::Mutex::new(BufWriter::new(io::stdout())));

    // Thread A: Server stdout -> MCP Firewall -> Parent stdout
    let fw_srv = Arc::clone(&fw);
    let audit_srv = Arc::clone(&audit);
    let out_srv = Arc::clone(&parent_stdout_lock);
    let srv_thread = thread::spawn(move || {
        let reader = BufReader::new(child_stdout);
        for line_res in reader.lines() {
            let line = match line_res {
                Ok(l) => l,
                Err(_) => break,
            };
            if line.trim().is_empty() {
                continue;
            }
            let checked = fw_srv.inspect_server_message(&line, &audit_srv);
            let mut w = out_srv.lock().unwrap();
            let _ = writeln!(w, "{}", checked);
            let _ = w.flush();
        }
    });

    // Main Thread: Parent stdin -> MCP Firewall -> Child stdin
    {
        let mut child_in = BufWriter::new(child_stdin);
        let stdin_reader = BufReader::new(io::stdin());
        for line_res in stdin_reader.lines() {
            let line = match line_res {
                Ok(l) => l,
                Err(_) => break,
            };
            if line.trim().is_empty() {
                continue;
            }
            match fw.inspect_client_message(&line, &audit) {
                Ok(()) => {
                    if writeln!(child_in, "{}", line).is_err() || child_in.flush().is_err() {
                        break;
                    }
                }
                Err(block_jsonrpc) => {
                    let mut w = parent_stdout_lock.lock().unwrap();
                    let _ = writeln!(w, "{}", block_jsonrpc);
                    let _ = w.flush();
                }
            }
        }
    } // drop child_stdin so child MCP server observes EOF and exits cleanly

    let _ = srv_thread.join();
    let status = child
        .wait()
        .map_err(|e| format!("Failed waiting on sandboxed MCP child: {}", e))?;
    drop(proxy_handle);
    let code = status.code().unwrap_or(0);
    audit.record(
        "MCP_SANDBOX_EXIT",
        "EXITED",
        prog,
        &format!("exit_code={}", code),
    );
    Ok(code)
}

fn resolve_executable_path(prog: &str) -> Option<std::path::PathBuf> {
    let p = std::path::Path::new(prog);
    if prog.contains('/') {
        return p.canonicalize().ok().or_else(|| {
            if p.exists() {
                Some(p.to_path_buf())
            } else {
                None
            }
        });
    }
    if let Ok(path_var) = env::var("PATH") {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join(prog);
            if cand.is_file() {
                return cand.canonicalize().ok().or(Some(cand));
            }
        }
    }
    None
}
