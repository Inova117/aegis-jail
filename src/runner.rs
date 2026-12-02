//! Cross-Platform Kernel-Enforced Process Launcher & Live MCP JSON-RPC 2.0 Firewall Bridge.
//!
//! - **Linux (`x86_64` & `aarch64`)** inside `pre_exec` (after `fork()`, BEFORE `execve()`):
//!   1. Unprivileged User+Network Namespace (`CLONE_NEWUSER | CLONE_NEWNET`) if `--deny-net`
//!   2. Resource Limits (`RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`, optional memory/proc/cpu caps)
//!   3. Linux Landlock LSM (`FS` path-beneath + ABI v4+ TCP ports + ABI v6+ IPC/Signal scope)
//!   4. Hand-assembled 64-bit Seccomp-BPF Syscall Firewall (applied LAST!)
//! - **macOS (`aarch64` Apple Silicon & `x86_64`)**:
//!   1. Apple XNU Seatbelt (`Sandbox.kext`) deny-by-default SBPL via `/usr/bin/sandbox-exec -p`
//!      (zero fork-in-multithreaded-process malloc deadlock!)
//!   2. Resource Limits (`RLIMIT_CORE=0` + optional memory/proc/cpu caps) in `pre_exec`

use std::env;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;

use crate::audit_log::{AuditLogger, TelemetrySink};
use crate::control_plane::{fetch_verified_policy, local_endpoint_id};
use crate::egress_proxy::{start_egress_proxy, EgressProxyConfig};
#[cfg(target_os = "linux")]
use crate::kernel::landlock::enforce_landlock;
#[cfg(target_os = "macos")]
use crate::kernel::macos_seatbelt::build_sbpl_profile;
#[cfg(target_os = "linux")]
use crate::kernel::namespaces::enter_airgapped_network_namespace;
use crate::kernel::rlimits::enforce_rlimits;
#[cfg(target_os = "linux")]
use crate::kernel::seccomp::{enforce_seccomp, SeccompNetMode};
use crate::mcp_firewall::{McpFirewall, McpFirewallConfig};
use crate::policy::SandboxPolicy;

pub fn execute_sandboxed(policy_in: &SandboxPolicy) -> Result<i32, String> {
    if policy_in.command.is_empty() {
        return Err("No command specified after `--`".to_string());
    }

    let mut effective = policy_in.clone();
    let telemetry_sink = if let Some(ref cp_url) = effective.control_plane_url {
        let org_key = effective
            .org_key
            .clone()
            .or_else(|| env::var("AEGIS_ORG_KEY").ok())
            .ok_or_else(|| {
                "--control-plane requires --org-key <KEY> (or AEGIS_ORG_KEY env var)".to_string()
            })?;

        // Cryptographically verify HMAC-SHA256 signed org policy BEFORE launching child!
        let org_pol = fetch_verified_policy(cp_url, &org_key)?;
        if org_pol.enforce_deny_net {
            effective.deny_net = true;
        }
        if org_pol.require_mcp_firewall {
            effective.mcp_firewall = true;
        }
        for d in org_pol.allow_domains {
            if !effective.allow_domains.contains(&d) {
                effective.allow_domains.push(d);
            }
        }
        for t in org_pol.deny_tools {
            if !effective.deny_tools.contains(&t) {
                effective.deny_tools.push(t);
            }
        }

        Some(TelemetrySink {
            url: cp_url.clone(),
            org_key,
            endpoint_id: local_endpoint_id(),
        })
    } else {
        None
    };

    let policy = &effective;
    let audit = Arc::new(AuditLogger::with_telemetry(
        policy.audit_log.as_deref(),
        telemetry_sink,
    )?);
    let prog = &policy.command[0];
    let args = &policy.command[1..];

    // Optional Layer 6: Start parent-side L7 Domain/SNI/Anti-SSRF Egress Proxy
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
            "os={} arch={} landlock={} seccomp={} deny_net={} l7_proxy_port={:?} clean_env={} mcp_firewall={}",
            env::consts::OS,
            env::consts::ARCH,
            policy.enforce_landlock,
            policy.enforce_seccomp,
            policy.deny_net,
            proxy_port,
            policy.clean_env,
            policy.mcp_firewall
        ),
    );

    let resolved_exe = resolve_executable_path(prog);

    #[cfg(target_os = "linux")]
    let mut cmd = {
        let mut c = Command::new(prog);
        c.args(args);
        c
    };

    #[cfg(target_os = "macos")]
    let mut cmd = {
        if policy.enforce_landlock {
            let sb_cfg = policy.to_seatbelt_config(proxy_port, resolved_exe.clone());
            let sbpl = build_sbpl_profile(&sb_cfg);
            let mut c = Command::new("/usr/bin/sandbox-exec");
            c.arg("-p").arg(sbpl).arg(prog).args(args);
            c
        } else {
            let mut c = Command::new(prog);
            c.args(args);
            c
        }
    };

    // Layer 1: Clean Environment Secret Stripping
    if policy.clean_env {
        cmd.env_clear();
        for (k, v) in env::vars() {
            if !policy.should_strip_env(&k) {
                cmd.env(k, v);
            }
        }
    }

    // Force HTTP/HTTPS libraries in the child through our kernel-locked local L7 egress proxy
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

    // Platform-specific irreversible kernel enforcement inside `pre_exec`
    #[cfg(target_os = "linux")]
    {
        let deny_net = policy.deny_net;
        let rlimits = policy.rlimits.clone();
        let do_landlock = policy.enforce_landlock;
        let mut ll_cfg = policy.to_landlock_config(proxy_port);
        if let Some(exec_path) = resolved_exe {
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
                // Layer 2: Unprivileged Airgapped Network Namespace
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

                // Layer 5: Hand-Assembled 64-bit Seccomp-BPF Syscall Firewall (MUST BE LAST!)
                if do_seccomp {
                    enforce_seccomp(seccomp_net_mode)
                        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
                }

                Ok(())
            });
        }
    }

    #[cfg(target_os = "macos")]
    {
        let _ = resolved_exe;
        let rlimits = policy.rlimits.clone();
        unsafe {
            cmd.pre_exec(move || {
                enforce_rlimits(&rlimits)
                    .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
                Ok(())
            });
        }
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

    // Layer 7: Live Streaming Rust MCP JSON-RPC 2.0 Firewall Bridge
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
