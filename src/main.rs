//! AEGIS-JAIL (`aegis-run`) v3.0.2
//! Zero-Dependency Pure-Rust Cross-Platform Kernel Sandbox (Linux Landlock+Seccomp / macOS Seatbelt),
//! L7 Domain/SNI Egress Proxy & MCP JSON-RPC 2.0 Firewall for AI Agents.

mod audit_log;
mod control_plane;
mod egress_proxy;
mod kernel;
mod mcp_config;
mod mcp_firewall;
mod policy;
mod runner;
mod server;

use std::env;
use std::path::PathBuf;
use std::process;

use audit_log::verify_log_file;
use control_plane::OrgPolicyBundle;
#[cfg(target_os = "linux")]
use kernel::landlock::probe_abi_version;
#[cfg(target_os = "macos")]
use kernel::macos_seatbelt::is_seatbelt_available;
use mcp_config::{run_audit_mcp, run_wrap_mcp, WrapMcpOptions};
use policy::SandboxPolicy;
use runner::execute_sandboxed;
use server::{run_control_plane_server, ServerConfig};

fn print_usage() {
    eprintln!(
        concat!(
            "AEGIS-JAIL (aegis-run v",
            env!("CARGO_PKG_VERSION"),
            ") — Cross-Platform Kernel Sandbox (Linux/macOS), L7 Domain/SNI Proxy & MCP Firewall\n",
            r#"
USAGE:
  aegis-run [OPTIONS] -- <COMMAND> [ARGS...]
  aegis-run probe
  aegis-run --version
  aegis-run verify-log <AUDIT_LOG.jsonl>
  aegis-run audit-mcp [MCP_CONFIG.json] [--control-plane URL --org-key KEY]
  aegis-run wrap-mcp <MCP_CONFIG.json> [WRAP_OPTIONS]
  aegis-run server [--bind 127.0.0.1:8787] --org-key <KEY> [--org-name ORG] [--ledger FILE]

KERNEL ISOLATION OPTIONS (Zero Root Required):
  --allow-read <PATH>       Grant kernel Landlock read-only access to PATH (repeatable)
  --allow-rw <PATH>         Grant kernel Landlock read-write access to PATH (repeatable)
  --deny-net                Airgap network (CLONE_NEWNET + Seccomp AF_INET/6 deny + Landlock Net)
  --allow-domain <DOMAIN>   Unbypassable L7 Domain+SNI allowlist (repeatable or comma-separated;
                            locks child TCP to parent proxy via Landlock + blocks UDP via Seccomp!)
  --allow-loopback          Allow --allow-domain proxy targets on 127.0.0.1/::1 (off by default; SSRF-safe)
  --allow-tcp-port <PORT>   Allow direct outbound TCP connect to PORT via Landlock ABI v4+ (repeatable)
  --allow-bind-port <PORT>  Allow local TCP bind ONLY on PORT via Landlock ABI v4+ (repeatable)
  --no-seccomp              Disable x86_64 Seccomp-BPF syscall firewall (enabled by default)
  --no-landlock             Disable Linux Landlock LSM (enabled by default)
  --no-clean-env            Preserve sensitive host env vars (stripped by default)
  --pass-env <VAR>          Allowlist specific env var when --clean-env is active (repeatable)
  --max-mem-mb <MB>         Enforce kernel RLIMIT_AS memory cap
  --max-procs <N>           Enforce kernel RLIMIT_NPROC process cap
  --max-cpu-sec <SEC>       Enforce kernel RLIMIT_CPU cap

MCP JSON-RPC 2.0 FIREWALL & AUDIT OPTIONS:
  --mcp-firewall            Intercept stdio JSON-RPC 2.0 (anti-tool-poisoning, rug-pull, secret exfil)
  --allow-tool <NAME>       MCP tool allowlist (repeatable; deny-by-default when specified)
  --deny-tool <NAME>        MCP tool denylist (repeatable)
  --audit-log <FILE>        Append tamper-evident SHA-256 hash-chained audit events to FILE

MCP CONFIG HARDENING SUBCOMMANDS:
  audit-mcp [FILE]          Scan Claude Desktop / Cursor / VS Code / custom mcp.json for unsandboxed servers
  wrap-mcp <FILE>           Idempotently wrap every local stdio MCP server with `aegis-run`
    --output <OUT.json>     Write hardened config to OUT.json (or stdout if omitted)
    --in-place              Update FILE in place (writes FILE.aegis.bak backup first)
    --aegis-bin <PATH>      Override path to aegis-run binary written into config

EXAMPLES:
  aegis-run --allow-read ./repo --allow-domain api.github.com -- python3 agent.py
  aegis-run --allow-read ./repo --deny-net --mcp-firewall -- npx -y @modelcontextprotocol/server-filesystem ./repo
  aegis-run audit-mcp ~/.cursor/mcp.json
  aegis-run wrap-mcp ~/.cursor/mcp.json --allow-read ./repo --deny-net --mcp-firewall --in-place
"#
        )
    );
}

fn cmd_probe() -> i32 {
    println!(
        "AEGIS-JAIL v{} Host Kernel Security Probe",
        env!("CARGO_PKG_VERSION")
    );
    println!(
        "  Platform:                {}/{}",
        env::consts::OS,
        env::consts::ARCH
    );

    #[cfg(target_os = "linux")]
    {
        let abi = probe_abi_version();
        println!(
            "  Landlock LSM ABI:        v{} ({})",
            abi,
            if abi > 0 { "ACTIVE" } else { "UNAVAILABLE" }
        );
        println!(
            "  Landlock FS Isolation:   {}",
            if abi >= 1 {
                "SUPPORTED (ABI v1+)"
            } else {
                "NO"
            }
        );
        println!(
            "  Landlock TCP Port ACL:   {}",
            if abi >= 4 {
                "SUPPORTED (ABI v4+)"
            } else {
                "NO"
            }
        );
        println!(
            "  Landlock IPC/Sig Scope:  {}",
            if abi >= 6 {
                "SUPPORTED (ABI v6+)"
            } else {
                "NO"
            }
        );
        println!(
            "  L7 Domain+SNI Egress:    {}",
            if abi >= 4 {
                "UNBYPASSABLE (Landlock TCP Lock + Seccomp UDP Block + Parent TLS SNI Proxy)"
            } else {
                "PROXY-ONLY (Kernel < 6.7 lacks Landlock TCP Port ACL)"
            }
        );
        println!(
            "  Seccomp-BPF ({}):    ACTIVE (30 blocked syscalls + UDP/RAW guard + arch guard)",
            env::consts::ARCH
        );
    }

    #[cfg(target_os = "macos")]
    {
        let sb_ok = is_seatbelt_available();
        println!(
            "  macOS XNU Seatbelt:      {}",
            if sb_ok {
                "ACTIVE (/usr/bin/sandbox-exec + Sandbox.kext)"
            } else {
                "UNAVAILABLE"
            }
        );
        println!(
            "  Seatbelt FS Isolation:   {}",
            if sb_ok {
                "SUPPORTED (deny default SBPL)"
            } else {
                "NO"
            }
        );
        println!(
            "  Seatbelt TCP/UDP Lock:   {}",
            if sb_ok {
                "SUPPORTED (remote tcp localhost:<proxy>)"
            } else {
                "NO"
            }
        );
        println!(
            "  L7 Domain+SNI Egress:    {}",
            if sb_ok {
                "UNBYPASSABLE (XNU Seatbelt TCP Lock + UDP Deny + Parent TLS SNI Proxy)"
            } else {
                "PROXY-ONLY"
            }
        );
    }

    println!("  Zero External Crates:    YES (pure Rust std + direct OS kernel primitives)");
    0
}

fn cmd_wrap_mcp(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln!("Usage: aegis-run wrap-mcp <mcp.json> [--allow-read PATH] [--deny-net | --allow-domain DOM] [--mcp-firewall] [--output OUT | --in-place]");
        return 2;
    }
    let mut opts = WrapMcpOptions {
        input_path: PathBuf::from(&args[0]),
        output_path: None,
        in_place: false,
        aegis_bin: None,
        allow_read: Vec::new(),
        allow_rw: Vec::new(),
        deny_net: false,
        allow_domains: Vec::new(),
        mcp_firewall: false,
        deny_tools: Vec::new(),
        audit_log: None,
    };

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--allow-read" => {
                i += 1;
                opts.allow_read
                    .push(PathBuf::from(args.get(i).expect("--allow-read needs PATH")));
            }
            "--allow-rw" => {
                i += 1;
                opts.allow_rw
                    .push(PathBuf::from(args.get(i).expect("--allow-rw needs PATH")));
            }
            "--deny-net" => opts.deny_net = true,
            "--allow-domain" => {
                i += 1;
                let raw = args.get(i).expect("--allow-domain needs DOMAIN");
                for part in raw.split(',') {
                    let trimmed = part.trim();
                    if !trimmed.is_empty() {
                        opts.allow_domains.push(trimmed.to_string());
                    }
                }
            }
            "--mcp-firewall" => opts.mcp_firewall = true,
            "--deny-tool" => {
                i += 1;
                opts.deny_tools
                    .push(args.get(i).expect("--deny-tool needs NAME").clone());
            }
            "--audit-log" => {
                i += 1;
                opts.audit_log = Some(PathBuf::from(args.get(i).expect("--audit-log needs FILE")));
            }
            "--output" | "-o" => {
                i += 1;
                opts.output_path = Some(PathBuf::from(args.get(i).expect("--output needs FILE")));
            }
            "--in-place" => opts.in_place = true,
            "--aegis-bin" => {
                i += 1;
                opts.aegis_bin = Some(PathBuf::from(args.get(i).expect("--aegis-bin needs PATH")));
            }
            other => {
                eprintln!("Unknown wrap-mcp option: {}", other);
                return 2;
            }
        }
        i += 1;
    }

    match run_wrap_mcp(&opts) {
        Ok((wrapped, skipped, rendered)) => {
            if opts.in_place {
                println!(
                    "AEGIS-JAIL wrap-mcp: hardened {} server(s) ({} skipped/already protected) in {} (backup: {}.aegis.bak)",
                    wrapped,
                    skipped,
                    opts.input_path.display(),
                    opts.input_path.display()
                );
            } else if let Some(ref out) = opts.output_path {
                println!(
                    "AEGIS-JAIL wrap-mcp: hardened {} server(s) ({} skipped/already protected) -> {}",
                    wrapped,
                    skipped,
                    out.display()
                );
            } else {
                print!("{}", rendered);
            }
            0
        }
        Err(err) => {
            eprintln!("aegis-run wrap-mcp error: {}", err);
            1
        }
    }
}

fn cmd_audit_mcp(args: &[String]) -> i32 {
    let mut target: Option<PathBuf> = None;
    let mut cp_url: Option<String> = None;
    let mut org_key: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--control-plane" => {
                i += 1;
                cp_url = Some(args.get(i).expect("--control-plane needs URL").clone());
            }
            "--org-key" => {
                i += 1;
                org_key = Some(args.get(i).expect("--org-key needs KEY").clone());
            }
            other if !other.starts_with('-') => {
                target = Some(PathBuf::from(other));
            }
            other => {
                eprintln!("Unknown audit-mcp option: {}", other);
                return 2;
            }
        }
        i += 1;
    }
    let resolved_key = org_key.or_else(|| env::var("AEGIS_ORG_KEY").ok());
    let cp_pair = match (&cp_url, &resolved_key) {
        (Some(u), Some(k)) => Some((u.as_str(), k.as_str())),
        _ => None,
    };
    match run_audit_mcp(target.as_deref(), cp_pair) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("aegis-run audit-mcp error: {}", err);
            1
        }
    }
}

fn cmd_server(args: &[String]) -> i32 {
    let mut bind_addr = "127.0.0.1:8787".to_string();
    let mut org_name = "AEGIS Enterprise".to_string();
    let mut org_key: Option<String> = env::var("AEGIS_ORG_KEY")
        .ok()
        .filter(|k| !k.trim().is_empty());
    let mut ledger_path: Option<PathBuf> = None;
    let mut allow_domains: Vec<String> = Vec::new();
    let mut deny_tools: Vec<String> = Vec::new();
    let mut enforce_deny_net = false;
    let mut require_mcp_firewall = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" => {
                i += 1;
                bind_addr = args.get(i).expect("--bind needs HOST:PORT").clone();
            }
            "--org-name" => {
                i += 1;
                org_name = args.get(i).expect("--org-name needs NAME").clone();
            }
            "--org-key" => {
                i += 1;
                org_key = Some(args.get(i).expect("--org-key needs KEY").clone());
            }
            "--ledger" => {
                i += 1;
                ledger_path = Some(PathBuf::from(args.get(i).expect("--ledger needs FILE")));
            }
            "--allow-domain" => {
                i += 1;
                let raw = args.get(i).expect("--allow-domain needs DOMAIN");
                for part in raw.split(',') {
                    let t = part.trim();
                    if !t.is_empty() {
                        allow_domains.push(t.to_string());
                    }
                }
            }
            "--deny-tool" => {
                i += 1;
                let raw = args.get(i).expect("--deny-tool needs NAME");
                for part in raw.split(',') {
                    let t = part.trim();
                    if !t.is_empty() {
                        deny_tools.push(t.to_string());
                    }
                }
            }
            "--deny-net" => enforce_deny_net = true,
            "--require-mcp-firewall" => require_mcp_firewall = true,
            other => {
                eprintln!("Unknown server option: {}", other);
                return 2;
            }
        }
        i += 1;
    }

    let org_key = match org_key.filter(|k| !k.trim().is_empty()) {
        Some(k) => k,
        None => {
            eprintln!("ERROR: --org-key <KEY> (or AEGIS_ORG_KEY env var) is required to start the Control Plane (fail-closed).");
            return 2;
        }
    };

    let cfg = ServerConfig {
        bind_addr,
        org_name: org_name.clone(),
        org_key,
        ledger_path,
        initial_policy: OrgPolicyBundle {
            org_name,
            policy_version: "v1".to_string(),
            enforce_deny_net,
            allow_domains,
            deny_tools,
            require_mcp_firewall,
        },
    };
    match run_control_plane_server(cfg) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("aegis-run server error: {}", err);
            1
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_usage();
        process::exit(0);
    }

    if args[0] == "-V" || args[0] == "--version" {
        println!("aegis-run {}", env!("CARGO_PKG_VERSION"));
        process::exit(0);
    }

    if args[0] == "probe" {
        process::exit(cmd_probe());
    }

    if args[0] == "verify-log" {
        if args.len() < 2 {
            eprintln!("Usage: aegis-run verify-log <audit.jsonl>");
            process::exit(2);
        }
        let path = PathBuf::from(&args[1]);
        match verify_log_file(&path) {
            Ok((count, head)) => {
                println!(
                    "AUDIT LOG VALID: {} entries verified | head SHA-256: {}",
                    count, head
                );
                process::exit(0);
            }
            Err(err) => {
                eprintln!("AUDIT LOG VERIFICATION FAILED: {}", err);
                process::exit(1);
            }
        }
    }

    if args[0] == "audit-mcp" {
        process::exit(cmd_audit_mcp(&args[1..]));
    }

    if args[0] == "wrap-mcp" {
        process::exit(cmd_wrap_mcp(&args[1..]));
    }

    if args[0] == "server" {
        process::exit(cmd_server(&args[1..]));
    }

    let mut pol = SandboxPolicy::default();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            pol.command = args[i + 1..].to_vec();
            break;
        }
        match a {
            "--allow-read" => {
                i += 1;
                pol.allow_read
                    .push(PathBuf::from(args.get(i).expect("--allow-read needs PATH")));
            }
            "--allow-rw" => {
                i += 1;
                pol.allow_rw
                    .push(PathBuf::from(args.get(i).expect("--allow-rw needs PATH")));
            }
            "--deny-net" => pol.deny_net = true,
            "--allow-domain" => {
                i += 1;
                let raw = args.get(i).expect("--allow-domain needs DOMAIN");
                for part in raw.split(',') {
                    let trimmed = part.trim();
                    if !trimmed.is_empty() {
                        pol.allow_domains.push(trimmed.to_string());
                    }
                }
            }
            "--allow-loopback" => pol.allow_loopback = true,
            "--allow-tcp-port" => {
                i += 1;
                let p: u16 = args
                    .get(i)
                    .expect("--allow-tcp-port needs PORT")
                    .parse()
                    .expect("valid port");
                pol.allow_tcp_ports.push(p);
            }
            "--allow-bind-port" => {
                i += 1;
                let p: u16 = args
                    .get(i)
                    .expect("--allow-bind-port needs PORT")
                    .parse()
                    .expect("valid port");
                pol.allow_bind_ports.push(p);
            }
            "--no-seccomp" => pol.enforce_seccomp = false,
            "--no-landlock" => pol.enforce_landlock = false,
            "--no-clean-env" => pol.clean_env = false,
            "--pass-env" => {
                i += 1;
                pol.pass_env
                    .push(args.get(i).expect("--pass-env needs VAR").clone());
            }
            "--max-mem-mb" => {
                i += 1;
                pol.rlimits.max_mem_mb = Some(
                    args.get(i)
                        .expect("--max-mem-mb needs MB")
                        .parse()
                        .expect("u64"),
                );
            }
            "--max-procs" => {
                i += 1;
                pol.rlimits.max_procs = Some(
                    args.get(i)
                        .expect("--max-procs needs N")
                        .parse()
                        .expect("u64"),
                );
            }
            "--max-cpu-sec" => {
                i += 1;
                pol.rlimits.max_cpu_sec = Some(
                    args.get(i)
                        .expect("--max-cpu-sec needs SEC")
                        .parse()
                        .expect("u64"),
                );
            }
            "--mcp-firewall" => pol.mcp_firewall = true,
            "--allow-tool" => {
                i += 1;
                pol.allow_tools
                    .push(args.get(i).expect("--allow-tool needs NAME").clone());
            }
            "--deny-tool" => {
                i += 1;
                pol.deny_tools
                    .push(args.get(i).expect("--deny-tool needs NAME").clone());
            }
            "--audit-log" => {
                i += 1;
                pol.audit_log = Some(PathBuf::from(args.get(i).expect("--audit-log needs FILE")));
            }
            "--control-plane" => {
                i += 1;
                pol.control_plane_url =
                    Some(args.get(i).expect("--control-plane needs URL").clone());
            }
            "--org-key" => {
                i += 1;
                pol.org_key = Some(args.get(i).expect("--org-key needs KEY").clone());
            }
            other => {
                eprintln!("Unknown option: {} (use `--` before command)", other);
                process::exit(2);
            }
        }
        i += 1;
    }

    match execute_sandboxed(&pol) {
        Ok(code) => process::exit(code),
        Err(err) => {
            eprintln!("aegis-run error: {}", err);
            process::exit(126);
        }
    }
}
