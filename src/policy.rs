//! Sandbox Execution Policy Definition for `aegis-run`.

use std::path::PathBuf;

#[cfg(target_os = "linux")]
use crate::kernel::landlock::LandlockConfig;
#[cfg(target_os = "macos")]
use crate::kernel::macos_seatbelt::SeatbeltConfig;
use crate::kernel::rlimits::ResourceLimits;

/// Sensitive credential environment variable prefixes stripped by `--clean-env`.
pub const SENSITIVE_ENV_PATTERNS: &[&str] = &[
    "AWS_ACCESS_KEY",
    "AWS_SECRET",
    "AWS_SESSION_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "STRIPE_",
    "SLACK_TOKEN",
    "SSH_AUTH_SOCK",
    "DATABASE_URL",
    "PGPASSWORD",
    "NPM_TOKEN",
    "PYPI_TOKEN",
    "DOCKER_AUTH",
];

#[derive(Debug, Clone)]
pub struct SandboxPolicy {
    pub allow_read: Vec<PathBuf>,
    pub allow_rw: Vec<PathBuf>,
    pub deny_net: bool,
    pub allow_tcp_ports: Vec<u16>,
    pub allow_bind_ports: Vec<u16>,
    pub allow_domains: Vec<String>,
    pub allow_loopback: bool,
    pub enforce_landlock: bool,
    pub enforce_seccomp: bool,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub enforce_ipc_scope: bool,
    pub clean_env: bool,
    pub pass_env: Vec<String>,
    pub rlimits: ResourceLimits,
    pub mcp_firewall: bool,
    pub allow_tools: Vec<String>,
    pub deny_tools: Vec<String>,
    pub audit_log: Option<PathBuf>,
    pub control_plane_url: Option<String>,
    pub org_key: Option<String>,
    pub command: Vec<String>,
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self {
            allow_read: Vec::new(),
            allow_rw: Vec::new(),
            deny_net: false,
            allow_tcp_ports: Vec::new(),
            allow_bind_ports: Vec::new(),
            allow_domains: Vec::new(),
            allow_loopback: false,
            enforce_landlock: true,
            enforce_seccomp: true,
            enforce_ipc_scope: true,
            clean_env: true,
            pass_env: Vec::new(),
            rlimits: ResourceLimits::default(),
            mcp_firewall: false,
            allow_tools: Vec::new(),
            deny_tools: Vec::new(),
            audit_log: None,
            control_plane_url: None,
            org_key: None,
            command: Vec::new(),
        }
    }
}

impl SandboxPolicy {
    pub fn uses_domain_proxy(&self) -> bool {
        !self.allow_domains.is_empty() && !self.deny_net
    }

    #[cfg(target_os = "linux")]
    pub fn to_landlock_config(&self, proxy_port: Option<u16>) -> LandlockConfig {
        let restrict_net_ports = self.deny_net
            || proxy_port.is_some()
            || !self.allow_tcp_ports.is_empty()
            || !self.allow_bind_ports.is_empty();
        let allow_connect_tcp_ports = if self.deny_net {
            Vec::new()
        } else if let Some(p) = proxy_port {
            // In L7 domain-proxy mode, lock ALL outbound TCP strictly to our local proxy port!
            let mut ports = vec![p];
            for &extra in &self.allow_tcp_ports {
                if !ports.contains(&extra) {
                    ports.push(extra);
                }
            }
            ports
        } else {
            self.allow_tcp_ports.clone()
        };

        LandlockConfig {
            allow_read: self.allow_read.clone(),
            allow_rw: self.allow_rw.clone(),
            restrict_net_ports,
            allow_connect_tcp_ports,
            allow_bind_tcp_ports: if self.deny_net {
                Vec::new()
            } else {
                self.allow_bind_ports.clone()
            },
            enforce_ipc_scope: self.enforce_ipc_scope,
        }
    }

    #[cfg(target_os = "macos")]
    pub fn to_seatbelt_config(
        &self,
        proxy_port: Option<u16>,
        exec_path: Option<PathBuf>,
    ) -> SeatbeltConfig {
        SeatbeltConfig {
            allow_read: self.allow_read.clone(),
            allow_rw: self.allow_rw.clone(),
            deny_net: self.deny_net,
            proxy_port,
            allow_connect_tcp_ports: if self.deny_net {
                Vec::new()
            } else {
                self.allow_tcp_ports.clone()
            },
            allow_bind_tcp_ports: if self.deny_net {
                Vec::new()
            } else {
                self.allow_bind_ports.clone()
            },
            exec_path,
        }
    }

    pub fn should_strip_env(&self, key: &str) -> bool {
        if !self.clean_env {
            return false;
        }
        if self.pass_env.iter().any(|p| p == key) {
            return false;
        }
        let upper = key.to_ascii_uppercase();
        SENSITIVE_ENV_PATTERNS.iter().any(|pat| upper.contains(pat))
    }
}
