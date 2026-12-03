//! Pure-Rust Zero-Dependency Enterprise Control Plane Primitives (HMAC-SHA256 + HTTP Client).
//!
//! Enables `aegis-run` endpoints to connect to an `aegis-server` Control Plane with zero crates:
//!   1. **Cryptographically Signed Policies (RFC 2104 HMAC-SHA256):**
//!      Endpoints fetch org-wide policy JSON from `GET /api/v1/policy` and verify
//!      `X-Aegis-Signature: sha256=<hex>` before applying — preventing local policy tampering.
//!   2. **Real-Time Fleet Telemetry & Shadow-MCP Reporting (`POST /api/v1/events`):**
//!      Streams kernel launches, L7 SNI/SSRF blocks, MCP rug-pull/exfil blocks, and
//!      `audit-mcp` Shadow-MCP inventories to the central CISO dashboard & SIEM ledger.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use crate::audit_log::{json_escape, sha256_bytes};
use crate::mcp_config::parse_json;

/// Pure-Rust RFC 2104 HMAC-SHA256 returning lowercase 64-char hex digest.
pub fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let kh = sha256_bytes(key);
        k_block[..32].copy_from_slice(&kh);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Vec::with_capacity(64 + msg.len());
    for b in k_block {
        ipad.push(b ^ 0x36);
    }
    ipad.extend_from_slice(msg);
    let inner = sha256_bytes(&ipad);

    let mut opad = Vec::with_capacity(64 + 32);
    for b in k_block {
        opad.push(b ^ 0x5c);
    }
    opad.extend_from_slice(&inner);
    let digest = sha256_bytes(&opad);

    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

/// Constant-time hex signature comparison.
pub fn verify_hmac_sha256(key: &[u8], msg: &[u8], provided_hex: &str) -> bool {
    let expected = hmac_sha256_hex(key, msg);
    let clean = provided_hex
        .trim()
        .strip_prefix("sha256=")
        .unwrap_or(provided_hex.trim());
    if expected.len() != clean.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in expected.bytes().zip(clean.bytes()) {
        diff |= a ^ b.to_ascii_lowercase();
    }
    diff == 0
}

#[derive(Debug, Clone)]
pub struct OrgPolicyBundle {
    pub org_name: String,
    pub policy_version: String,
    pub enforce_deny_net: bool,
    pub allow_domains: Vec<String>,
    pub deny_tools: Vec<String>,
    pub require_mcp_firewall: bool,
}

fn parse_http_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url.strip_prefix("http://").ok_or_else(|| {
        format!(
            "Only http:// control-plane URLs supported in zero-dep client (got '{}')",
            url
        )
    })?;
    let (auth, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, String::new()),
    };
    let (host, port) = match auth.rfind(':') {
        Some(c) => (
            auth[..c].to_string(),
            auth[c + 1..]
                .parse::<u16>()
                .map_err(|_| format!("Invalid port in '{}'", url))?,
        ),
        None => (auth.to_string(), 80),
    };
    Ok((host, port, path.trim_end_matches('/').to_string()))
}

type HttpResp = (u16, Vec<(String, String)>, String);

fn http_request(
    base_url: &str,
    method: &str,
    subpath: &str,
    org_key: Option<&str>,
    body: Option<&str>,
) -> Result<HttpResp, String> {
    let (host, port, prefix) = parse_http_url(base_url)?;
    let full_path = format!("{}{}", prefix, subpath);
    let mut stream = TcpStream::connect(format!("{}:{}", host, port))
        .map_err(|e| format!("Control plane connect {}:{} failed: {}", host, port, e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let payload = body.unwrap_or("");
    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\nUser-Agent: aegis-run/{}\r\n",
        method,
        full_path,
        host,
        port,
        env!("CARGO_PKG_VERSION")
    );
    if let Some(key) = org_key {
        let sig = hmac_sha256_hex(key.as_bytes(), payload.as_bytes());
        req.push_str(&format!("X-Aegis-Org-Key: {}\r\n", key));
        req.push_str(&format!("X-Aegis-Signature: sha256={}\r\n", sig));
    }
    if !payload.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");
    req.push_str(payload);

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("Control plane write failed: {}", e))?;
    let _ = stream.flush();

    let mut resp_bytes = Vec::new();
    stream
        .read_to_end(&mut resp_bytes)
        .map_err(|e| format!("Control plane read failed: {}", e))?;
    let resp_str = String::from_utf8_lossy(&resp_bytes).into_owned();
    let (head, resp_body) = resp_str
        .split_once("\r\n\r\n")
        .ok_or_else(|| "Malformed HTTP response from control plane".to_string())?;

    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);

    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    Ok((status_code, headers, resp_body.to_string()))
}

/// Fetch & cryptographically verify the signed org policy from `aegis-server`.
pub fn fetch_verified_policy(base_url: &str, org_key: &str) -> Result<OrgPolicyBundle, String> {
    let (code, headers, body) =
        http_request(base_url, "GET", "/api/v1/policy", Some(org_key), None)?;
    if code != 200 {
        return Err(format!(
            "Control plane rejected policy fetch (HTTP {}): {}",
            code, body
        ));
    }
    let sig = headers
        .iter()
        .find(|(k, _)| k == "x-aegis-signature")
        .map(|(_, v)| v.as_str())
        .ok_or_else(|| "POLICY_TAMPER_REJECTED: missing X-Aegis-Signature header".to_string())?;

    if !verify_hmac_sha256(org_key.as_bytes(), body.as_bytes(), sig) {
        return Err(
            "POLICY_TAMPER_REJECTED: HMAC-SHA256 signature verification failed on org policy!"
                .to_string(),
        );
    }

    let json = parse_json(&body)?;
    let org_name = json
        .get("org_name")
        .and_then(|v| v.as_str())
        .unwrap_or("default-org")
        .to_string();
    let policy_version = json
        .get("policy_version")
        .and_then(|v| v.as_str())
        .unwrap_or("v1")
        .to_string();
    let enforce_deny_net = matches!(
        json.get("enforce_deny_net"),
        Some(crate::mcp_config::JsonVal::Bool(true))
    );
    let require_mcp_firewall = matches!(
        json.get("require_mcp_firewall"),
        Some(crate::mcp_config::JsonVal::Bool(true))
    );
    let allow_domains = json
        .get("allow_domains")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let deny_tools = json
        .get("deny_tools")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    Ok(OrgPolicyBundle {
        org_name,
        policy_version,
        enforce_deny_net,
        allow_domains,
        deny_tools,
        require_mcp_firewall,
    })
}

/// Push a telemetry event or Shadow-MCP discovery record to `aegis-server` (best-effort, non-blocking friendly).
pub fn push_telemetry_event(
    base_url: &str,
    org_key: &str,
    endpoint_id: &str,
    event_type: &str,
    verdict: &str,
    subject: &str,
    detail: &str,
) -> Result<(), String> {
    let payload = format!(
        "{{\"endpoint_id\":\"{}\",\"os\":\"{}\",\"arch\":\"{}\",\"event_type\":\"{}\",\"verdict\":\"{}\",\"subject\":\"{}\",\"detail\":\"{}\"}}",
        json_escape(endpoint_id),
        std::env::consts::OS,
        std::env::consts::ARCH,
        json_escape(event_type),
        json_escape(verdict),
        json_escape(subject),
        json_escape(detail),
    );
    let (code, _, resp) = http_request(
        base_url,
        "POST",
        "/api/v1/events",
        Some(org_key),
        Some(&payload),
    )?;
    if code != 200 && code != 201 {
        return Err(format!(
            "Control plane event ingest HTTP {}: {}",
            code, resp
        ));
    }
    Ok(())
}

/// Best-effort stable endpoint identifier (`user@host` or fallback).
pub fn local_endpoint_id() -> String {
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "agent".to_string());
    let host = std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH));
    format!("{}@{}", user, host)
}
