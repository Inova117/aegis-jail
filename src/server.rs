//! AEGIS Enterprise Control Plane Server & Live SOC Web Dashboard (Pure Rust, 0 External Crates).
//!
//! Launched via `aegis-run server --bind 127.0.0.1:8787 --org-key <SECRET> ...`:
//!   - `GET  /`                  — Live Enterprise SOC Dashboard (Fleet, Shadow-MCP, Attack Feed, Policy Editor)
//!   - `GET  /api/v1/policy`     — HMAC-SHA256 signed org policy bundle (`X-Aegis-Signature`)
//!   - `POST /api/v1/policy`     — Live policy update (bumps version & re-signs)
//!   - `POST /api/v1/events`     — HMAC-SHA256 verified telemetry & Shadow-MCP ingestion -> SHA-256 ledger
//!   - `GET  /api/v1/overview`   — Fleet posture JSON (endpoints, blocks, shadow-MCP exposure, ledger head)
//!   - `GET  /api/v1/audit/export` — Download tamper-evident SHA-256 hash-chained fleet JSONL ledger

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::audit_log::{json_escape, AuditLogger};
use crate::control_plane::{hmac_sha256_hex, verify_hmac_sha256, OrgPolicyBundle};
use crate::mcp_config::{parse_json, JsonVal};

const MAX_CONCURRENT_CONNS: usize = 64;

struct ConnGuard(Arc<AtomicUsize>);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct ServerConfig {
    pub bind_addr: String,
    pub org_name: String,
    pub org_key: String,
    pub ledger_path: Option<PathBuf>,
    pub initial_policy: OrgPolicyBundle,
}

#[derive(Clone)]
struct EndpointSummary {
    endpoint_id: String,
    os: String,
    arch: String,
    events: usize,
    blocks: usize,
    shadow_mcp_risks: usize,
    last_seen_sec: u64,
}

#[derive(Clone)]
struct FleetEvent {
    ts_sec: u64,
    endpoint_id: String,
    os: String,
    arch: String,
    event_type: String,
    verdict: String,
    subject: String,
    detail: String,
    ledger_hash: String,
}

struct FleetState {
    policy: OrgPolicyBundle,
    version_num: u64,
    endpoints: BTreeMap<String, EndpointSummary>,
    recent_events: VecDeque<FleetEvent>,
    total_events: usize,
    total_blocks: usize,
    shadow_mcp_findings: usize,
}

struct AppContext {
    org_key: String,
    ledger_path: Option<PathBuf>,
    ledger: AuditLogger,
    state: Mutex<FleetState>,
}

pub fn run_control_plane_server(cfg: ServerConfig) -> Result<(), String> {
    let listener = TcpListener::bind(&cfg.bind_addr).map_err(|e| {
        format!(
            "Failed binding AEGIS Control Plane on {}: {}",
            cfg.bind_addr, e
        )
    })?;
    let actual_addr = listener
        .local_addr()
        .map_err(|e| format!("Failed reading bound address: {}", e))?;

    let ledger = AuditLogger::new(cfg.ledger_path.as_deref())?;
    let ctx = Arc::new(AppContext {
        org_key: cfg.org_key,
        ledger_path: cfg.ledger_path,
        ledger,
        state: Mutex::new(FleetState {
            policy: cfg.initial_policy,
            version_num: 1,
            endpoints: BTreeMap::new(),
            recent_events: VecDeque::with_capacity(200),
            total_events: 0,
            total_blocks: 0,
            shadow_mcp_findings: 0,
        }),
    });

    println!("AEGIS_SERVER_LISTENING=http://{}", actual_addr);
    println!(
        "AEGIS Control Plane v{} | Org: {} | Dashboard: http://{}/",
        env!("CARGO_PKG_VERSION"),
        cfg.org_name,
        actual_addr
    );
    let _ = std::io::stdout().flush();

    let active_conns = Arc::new(AtomicUsize::new(0));
    for mut stream in listener.incoming().flatten() {
        let prev = active_conns.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_CONCURRENT_CONNS {
            active_conns.fetch_sub(1, Ordering::AcqRel);
            let _ = write_response(
                &mut stream,
                503,
                "Service Unavailable",
                "application/json",
                "{\"error\":\"too many concurrent connections\"}",
                &[],
            );
            continue;
        }
        let ctx_c = Arc::clone(&ctx);
        let guard = ConnGuard(Arc::clone(&active_conns));
        thread::spawn(move || {
            let _g = guard;
            handle_http_connection(stream, &ctx_c);
        });
    }
    Ok(())
}

fn handle_http_connection(mut stream: TcpStream, ctx: &AppContext) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let (method, path, headers, body) = match read_http_request(&mut stream) {
        Ok(v) => v,
        Err(_) => return,
    };

    match (method.as_str(), path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") => {
            let html = render_dashboard_html();
            let _ = write_response(
                &mut stream,
                200,
                "OK",
                "text/html; charset=utf-8",
                &html,
                &[],
            );
        }
        ("GET", "/health") => {
            let _ = write_response(
                &mut stream,
                200,
                "OK",
                "application/json",
                "{\"status\":\"ok\",\"service\":\"aegis-control-plane\"}",
                &[],
            );
        }
        ("GET", "/api/v1/policy") => {
            if !check_org_key(&headers, &ctx.org_key) {
                let _ = write_response(
                    &mut stream,
                    401,
                    "Unauthorized",
                    "application/json",
                    "{\"error\":\"invalid or missing X-Aegis-Org-Key\"}",
                    &[],
                );
                return;
            }
            let st = ctx.state.lock().unwrap();
            let body_json = serialize_policy_json(&st.policy);
            let sig = format!(
                "sha256={}",
                hmac_sha256_hex(ctx.org_key.as_bytes(), body_json.as_bytes())
            );
            let _ = write_response(
                &mut stream,
                200,
                "OK",
                "application/json",
                &body_json,
                &[("X-Aegis-Signature", &sig)],
            );
        }
        ("POST", "/api/v1/policy") => {
            if !check_same_origin(&headers) {
                let _ = write_response(
                    &mut stream,
                    403,
                    "Forbidden",
                    "application/json",
                    "{\"error\":\"cross-origin policy mutation rejected\"}",
                    &[],
                );
                return;
            }
            if !check_org_key(&headers, &ctx.org_key) {
                let _ = write_response(
                    &mut stream,
                    401,
                    "Unauthorized",
                    "application/json",
                    "{\"error\":\"invalid or missing X-Aegis-Org-Key\"}",
                    &[],
                );
                return;
            }
            let parsed = match parse_json(&body) {
                Ok(v) => v,
                Err(e) => {
                    let msg = format!("{{\"error\":\"{}\"}}", json_escape(&e));
                    let _ = write_response(
                        &mut stream,
                        400,
                        "Bad Request",
                        "application/json",
                        &msg,
                        &[],
                    );
                    return;
                }
            };
            let mut st = ctx.state.lock().unwrap();
            if let Some(arr) = parsed.get("allow_domains").and_then(|v| v.as_array()) {
                st.policy.allow_domains = arr
                    .iter()
                    .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            if let Some(arr) = parsed.get("deny_tools").and_then(|v| v.as_array()) {
                st.policy.deny_tools = arr
                    .iter()
                    .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            if let Some(JsonVal::Bool(b)) = parsed.get("enforce_deny_net") {
                st.policy.enforce_deny_net = *b;
            }
            if let Some(JsonVal::Bool(b)) = parsed.get("require_mcp_firewall") {
                st.policy.require_mcp_firewall = *b;
            }
            st.version_num += 1;
            st.policy.policy_version = format!("v{}", st.version_num);
            let body_json = serialize_policy_json(&st.policy);
            let sig = format!(
                "sha256={}",
                hmac_sha256_hex(ctx.org_key.as_bytes(), body_json.as_bytes())
            );
            let detail = format!(
                "domains={:?} deny_tools={:?} airgap={} mcp_fw={}",
                st.policy.allow_domains,
                st.policy.deny_tools,
                st.policy.enforce_deny_net,
                st.policy.require_mcp_firewall
            );
            let ledger_hash = ctx.ledger.record(
                "POLICY_UPDATED",
                "ALLOW",
                &st.policy.policy_version,
                &detail,
            );
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            st.total_events += 1;
            if st.recent_events.len() >= 150 {
                st.recent_events.pop_back();
            }
            let policy_ver = st.policy.policy_version.clone();
            st.recent_events.push_front(FleetEvent {
                ts_sec: now,
                endpoint_id: "control-plane".to_string(),
                os: std::env::consts::OS.to_string(),
                arch: std::env::consts::ARCH.to_string(),
                event_type: "POLICY_UPDATED".to_string(),
                verdict: "ALLOW".to_string(),
                subject: policy_ver,
                detail,
                ledger_hash,
            });
            let _ = write_response(
                &mut stream,
                200,
                "OK",
                "application/json",
                &body_json,
                &[("X-Aegis-Signature", &sig)],
            );
        }
        ("POST", "/api/v1/events") => {
            if !check_org_key(&headers, &ctx.org_key) {
                let _ = write_response(
                    &mut stream,
                    401,
                    "Unauthorized",
                    "application/json",
                    "{\"error\":\"invalid X-Aegis-Org-Key\"}",
                    &[],
                );
                return;
            }
            let sig = headers
                .iter()
                .find(|(k, _)| k == "x-aegis-signature")
                .map(|(_, v)| v.as_str())
                .unwrap_or("");
            if !verify_hmac_sha256(ctx.org_key.as_bytes(), body.as_bytes(), sig) {
                let _ = write_response(
                    &mut stream,
                    403,
                    "Forbidden",
                    "application/json",
                    "{\"error\":\"HMAC-SHA256 signature mismatch\"}",
                    &[],
                );
                return;
            }
            let parsed = match parse_json(&body) {
                Ok(v) => v,
                Err(e) => {
                    let msg = format!("{{\"error\":\"{}\"}}", json_escape(&e));
                    let _ = write_response(
                        &mut stream,
                        400,
                        "Bad Request",
                        "application/json",
                        &msg,
                        &[],
                    );
                    return;
                }
            };
            let endpoint_id = parsed
                .get("endpoint_id")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown-endpoint")
                .to_string();
            let os = parsed
                .get("os")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            let arch = parsed
                .get("arch")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            let event_type = parsed
                .get("event_type")
                .and_then(|v| v.as_str())
                .unwrap_or("EVENT")
                .to_string();
            let verdict = parsed
                .get("verdict")
                .and_then(|v| v.as_str())
                .unwrap_or("INFO")
                .to_string();
            let subject = parsed
                .get("subject")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let detail = parsed
                .get("detail")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();

            let ledger_hash = ctx.ledger.record(
                &event_type,
                &verdict,
                &format!("{}::{}", endpoint_id, subject),
                &detail,
            );

            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);

            let mut st = ctx.state.lock().unwrap();
            st.total_events += 1;
            let is_block = verdict.eq_ignore_ascii_case("BLOCK");
            let is_shadow = event_type == "SHADOW_MCP_DISCOVERY" && verdict == "HIGH_RISK";
            if is_block {
                st.total_blocks += 1;
            }
            if is_shadow {
                st.shadow_mcp_findings += 1;
            }

            let ep = st
                .endpoints
                .entry(endpoint_id.clone())
                .or_insert_with(|| EndpointSummary {
                    endpoint_id: endpoint_id.clone(),
                    os: os.clone(),
                    arch: arch.clone(),
                    events: 0,
                    blocks: 0,
                    shadow_mcp_risks: 0,
                    last_seen_sec: now,
                });
            ep.events += 1;
            ep.last_seen_sec = now;
            if is_block {
                ep.blocks += 1;
            }
            if is_shadow {
                ep.shadow_mcp_risks += 1;
            }

            if st.recent_events.len() >= 150 {
                st.recent_events.pop_back();
            }
            st.recent_events.push_front(FleetEvent {
                ts_sec: now,
                endpoint_id,
                os,
                arch,
                event_type,
                verdict,
                subject,
                detail,
                ledger_hash: ledger_hash.clone(),
            });

            let resp = format!(
                "{{\"status\":\"accepted\",\"ledger_hash\":\"{}\"}}",
                ledger_hash
            );
            let _ = write_response(&mut stream, 201, "Created", "application/json", &resp, &[]);
        }
        ("GET", "/api/v1/overview") => {
            if !check_org_key(&headers, &ctx.org_key) {
                let _ = write_response(
                    &mut stream,
                    401,
                    "Unauthorized",
                    "application/json",
                    "{\"error\":\"invalid or missing X-Aegis-Org-Key\"}",
                    &[],
                );
                return;
            }
            let st = ctx.state.lock().unwrap();
            let head = ctx.ledger.head_hash();
            let json = serialize_overview_json(&st, &head);
            let _ = write_response(&mut stream, 200, "OK", "application/json", &json, &[]);
        }
        ("GET", "/api/v1/audit/export") => {
            if !check_org_key(&headers, &ctx.org_key) {
                let _ = write_response(
                    &mut stream,
                    401,
                    "Unauthorized",
                    "application/json",
                    "{\"error\":\"invalid or missing X-Aegis-Org-Key\"}",
                    &[],
                );
                return;
            }
            let content = match ctx.ledger_path.as_ref() {
                Some(p) => fs::read_to_string(p).unwrap_or_default(),
                None => ctx.ledger.export_mem_jsonl(),
            };
            let _ = write_response(
                &mut stream,
                200,
                "OK",
                "application/x-ndjson",
                &content,
                &[(
                    "Content-Disposition",
                    "attachment; filename=\"aegis-fleet-ledger.jsonl\"",
                )],
            );
        }
        _ => {
            let _ = write_response(
                &mut stream,
                404,
                "Not Found",
                "application/json",
                "{\"error\":\"not found\"}",
                &[],
            );
        }
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn check_org_key(headers: &[(String, String)], expected: &str) -> bool {
    headers
        .iter()
        .find(|(k, _)| k == "x-aegis-org-key")
        .map(|(_, v)| ct_eq(v.trim().as_bytes(), expected.as_bytes()))
        .unwrap_or(false)
}

fn check_same_origin(headers: &[(String, String)]) -> bool {
    let origin = match headers.iter().find(|(k, _)| k == "origin") {
        Some((_, v)) => v.trim(),
        None => return true,
    };
    let host = match headers.iter().find(|(k, _)| k == "host") {
        Some((_, v)) => v.trim(),
        None => return false,
    };
    let origin_host = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
        .unwrap_or("")
        .trim_end_matches('/');
    !origin_host.is_empty() && origin_host.eq_ignore_ascii_case(host)
}

fn serialize_str_array(items: &[String]) -> String {
    let inner: Vec<String> = items
        .iter()
        .map(|s| format!("\"{}\"", json_escape(s)))
        .collect();
    format!("[{}]", inner.join(","))
}

fn serialize_policy_json(p: &OrgPolicyBundle) -> String {
    format!(
        "{{\"org_name\":\"{}\",\"policy_version\":\"{}\",\"enforce_deny_net\":{},\"require_mcp_firewall\":{},\"allow_domains\":{},\"deny_tools\":{}}}",
        json_escape(&p.org_name),
        json_escape(&p.policy_version),
        p.enforce_deny_net,
        p.require_mcp_firewall,
        serialize_str_array(&p.allow_domains),
        serialize_str_array(&p.deny_tools),
    )
}

fn serialize_overview_json(st: &FleetState, ledger_head: &str) -> String {
    let eps: Vec<String> = st
        .endpoints
        .values()
        .map(|e| {
            format!(
                "{{\"endpoint_id\":\"{}\",\"os\":\"{}\",\"arch\":\"{}\",\"events\":{},\"blocks\":{},\"shadow_mcp_risks\":{},\"last_seen_sec\":{}}}",
                json_escape(&e.endpoint_id),
                json_escape(&e.os),
                json_escape(&e.arch),
                e.events,
                e.blocks,
                e.shadow_mcp_risks,
                e.last_seen_sec
            )
        })
        .collect();

    let evs: Vec<String> = st
        .recent_events
        .iter()
        .take(50)
        .map(|ev| {
            format!(
                "{{\"ts_sec\":{},\"endpoint_id\":\"{}\",\"os\":\"{}\",\"arch\":\"{}\",\"event_type\":\"{}\",\"verdict\":\"{}\",\"subject\":\"{}\",\"detail\":\"{}\",\"ledger_hash\":\"{}\"}}",
                ev.ts_sec,
                json_escape(&ev.endpoint_id),
                json_escape(&ev.os),
                json_escape(&ev.arch),
                json_escape(&ev.event_type),
                json_escape(&ev.verdict),
                json_escape(&ev.subject),
                json_escape(&ev.detail),
                json_escape(&ev.ledger_hash),
            )
        })
        .collect();

    format!(
        "{{\"org_name\":\"{}\",\"policy_version\":\"{}\",\"endpoints_count\":{},\"total_events\":{},\"total_blocks\":{},\"shadow_mcp_findings\":{},\"ledger_head_sha256\":\"{}\",\"policy\":{},\"endpoints\":[{}],\"recent_events\":[{}]}}",
        json_escape(&st.policy.org_name),
        json_escape(&st.policy.policy_version),
        st.endpoints.len(),
        st.total_events,
        st.total_blocks,
        st.shadow_mcp_findings,
        json_escape(ledger_head),
        serialize_policy_json(&st.policy),
        eps.join(","),
        evs.join(","),
    )
}

type ParsedHttpReq = (String, String, Vec<(String, String)>, String);

fn read_http_request(stream: &mut TcpStream) -> Result<ParsedHttpReq, ()> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if buf.len() > 64 * 1024 {
            return Err(());
        }
        let n = stream.read(&mut tmp).map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };

    let head_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head_str.split("\r\n");
    let first = lines.next().ok_or(())?;
    let mut parts = first.split_whitespace();
    let method = parts.next().ok_or(())?.to_string();
    let raw_path = parts.next().ok_or(())?;
    let path = raw_path.split('?').next().unwrap_or(raw_path).to_string();

    let mut headers = Vec::new();
    let mut content_len: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vl = v.trim().to_string();
            if kl == "content-length" {
                content_len = vl.parse::<usize>().unwrap_or(0);
            }
            headers.push((kl, vl));
        }
    }

    let mut body_bytes = buf[header_end + 4..].to_vec();
    while body_bytes.len() < content_len && body_bytes.len() < 256 * 1024 {
        let n = stream.read(&mut tmp).map_err(|_| ())?;
        if n == 0 {
            break;
        }
        body_bytes.extend_from_slice(&tmp[..n]);
    }
    body_bytes.truncate(content_len);
    let body = String::from_utf8_lossy(&body_bytes).into_owned();
    Ok((method, path, headers, body))
}

fn write_response(
    stream: &mut TcpStream,
    code: u16,
    status: &str,
    content_type: &str,
    body: &str,
    extra_headers: &[(&str, &str)],
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n",
        code,
        status,
        content_type,
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{}: {}\r\n", k, v));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()
}

fn render_dashboard_html() -> String {
    r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>AEGIS — Enterprise Control Plane</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' fill='%230a0a0a'/%3E%3Cpath d='M8 8h7v3h-4v10h4v3H8V8zm9 0h7v16h-7v-3h4V11h-4V8z' fill='%23fafaf9'/%3E%3C/svg%3E" />
<style>
  :root {
    --paper:#fafaf9;
    --surface:#ffffff;
    --ink:#0a0a0a;
    --ink-2:#3f3f46;
    --muted:#71717a;
    --line:#e4e4e7;
    --line-strong:#d4d4d8;
    --code-bg:#111113;
    --code-fg:#e4e4e7;
    --deny:#b91c1c;
    --deny-bg:#fef2f2;
    --deny-line:#fecaca;
    --allow:#15803d;
    --allow-bg:#f0fdf4;
    --allow-line:#bbf7d0;
    --warn:#b45309;
    --warn-bg:#fffbeb;
    --warn-line:#fde68a;
  }
  * { box-sizing:border-box; }
  body {
    margin:0;
    background:var(--paper);
    color:var(--ink);
    font-family:"Inter",-apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif;
    font-size:14px;
    line-height:1.5;
    -webkit-font-smoothing:antialiased;
  }
  .mono, code, pre, input[type=text], button, table {
    font-family:"IBM Plex Mono","JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  }
  a { color:inherit; text-decoration:none; }

  /* Top Bar */
  header {
    background:var(--surface);
    border-bottom:1px solid var(--line);
    position:sticky;
    top:0;
    z-index:20;
  }
  .bar {
    max-width:1280px;
    margin:0 auto;
    padding:0 28px;
    min-height:60px;
    display:flex;
    align-items:center;
    justify-content:space-between;
    gap:16px;
    flex-wrap:wrap;
  }
  .brand-group { display:flex; align-items:center; gap:12px; }
  .brand {
    display:inline-flex;
    align-items:center;
    gap:10px;
    font-weight:700;
    font-size:14px;
    letter-spacing:0.14em;
    text-transform:uppercase;
  }
  .slash { color:var(--line-strong); font-weight:300; }
  .sub-tag {
    font-size:11px;
    letter-spacing:0.08em;
    text-transform:uppercase;
    color:var(--muted);
  }
  .bar-right { display:flex; align-items:center; gap:10px; flex-wrap:wrap; }
  .pill {
    display:inline-flex;
    align-items:center;
    gap:7px;
    font-size:11px;
    letter-spacing:0.06em;
    text-transform:uppercase;
    padding:5px 10px;
    border:1px solid var(--line);
    background:var(--paper);
    color:var(--ink-2);
    border-radius:3px;
  }
  .dot {
    width:6px;
    height:6px;
    border-radius:50%;
    background:var(--allow);
    display:inline-block;
  }
  .dot.off { background:var(--deny); }

  /* Layout */
  .wrap { max-width:1280px; margin:0 auto; padding:24px 28px 48px; }

  /* KPI Strip */
  .kpis {
    display:grid;
    grid-template-columns:repeat(4,1fr);
    border:1px solid var(--line);
    background:var(--surface);
    border-radius:3px;
    margin-bottom:24px;
  }
  .kpi {
    padding:20px 22px;
    border-right:1px solid var(--line);
  }
  .kpi:last-child { border-right:0; }
  .kpi-k {
    font-size:11px;
    text-transform:uppercase;
    letter-spacing:0.08em;
    color:var(--muted);
    margin-bottom:8px;
  }
  .kpi-v {
    font-size:28px;
    font-weight:600;
    letter-spacing:-0.03em;
    line-height:1.1;
    font-variant-numeric:tabular-nums;
  }
  .kpi-sub {
    font-size:11.5px;
    color:var(--muted);
    margin-top:6px;
  }

  /* Two-column body */
  .cols {
    display:grid;
    grid-template-columns:minmax(0, 1.25fr) minmax(0, 0.95fr);
    gap:20px;
    margin-bottom:24px;
    align-items:start;
  }
  .cols > * { min-width:0; }
  .card {
    background:var(--surface);
    border:1px solid var(--line);
    border-radius:3px;
    min-width:0;
  }
  .auth-gate {
    max-width:460px;
    margin:72px auto;
    background:var(--surface);
    border:1px solid var(--line);
    border-radius:3px;
    padding:28px;
  }
  .auth-gate h2 {
    margin:0 0 8px;
    font-size:18px;
    font-weight:600;
    letter-spacing:-0.02em;
  }
  .auth-gate p {
    margin:0 0 18px;
    font-size:13px;
    color:var(--ink-2);
  }
  input[type=password] {
    font-family:"IBM Plex Mono","JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
    font-size:12px;
    border:1px solid var(--line-strong);
    border-radius:3px;
    padding:9px 10px;
    background:var(--paper);
    color:var(--ink);
    width:100%;
    outline:none;
  }
  input[type=password]:focus { border-color:var(--ink); background:var(--surface); }
  .card-head {
    padding:14px 20px;
    border-bottom:1px solid var(--line);
    display:flex;
    align-items:center;
    justify-content:space-between;
    gap:12px;
    flex-wrap:wrap;
  }
  .card-title {
    font-size:11px;
    text-transform:uppercase;
    letter-spacing:0.08em;
    color:var(--ink);
    font-weight:600;
  }
  .card-meta {
    font-size:11px;
    color:var(--muted);
  }
  .card-body { padding:18px 20px; }

  /* Buttons */
  button {
    font-size:12px;
    font-weight:600;
    border-radius:3px;
    border:1px solid var(--ink);
    padding:8px 14px;
    background:var(--ink);
    color:var(--paper);
    cursor:pointer;
    transition:background 0.12s ease, border-color 0.12s ease;
  }
  button:hover { background:#27272a; border-color:#27272a; }
  button.sec {
    background:var(--surface);
    color:var(--ink);
    border-color:var(--line-strong);
  }
  button.sec:hover { border-color:var(--ink); background:var(--paper); }
  button.sm { padding:5px 10px; font-size:11px; }

  /* Tables */
  .table-wrap { width:100%; overflow-x:auto; }
  table { width:100%; border-collapse:collapse; font-size:12px; }
  th, td {
    text-align:left;
    padding:11px 16px;
    border-bottom:1px solid var(--line);
    vertical-align:middle;
  }
  th {
    background:var(--paper);
    color:var(--muted);
    font-size:10.5px;
    text-transform:uppercase;
    letter-spacing:0.07em;
    font-weight:600;
    white-space:nowrap;
  }
  tr:last-child td { border-bottom:0; }
  tbody tr:hover td { background:#fafaf9; }
  td.num { font-variant-numeric:tabular-nums; }
  td.detail { color:var(--ink-2); max-width:420px; word-break:break-word; }
  td.ts { color:var(--muted); white-space:nowrap; font-variant-numeric:tabular-nums; }

  /* Verdict badges */
  .badge {
    display:inline-block;
    font-size:10.5px;
    font-weight:600;
    letter-spacing:0.05em;
    padding:2px 7px;
    border-radius:2px;
    border:1px solid transparent;
    white-space:nowrap;
  }
  .b-block { color:var(--deny); background:var(--deny-bg); border-color:var(--deny-line); }
  .b-risk { color:var(--warn); background:var(--warn-bg); border-color:var(--warn-line); }
  .b-allow { color:var(--allow); background:var(--allow-bg); border-color:var(--allow-line); }

  /* Policy Form */
  .field { margin-bottom:14px; }
  .field label {
    display:block;
    font-size:11px;
    font-weight:600;
    color:var(--ink-2);
    text-transform:uppercase;
    letter-spacing:0.06em;
    margin-bottom:6px;
  }
  input[type=text] {
    font-size:12px;
    border:1px solid var(--line-strong);
    border-radius:3px;
    padding:8px 10px;
    background:var(--paper);
    color:var(--ink);
    width:100%;
    outline:none;
  }
  input[type=text]:focus { border-color:var(--ink); background:var(--surface); }
  .checks {
    display:grid;
    grid-template-columns:1fr 1fr;
    gap:10px;
    margin:14px 0 16px;
  }
  .check-box {
    display:flex;
    align-items:center;
    gap:8px;
    padding:9px 11px;
    border:1px solid var(--line);
    border-radius:3px;
    background:var(--paper);
    font-size:11.5px;
    color:var(--ink);
    cursor:pointer;
  }
  .check-box:hover { border-color:var(--line-strong); }
  .form-actions {
    display:flex;
    align-items:center;
    justify-content:space-between;
    gap:12px;
    flex-wrap:wrap;
  }
  .save-msg { font-size:11.5px; color:var(--allow); min-height:18px; }
  .save-msg.err { color:var(--deny); }

  .ledger-box {
    margin-top:16px;
    padding-top:14px;
    border-top:1px solid var(--line);
  }
  .ledger-row {
    display:flex;
    align-items:center;
    justify-content:space-between;
    gap:10px;
    margin-top:6px;
    padding:8px 10px;
    background:var(--paper);
    border:1px solid var(--line);
    border-radius:3px;
  }
  .hash-val {
    font-size:11px;
    color:var(--ink-2);
    overflow:hidden;
    text-overflow:ellipsis;
    white-space:nowrap;
  }

  /* Quick Enroll Drawer */
  .enroll {
    padding:16px 20px;
    border-top:1px solid var(--line);
    background:var(--paper);
  }
  .enroll-head {
    display:flex;
    justify-content:space-between;
    align-items:center;
    margin-bottom:8px;
    font-size:11px;
    color:var(--muted);
    text-transform:uppercase;
    letter-spacing:0.07em;
  }
  .enroll pre {
    margin:0;
    background:var(--code-bg);
    color:var(--code-fg);
    border-radius:3px;
    padding:12px 14px;
    font-size:11.5px;
    line-height:1.6;
    overflow-x:auto;
  }
  .enroll .c { color:#71717a; }

  /* Stream Controls */
  .controls {
    display:flex;
    align-items:center;
    gap:8px;
    flex-wrap:wrap;
  }
  .filters {
    display:inline-flex;
    border:1px solid var(--line-strong);
    border-radius:3px;
    overflow:hidden;
    background:var(--paper);
  }
  .f-btn {
    border:0;
    border-right:1px solid var(--line);
    border-radius:0;
    background:transparent;
    color:var(--ink-2);
    padding:5px 10px;
    font-size:11px;
    font-weight:500;
  }
  .f-btn:last-child { border-right:0; }
  .f-btn:hover { background:var(--surface); color:var(--ink); }
  .f-btn.active { background:var(--ink); color:var(--paper); }
  .search-in { width:210px !important; padding:5px 9px !important; font-size:11.5px !important; }

  .empty { padding:28px 16px; text-align:center; color:var(--muted); font-size:12px; }

  footer {
    margin-top:24px;
    padding-top:16px;
    border-top:1px solid var(--line);
    display:flex;
    justify-content:space-between;
    align-items:center;
    flex-wrap:wrap;
    gap:12px;
    font-size:11.5px;
    color:var(--muted);
  }

  @media (max-width: 980px) {
    .kpis { grid-template-columns:repeat(2,1fr); }
    .kpi:nth-child(2) { border-right:0; }
    .kpi:nth-child(1), .kpi:nth-child(2) { border-bottom:1px solid var(--line); }
    .cols { grid-template-columns:1fr; }
    .checks { grid-template-columns:1fr; }
    .search-in { width:100% !important; }
  }
  @media (max-width: 600px) {
    .bar, .wrap { padding-left:16px; padding-right:16px; }
    .kpis { grid-template-columns:1fr; }
    .kpi { border-right:0; border-bottom:1px solid var(--line); }
    .kpi:last-child { border-bottom:0; }
  }
</style>
</head>
<body>
  <header>
    <div class="bar">
      <div class="brand-group">
        <div class="brand">
          <svg width="20" height="20" viewBox="0 0 32 32" aria-hidden="true">
            <rect width="32" height="32" fill="#0a0a0a"/>
            <path d="M8 8h7v3h-4v10h4v3H8V8zm9 0h7v16h-7v-3h4V11h-4V8z" fill="#fafaf9"/>
          </svg>
          AEGIS
        </div>
        <span class="slash">/</span>
        <span class="sub-tag mono">Control Plane</span>
      </div>
      <div class="bar-right mono">
        <span class="pill" id="orgPill">Org: Locked</span>
        <span class="pill" id="livePill"><span class="dot off" id="liveDot"></span><span id="liveText">Locked</span></span>
        <button class="sec sm" type="button" id="exportBtn" onclick="exportLedger()" style="display:none;">Export SHA-256 Ledger</button>
        <button class="sec sm" type="button" id="lockBtn" onclick="lockSession()" style="display:none;">Lock</button>
      </div>
    </div>
  </header>

  <section class="auth-gate" id="authGate">
    <div class="card-meta mono" style="margin-bottom:8px;">CONTROL PLANE AUTHENTICATION</div>
    <h2>Enter Organization Key</h2>
    <p>All Control Plane reads, policy signatures, and SHA-256 ledger exports require your server <code>--org-key</code>. Stored in memory for this browser tab only (<code>sessionStorage</code>).</p>
    <form onsubmit="unlock(event)">
      <div class="field">
        <label class="mono" for="orgKeyInput">X-Aegis-Org-Key</label>
        <input type="password" id="orgKeyInput" placeholder="Enter --org-key secret" autocomplete="off" required />
      </div>
      <div class="form-actions">
        <button type="submit">Unlock Control Plane</button>
        <span class="save-msg err mono" id="authErr"></span>
      </div>
    </form>
  </section>

  <main class="wrap" id="appMain" style="display:none;">
    <section class="kpis mono">
      <div class="kpi">
        <div class="kpi-k">Enrolled Endpoints</div>
        <div class="kpi-v" id="kEndpoints">0</div>
        <div class="kpi-sub">Active Linux &amp; macOS fleet</div>
      </div>
      <div class="kpi">
        <div class="kpi-k">Kernel &amp; MCP Blocks</div>
        <div class="kpi-v" style="color:var(--deny)" id="kBlocks">0</div>
        <div class="kpi-sub">Landlock · Seccomp · SNI · MCP</div>
      </div>
      <div class="kpi">
        <div class="kpi-k">Shadow-MCP Risks</div>
        <div class="kpi-v" style="color:var(--warn)" id="kShadow">0</div>
        <div class="kpi-sub">Unsandboxed IDE servers</div>
      </div>
      <div class="kpi">
        <div class="kpi-k">Signed Org Policy</div>
        <div class="kpi-v" id="kVersion">v1</div>
        <div class="kpi-sub" id="kEvents">0 ledger events verified</div>
      </div>
    </section>

    <section class="cols">
      <div class="card">
        <div class="card-head">
          <div>
            <span class="card-title mono">Fleet Endpoints &amp; Shadow-MCP Posture</span>
          </div>
          <button class="sec sm" type="button" id="enrollToggle" onclick="toggleEnroll()">Quick Enroll</button>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Endpoint</th>
                <th>Platform</th>
                <th>Events</th>
                <th>Blocks</th>
                <th>Shadow-MCP</th>
                <th>Last Seen</th>
              </tr>
            </thead>
            <tbody id="epRows">
              <tr><td colspan="6" class="empty">No endpoints enrolled yet.</td></tr>
            </tbody>
          </table>
        </div>
        <div class="enroll" id="enrollBox" style="display:none;">
          <div class="enroll-head mono">
            <span>Enroll Developer Endpoint</span>
            <button class="sec sm" type="button" id="copyEnrollBtn" onclick="copyEnroll()">Copy Commands</button>
          </div>
          <pre id="enrollCmds"></pre>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <span class="card-title mono">HMAC-SHA256 Signed Org Policy</span>
          <span class="card-meta mono" id="policyBadge">Active: v1</span>
        </div>
        <div class="card-body">
          <div class="field">
            <label class="mono" for="pDomains">Allowed Egress Domains (L7 + TLS SNI)</label>
            <input type="text" id="pDomains" placeholder="api.github.com, *.anthropic.com" />
          </div>
          <div class="field">
            <label class="mono" for="pTools">Denied MCP Tools (JSON-RPC 2.0)</label>
            <input type="text" id="pTools" placeholder="exec_shell, bash, run_command" />
          </div>
          <div class="checks mono">
            <label class="check-box"><input type="checkbox" id="pDenyNet" /> Force Kernel Airgap</label>
            <label class="check-box"><input type="checkbox" id="pMcpFw" /> Force MCP Firewall</label>
          </div>
          <div class="form-actions">
            <button type="button" onclick="savePolicy()">Sign &amp; Push Policy</button>
            <span class="save-msg mono" id="saveMsg"></span>
          </div>
          <div class="ledger-box">
            <div class="card-meta mono">FLEET SHA-256 LEDGER HEAD</div>
            <div class="ledger-row">
              <span class="hash-val mono" id="ledgerHead">—</span>
              <button class="sec sm" type="button" id="copyHashBtn" onclick="copyHash()">Copy</button>
            </div>
          </div>
        </div>
      </div>
    </section>

    <section class="card">
      <div class="card-head">
        <div>
          <span class="card-title mono">Real-Time Kernel, L7 SNI &amp; MCP Enforcement Stream</span>
          <span class="card-meta mono" id="streamCount" style="margin-left:10px;">0 events</span>
        </div>
        <div class="controls">
          <div class="filters mono">
            <button class="f-btn active" type="button" data-filter="ALL" onclick="setFilter('ALL', this)">All</button>
            <button class="f-btn" type="button" data-filter="BLOCK" onclick="setFilter('BLOCK', this)">Blocks</button>
            <button class="f-btn" type="button" data-filter="HIGH_RISK" onclick="setFilter('HIGH_RISK', this)">Shadow-MCP</button>
            <button class="f-btn" type="button" data-filter="ALLOW" onclick="setFilter('ALLOW', this)">Allowed</button>
          </div>
          <input class="search-in" type="text" id="streamSearch" placeholder="Search events..." oninput="renderEvents()" />
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Time (UTC)</th>
              <th>Endpoint</th>
              <th>Event</th>
              <th>Verdict</th>
              <th>Subject</th>
              <th>Detail</th>
            </tr>
          </thead>
          <tbody id="evRows">
            <tr><td colspan="6" class="empty">Waiting for endpoint telemetry...</td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <footer class="mono">
      <div>AEGIS Control Plane · Pure-Rust Zero-Dependency Runtime · FIPS 180-4 SHA-256 Ledger</div>
      <div id="syncMeta">Polling every 2.5s</div>
    </footer>
  </main>

<script>
let policyLoaded = false;
let enrollPinned = null;
let currentFilter = 'ALL';
let cachedEvents = [];
let latestLedgerHead = '';
let orgKey = sessionStorage.getItem('aegis_org_key') || '';

function authHeaders(extra) {
  return Object.assign({ 'X-Aegis-Org-Key': orgKey }, extra || {});
}

function showLocked(errMsg) {
  document.getElementById('authGate').style.display = 'block';
  document.getElementById('appMain').style.display = 'none';
  document.getElementById('exportBtn').style.display = 'none';
  document.getElementById('lockBtn').style.display = 'none';
  document.getElementById('orgPill').textContent = 'Org: Locked';
  document.getElementById('liveDot').className = 'dot off';
  document.getElementById('liveText').textContent = 'Locked';
  if (errMsg) document.getElementById('authErr').textContent = errMsg;
}

function showUnlocked() {
  document.getElementById('authGate').style.display = 'none';
  document.getElementById('appMain').style.display = 'block';
  document.getElementById('exportBtn').style.display = 'inline-block';
  document.getElementById('lockBtn').style.display = 'inline-block';
  document.getElementById('authErr').textContent = '';
}

async function unlock(e) {
  e.preventDefault();
  const v = (document.getElementById('orgKeyInput').value || '').trim();
  if (!v) return;
  orgKey = v;
  sessionStorage.setItem('aegis_org_key', orgKey);
  policyLoaded = false;
  await refresh();
}

function lockSession() {
  orgKey = '';
  policyLoaded = false;
  sessionStorage.removeItem('aegis_org_key');
  document.getElementById('orgKeyInput').value = '';
  showLocked('');
}

async function exportLedger() {
  if (!orgKey) return showLocked('Authentication required');
  try {
    const r = await fetch('/api/v1/audit/export', { headers: authHeaders() });
    if (r.status === 401) return lockSession();
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'aegis-fleet-ledger.jsonl';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  } catch (e) {}
}

function esc(s) {
  return String(s || '').replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
}

function fmtUtc(sec) {
  if (!sec) return '—';
  const d = new Date(sec * 1000);
  return d.toISOString().slice(11, 19);
}

function fmtAgo(sec) {
  if (!sec) return '—';
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - sec);
  if (diff < 60) return diff + 's ago';
  if (diff < 3600) return Math.floor(diff / 60) + 'm ago';
  return Math.floor(diff / 3600) + 'h ago';
}

function buildEnrollCmds() {
  const origin = window.location.origin;
  return `# 1. Audit local Cursor / Claude / VS Code MCP configs\naegis-run audit-mcp --control-plane ${origin} --org-key "$AEGIS_ORG_KEY"\n\n# 2. Run any AI agent or MCP server under signed org policy\naegis-run --control-plane ${origin} --org-key "$AEGIS_ORG_KEY" --allow-read ./repo -- python3 agent.py`;
}

function toggleEnroll() {
  const box = document.getElementById('enrollBox');
  const next = box.style.display === 'none';
  enrollPinned = next;
  box.style.display = next ? 'block' : 'none';
}

function copyEnroll() {
  navigator.clipboard.writeText(buildEnrollCmds()).then(() => {
    const b = document.getElementById('copyEnrollBtn');
    b.textContent = 'Copied';
    setTimeout(() => { b.textContent = 'Copy Commands'; }, 1500);
  });
}

function copyHash() {
  if (!latestLedgerHead) return;
  navigator.clipboard.writeText(latestLedgerHead).then(() => {
    const b = document.getElementById('copyHashBtn');
    b.textContent = 'Copied';
    setTimeout(() => { b.textContent = 'Copy'; }, 1500);
  });
}

function setFilter(f, btn) {
  currentFilter = f;
  document.querySelectorAll('.f-btn').forEach(b => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  renderEvents();
}

function renderEvents() {
  const q = (document.getElementById('streamSearch').value || '').trim().toLowerCase();
  const filtered = cachedEvents.filter(ev => {
    if (currentFilter !== 'ALL' && ev.verdict !== currentFilter) return false;
    if (!q) return true;
    const hay = `${ev.endpoint_id} ${ev.event_type} ${ev.verdict} ${ev.subject} ${ev.detail}`.toLowerCase();
    return hay.includes(q);
  });

  document.getElementById('streamCount').textContent = `${filtered.length} of ${cachedEvents.length} events`;
  const evBody = document.getElementById('evRows');
  if (!filtered.length) {
    evBody.innerHTML = '<tr><td colspan="6" class="empty">No matching enforcement events.</td></tr>';
    return;
  }
  evBody.innerHTML = filtered.map(ev => {
    const cls = ev.verdict === 'BLOCK' ? 'b-block' : (ev.verdict === 'HIGH_RISK' ? 'b-risk' : 'b-allow');
    return `<tr>
      <td class="ts">${fmtUtc(ev.ts_sec)}</td>
      <td>${esc(ev.endpoint_id)}</td>
      <td>${esc(ev.event_type)}</td>
      <td><span class="badge ${cls}">${esc(ev.verdict)}</span></td>
      <td>${esc(ev.subject)}</td>
      <td class="detail">${esc(ev.detail)}</td>
    </tr>`;
  }).join('');
}

async function refresh() {
  if (!orgKey) {
    showLocked('');
    return;
  }
  try {
    const r = await fetch('/api/v1/overview', { headers: authHeaders() });
    if (r.status === 401) {
      sessionStorage.removeItem('aegis_org_key');
      orgKey = '';
      showLocked('Invalid organization key (401 Unauthorized)');
      return;
    }
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const d = await r.json();
    showUnlocked();

    document.getElementById('orgPill').textContent = `Org: ${d.org_name}`;
    document.getElementById('liveDot').className = 'dot';
    document.getElementById('liveText').textContent = 'Live';
    document.getElementById('kEndpoints').textContent = d.endpoints_count;
    document.getElementById('kBlocks').textContent = d.total_blocks;
    document.getElementById('kShadow').textContent = d.shadow_mcp_findings;
    document.getElementById('kVersion').textContent = d.policy_version;
    document.getElementById('kEvents').textContent = `${d.total_events} ledger events verified`;
    document.getElementById('policyBadge').textContent = `Active: ${d.policy_version}`;

    latestLedgerHead = d.ledger_head_sha256 || '';
    document.getElementById('ledgerHead').textContent = latestLedgerHead || '—';
    document.getElementById('syncMeta').textContent = 'Last sync ' + new Date().toISOString().slice(11, 19) + ' UTC';

    if (!policyLoaded && d.policy) {
      document.getElementById('pDomains').value = (d.policy.allow_domains || []).join(', ');
      document.getElementById('pTools').value = (d.policy.deny_tools || []).join(', ');
      document.getElementById('pDenyNet').checked = !!d.policy.enforce_deny_net;
      document.getElementById('pMcpFw').checked = !!d.policy.require_mcp_firewall;
      policyLoaded = true;
    }

    const epBody = document.getElementById('epRows');
    if (d.endpoints.length) {
      epBody.innerHTML = d.endpoints.map(e => `<tr>
        <td>${esc(e.endpoint_id)}</td>
        <td>${esc(e.os)}/${esc(e.arch)}</td>
        <td class="num">${e.events}</td>
        <td class="num">${e.blocks > 0 ? `<span class="badge b-block">${e.blocks}</span>` : '0'}</td>
        <td class="num">${e.shadow_mcp_risks > 0 ? `<span class="badge b-risk">${e.shadow_mcp_risks}</span>` : '0'}</td>
        <td class="ts">${fmtAgo(e.last_seen_sec)}</td>
      </tr>`).join('');
      if (enrollPinned === null) {
        document.getElementById('enrollBox').style.display = 'none';
      }
    } else {
      epBody.innerHTML = '<tr><td colspan="6" class="empty">No endpoints enrolled yet. Use Quick Enroll below.</td></tr>';
      if (enrollPinned === null) {
        document.getElementById('enrollBox').style.display = 'block';
      }
    }

    cachedEvents = d.recent_events || [];
    renderEvents();
  } catch (e) {
    document.getElementById('liveDot').className = 'dot off';
    document.getElementById('liveText').textContent = 'Offline';
  }
}

async function savePolicy() {
  const msg = document.getElementById('saveMsg');
  msg.className = 'save-msg mono';
  msg.textContent = 'Signing HMAC-SHA256...';
  const payload = {
    allow_domains: document.getElementById('pDomains').value.split(',').map(s => s.trim()).filter(Boolean),
    deny_tools: document.getElementById('pTools').value.split(',').map(s => s.trim()).filter(Boolean),
    enforce_deny_net: document.getElementById('pDenyNet').checked,
    require_mcp_firewall: document.getElementById('pMcpFw').checked
  };
  try {
    const r = await fetch('/api/v1/policy', {
      method: 'POST',
      headers: authHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(payload)
    });
    if (r.status === 401) {
      lockSession();
      showLocked('Session expired or invalid key (401)');
      return;
    }
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const updated = await r.json();
    policyLoaded = false;
    msg.textContent = `Signed ${updated.policy_version || 'policy'} & pushed to fleet`;
    refresh();
    setTimeout(() => { msg.textContent = ''; }, 4000);
  } catch (e) {
    msg.className = 'save-msg err mono';
    msg.textContent = 'Failed to push policy';
  }
}

document.getElementById('enrollCmds').textContent = buildEnrollCmds();
refresh();
setInterval(refresh, 2500);
</script>
</body>
</html>"##.to_string()
}
