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
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::audit_log::{json_escape, AuditLogger};
use crate::control_plane::{hmac_sha256_hex, verify_hmac_sha256, OrgPolicyBundle};
use crate::mcp_config::{parse_json, JsonVal};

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
        "AEGIS-JAIL Enterprise Control Plane v3.0.0 | Org: {} | Dashboard: http://{}/",
        cfg.org_name, actual_addr
    );
    let _ = std::io::stdout().flush();

    for stream in listener.incoming().flatten() {
        let ctx_c = Arc::clone(&ctx);
        thread::spawn(move || {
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
            ctx.ledger.record(
                "POLICY_UPDATED",
                "SIGNED",
                &st.policy.policy_version,
                &format!(
                    "domains={:?} deny_tools={:?}",
                    st.policy.allow_domains, st.policy.deny_tools
                ),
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
            let st = ctx.state.lock().unwrap();
            let head = ctx.ledger.head_hash();
            let json = serialize_overview_json(&st, &head);
            let _ = write_response(&mut stream, 200, "OK", "application/json", &json, &[]);
        }
        ("GET", "/api/v1/audit/export") => {
            let content = ctx
                .ledger_path
                .as_ref()
                .and_then(|p| fs::read_to_string(p).ok())
                .unwrap_or_default();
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

fn check_org_key(headers: &[(String, String)], expected: &str) -> bool {
    headers
        .iter()
        .find(|(k, _)| k == "x-aegis-org-key")
        .map(|(_, v)| v.trim() == expected)
        .unwrap_or(false)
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
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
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
<title>AEGIS-JAIL Enterprise Control Plane</title>
<style>
  :root { --bg:#0b1020; --panel:#12192d; --border:#253252; --fg:#e5ecf8; --muted:#8fa3c7; --cyan:#5edbff; --green:#56e39f; --red:#ff6b7a; --amber:#ffd166; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; background:var(--bg); color:var(--fg); padding:24px; }
  .wrap { max-width:1280px; margin:0 auto; }
  header { display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid var(--border); padding-bottom:16px; margin-bottom:24px; }
  h1 { margin:0; font-size:20px; color:var(--cyan); }
  .pill { font-size:12px; padding:4px 10px; border-radius:999px; background:#182440; border:1px solid var(--border); color:var(--green); }
  .grid { display:grid; grid-template-columns:repeat(4,1fr); gap:16px; margin-bottom:24px; }
  .card { background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:16px; }
  .card .label { font-size:12px; color:var(--muted); margin-bottom:6px; }
  .card .val { font-size:28px; font-weight:700; }
  .cols { display:grid; grid-template-columns:1.2fr 1fr; gap:16px; margin-bottom:24px; }
  table { width:100%; border-collapse:collapse; font-size:12px; }
  th, td { text-align:left; padding:8px 10px; border-bottom:1px solid #1d2844; vertical-align:top; }
  th { color:var(--muted); font-weight:600; }
  .b-block { color:var(--red); font-weight:700; }
  .b-risk { color:var(--amber); font-weight:700; }
  .b-allow { color:var(--green); font-weight:700; }
  input, button { font-family:inherit; font-size:13px; border-radius:6px; border:1px solid var(--border); padding:8px 10px; background:#0d1426; color:var(--fg); }
  button { background:#1d3557; color:var(--cyan); cursor:pointer; font-weight:700; }
  button:hover { background:#274775; }
  .row { display:flex; gap:10px; margin-top:10px; align-items:center; }
  .row input[type=text] { flex:1; }
  .hash { font-size:11px; color:var(--muted); word-break:break-all; margin-top:8px; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>AEGIS-JAIL // Enterprise AI Agent &amp; MCP Control Plane</h1>
      <div style="font-size:12px;color:var(--muted);margin-top:4px;" id="orgMeta">Connecting...</div>
    </div>
    <div style="display:flex;gap:10px;align-items:center;">
      <span class="pill" id="liveBadge">LIVE TELEMETRY</span>
      <a href="/api/v1/audit/export"><button type="button">Export SOC2 SHA-256 Ledger</button></a>
    </div>
  </header>

  <div class="grid">
    <div class="card"><div class="label">ENROLLED ENDPOINTS</div><div class="val" id="kEndpoints">0</div></div>
    <div class="card"><div class="label">KERNEL / MCP BLOCKS</div><div class="val" style="color:var(--red)" id="kBlocks">0</div></div>
    <div class="card"><div class="label">SHADOW-MCP RISKS</div><div class="val" style="color:var(--amber)" id="kShadow">0</div></div>
    <div class="card"><div class="label">SIGNED POLICY VERSION</div><div class="val" style="color:var(--cyan)" id="kVersion">v1</div></div>
  </div>

  <div class="cols">
    <div class="card">
      <div class="label">FLEET ENDPOINTS &amp; SHADOW-MCP POSTURE</div>
      <table>
        <thead><tr><th>Endpoint</th><th>Platform</th><th>Events</th><th>Blocks</th><th>Shadow-MCP</th></tr></thead>
        <tbody id="epRows"><tr><td colspan="5" style="color:var(--muted)">No endpoints enrolled yet.</td></tr></tbody>
      </table>
    </div>
    <div class="card">
      <div class="label">HMAC-SHA256 SIGNED ORG POLICY (LIVE PUSH)</div>
      <div class="row"><input type="text" id="pDomains" placeholder="Allowed domains (comma-separated, e.g. api.github.com,*.anthropic.com)" /></div>
      <div class="row"><input type="text" id="pTools" placeholder="Denied MCP tools (comma-separated, e.g. exec_shell,bash)" /></div>
      <div class="row">
        <label style="font-size:12px;"><input type="checkbox" id="pDenyNet" /> Force Airgap (--deny-net)</label>
        <label style="font-size:12px;"><input type="checkbox" id="pMcpFw" /> Force MCP Firewall</label>
        <button type="button" onclick="savePolicy()">Sign &amp; Push Policy</button>
      </div>
      <div class="hash" id="ledgerHead">Ledger Head SHA-256: —</div>
    </div>
  </div>

  <div class="card">
    <div class="label">REAL-TIME KERNEL, L7 SNI &amp; MCP ENFORCEMENT STREAM</div>
    <table>
      <thead><tr><th>Endpoint</th><th>Event</th><th>Verdict</th><th>Subject</th><th>Detail</th></tr></thead>
      <tbody id="evRows"><tr><td colspan="5" style="color:var(--muted)">Waiting for telemetry events...</td></tr></tbody>
    </table>
  </div>
</div>
<script>
let policyLoaded = false;
function esc(s){return String(s||'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}
async function refresh(){
  try {
    const r = await fetch('/api/v1/overview');
    const d = await r.json();
    document.getElementById('orgMeta').textContent = `Org: ${d.org_name} • Total Ledger Events: ${d.total_events}`;
    document.getElementById('kEndpoints').textContent = d.endpoints_count;
    document.getElementById('kBlocks').textContent = d.total_blocks;
    document.getElementById('kShadow').textContent = d.shadow_mcp_findings;
    document.getElementById('kVersion').textContent = d.policy_version;
    document.getElementById('ledgerHead').textContent = 'Fleet SHA-256 Ledger Head: ' + d.ledger_head_sha256;

    if (!policyLoaded && d.policy) {
      document.getElementById('pDomains').value = (d.policy.allow_domains || []).join(', ');
      document.getElementById('pTools').value = (d.policy.deny_tools || []).join(', ');
      document.getElementById('pDenyNet').checked = !!d.policy.enforce_deny_net;
      document.getElementById('pMcpFw').checked = !!d.policy.require_mcp_firewall;
      policyLoaded = true;
    }

    const epBody = document.getElementById('epRows');
    epBody.innerHTML = d.endpoints.length ? d.endpoints.map(e =>
      `<tr><td>${esc(e.endpoint_id)}</td><td>${esc(e.os)}/${esc(e.arch)}</td><td>${e.events}</td><td class="b-block">${e.blocks}</td><td class="b-risk">${e.shadow_mcp_risks}</td></tr>`
    ).join('') : '<tr><td colspan="5" style="color:var(--muted)">No endpoints enrolled yet.</td></tr>';

    const evBody = document.getElementById('evRows');
    evBody.innerHTML = d.recent_events.length ? d.recent_events.map(ev => {
      const cls = ev.verdict === 'BLOCK' ? 'b-block' : (ev.verdict === 'HIGH_RISK' ? 'b-risk' : 'b-allow');
      return `<tr><td>${esc(ev.endpoint_id)}</td><td>${esc(ev.event_type)}</td><td class="${cls}">${esc(ev.verdict)}</td><td>${esc(ev.subject)}</td><td>${esc(ev.detail)}</td></tr>`;
    }).join('') : '<tr><td colspan="5" style="color:var(--muted)">Waiting for telemetry events...</td></tr>';
  } catch (e) {}
}
async function savePolicy(){
  const payload = {
    allow_domains: document.getElementById('pDomains').value.split(',').map(s=>s.trim()).filter(Boolean),
    deny_tools: document.getElementById('pTools').value.split(',').map(s=>s.trim()).filter(Boolean),
    enforce_deny_net: document.getElementById('pDenyNet').checked,
    require_mcp_firewall: document.getElementById('pMcpFw').checked
  };
  await fetch('/api/v1/policy', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload) });
  policyLoaded = false;
  refresh();
}
refresh();
setInterval(refresh, 2500);
</script>
</body>
</html>"##.to_string()
}
