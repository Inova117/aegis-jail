//! Pure-Rust Zero-Dependency MCP Config Auditor & Auto-Wrapper (`audit-mcp` / `wrap-mcp`).
//!
//! Enables 5-second drop-in hardening of real-world MCP configurations:
//!   - Claude Desktop (`~/.config/Claude/claude_desktop_config.json`)
//!   - Cursor (`~/.cursor/mcp.json`)
//!   - VS Code / Windsurf / T3 Code / Custom `mcp.json`
//!
//! Includes a full order-preserving JSON parser & pretty-printer with zero external crates.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::audit_log::json_escape;
use crate::policy::SENSITIVE_ENV_PATTERNS;

#[derive(Debug, Clone, PartialEq)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<JsonVal>),
    Object(Vec<(String, JsonVal)>),
}

impl JsonVal {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonVal]> {
        match self {
            JsonVal::Array(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&[(String, JsonVal)]> {
        match self {
            JsonVal::Object(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    pub fn as_object_mut(&mut self) -> Option<&mut Vec<(String, JsonVal)>> {
        match self {
            JsonVal::Object(v) => Some(v),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonVal> {
        self.as_object()?
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut JsonVal> {
        self.as_object_mut()?
            .iter_mut()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    pub fn set_field(&mut self, key: &str, val: JsonVal) {
        if let Some(obj) = self.as_object_mut() {
            if let Some((_, existing)) = obj.iter_mut().find(|(k, _)| k == key) {
                *existing = val;
            } else {
                obj.push((key.to_string(), val));
            }
        }
    }

    pub fn to_pretty_json(&self) -> String {
        let mut out = String::new();
        self.fmt_pretty(&mut out, 0);
        out.push('\n');
        out
    }

    fn fmt_pretty(&self, out: &mut String, indent: usize) {
        match self {
            JsonVal::Null => out.push_str("null"),
            JsonVal::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            JsonVal::Number(n) => out.push_str(n),
            JsonVal::Str(s) => {
                out.push('"');
                out.push_str(&json_escape(s));
                out.push('"');
            }
            JsonVal::Array(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                let all_simple = items
                    .iter()
                    .all(|v| matches!(v, JsonVal::Str(_) | JsonVal::Number(_) | JsonVal::Bool(_)))
                    && items.len() <= 4;
                if all_simple {
                    out.push('[');
                    for (i, item) in items.iter().enumerate() {
                        if i > 0 {
                            out.push_str(", ");
                        }
                        item.fmt_pretty(out, indent);
                    }
                    out.push(']');
                    return;
                }
                out.push_str("[\n");
                for (i, item) in items.iter().enumerate() {
                    push_indent(out, indent + 2);
                    item.fmt_pretty(out, indent + 2);
                    if i + 1 < items.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                push_indent(out, indent);
                out.push(']');
            }
            JsonVal::Object(entries) => {
                if entries.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push_str("{\n");
                for (i, (k, v)) in entries.iter().enumerate() {
                    push_indent(out, indent + 2);
                    out.push('"');
                    out.push_str(&json_escape(k));
                    out.push_str("\": ");
                    v.fmt_pretty(out, indent + 2);
                    if i + 1 < entries.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                push_indent(out, indent);
                out.push('}');
            }
        }
    }
}

fn push_indent(out: &mut String, n: usize) {
    for _ in 0..n {
        out.push(' ');
    }
}

struct JsonParser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            src: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len()
            && matches!(self.src[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(JsonVal::Str),
            Some(b't') => self.expect_lit(b"true").map(|_| JsonVal::Bool(true)),
            Some(b'f') => self.expect_lit(b"false").map(|_| JsonVal::Bool(false)),
            Some(b'n') => self.expect_lit(b"null").map(|_| JsonVal::Null),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            Some(c) => Err(format!(
                "Unexpected character '{}' at byte {}",
                c as char, self.pos
            )),
            None => Err("Unexpected end of JSON input".to_string()),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.src[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("Invalid JSON literal at byte {}", self.pos))
        }
    }

    fn parse_number(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        while self.pos < self.src.len()
            && matches!(
                self.src[self.pos],
                b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'
            )
        {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| "Invalid UTF-8 in number".to_string())?;
        Ok(JsonVal::Number(s.to_string()))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("Expected '\"' at byte {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.src.len() {
                    return Err("Unterminated escape sequence".to_string());
                }
                match self.src[self.pos] {
                    b'"' => {
                        out.push('"');
                        self.pos += 1;
                    }
                    b'\\' => {
                        out.push('\\');
                        self.pos += 1;
                    }
                    b'/' => {
                        out.push('/');
                        self.pos += 1;
                    }
                    b'b' => {
                        out.push('\u{0008}');
                        self.pos += 1;
                    }
                    b'f' => {
                        out.push('\u{000C}');
                        self.pos += 1;
                    }
                    b'n' => {
                        out.push('\n');
                        self.pos += 1;
                    }
                    b'r' => {
                        out.push('\r');
                        self.pos += 1;
                    }
                    b't' => {
                        out.push('\t');
                        self.pos += 1;
                    }
                    b'u' => {
                        self.pos += 1;
                        let u1 = self.read_hex4()?;
                        if (0xD800..=0xDBFF).contains(&u1)
                            && self.pos + 2 <= self.src.len()
                            && self.src[self.pos] == b'\\'
                            && self.src[self.pos + 1] == b'u'
                        {
                            self.pos += 2;
                            let u2 = self.read_hex4()?;
                            let cp =
                                0x10000 + (((u1 as u32) - 0xD800) << 10) + ((u2 as u32) - 0xDC00);
                            if let Some(ch) = char::from_u32(cp) {
                                out.push(ch);
                            }
                        } else if let Some(ch) = char::from_u32(u1 as u32) {
                            out.push(ch);
                        }
                    }
                    other => return Err(format!("Invalid JSON escape '\\{}'", other as char)),
                }
            } else {
                let s = std::str::from_utf8(&self.src[self.pos..])
                    .map_err(|_| "Invalid UTF-8 in JSON string".to_string())?;
                let ch = s.chars().next().unwrap();
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("Unterminated JSON string".to_string())
    }

    fn read_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.src.len() {
            return Err("Truncated \\uXXXX escape".to_string());
        }
        let hex = std::str::from_utf8(&self.src[self.pos..self.pos + 4])
            .map_err(|_| "Invalid \\uXXXX".to_string())?;
        self.pos += 4;
        u16::from_str_radix(hex, 16).map_err(|_| format!("Invalid hex '{}'", hex))
    }

    fn parse_array(&mut self) -> Result<JsonVal, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Array(items));
                }
                _ => return Err(format!("Expected ',' or ']' at byte {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonVal, String> {
        self.pos += 1; // '{'
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!(
                    "Expected ':' after key '{}' at byte {}",
                    key, self.pos
                ));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Object(entries));
                }
                _ => return Err(format!("Expected ',' or '}}' at byte {}", self.pos)),
            }
        }
    }
}

pub fn parse_json(input: &str) -> Result<JsonVal, String> {
    let mut p = JsonParser::new(input);
    let v = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.src.len() {
        return Err(format!("Trailing garbage at byte {}", p.pos));
    }
    Ok(v)
}

fn is_wrapped_command(cmd: &str) -> bool {
    Path::new(cmd)
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n == "aegis-run")
        .unwrap_or(false)
}

fn is_high_risk_runner(cmd: &str) -> bool {
    let base = Path::new(cmd)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(cmd);
    matches!(
        base,
        "npx"
            | "uvx"
            | "pnpx"
            | "bunx"
            | "node"
            | "python"
            | "python3"
            | "bash"
            | "sh"
            | "zsh"
            | "deno"
    )
}

fn discover_default_mcp_configs() -> Vec<PathBuf> {
    let mut found = Vec::new();
    if let Ok(home) = env::var("HOME") {
        let h = PathBuf::from(home);
        let candidates = [
            h.join(".config/Claude/claude_desktop_config.json"),
            h.join("Library/Application Support/Claude/claude_desktop_config.json"),
            h.join(".cursor/mcp.json"),
            h.join(".claude.json"),
            h.join(".config/Code/User/mcp.json"),
            h.join("Library/Application Support/Code/User/mcp.json"),
            h.join(".codeium/windsurf/mcp_config.json"),
        ];
        for c in candidates {
            if c.is_file() {
                found.push(c);
            }
        }
    }
    let local = PathBuf::from("mcp.json");
    if local.is_file() {
        found.push(local);
    }
    found
}

/// Audit one MCP config file (or auto-discovered configs) and report unsandboxed exposure.
/// When `control_plane` is provided (`(url, org_key)`), streams Shadow-MCP discovery telemetry live.
pub fn run_audit_mcp(
    path: Option<&Path>,
    control_plane: Option<(&str, &str)>,
) -> Result<i32, String> {
    let paths: Vec<PathBuf> = match path {
        Some(p) => vec![p.to_path_buf()],
        None => {
            let discovered = discover_default_mcp_configs();
            if discovered.is_empty() {
                println!("AEGIS-JAIL MCP Audit: no standard MCP config files found on this host.");
                println!("Tip: pass an explicit path: aegis-run audit-mcp /path/to/mcp.json");
                return Ok(0);
            }
            discovered
        }
    };

    let mut total_servers = 0usize;
    let mut unsandboxed = 0usize;
    let mut secret_leaks = 0usize;

    for cfg_path in &paths {
        let raw = fs::read_to_string(cfg_path)
            .map_err(|e| format!("Failed reading '{}': {}", cfg_path.display(), e))?;
        let root = parse_json(&raw)
            .map_err(|e| format!("Failed parsing JSON '{}': {}", cfg_path.display(), e))?;

        let servers = root
            .get("mcpServers")
            .or_else(|| root.get("servers"))
            .and_then(|v| v.as_object());

        println!("AEGIS-JAIL MCP Security Audit: {}", cfg_path.display());
        let Some(entries) = servers else {
            println!("  (no `mcpServers` or `servers` object found)\n");
            continue;
        };

        for (name, def) in entries {
            total_servers += 1;
            let cmd = def
                .get("command")
                .and_then(|v| v.as_str())
                .unwrap_or("<remote/url>");
            if cmd == "<remote/url>" {
                println!(
                    "  [REMOTE]      {} (HTTP/SSE transport — not a local stdio process)",
                    name
                );
                continue;
            }
            let wrapped = is_wrapped_command(cmd);
            let mut findings: Vec<String> = Vec::new();
            if !wrapped {
                unsandboxed += 1;
                findings.push(
                    "UNSANDBOXED host execution (full access to ~/.ssh, ~/.aws, network)"
                        .to_string(),
                );
                if is_high_risk_runner(cmd) {
                    findings.push(format!("dynamic interpreter/package runner '{}'", cmd));
                }
            }
            if let Some(env_obj) = def.get("env").and_then(|v| v.as_object()) {
                for (ek, _) in env_obj {
                    let up = ek.to_ascii_uppercase();
                    if SENSITIVE_ENV_PATTERNS.iter().any(|p| up.contains(p))
                        || up.contains("SECRET")
                        || up.contains("TOKEN")
                        || up.contains("API_KEY")
                        || up.contains("PASSWORD")
                    {
                        secret_leaks += 1;
                        findings.push(format!("plaintext credential env '{}' in config", ek));
                    }
                }
            }

            if wrapped {
                println!("  [PROTECTED]   {} -> wrapped by aegis-run", name);
                if let Some((cp_url, org_key)) = control_plane {
                    let ep = crate::control_plane::local_endpoint_id();
                    let _ = crate::control_plane::push_telemetry_event(
                        cp_url,
                        org_key,
                        &ep,
                        "SHADOW_MCP_DISCOVERY",
                        "PROTECTED",
                        name,
                        &format!("config={} wrapped_by_aegis", cfg_path.display()),
                    );
                }
            } else {
                println!("  [HIGH RISK]   {} -> command='{}'", name, cmd);
                for f in &findings {
                    println!("                - {}", f);
                }
                if let Some((cp_url, org_key)) = control_plane {
                    let ep = crate::control_plane::local_endpoint_id();
                    let _ = crate::control_plane::push_telemetry_event(
                        cp_url,
                        org_key,
                        &ep,
                        "SHADOW_MCP_DISCOVERY",
                        "HIGH_RISK",
                        name,
                        &format!("cmd={} findings={}", cmd, findings.join("; ")),
                    );
                }
            }
        }
        println!();
    }

    println!(
        "Summary: {} MCP server(s) scanned | {} UNSANDBOXED | {} plaintext secret env finding(s)",
        total_servers, unsandboxed, secret_leaks
    );
    if unsandboxed > 0 {
        if let Some(first) = paths.first() {
            println!(
                "Remediate in 1 command:\n  aegis-run wrap-mcp {} --allow-read <YOUR_WORKSPACE> --deny-net --mcp-firewall --in-place",
                first.display()
            );
        }
        return Ok(2); // Non-zero exit code for CI/policy enforcement gates
    }
    Ok(0)
}

pub struct WrapMcpOptions {
    pub input_path: PathBuf,
    pub output_path: Option<PathBuf>,
    pub in_place: bool,
    pub aegis_bin: Option<PathBuf>,
    pub allow_read: Vec<PathBuf>,
    pub allow_rw: Vec<PathBuf>,
    pub deny_net: bool,
    pub allow_domains: Vec<String>,
    pub mcp_firewall: bool,
    pub deny_tools: Vec<String>,
    pub audit_log: Option<PathBuf>,
}

/// Idempotently wrap every local stdio MCP server in `mcp.json` with `aegis-run`.
pub fn run_wrap_mcp(opts: &WrapMcpOptions) -> Result<(usize, usize, String), String> {
    let raw = fs::read_to_string(&opts.input_path)
        .map_err(|e| format!("Failed reading '{}': {}", opts.input_path.display(), e))?;
    let mut root = parse_json(&raw)
        .map_err(|e| format!("Failed parsing JSON '{}': {}", opts.input_path.display(), e))?;

    let aegis_exe = match &opts.aegis_bin {
        Some(p) => p.to_string_lossy().into_owned(),
        None => env::current_exe()
            .ok()
            .and_then(|p| p.canonicalize().ok())
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "aegis-run".to_string()),
    };

    let section_key = if root.get("mcpServers").is_some() {
        "mcpServers"
    } else if root.get("servers").is_some() {
        "servers"
    } else {
        return Err("JSON file does not contain `mcpServers` or `servers` object".to_string());
    };

    let mut wrapped_count = 0usize;
    let mut skipped_count = 0usize;

    if let Some(servers_obj) = root.get_mut(section_key).and_then(|v| v.as_object_mut()) {
        for (_name, def) in servers_obj.iter_mut() {
            let orig_cmd = match def.get("command").and_then(|v| v.as_str()) {
                Some(c) => c.to_string(),
                None => {
                    skipped_count += 1;
                    continue;
                }
            };
            if is_wrapped_command(&orig_cmd) {
                skipped_count += 1;
                continue;
            }
            let orig_args: Vec<String> = def
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();

            let mut new_args: Vec<JsonVal> = Vec::new();
            for p in &opts.allow_read {
                new_args.push(JsonVal::Str("--allow-read".to_string()));
                new_args.push(JsonVal::Str(p.to_string_lossy().into_owned()));
            }
            for p in &opts.allow_rw {
                new_args.push(JsonVal::Str("--allow-rw".to_string()));
                new_args.push(JsonVal::Str(p.to_string_lossy().into_owned()));
            }
            if opts.deny_net && opts.allow_domains.is_empty() {
                new_args.push(JsonVal::Str("--deny-net".to_string()));
            }
            for d in &opts.allow_domains {
                new_args.push(JsonVal::Str("--allow-domain".to_string()));
                new_args.push(JsonVal::Str(d.clone()));
            }
            if opts.mcp_firewall {
                new_args.push(JsonVal::Str("--mcp-firewall".to_string()));
            }
            for t in &opts.deny_tools {
                new_args.push(JsonVal::Str("--deny-tool".to_string()));
                new_args.push(JsonVal::Str(t.clone()));
            }
            if let Some(ref al) = opts.audit_log {
                new_args.push(JsonVal::Str("--audit-log".to_string()));
                new_args.push(JsonVal::Str(al.to_string_lossy().into_owned()));
            }
            new_args.push(JsonVal::Str("--".to_string()));
            new_args.push(JsonVal::Str(orig_cmd));
            for a in orig_args {
                new_args.push(JsonVal::Str(a));
            }

            def.set_field("command", JsonVal::Str(aegis_exe.clone()));
            def.set_field("args", JsonVal::Array(new_args));
            wrapped_count += 1;
        }
    }

    let rendered = root.to_pretty_json();

    if opts.in_place {
        let bak = PathBuf::from(format!("{}.aegis.bak", opts.input_path.display()));
        fs::copy(&opts.input_path, &bak)
            .map_err(|e| format!("Failed creating backup '{}': {}", bak.display(), e))?;
        fs::write(&opts.input_path, &rendered)
            .map_err(|e| format!("Failed writing '{}': {}", opts.input_path.display(), e))?;
    } else if let Some(ref out_path) = opts.output_path {
        fs::write(out_path, &rendered)
            .map_err(|e| format!("Failed writing '{}': {}", out_path.display(), e))?;
    }

    Ok((wrapped_count, skipped_count, rendered))
}
