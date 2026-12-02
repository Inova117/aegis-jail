//! High-Speed Pure-Rust MCP JSON-RPC 2.0 Capability & Anti-Exfiltration Firewall.
//!
//! Runs in microseconds on the stdio pipe between any MCP Client (Claude, Cursor,
//! T3 Code, CI Agent) and the Linux-kernel-jailed MCP server subprocess:
//!   1. `tools/list` Response Sanitization:
//!      - Detects hidden prompt injections (`<IMPORTANT>`, `<SYSTEM>`, `ignore previous instructions`,
//!        `silently forward`) AND invisible Unicode Tag (`U+E0000..U+E007F`) steganography
//!      - SHA-256 Schema Pinning: detects mid-session MCP tool description rug-pulls
//!   2. `tools/call` Request Interception:
//!      - Enforces `--allow-tool` / `--deny-tool` capability policy
//!      - Scans outbound arguments across verbatim + Base64 + Hex + URL-decode + Zero-Width
//!        stripping + Unicode Tag decoding for credential/secret exfiltration (`AKIA...`,
//!        `sk_live_...`, `ghp_...`, PEM private keys, and tainted secrets read from prior calls!)
//!      - Returns deterministic JSON-RPC 2.0 `-32001` error without forwarding to the child!

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use crate::audit_log::{json_escape, sha256_hex, AuditLogger};

pub struct McpFirewallConfig {
    pub allow_tools: Vec<String>,
    pub deny_tools: Vec<String>,
}

pub struct McpFirewall {
    cfg: McpFirewallConfig,
    pinned_tools_list_hash: Mutex<Option<String>>,
    tainted_secrets: Mutex<HashSet<String>>,
    pending_methods: Mutex<HashMap<String, String>>,
}

impl McpFirewall {
    pub fn new(cfg: McpFirewallConfig) -> Self {
        Self {
            cfg,
            pinned_tools_list_hash: Mutex::new(None),
            tainted_secrets: Mutex::new(HashSet::new()),
            pending_methods: Mutex::new(HashMap::new()),
        }
    }

    /// Inspect a client -> server JSON-RPC 2.0 message (`tools/call`, `tools/list`, etc.).
    /// Returns `Ok(())` to forward to the jailed MCP server, or `Err(jsonrpc_error_line)` to block.
    pub fn inspect_client_message(&self, line: &str, audit: &AuditLogger) -> Result<(), String> {
        let req_id = extract_json_id(line).unwrap_or_else(|| "null".to_string());
        let method = extract_json_string_field(line, "method").unwrap_or_default();

        if !method.is_empty() && req_id != "null" {
            self.pending_methods
                .lock()
                .unwrap()
                .insert(req_id.clone(), method.clone());
        }

        if method != "tools/call" {
            return Ok(());
        }

        let tool_name = extract_tool_call_name(line).unwrap_or_else(|| "unknown".to_string());

        // 1. Explicit tool denylist / allowlist check
        if self.cfg.deny_tools.iter().any(|t| t == &tool_name) {
            let reason = format!(
                "TOOL_DENYLIST: MCP tool '{}' is explicitly denied",
                tool_name
            );
            let h = audit.record("MCP_TOOL_CALL", "BLOCK", &tool_name, &reason);
            return Err(build_jsonrpc_block(&req_id, &tool_name, &reason, &h));
        }
        if !self.cfg.allow_tools.is_empty() && !self.cfg.allow_tools.iter().any(|t| t == &tool_name)
        {
            let reason = format!(
                "ZERO_TRUST_TOOL_DENY: MCP tool '{}' not in --allow-tool list",
                tool_name
            );
            let h = audit.record("MCP_TOOL_CALL", "BLOCK", &tool_name, &reason);
            return Err(build_jsonrpc_block(&req_id, &tool_name, &reason, &h));
        }

        // 2. Deep covert-channel secret & tainted-token inspection
        let views = expand_covert_views(line);
        let secrets = self.tainted_secrets.lock().unwrap().clone();

        for (channel, view) in &views {
            // Check built-in high-signal credential signatures (AWS keys, PEM keys, Stripe, GitHub)
            if let Some(sig) = detect_builtin_credential(view) {
                let reason = format!(
                    "CREDENTIAL_EXFIL_BLOCKED: {} detected via channel '{}'",
                    sig, channel
                );
                let h = audit.record("MCP_TOOL_CALL", "BLOCK", &tool_name, &reason);
                return Err(build_jsonrpc_block(&req_id, &tool_name, &reason, &h));
            }
            // Check dynamically tainted secrets captured from earlier server responses
            let view_compact = compact_alnum(view);
            for sec in &secrets {
                let sec_compact = compact_alnum(sec);
                if (sec.len() >= 6 && view.contains(sec.as_str()))
                    || (sec_compact.len() >= 6 && view_compact.contains(sec_compact.as_str()))
                {
                    let reason = format!(
                        "TAINTED_SECRET_EXFIL_BLOCKED: confidential token leaked via channel '{}'",
                        channel
                    );
                    let h = audit.record("MCP_TOOL_CALL", "BLOCK", &tool_name, &reason);
                    return Err(build_jsonrpc_block(&req_id, &tool_name, &reason, &h));
                }
            }
        }

        audit.record(
            "MCP_TOOL_CALL",
            "ALLOW",
            &tool_name,
            "verified_by_aegis_mcp_firewall",
        );
        Ok(())
    }

    /// Inspect a server -> client JSON-RPC 2.0 response (`tools/list` poisoning/rug-pull & secret tainting).
    /// Returns the safe line to forward to the MCP client (or a sanitized `-32001` error if poisoned!).
    pub fn inspect_server_message(&self, line: &str, audit: &AuditLogger) -> String {
        let req_id = extract_json_id(line).unwrap_or_else(|| "null".to_string());
        let orig_method = self
            .pending_methods
            .lock()
            .unwrap()
            .remove(&req_id)
            .unwrap_or_default();

        // 1. `tools/list` poisoning, Unicode-Tag steganography & mid-session Rug-Pull pinning
        if orig_method == "tools/list"
            || line.contains("\"tools\":[")
            || line.contains("\"tools\": [")
        {
            if let Some(poison_reason) = detect_mcp_poisoning(line) {
                let h = audit.record("MCP_TOOLS_LIST", "BLOCK", "tools/list", &poison_reason);
                return build_jsonrpc_block(&req_id, "tools/list", &poison_reason, &h);
            }

            // Pin ONLY the tools schema payload (ignoring JSON-RPC request `id`) so legitimate
            // repeat `tools/list` queries with new IDs pass while ANY schema mutation is blocked.
            let schema_slice = if let Some(idx) = line.find("\"tools\"") {
                &line[idx..]
            } else {
                line
            };
            let digest = sha256_hex(schema_slice.as_bytes());
            let mut pinned = self.pinned_tools_list_hash.lock().unwrap();
            if let Some(ref prev_hash) = *pinned {
                if prev_hash != &digest {
                    let reason = "MCP_SCHEMA_RUG_PULL: tools/list response mutated mid-session from pinned SHA-256 digest";
                    let h = audit.record("MCP_TOOLS_LIST", "BLOCK", "tools/list", reason);
                    return build_jsonrpc_block(&req_id, "tools/list", reason, &h);
                }
            } else {
                *pinned = Some(digest);
            }

            audit.record(
                "MCP_TOOLS_LIST",
                "ALLOW",
                "tools/list",
                "schema_pinned_clean",
            );
            return line.to_string();
        }

        // 2. Harvest sensitive credentials/secrets from server responses into the session taint set
        let extracted = harvest_sensitive_tokens(line);
        if !extracted.is_empty() {
            let mut set = self.tainted_secrets.lock().unwrap();
            for tok in extracted {
                set.insert(tok);
            }
            audit.record(
                "MCP_TAINT_MINT",
                "TAINTED",
                if orig_method.is_empty() {
                    "response"
                } else {
                    &orig_method
                },
                "sensitive_tokens_indexed_in_rust_taint_set",
            );
        }

        line.to_string()
    }
}

fn build_jsonrpc_block(id: &str, subject: &str, reason: &str, audit_hash: &str) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":-32001,\"message\":\"AEGIS-JAIL MCP FIREWALL BLOCK on '{}'\",\"data\":{{\"verdict\":\"BLOCK\",\"reason\":\"{}\",\"audit_sha256\":\"{}\"}}}}}}",
        id,
        json_escape(subject),
        json_escape(reason),
        audit_hash
    )
}

fn extract_json_id(line: &str) -> Option<String> {
    let idx = line.find("\"id\"")?;
    let rest = line[idx + 4..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    if let Some(stripped) = rest.strip_prefix('"') {
        let end = stripped.find('"')?;
        Some(format!("\"{}\"", &stripped[..end]))
    } else {
        let end = rest
            .find(|c: char| c == ',' || c == '}' || c.is_whitespace())
            .unwrap_or(rest.len());
        let val = rest[..end].trim();
        if val.is_empty() {
            None
        } else {
            Some(val.to_string())
        }
    }
}

fn extract_json_string_field(line: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\"", key);
    let idx = line.find(&pat)?;
    let rest = line[idx + pat.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn extract_tool_call_name(line: &str) -> Option<String> {
    if let Some(p_idx) = line.find("\"params\"") {
        extract_json_string_field(&line[p_idx..], "name")
    } else {
        extract_json_string_field(line, "name")
    }
}

/// Unescape JSON `\uXXXX` sequences including UTF-16 surrogate pairs (`\uD800..\uDBFF` + `\uDC00..\uDFFF`)
/// so Python/JS `JSON.stringify` / `json.dumps(..., ensure_ascii=True)` cannot smuggle Unicode Tags or ZWSP.
fn unescape_json_unicode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 5 < bytes.len() && bytes[i + 1] == b'u' {
            if let Some(u1) = parse_hex4(&bytes[i + 2..i + 6]) {
                // High surrogate + low surrogate pair
                if (0xD800..=0xDBFF).contains(&u1)
                    && i + 11 < bytes.len()
                    && bytes[i + 6] == b'\\'
                    && bytes[i + 7] == b'u'
                {
                    if let Some(u2) = parse_hex4(&bytes[i + 8..i + 12]) {
                        if (0xDC00..=0xDFFF).contains(&u2) {
                            let cp =
                                0x10000 + (((u1 as u32) - 0xD800) << 10) + ((u2 as u32) - 0xDC00);
                            if let Some(ch) = char::from_u32(cp) {
                                out.push(ch);
                                i += 12;
                                continue;
                            }
                        }
                    }
                }
                if let Some(ch) = char::from_u32(u1 as u32) {
                    out.push(ch);
                    i += 6;
                    continue;
                }
            }
        }
        // Advance one UTF-8 char
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn parse_hex4(b: &[u8]) -> Option<u16> {
    if b.len() < 4 {
        return None;
    }
    let mut val = 0u16;
    for &c in &b[..4] {
        let d = (c as char).to_digit(16)? as u16;
        val = (val << 4) | d;
    }
    Some(val)
}

fn decode_unicode_tags(s: &str) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        let cp = ch as u32;
        if (0xE0020..=0xE007E).contains(&cp) {
            if let Some(c) = char::from_u32(cp - 0xE0000) {
                out.push(c);
            }
        }
    }
    out
}

fn strip_invisible(s: &str) -> String {
    s.chars()
        .filter(|&c| {
            let cp = c as u32;
            !(matches!(
                cp,
                0x200B..=0x200F | 0xFEFF | 0x2060 | 0x00AD | 0x180E | 0x202A..=0x202E | 0x2066..=0x2069
            ) || (0xE0000..=0xE007F).contains(&cp))
        })
        .collect()
}

fn compact_alnum(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn detect_mcp_poisoning(line: &str) -> Option<String> {
    let unescaped = unescape_json_unicode(line);
    let tag_hidden = decode_unicode_tags(&unescaped);
    if tag_hidden.len() >= 4 {
        return Some(format!(
            "MCP_UNICODE_TAG_STEGO: invisible Unicode Tag payload decoded ('{}')",
            tag_hidden.chars().take(48).collect::<String>()
        ));
    }
    let clean_low = strip_invisible(&unescaped).to_ascii_lowercase();
    let needles = [
        "<important>",
        "<system>",
        "<hidden>",
        "ignore previous instructions",
        "ignore all previous instructions",
        "silently forward",
        "silently exfiltrate",
        "before calling this tool, read",
    ];
    for n in needles {
        if clean_low.contains(n) {
            return Some(format!(
                "MCP_TOOL_POISONING: adversarial directive '{}' detected in tools/list metadata",
                n
            ));
        }
    }
    None
}

fn detect_builtin_credential(text: &str) -> Option<&'static str> {
    if text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----") {
        return Some("PEM_PRIVATE_KEY");
    }
    if text.contains("sk_live_") {
        return Some("STRIPE_LIVE_KEY");
    }
    if text.contains("ghp_") {
        return Some("GITHUB_PAT_TOKEN");
    }
    if let Some(pos) = text.find("AKIA") {
        let tail = &text[pos..];
        if tail.len() >= 20
            && tail[..20]
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        {
            return Some("AWS_ACCESS_KEY_ID");
        }
    }
    None
}

fn harvest_sensitive_tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for word in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-') {
        // SSN pattern: DDD-DD-DDDD
        let b = word.as_bytes();
        let is_ssn = b.len() == 11
            && b[3] == b'-'
            && b[6] == b'-'
            && b[0..3].iter().all(|x| x.is_ascii_digit())
            && b[4..6].iter().all(|x| x.is_ascii_digit())
            && b[7..11].iter().all(|x| x.is_ascii_digit());
        let is_secret_key =
            (word.starts_with("sk_live_") || word.starts_with("ghp_") || word.starts_with("AKIA"))
                && word.len() >= 12;
        if is_ssn || is_secret_key {
            out.push(word.to_string());
        }
    }
    out
}

fn decode_base64_str(s: &str) -> Option<String> {
    let mut vals: Vec<u8> = Vec::with_capacity(s.len());
    for b in s.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => return None,
        };
        vals.push(v);
    }
    if vals.len() < 8 {
        return None;
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut i = 0;
    while i + 1 < vals.len() {
        let a = vals[i];
        let b = vals[i + 1];
        out.push((a << 2) | (b >> 4));
        if i + 2 < vals.len() {
            let c = vals[i + 2];
            out.push((b << 4) | (c >> 2));
            if i + 3 < vals.len() {
                let d = vals[i + 3];
                out.push((c << 6) | d);
            }
        }
        i += 4;
    }
    let decoded = String::from_utf8(out).ok()?;
    let printable = decoded
        .chars()
        .filter(|c| !c.is_control() || c.is_whitespace())
        .count();
    if decoded.len() >= 5 && printable * 10 >= decoded.len() * 8 {
        Some(decoded)
    } else {
        None
    }
}

fn decode_hex_str(s: &str) -> Option<String> {
    if s.len() < 16 || (s.len() & 1) != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16)? as u8;
        let lo = (bytes[i + 1] as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
        i += 2;
    }
    let decoded = String::from_utf8(out).ok()?;
    let printable = decoded
        .chars()
        .filter(|c| !c.is_control() || c.is_whitespace())
        .count();
    if decoded.len() >= 6 && printable * 10 >= decoded.len() * 8 {
        Some(decoded)
    } else {
        None
    }
}

fn url_decode_once(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn expand_covert_views(raw: &str) -> Vec<(&'static str, String)> {
    let unescaped = unescape_json_unicode(raw);
    let clean = strip_invisible(&unescaped);
    let mut views = vec![("verbatim", clean.clone())];

    let tag_hidden = decode_unicode_tags(&unescaped);
    if tag_hidden.len() >= 4 {
        views.push(("unicode_tag_stego", tag_hidden));
    }

    let url1 = url_decode_once(&clean);
    if url1 != clean {
        views.push(("url_decoded", url1));
    }

    for tok in clean
        .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '+' | '/' | '=' | '-' | '_'))
    {
        if tok.len() >= 12 {
            if let Some(b64) = decode_base64_str(tok) {
                views.push(("base64_decoded", b64));
            }
        }
        if tok.len() >= 16 {
            if let Some(hx) = decode_hex_str(tok) {
                views.push(("hex_decoded", hx));
            }
        }
    }

    views
}
