//! Pure-Rust, Zero-Dependency L7 Domain + TLS SNI + Anti-SSRF Egress Proxy.
//!
//! Paired with:
//!   1. Linux Landlock ABI v4+ TCP port lock (child can ONLY connect to `127.0.0.1:<proxy_port>`)
//!   2. Hand-assembled x86_64 Seccomp-BPF blocking `AF_INET6`, `AF_PACKET`, and `AF_INET` UDP/RAW
//!
//! Result: Mathematically unbypassable L7 domain allowlisting with ZERO root and ZERO Docker:
//!   - Direct `connect()` to any external IP/port -> Kernel `EACCES (13)` (Landlock)
//!   - Raw UDP / DNS tunneling -> Kernel `EPERM (1)` (Seccomp-BPF)
//!   - Proxy `CONNECT` / `HTTP` to unauthorized domain -> `403 Forbidden` + SHA-256 audit log
//!   - AWS/GCP/Azure IMDS (`169.254.169.254`) & private RFC1918 SSRF -> `403 Forbidden` + audit log
//!   - TLS ClientHello SNI spoofing (`CONNECT allowed:443` + SNI `evil.com`) -> Dropped before upstream!

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::audit_log::AuditLogger;

pub struct EgressProxyConfig {
    pub allow_domains: Vec<String>,
    pub allow_loopback: bool,
}

pub struct EgressProxyHandle {
    pub port: u16,
    shutdown: Arc<AtomicBool>,
}

impl EgressProxyHandle {
    pub fn stop(&self) {
        self.shutdown.store(true, Ordering::Relaxed);
        // Wake up accept() loop cleanly
        let _ = TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], self.port)),
            Duration::from_millis(50),
        );
    }
}

impl Drop for EgressProxyHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Start the parent-side local L7 Domain/SNI Egress Proxy on an ephemeral loopback port.
pub fn start_egress_proxy(
    cfg: EgressProxyConfig,
    audit: Arc<AuditLogger>,
) -> Result<EgressProxyHandle, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("Failed to bind local egress proxy on 127.0.0.1:0: {}", e))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("Failed reading egress proxy port: {}", e))?
        .port();

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_bg = Arc::clone(&shutdown);
    let cfg = Arc::new(cfg);

    thread::spawn(move || {
        for incoming in listener.incoming() {
            if shutdown_bg.load(Ordering::Relaxed) {
                break;
            }
            if let Ok(stream) = incoming {
                if shutdown_bg.load(Ordering::Relaxed) {
                    break;
                }
                let cfg_c = Arc::clone(&cfg);
                let audit_c = Arc::clone(&audit);
                thread::spawn(move || {
                    handle_client(stream, &cfg_c, &audit_c);
                });
            }
        }
    });

    Ok(EgressProxyHandle { port, shutdown })
}

fn handle_client(mut client: TcpStream, cfg: &EgressProxyConfig, audit: &AuditLogger) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(10)));

    let (head_bytes, trailing) = match read_http_head(&mut client) {
        Ok(v) => v,
        Err(_) => return,
    };
    let head_str = String::from_utf8_lossy(&head_bytes);
    let mut lines = head_str.split("\r\n");
    let req_line = match lines.next() {
        Some(l) if !l.trim().is_empty() => l,
        _ => return,
    };
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 3 {
        let _ = write_http_error(
            &mut client,
            400,
            "Bad Request",
            "Malformed HTTP proxy request",
        );
        return;
    }

    let method = parts[0];
    let target = parts[1];
    let version = parts[2];

    if method.eq_ignore_ascii_case("CONNECT") {
        handle_connect(client, target, cfg, audit);
    } else {
        handle_plain_http(
            client,
            PlainHttpReq {
                method,
                target,
                version,
                head_str: &head_str,
                trailing: &trailing,
            },
            cfg,
            audit,
        );
    }
}

fn handle_connect(
    mut client: TcpStream,
    target: &str,
    cfg: &EgressProxyConfig,
    audit: &AuditLogger,
) {
    let (host, port) = match split_host_port(target, 443) {
        Some(v) => v,
        None => {
            let _ = write_http_error(&mut client, 400, "Bad Request", "Invalid CONNECT authority");
            return;
        }
    };

    // 1. L7 Domain Allowlist Check
    if !domain_matches(&host, &cfg.allow_domains) {
        let reason = format!(
            "EGRESS_DOMAIN_DENIED: host '{}' not in --allow-domain allowlist",
            host
        );
        audit.record("EGRESS_CONNECT", "BLOCK", &host, &reason);
        let _ = write_http_error(&mut client, 403, "Forbidden", &reason);
        return;
    }

    // 2. DNS Resolution + Anti-SSRF / Anti-IMDS IP Validation (parent-side, prevents DNS rebinding)
    let verified_addrs = match resolve_and_verify_upstream(&host, port, cfg.allow_loopback) {
        Ok(addrs) => addrs,
        Err(reason) => {
            audit.record("EGRESS_SSRF", "BLOCK", &host, &reason);
            let _ = write_http_error(&mut client, 403, "Forbidden", &reason);
            return;
        }
    };

    // 3. Signal tunnel ready to client, then inspect first packet for TLS ClientHello SNI spoofing!
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }
    let _ = client.flush();

    let mut first_buf = [0u8; 4096];
    let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
    let first_n = match client.read(&mut first_buf) {
        Ok(0) => return,
        Ok(n) => n,
        Err(_) => return,
    };

    if let Some(sni) = extract_tls_client_hello_sni(&first_buf[..first_n]) {
        let sni_norm = normalize_host(&sni);
        let host_norm = normalize_host(&host);
        if sni_norm != host_norm || !domain_matches(&sni_norm, &cfg.allow_domains) {
            let reason = format!(
                "EGRESS_TLS_SNI_MISMATCH: CONNECT host '{}' spoofed TLS ClientHello SNI '{}'",
                host_norm, sni_norm
            );
            audit.record("EGRESS_TLS_SNI", "BLOCK", &sni_norm, &reason);
            // Drop immediately BEFORE ever opening an upstream socket!
            return;
        }
    }

    // 4. Connect directly to verified SocketAddr(s) (dual-stack fallback) and relay bidirectionally
    let (mut upstream, resolved_addr) =
        match connect_verified_addrs(&verified_addrs, Duration::from_secs(10)) {
            Ok(pair) => pair,
            Err(e) => {
                audit.record(
                    "EGRESS_CONNECT",
                    "ERROR",
                    &host,
                    &format!("upstream connect failed: {}", e),
                );
                return;
            }
        };

    audit.record(
        "EGRESS_CONNECT",
        "ALLOW",
        &host,
        &format!("verified_ip={} port={}", resolved_addr.ip(), port),
    );

    if upstream.write_all(&first_buf[..first_n]).is_err() {
        return;
    }

    let _ = client.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = upstream.set_read_timeout(Some(Duration::from_secs(30)));
    relay_bidirectional(client, upstream);
}

struct PlainHttpReq<'a> {
    method: &'a str,
    target: &'a str,
    version: &'a str,
    head_str: &'a str,
    trailing: &'a [u8],
}

fn handle_plain_http(
    mut client: TcpStream,
    req: PlainHttpReq<'_>,
    cfg: &EgressProxyConfig,
    audit: &AuditLogger,
) {
    let PlainHttpReq {
        method,
        target,
        version,
        head_str,
        trailing,
    } = req;
    let (host, port, origin_path) = match parse_http_proxy_target(target, head_str) {
        Some(v) => v,
        None => {
            let _ = write_http_error(&mut client, 400, "Bad Request", "Invalid HTTP proxy URL");
            return;
        }
    };

    if !domain_matches(&host, &cfg.allow_domains) {
        let reason = format!(
            "EGRESS_DOMAIN_DENIED: HTTP host '{}' not in --allow-domain allowlist",
            host
        );
        audit.record("EGRESS_HTTP", "BLOCK", &host, &reason);
        let _ = write_http_error(&mut client, 403, "Forbidden", &reason);
        return;
    }

    let verified_addrs = match resolve_and_verify_upstream(&host, port, cfg.allow_loopback) {
        Ok(addrs) => addrs,
        Err(reason) => {
            audit.record("EGRESS_SSRF", "BLOCK", &host, &reason);
            let _ = write_http_error(&mut client, 403, "Forbidden", &reason);
            return;
        }
    };

    let (mut upstream, resolved_addr) =
        match connect_verified_addrs(&verified_addrs, Duration::from_secs(10)) {
            Ok(pair) => pair,
            Err(e) => {
                let _ = write_http_error(
                    &mut client,
                    502,
                    "Bad Gateway",
                    &format!("Upstream connect failed: {}", e),
                );
                return;
            }
        };

    audit.record(
        "EGRESS_HTTP",
        "ALLOW",
        &host,
        &format!(
            "method={} verified_ip={} port={}",
            method,
            resolved_addr.ip(),
            port
        ),
    );

    // Rebuild origin-form HTTP/1.1 request
    let mut rebuilt = format!("{} {} {}\r\n", method, origin_path, version);
    let mut content_length: usize = 0;
    let mut has_host = false;
    for line in head_str.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        let low = line.to_ascii_lowercase();
        if low.starts_with("proxy-connection:") || low.starts_with("connection:") {
            continue;
        }
        if low.starts_with("host:") {
            has_host = true;
        }
        if let Some(rest) = low.strip_prefix("content-length:") {
            content_length = rest.trim().parse::<usize>().unwrap_or(0);
        }
        rebuilt.push_str(line);
        rebuilt.push_str("\r\n");
    }
    if !has_host {
        rebuilt.push_str(&format!("Host: {}\r\n", host));
    }
    rebuilt.push_str("Connection: close\r\n\r\n");

    if upstream.write_all(rebuilt.as_bytes()).is_err() {
        return;
    }
    if !trailing.is_empty() && upstream.write_all(trailing).is_err() {
        return;
    }
    if content_length > trailing.len() {
        let remaining = (content_length - trailing.len()) as u64;
        let _ = io::copy(
            &mut Read::by_ref(&mut client).take(remaining),
            &mut upstream,
        );
    }
    let _ = upstream.flush();

    let _ = upstream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = io::copy(&mut upstream, &mut client);
    let _ = client.flush();
}

fn relay_bidirectional(client: TcpStream, upstream: TcpStream) {
    let mut c_read = match client.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut u_write = match upstream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut u_read = upstream;
    let mut c_write = client;

    let t = thread::spawn(move || {
        let _ = io::copy(&mut c_read, &mut u_write);
        let _ = u_write.shutdown(std::net::Shutdown::Write);
    });

    let _ = io::copy(&mut u_read, &mut c_write);
    let _ = c_write.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
}

fn read_http_head(stream: &mut TcpStream) -> Result<(Vec<u8>, Vec<u8>), ()> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        if buf.len() > 32 * 1024 {
            return Err(());
        }
        let n = stream.read(&mut tmp).map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&buf) {
            let trailing = buf[pos + 4..].to_vec();
            buf.truncate(pos + 4);
            return Ok((buf, trailing));
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn write_http_error(stream: &mut TcpStream, code: u16, status: &str, body: &str) -> io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\nX-Aegis-Verdict: BLOCK\r\n\r\n{}",
        code,
        status,
        body.len(),
        body
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}

fn normalize_host(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn split_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let authority = authority.trim();
    if authority.is_empty() {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = normalize_host(&rest[..end]);
        let after = &rest[end + 1..];
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else {
            default_port
        };
        return Some((host, port));
    }
    if let Some(colon) = authority.rfind(':') {
        let host = normalize_host(&authority[..colon]);
        let port = authority[colon + 1..].parse::<u16>().ok()?;
        if host.is_empty() {
            return None;
        }
        Some((host, port))
    } else {
        Some((normalize_host(authority), default_port))
    }
}

fn parse_http_proxy_target(target: &str, head_str: &str) -> Option<(String, u16, String)> {
    if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("HTTP://"))
    {
        let (auth, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].to_string()),
            None => (rest, "/".to_string()),
        };
        let (host, port) = split_host_port(auth, 80)?;
        return Some((host, port, path));
    }
    // Fallback to Host header for origin-form requests
    for line in head_str.split("\r\n").skip(1) {
        if let Some(val) = line
            .strip_prefix("Host:")
            .or_else(|| line.strip_prefix("host:"))
        {
            let (host, port) = split_host_port(val.trim(), 80)?;
            let path = if target.starts_with('/') {
                target.to_string()
            } else {
                "/".to_string()
            };
            return Some((host, port, path));
        }
    }
    None
}

/// Match hostname against `--allow-domain` patterns (`api.github.com` or `*.github.com`).
pub fn domain_matches(host: &str, allow_domains: &[String]) -> bool {
    let h = normalize_host(host);
    if h.is_empty() {
        return false;
    }
    for raw_pat in allow_domains {
        let pat = normalize_host(raw_pat);
        if pat.is_empty() {
            continue;
        }
        if let Some(suffix) = pat.strip_prefix("*.") {
            // Strict subdomain match (`api.github.com` matches `*.github.com`, `evilgithub.com` does NOT)
            if h.len() > suffix.len() + 1
                && h.ends_with(suffix)
                && h.as_bytes()[h.len() - suffix.len() - 1] == b'.'
            {
                return true;
            }
        } else if h == pat {
            return true;
        }
    }
    false
}

/// Reject cloud IMDS (`169.254.169.254`), RFC1918 private networks, CGNAT, and loopback (unless explicitly enabled).
pub fn is_forbidden_ssrf_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4, allow_loopback),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_v4(v4, allow_loopback);
            }
            if v6.is_loopback() {
                return !allow_loopback;
            }
            is_forbidden_v6(v6)
        }
    }
}

fn is_forbidden_v4(v4: Ipv4Addr, allow_loopback: bool) -> bool {
    let o = v4.octets();
    if v4.is_loopback() {
        return !allow_loopback;
    }
    // 169.254.0.0/16 (AWS/GCP/Azure IMDS metadata!), 10.0.0.0/8, 172.16.0.0/12,
    // 192.168.0.0/16, 0.0.0.0/8, 100.64.0.0/10 (CGNAT), multicast, broadcast
    v4.is_link_local()
        || v4.is_private()
        || v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_broadcast()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xC0) == 64)
}

fn is_forbidden_v6(v6: Ipv6Addr) -> bool {
    let seg0 = v6.segments()[0];
    v6.is_unspecified()
        || v6.is_multicast()
        || (seg0 & 0xFE00) == 0xFC00 // fc00::/7 Unique Local
        || (seg0 & 0xFFC0) == 0xFE80 // fe80::/10 Link Local
}

fn resolve_and_verify_upstream(
    host: &str,
    port: u16,
    allow_loopback: bool,
) -> Result<Vec<SocketAddr>, String> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for '{}:{}': {}", host, port, e))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("No DNS records returned for '{}'", host));
    }
    // Reject if ANY resolved IP points to private/IMDS/loopback (anti-DNS-rebinding!)
    for addr in &addrs {
        if is_forbidden_ssrf_ip(addr.ip(), allow_loopback) {
            return Err(format!(
                "EGRESS_SSRF_BLOCKED: host '{}' resolved to forbidden private/IMDS IP {}",
                host,
                addr.ip()
            ));
        }
    }
    Ok(addrs)
}

fn connect_verified_addrs(
    addrs: &[SocketAddr],
    timeout: Duration,
) -> Result<(TcpStream, SocketAddr), String> {
    let mut last_err = String::from("no addresses");
    for &addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => return Ok((stream, addr)),
            Err(e) => last_err = format!("{}: {}", addr, e),
        }
    }
    Err(last_err)
}

/// Pure-Rust TLS 1.2 / 1.3 ClientHello SNI (`server_name` extension `0x0000`) parser.
/// Returns `Some(hostname)` if `buf` begins with a TLS ClientHello carrying an SNI extension.
pub fn extract_tls_client_hello_sni(buf: &[u8]) -> Option<String> {
    // TLS Record Header: [0]=0x16 (Handshake), [1]=0x03 (TLS major), [2]=minor, [3..5]=len
    if buf.len() < 5 || buf[0] != 0x16 || buf[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let rec_end = (5 + rec_len).min(buf.len());
    let hs = &buf[5..rec_end];

    // Handshake Header: [0]=0x01 (ClientHello), [1..4]=24-bit length
    if hs.len() < 4 + 2 + 32 + 1 || hs[0] != 0x01 {
        return None;
    }
    let mut pos = 4 + 2 + 32; // skip header + client_version + 32-byte random

    // Session ID
    if pos >= hs.len() {
        return None;
    }
    let sid_len = hs[pos] as usize;
    pos += 1 + sid_len;

    // Cipher Suites
    if pos + 2 > hs.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2 + cs_len;

    // Compression Methods
    if pos >= hs.len() {
        return None;
    }
    let comp_len = hs[pos] as usize;
    pos += 1 + comp_len;

    // Extensions block
    if pos + 2 > hs.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(hs.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 {
            // server_name extension: 2-byte list len, then entries (1-byte type, 2-byte len, name)
            let sni_data = &hs[pos..pos + ext_len];
            if sni_data.len() < 2 {
                return None;
            }
            let list_len = u16::from_be_bytes([sni_data[0], sni_data[1]]) as usize;
            let list_end = (2 + list_len).min(sni_data.len());
            let mut sp = 2;
            while sp + 3 <= list_end {
                let name_type = sni_data[sp];
                let name_len = u16::from_be_bytes([sni_data[sp + 1], sni_data[sp + 2]]) as usize;
                sp += 3;
                if sp + name_len > list_end {
                    break;
                }
                if name_type == 0x00 {
                    return std::str::from_utf8(&sni_data[sp..sp + name_len])
                        .ok()
                        .map(|s| s.to_string());
                }
                sp += name_len;
            }
        }
        pos += ext_len;
    }
    None
}
