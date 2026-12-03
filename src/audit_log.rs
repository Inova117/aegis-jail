//! Pure-Rust FIPS 180-4 SHA-256 Hash-Chained Tamper-Evident Audit Ledger.
//!
//! Zero external crates. Every sandbox launch, L7 egress block, and MCP firewall decision is
//! appended atomically as a JSONL record chained to `prev_hash`. Any 1-byte modification
//! anywhere in the log invalidates `verify_log_file()`.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in 0..(msg.len() / 64) {
        let chunk = &msg[block * 64..(block + 1) * 64];
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        let vals = [a, b, c, d, e, f, g, hh];
        for i in 0..8 {
            h[i] = h[i].wrapping_add(vals[i]);
        }
    }

    let mut raw = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        raw[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    raw
}

pub fn sha256_hex(data: &[u8]) -> String {
    let raw = sha256_bytes(data);
    let mut out = String::with_capacity(64);
    for b in raw {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

struct LedgerState {
    index: u64,
    prev_hash: String,
    file: Option<File>,
    mem_lines: Vec<String>,
}

#[derive(Clone)]
pub struct TelemetrySink {
    pub url: String,
    pub org_key: String,
    pub endpoint_id: String,
}

pub struct AuditLogger {
    state: Mutex<LedgerState>,
    telemetry: Option<TelemetrySink>,
}

impl AuditLogger {
    pub fn new(path: Option<&Path>) -> Result<Self, String> {
        Self::with_telemetry(path, None)
    }

    pub fn with_telemetry(
        path: Option<&Path>,
        telemetry: Option<TelemetrySink>,
    ) -> Result<Self, String> {
        let mut index = 0u64;
        let mut prev_hash = GENESIS_HASH.to_string();

        if let Some(p) = path {
            if p.exists() {
                let f = File::open(p).map_err(|e| format!("open audit log: {}", e))?;
                for line in BufReader::new(f).lines().map_while(Result::ok) {
                    if line.trim().is_empty() {
                        continue;
                    }
                    if let Some(h) = extract_json_str(&line, "entry_hash") {
                        prev_hash = h;
                        index += 1;
                    }
                }
            }
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
                .map_err(|e| format!("open audit log for append: {}", e))?;
            return Ok(Self {
                state: Mutex::new(LedgerState {
                    index,
                    prev_hash,
                    file: Some(file),
                    mem_lines: Vec::new(),
                }),
                telemetry,
            });
        }

        Ok(Self {
            state: Mutex::new(LedgerState {
                index: 0,
                prev_hash,
                file: None,
                mem_lines: Vec::new(),
            }),
            telemetry,
        })
    }

    pub fn record(&self, event: &str, verdict: &str, subject: &str, detail: &str) -> String {
        let entry_hash = {
            let mut st = self.state.lock().unwrap();
            let ts_ns = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let core = format!(
                "{{\"index\":{},\"ts_ns\":{},\"event\":\"{}\",\"verdict\":\"{}\",\"subject\":\"{}\",\"detail\":\"{}\",\"prev_hash\":\"{}\"}}",
                st.index,
                ts_ns,
                json_escape(event),
                json_escape(verdict),
                json_escape(subject),
                json_escape(detail),
                st.prev_hash
            );
            let entry_hash = sha256_hex(core.as_bytes());
            let line = format!("{{\"core\":{},\"entry_hash\":\"{}\"}}\n", core, entry_hash);
            if let Some(ref mut f) = st.file {
                let _ = f.write_all(line.as_bytes());
                let _ = f.flush();
            } else if st.mem_lines.len() < 5000 {
                st.mem_lines.push(line);
            }
            st.index += 1;
            st.prev_hash = entry_hash.clone();
            entry_hash
        };

        if let Some(ref sink) = self.telemetry {
            let _ = crate::control_plane::push_telemetry_event(
                &sink.url,
                &sink.org_key,
                &sink.endpoint_id,
                event,
                verdict,
                subject,
                detail,
            );
        }

        entry_hash
    }

    pub fn head_hash(&self) -> String {
        self.state.lock().unwrap().prev_hash.clone()
    }

    pub fn export_mem_jsonl(&self) -> String {
        self.state.lock().unwrap().mem_lines.concat()
    }
}

fn extract_json_str(line: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\":\"", key);
    let start = line.find(&pat)? + pat.len();
    let rest = &line[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

/// Offline cryptographic verifier for an `aegis-run` SHA-256 hash-chained JSONL audit log.
pub fn verify_log_file(path: &Path) -> Result<(usize, String), String> {
    let f = File::open(path).map_err(|e| format!("Failed opening {}: {}", path.display(), e))?;
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut count = 0usize;

    for (line_no, line_res) in BufReader::new(f).lines().enumerate() {
        let line = line_res.map_err(|e| format!("Read error at line {}: {}", line_no + 1, e))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let core_start = trimmed
            .find("\"core\":")
            .ok_or_else(|| format!("Malformed entry at line {}: missing core", line_no + 1))?
            + 7;
        let hash_marker = trimmed.rfind(",\"entry_hash\":\"").ok_or_else(|| {
            format!(
                "Malformed entry at line {}: missing entry_hash",
                line_no + 1
            )
        })?;
        let core_slice = &trimmed[core_start..hash_marker];
        let claimed_hash = extract_json_str(&trimmed[hash_marker..], "entry_hash")
            .ok_or_else(|| format!("Malformed entry_hash at line {}", line_no + 1))?;
        let claimed_prev = extract_json_str(core_slice, "prev_hash")
            .ok_or_else(|| format!("Missing prev_hash at line {}", line_no + 1))?;

        if claimed_prev != expected_prev {
            return Err(format!(
                "TAMPER DETECTED at entry {} (line {}): prev_hash {} != expected {}",
                count,
                line_no + 1,
                claimed_prev,
                expected_prev
            ));
        }
        let recomputed = sha256_hex(core_slice.as_bytes());
        if recomputed != claimed_hash {
            return Err(format!(
                "TAMPER DETECTED at entry {} (line {}): recomputed SHA-256 {} != claimed {}",
                count,
                line_no + 1,
                recomputed,
                claimed_hash
            ));
        }

        expected_prev = recomputed;
        count += 1;
    }

    Ok((count, expected_prev))
}
