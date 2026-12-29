use crate::manifest::extract_url_host;
use crate::stdlib::crypto_mod::{base64_encode, hex_encode};
use crate::stdlib::data_mod::url_encode;
use std::collections::BTreeSet;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::path::Path;
use std::sync::{Arc, Mutex};

pub const MAX_PARSE_INPUT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_NESTING_DEPTH: usize = 64;
pub const MAX_HTTP_HEADERS: usize = 64;
pub const MAX_HTTP_HEADER_VALUE_BYTES: usize = 16 * 1024;
pub const MAX_HTTP_REQUEST_BYTES: usize = 4 * 1024 * 1024;

// ============================================================================
// 1. Null-Byte & Control-Char / CRLF Firewall (CWE-158, CWE-93)
// ============================================================================

pub fn reject_null_byte(s: &str, label: &str) -> Result<(), String> {
    if s.contains('\0') {
        return Err(format!("Blocked embedded null byte (\\0) in {label}"));
    }
    Ok(())
}

pub fn reject_crlf_and_null(s: &str, label: &str) -> Result<(), String> {
    for b in s.bytes() {
        if b == 0 || b == b'\r' || b == b'\n' {
            return Err(format!(
                "Blocked forbidden control character (0x{b:02x}) in {label}"
            ));
        }
    }
    Ok(())
}

/// Reject Unicode fullwidth/confusable characters in security-sensitive tokens (hosts/paths).
pub fn reject_confusable_separators(s: &str, label: &str) -> Result<(), String> {
    for c in s.chars() {
        if matches!(
            c,
            '\u{3002}' // fullwidth ideographic full stop 。
            | '\u{ff0e}' // fullwidth period ．
            | '\u{ff61}' // halfwidth ideographic full stop ｡
            | '\u{ff0f}' // fullwidth slash ／
            | '\u{ff3c}' // fullwidth backslash ＼
            | '\u{2044}' // fraction slash ⁄
            | '\u{2215}' // division slash ∕
            | '\u{00ad}' // soft hyphen
            | '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{feff}' // zero-width chars
        ) {
            return Err(format!(
                "Blocked Unicode confusable character U+{:04X} in {label}",
                c as u32
            ));
        }
    }
    Ok(())
}

// ============================================================================
// 2. Hardened Anti-SSRF URL & HTTP Validator
//    Blocks alternate IP notations, IPv4-mapped IPv6, cloud metadata,
//    userinfo/backslash smuggling, non-http schemes, CRLF, and DNS rebinding.
// ============================================================================

const METADATA_HOSTS: &[&str] = &[
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "fd00:ec2::254",
];

fn is_forbidden_dns_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_non_public_v4(mapped);
            }
            is_non_public_v6(v6)
        }
    }
}

fn is_non_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT 100.64.0.0/10
        || o[0] == 0 // "this network" 0.0.0.0/8
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // IETF protocol assignments
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // benchmarking
}

fn is_non_public_v6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00 // Unique Local Address fc00::/7
        || (segs[0] & 0xffc0) == 0xfe80 // Link-local fe80::/10
        || (segs[0] == 0x0064 && segs[1] == 0xff9b) // NAT64 well-known prefix 64:ff9b::/96
}

/// Detects obfuscated/non-canonical IPv4 notations used in SSRF filter bypasses:
/// - decimal dword: `2130706433`
/// - hex: `0x7f000001`, `0x7f.0.0.1`
/// - octal: `0177.0.0.1`, `017700000001`
/// - shortened: `127.1`, `0`, `10.1`
pub fn is_obfuscated_ip(host: &str) -> bool {
    let h = host.trim_end_matches('.');
    if h.is_empty() {
        return true;
    }
    // Single integer (decimal, hex, or octal)
    if h.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if h.starts_with("0x") || h.starts_with("0X") {
        return true;
    }
    // IPv6 zone ID smuggling (e.g. [fe80::1%25eth0]) or IPv4-mapped IPv6
    if h.contains('%') {
        return true;
    }
    if let Ok(v6) = h.parse::<IpAddr>() {
        if let IpAddr::V6(addr) = v6 {
            if addr.to_ipv4_mapped().is_some()
                || (addr.segments()[0] == 0x0064 && addr.segments()[1] == 0xff9b)
            {
                return true;
            }
        }
        return false;
    }
    // Dotted numeric host (must be strictly canonical 4-octet decimal with no leading zeros)
    let parts: Vec<&str> = h.split('.').collect();
    let all_numeric_like = parts.iter().all(|p| {
        !p.is_empty()
            && (p.bytes().all(|b| b.is_ascii_digit())
                || p.starts_with("0x")
                || p.starts_with("0X"))
    });
    if all_numeric_like {
        if parts.len() != 4 {
            return true; // shortened IPv4 like 127.1
        }
        for p in &parts {
            if p.starts_with("0x") || p.starts_with("0X") {
                return true; // hex octet
            }
            if p.len() > 1 && p.starts_with('0') {
                return true; // octal octet like 0177
            }
        }
    }
    false
}

/// Offline/static URL security validation (no DNS resolution).
/// Used by both runtime checks and `vard audit` static analysis.
pub fn validate_http_url_static(url: &str) -> Result<(String, u16), String> {
    reject_crlf_and_null(url, "URL")?;
    reject_confusable_separators(url, "URL")?;

    let lower = url.to_ascii_lowercase();
    let (default_port, rest) = if let Some(r) = url.strip_prefix("https://").or_else(|| {
        if lower.starts_with("https://") { Some(&url[8..]) } else { None }
    }) {
        (443u16, r)
    } else if let Some(r) = url.strip_prefix("http://").or_else(|| {
        if lower.starts_with("http://") { Some(&url[7..]) } else { None }
    }) {
        (80u16, r)
    } else {
        return Err("Only http:// and https:// URL schemes are permitted".to_string());
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err("URL is missing host".to_string());
    }
    if authority.contains('\\') {
        return Err("Backslash '\\' in URL authority is blocked (parser-confusion defense)".to_string());
    }
    if authority.contains('@') {
        return Err("Userinfo '@' in URL authority is blocked (SSRF smuggling defense)".to_string());
    }
    if authority.contains('%') {
        return Err("Percent-encoding in URL authority is blocked".to_string());
    }

    let host = extract_url_host(url).ok_or_else(|| "Invalid URL host".to_string())?;
    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();

    if is_obfuscated_ip(&host_lower) {
        return Err(format!(
            "Blocked obfuscated/non-canonical IP address '{host}' (SSRF defense)"
        ));
    }
    if METADATA_HOSTS.contains(&host_lower.as_str()) {
        return Err(format!(
            "Blocked cloud metadata endpoint '{host}' (SSRF defense)"
        ));
    }
    if host_lower == "0.0.0.0" || host_lower == "::" {
        return Err(format!(
            "Blocked unspecified address '{host}' (SSRF defense)"
        ));
    }

    let port = if let Some(after) = authority.strip_prefix('[') {
        after
            .split_once(']')
            .and_then(|(_, tail)| tail.strip_prefix(':'))
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port)
    } else if let Some((_, p)) = authority.rsplit_once(':') {
        p.parse::<u16>().unwrap_or(default_port)
    } else {
        default_port
    };

    Ok((host_lower, port))
}

pub fn validate_http_url(url: &str) -> Result<(String, u16), String> {
    let (host_lower, port) = validate_http_url_static(url)?;

    // Anti-DNS-rebinding pre-flight check (also enforced at connect time via HardenedDnsResolver).
    if host_lower.parse::<IpAddr>().is_err() && host_lower != "localhost" {
        if let Ok(addrs) = (host_lower.as_str(), port).to_socket_addrs() {
            for sock in addrs {
                if is_forbidden_dns_ip(sock.ip()) {
                    return Err(format!(
                        "Blocked DNS rebinding target: '{host_lower}' resolved to non-public IP {}",
                        sock.ip()
                    ));
                }
            }
        }
    }

    Ok((host_lower, port))
}

/// Extract canonical host from a `host:port` or `[ipv6]:port` netloc string.
fn extract_netloc_host(netloc: &str) -> Result<&str, String> {
    reject_crlf_and_null(netloc, "DNS netloc")?;
    reject_confusable_separators(netloc, "DNS netloc")?;
    if let Some(after) = netloc.strip_prefix('[') {
        let (h, _) = after
            .split_once(']')
            .ok_or_else(|| "Malformed IPv6 netloc".to_string())?;
        Ok(h)
    } else if let Some((h, _)) = netloc.rsplit_once(':') {
        Ok(h)
    } else {
        Ok(netloc)
    }
}

/// Resolves a netloc and enforces connect-time DNS IP-pinning against SSRF/rebinding.
/// Returns only validated `SocketAddr` entries so HTTP clients dial the exact checked IP
/// with zero TOCTOU window between validation and TCP connect.
pub fn resolve_and_pin_netloc(netloc: &str) -> std::io::Result<Vec<std::net::SocketAddr>> {
    let host = extract_netloc_host(netloc)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e))?;
    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();

    if is_obfuscated_ip(&host_lower) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("Blocked obfuscated/non-canonical IP address '{host}' (SSRF defense)"),
        ));
    }
    if METADATA_HOSTS.contains(&host_lower.as_str()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("Blocked cloud metadata endpoint '{host}' (SSRF defense)"),
        ));
    }
    if host_lower == "0.0.0.0" || host_lower == "::" {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("Blocked unspecified address '{host}' (SSRF defense)"),
        ));
    }

    let addrs: Vec<std::net::SocketAddr> = netloc.to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("DNS lookup returned no addresses for '{host}'"),
        ));
    }

    // Domain names (excluding literal IPs and explicit `localhost`) must resolve ONLY to public IPs.
    if host_lower.parse::<IpAddr>().is_err() && host_lower != "localhost" {
        let mut pinned = Vec::with_capacity(addrs.len());
        for sock in addrs {
            if is_forbidden_dns_ip(sock.ip()) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "Blocked DNS rebinding target: '{host}' resolved to non-public IP {}",
                        sock.ip()
                    ),
                ));
            }
            pinned.push(sock);
        }
        return Ok(pinned);
    }

    Ok(addrs)
}

/// Custom `ureq::Resolver` that pins validated DNS answers directly at TCP connect time.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, Copy, Default)]
pub struct HardenedDnsResolver;

#[cfg(not(target_arch = "wasm32"))]
impl ureq::Resolver for HardenedDnsResolver {
    fn resolve(&self, netloc: &str) -> std::io::Result<Vec<std::net::SocketAddr>> {
        resolve_and_pin_netloc(netloc)
    }
}

pub fn validate_http_method(method: &str) -> Result<String, String> {
    reject_crlf_and_null(method, "HTTP method")?;
    let upper = method.trim().to_ascii_uppercase();
    match upper.as_str() {
        "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS" => Ok(upper),
        _ => Err(format!("Disallowed HTTP method '{method}'")),
    }
}

pub fn validate_http_headers(headers: &[(String, String, bool)]) -> Result<(), String> {
    if headers.len() > MAX_HTTP_HEADERS {
        return Err(format!("Too many HTTP headers (max {MAX_HTTP_HEADERS})"));
    }
    for (k, v, _) in headers {
        reject_crlf_and_null(k, "HTTP header name")?;
        reject_crlf_and_null(v, "HTTP header value")?;
        if k.is_empty()
            || !k
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(format!("Invalid HTTP header name '{k}'"));
        }
        if v.len() > MAX_HTTP_HEADER_VALUE_BYTES {
            return Err(format!(
                "HTTP header '{k}' exceeds {MAX_HTTP_HEADER_VALUE_BYTES}-byte limit"
            ));
        }
    }
    Ok(())
}

// ============================================================================
// 3. Anti-Bomb Nesting & Size Guards (stops JSON/TOML stack-overflow SIGABRT)
// ============================================================================

pub fn validate_json_safety(raw: &str) -> Result<(), String> {
    if raw.len() > MAX_PARSE_INPUT_BYTES {
        return Err(format!("JSON input exceeds {MAX_PARSE_INPUT_BYTES}-byte safety limit"));
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for b in raw.bytes() {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > MAX_NESTING_DEPTH {
                    return Err(format!(
                        "JSON nesting exceeds safety limit ({MAX_NESTING_DEPTH})"
                    ));
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

pub fn validate_toml_safety(raw: &str) -> Result<(), String> {
    if raw.len() > MAX_PARSE_INPUT_BYTES {
        return Err(format!("TOML input exceeds {MAX_PARSE_INPUT_BYTES}-byte safety limit"));
    }
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;
    for b in raw.bytes() {
        match b {
            b'[' => {
                bracket_depth += 1;
                if bracket_depth > MAX_NESTING_DEPTH {
                    return Err(format!(
                        "TOML array nesting exceeds safety limit ({MAX_NESTING_DEPTH})"
                    ));
                }
            }
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'{' => {
                brace_depth += 1;
                if brace_depth > MAX_NESTING_DEPTH {
                    return Err(format!(
                        "TOML inline-table nesting exceeds safety limit ({MAX_NESTING_DEPTH})"
                    ));
                }
            }
            b'}' => brace_depth = brace_depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

// ============================================================================
// 4. Hardened Filesystem Helpers (Atomic Write + Symlink Escape Guard)
// ============================================================================

pub fn validate_safe_path(raw: &str) -> Result<(), String> {
    reject_null_byte(raw, "file path")?;
    reject_confusable_separators(raw, "file path")?;
    Ok(())
}

/// Rejects direct symlink targets for scoped file writes/deletes to block TOCTOU symlink swaps.
pub fn reject_symlink_target(path: &Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Blocked symlink file operation at '{}' (TOCTOU symlink defense)",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Atomic file write: writes to a temporary sibling file, flushes + fsyncs, then renames.
/// Prevents PHP-style CVE-2026-126714 partial/corrupted file states on crash or interrupt.
pub fn safe_atomic_write(path: &Path, content: &[u8]) -> Result<(), String> {
    reject_symlink_target(path)?;
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!(".{fname}.vardtmp.{pid}.{nanos}"));

    let write_res = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(content)?;
        f.flush()?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("Atomic write failed for '{}': {e}", path.display()));
    }
    Ok(())
}

// ============================================================================
// 5. Dynamic SecretVault Egress Scrubber
//    Catches raw, Base64, URL-safe Base64, Hex, and URL-encoded leaks on egress!
// ============================================================================

#[derive(Clone, Default)]
pub struct SecretVault {
    patterns: Arc<Mutex<BTreeSet<String>>>,
}

impl SecretVault {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, raw: &str) {
        if raw.len() < 6 {
            return;
        }
        if let Ok(mut set) = self.patterns.lock() {
            if set.len() > 256 {
                return; // cap vault overhead
            }
            set.insert(raw.to_string());
            let b64 = base64_encode(raw.as_bytes(), false, true);
            if b64.len() >= 8 {
                set.insert(b64);
            }
            let b64u = base64_encode(raw.as_bytes(), true, false);
            if b64u.len() >= 8 {
                set.insert(b64u);
            }
            let hx = hex_encode(raw.as_bytes());
            if hx.len() >= 12 {
                set.insert(hx);
            }
            let ue = url_encode(raw);
            if ue != raw && ue.len() >= 8 {
                set.insert(ue);
            }
        }
    }

    pub fn scrub(&self, text: &str) -> String {
        let Ok(set) = self.patterns.lock() else {
            return text.to_string();
        };
        if set.is_empty() {
            return text.to_string();
        }
        let mut out = text.to_string();
        for pat in set.iter() {
            if out.contains(pat.as_str()) {
                out = out.replace(pat.as_str(), "[REDACTED]");
            }
        }
        out
    }
}
