use crate::runtime::{RuntimeError, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

// ============================================================================
// Pure-Rust FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256 (zero external deps)
// ============================================================================

const K256: [u32; 64] = [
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
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.chunks_exact(64) {
        for i in 0..16 {
            let j = i * 4;
            w[i] = u32::from_be_bytes([chunk[j], chunk[j + 1], chunk[j + 2], chunk[j + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K256[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256_bytes(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Vec::with_capacity(64 + msg.len());
    let mut opad = Vec::with_capacity(64 + 32);
    for b in k_block {
        ipad.push(b ^ 0x36);
        opad.push(b ^ 0x5c);
    }
    ipad.extend_from_slice(msg);
    let inner = sha256_bytes(&ipad);
    opad.extend_from_slice(&inner);
    sha256_bytes(&opad)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let trimmed = s.trim();
    if trimmed.len() % 2 != 0 {
        return Err("Hex string must have even length".to_string());
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0]).ok_or_else(|| format!("Invalid hex char '{}'", pair[0] as char))?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| format!("Invalid hex char '{}'", pair[1] as char))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for i in 0..max_len {
        let x = *a.get(i).unwrap_or(&0);
        let y = *b.get(i).unwrap_or(&0);
        diff |= (x ^ y) as usize;
    }
    diff == 0
}

// ============================================================================
// Pure-Rust RFC 4648 Base64 (Standard & URL-Safe)
// ============================================================================

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn base64_encode(data: &[u8], url_safe: bool, pad: bool) -> String {
    let alpha = if url_safe { B64_URL } else { B64_STD };
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(alpha[((n >> 18) & 0x3f) as usize] as char);
        out.push(alpha[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(alpha[((n >> 6) & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(alpha[(n & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
    }
    out
}

pub fn base64_decode(input: &str, url_safe: bool) -> Result<Vec<u8>, String> {
    let mut vals = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' if !url_safe => 62,
            b'/' if !url_safe => 63,
            b'-' if url_safe => 62,
            b'_' if url_safe => 63,
            _ => return Err(format!("Invalid base64 character '{}'", b as char)),
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    for chunk in vals.chunks(4) {
        if chunk.len() == 1 {
            return Err("Invalid base64 length".to_string());
        }
        let a = chunk[0] as u32;
        let b = chunk[1] as u32;
        let c = *chunk.get(2).unwrap_or(&0) as u32;
        let d = *chunk.get(3).unwrap_or(&0) as u32;
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        if chunk.len() > 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if chunk.len() > 3 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

// ============================================================================
// OS-backed Randomness + UUID v4
// ============================================================================

static PRNG_STATE: AtomicU64 = AtomicU64::new(0x9e3779b97f4a7c15);

pub fn fill_random_bytes(buf: &mut [u8]) {
    #[cfg(unix)]
    {
        use std::io::Read;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            if f.read_exact(buf).is_ok() {
                return;
            }
        }
    }
    // Fallback SplitMix64 seeded with wall-clock nanos + atomic counter
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0xdeadbeefcafebabe);
    let mut s = PRNG_STATE.fetch_add(0x9e3779b97f4a7c15, Ordering::Relaxed) ^ now;
    for chunk in buf.chunks_mut(8) {
        s = s.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = s;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        for (dst, src) in chunk.iter_mut().zip(bytes.iter()) {
            *dst = *src;
        }
    }
}

pub fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    fill_random_bytes(&mut b);
    u64::from_le_bytes(b)
}

pub fn uuid_v4() -> String {
    let mut b = [0u8; 16];
    fill_random_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40; // version 4
    b[8] = (b[8] & 0x3f) | 0x80; // RFC 4122 variant
    format!(
        "{}-{}-{}-{}-{}",
        hex_encode(&b[0..4]),
        hex_encode(&b[4..6]),
        hex_encode(&b[6..8]),
        hex_encode(&b[8..10]),
        hex_encode(&b[10..16]),
    )
}

pub fn is_valid_uuid(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    let lens = [8, 4, 4, 4, 12];
    if parts.len() != 5 {
        return false;
    }
    parts
        .iter()
        .zip(lens.iter())
        .all(|(p, &len)| p.len() == len && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

// ============================================================================
// Runtime Dispatch
// ============================================================================

fn raw_arg(v: &Value) -> String {
    match v {
        Value::Secret(s) => s.clone(),
        other => other.display(),
    }
}

pub fn call_crypto(field: &str, args: &[Value]) -> Result<Value, RuntimeError> {
    match field {
        "sha256" => {
            let input = args.first().map(raw_arg).unwrap_or_default();
            Ok(Value::Text(hex_encode(&sha256_bytes(input.as_bytes()))))
        }
        "hmac_sha256" => {
            let key = args.first().map(raw_arg).unwrap_or_default();
            let msg = args.get(1).map(raw_arg).unwrap_or_default();
            Ok(Value::Text(hex_encode(&hmac_sha256(key.as_bytes(), msg.as_bytes()))))
        }
        "constant_eq" => {
            let a = args.first().map(raw_arg).unwrap_or_default();
            let b = args.get(1).map(raw_arg).unwrap_or_default();
            Ok(Value::Bool(constant_time_eq(a.as_bytes(), b.as_bytes())))
        }
        "uuid" => Ok(Value::Text(uuid_v4())),
        "token" => {
            let n_bytes = match args.first() {
                Some(Value::Int(n)) if *n > 0 && *n <= 256 => *n as usize,
                Some(Value::Int(_)) => {
                    return Err(RuntimeError::err("value_error", "`crypto.token` length must be 1..=256 bytes"));
                }
                _ => 32,
            };
            let mut buf = vec![0u8; n_bytes];
            fill_random_bytes(&mut buf);
            Ok(Value::Secret(base64_encode(&buf, true, false)))
        }
        "hex_encode" => {
            let is_sec = matches!(args.first(), Some(Value::Secret(_)));
            let input = args.first().map(raw_arg).unwrap_or_default();
            let out = hex_encode(input.as_bytes());
            Ok(if is_sec { Value::Secret(out) } else { Value::Text(out) })
        }
        "hex_decode" => {
            let is_sec = matches!(args.first(), Some(Value::Secret(_)));
            let input = args.first().map(raw_arg).unwrap_or_default();
            let bytes = hex_decode(&input).map_err(|e| RuntimeError::err("decode_error", e))?;
            let out = String::from_utf8(bytes)
                .map_err(|e| RuntimeError::err("decode_error", format!("Invalid UTF-8: {e}")))?;
            Ok(if is_sec { Value::Secret(out) } else { Value::Text(out) })
        }
        _ => Err(RuntimeError::err("undefined", format!("Unknown function 'crypto.{field}'"))),
    }
}

pub fn call_base64(field: &str, args: &[Value]) -> Result<Value, RuntimeError> {
    match field {
        "encode" => {
            let is_sec = matches!(args.first(), Some(Value::Secret(_)));
            let input = args.first().map(raw_arg).unwrap_or_default();
            let out = base64_encode(input.as_bytes(), false, true);
            Ok(if is_sec { Value::Secret(out) } else { Value::Text(out) })
        }
        "decode" => {
            let is_sec = matches!(args.first(), Some(Value::Secret(_)));
            let input = args.first().map(raw_arg).unwrap_or_default();
            let bytes = base64_decode(&input, false).map_err(|e| RuntimeError::err("decode_error", e))?;
            let out = String::from_utf8(bytes)
                .map_err(|e| RuntimeError::err("decode_error", format!("Invalid UTF-8: {e}")))?;
            Ok(if is_sec { Value::Secret(out) } else { Value::Text(out) })
        }
        "encode_url" => {
            let is_sec = matches!(args.first(), Some(Value::Secret(_)));
            let input = args.first().map(raw_arg).unwrap_or_default();
            let out = base64_encode(input.as_bytes(), true, false);
            Ok(if is_sec { Value::Secret(out) } else { Value::Text(out) })
        }
        "decode_url" => {
            let is_sec = matches!(args.first(), Some(Value::Secret(_)));
            let input = args.first().map(raw_arg).unwrap_or_default();
            let bytes = base64_decode(&input, true).map_err(|e| RuntimeError::err("decode_error", e))?;
            let out = String::from_utf8(bytes)
                .map_err(|e| RuntimeError::err("decode_error", format!("Invalid UTF-8: {e}")))?;
            Ok(if is_sec { Value::Secret(out) } else { Value::Text(out) })
        }
        "hex_encode" => {
            let is_sec = matches!(args.first(), Some(Value::Secret(_)));
            let input = args.first().map(raw_arg).unwrap_or_default();
            let out = hex_encode(input.as_bytes());
            Ok(if is_sec { Value::Secret(out) } else { Value::Text(out) })
        }
        "hex_decode" => {
            let is_sec = matches!(args.first(), Some(Value::Secret(_)));
            let input = args.first().map(raw_arg).unwrap_or_default();
            let bytes = hex_decode(&input).map_err(|e| RuntimeError::err("decode_error", e))?;
            let out = String::from_utf8(bytes)
                .map_err(|e| RuntimeError::err("decode_error", format!("Invalid UTF-8: {e}")))?;
            Ok(if is_sec { Value::Secret(out) } else { Value::Text(out) })
        }
        _ => Err(RuntimeError::err("undefined", format!("Unknown function 'base64.{field}'"))),
    }
}

pub fn call_uuid(field: &str, args: &[Value]) -> Result<Value, RuntimeError> {
    match field {
        "v4" => Ok(Value::Text(uuid_v4())),
        "is_valid" => {
            let s = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(Value::Bool(is_valid_uuid(&s)))
        }
        _ => Err(RuntimeError::err("undefined", format!("Unknown function 'uuid.{field}'"))),
    }
}

pub fn call_rand(field: &str, args: &[Value]) -> Result<Value, RuntimeError> {
    match field {
        "int" => {
            let (lo, hi) = match (args.first(), args.get(1)) {
                (Some(Value::Int(a)), Some(Value::Int(b))) => (*a, *b),
                (Some(Value::Int(b)), None) => (0, *b),
                _ => return Err(RuntimeError::err("type_error", "`rand.int` expects (min, max) Ints")),
            };
            if hi < lo {
                return Err(RuntimeError::err("value_error", "`rand.int`: max must be >= min"));
            }
            let span = (hi as i128 - lo as i128 + 1) as u64;
            let r = if span == 0 { random_u64() } else { random_u64() % span };
            Ok(Value::Int((lo as i128 + r as i128) as i64))
        }
        "float" => {
            let f = (random_u64() >> 11) as f64 / ((1u64 << 53) as f64);
            Ok(Value::Float(f))
        }
        "bool" => Ok(Value::Bool(random_u64() & 1 == 1)),
        "choice" => match args.first() {
            Some(Value::List(items)) if !items.is_empty() => {
                let idx = (random_u64() as usize) % items.len();
                Ok(items[idx].clone())
            }
            Some(Value::List(_)) => Err(RuntimeError::err("value_error", "`rand.choice` on empty list")),
            _ => Err(RuntimeError::err("type_error", "`rand.choice` expects a List")),
        },
        "shuffle" => match args.first() {
            Some(Value::List(items)) => {
                let mut out = items.clone();
                for i in (1..out.len()).rev() {
                    let j = (random_u64() as usize) % (i + 1);
                    out.swap(i, j);
                }
                Ok(Value::List(out))
            }
            _ => Err(RuntimeError::err("type_error", "`rand.shuffle` expects a List")),
        },
        "uuid" => Ok(Value::Text(uuid_v4())),
        "info" => {
            let mut m = BTreeMap::new();
            m.insert("csprng".to_string(), Value::Bool(cfg!(unix)));
            Ok(Value::Map(m))
        }
        _ => Err(RuntimeError::err("undefined", format!("Unknown function 'rand.{field}'"))),
    }
}
