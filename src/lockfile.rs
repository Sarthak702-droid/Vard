use crate::manifest::{DependencySpec, Manifest};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lockfile {
    pub version: u32,
    pub vard_version: String,
    pub packages: BTreeMap<String, LockedPackage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockedPackage {
    pub name: String,
    pub version: String,
    pub allow: Vec<String>,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

impl Lockfile {
    pub fn from_manifest(manifest: &Manifest) -> Self {
        let mut packages = BTreeMap::new();
        for (name, spec) in &manifest.dependencies {
            let (version, mut allow, source) = match spec {
                DependencySpec::Version(v) => (v.clone(), Vec::new(), None),
                DependencySpec::Detailed(d) => (
                    d.version.clone().unwrap_or_else(|| "0.1.0".to_string()),
                    d.allow.clone(),
                    d.path.clone().or_else(|| d.git.clone()),
                ),
            };
            allow.sort();
            allow.dedup();
            let src_key = source.as_deref().unwrap_or("");
            let canonical = format!("{name}@{version}|source={src_key}|allow={}", allow.join(","));
            let digest = sha256_hex(canonical.as_bytes());
            packages.insert(
                name.clone(),
                LockedPackage {
                    name: name.clone(),
                    version,
                    allow,
                    sha256: digest,
                    source,
                },
            );
        }
        Self {
            version: 1,
            vard_version: manifest.package.vard_version.clone(),
            packages,
        }
    }

    pub fn write_to(&self, path: &Path) -> Result<(), String> {
        let toml_str =
            toml::to_string_pretty(self).map_err(|e| format!("Failed to serialize vard.lock: {e}"))?;
        crate::scaffold::write_file_atomic(path, toml_str.as_bytes())
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("Failed to read '{}': {e}", path.display()))?;
        toml::from_str(&content).map_err(|e| format!("Invalid vard.lock: {e}"))
    }

    pub fn cache_store_dir() -> PathBuf {
        if let Ok(custom) = std::env::var("VARD_HOME") {
            return PathBuf::from(custom).join("cache").join("store").join("v1");
        }
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .unwrap_or_else(|_| ".".to_string());
        PathBuf::from(home)
            .join(".vard")
            .join("cache")
            .join("store")
            .join("v1")
    }

    /// Writes deterministic metadata into the global content-addressed store.
    pub fn populate_cache(&self) -> Result<PathBuf, String> {
        let store = Self::cache_store_dir();
        std::fs::create_dir_all(&store)
            .map_err(|e| format!("Failed to initialize cache store '{}': {e}", store.display()))?;
        for pkg in self.packages.values() {
            let entry = store.join(format!("{}.toml", pkg.sha256));
            if !entry.exists() {
                let meta = toml::to_string_pretty(pkg)
                    .map_err(|e| format!("Failed to serialize cache entry: {e}"))?;
                std::fs::write(&entry, meta)
                    .map_err(|e| format!("Failed to write cache entry: {e}"))?;
            }
        }
        Ok(store)
    }

    /// Verifies that every locked package still matches its manifest capability bounds.
    pub fn verify_against(&self, manifest: &Manifest) -> Vec<String> {
        let expected = Self::from_manifest(manifest);
        let mut mismatches = Vec::new();
        if self.version != expected.version {
            mismatches.push(format!(
                "Lockfile schema version mismatch: lock={} expected={}",
                self.version, expected.version
            ));
        }
        if self.vard_version != expected.vard_version {
            mismatches.push(format!(
                "vard_version drift: lock='{}' manifest='{}'",
                self.vard_version, expected.vard_version
            ));
        }
        for (name, exp_pkg) in &expected.packages {
            match self.packages.get(name) {
                None => mismatches.push(format!("Missing dependency '{name}' in vard.lock")),
                Some(actual) if actual.sha256 != exp_pkg.sha256 => mismatches.push(format!(
                    "Checksum/capability drift for '{name}': lock={} manifest={}",
                    short_hash(&actual.sha256),
                    short_hash(&exp_pkg.sha256)
                )),
                _ => {}
            }
        }
        for name in self.packages.keys() {
            if !expected.packages.contains_key(name) {
                mismatches.push(format!("Extra/stale dependency '{name}' in vard.lock"));
            }
        }
        mismatches
    }
}

/// Pure-Rust FIPS 180-4 SHA-256 implementation (zero external crate overhead).
fn short_hash(s: &str) -> String {
    s.chars().take(12).collect()
}

pub fn sha256_hex(data: &[u8]) -> String {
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

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    // Keep chunks_exact for compatibility with Rust toolchains older than 1.88.
    #[allow(clippy::chunks_exact_to_as_chunks)]
    for chunk in msg.chunks_exact(64) {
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
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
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

    let mut hex = String::with_capacity(64);
    for word in h {
        hex.push_str(&format!("{word:08x}"));
    }
    hex
}
