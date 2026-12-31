use crate::manifest::{DependencySpec, Manifest};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// Maximum single file size allowed when hashing local dependency contents.
const MAX_LOCK_FILE_BYTES: u64 = 8 * 1024 * 1024;
/// Maximum total bytes allowed when hashing a local dependency directory.
const MAX_LOCK_DEP_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum number of files allowed when hashing a local dependency directory.
const MAX_LOCK_DEP_FILES: usize = 1024;
/// Maximum directory depth allowed when hashing a local dependency directory.
const MAX_LOCK_DEP_DEPTH: usize = 32;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lockfile {
    pub version: u32,
    pub vard_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities_allow: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities_sha256: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_sha256: Option<String>,
}

#[derive(Serialize)]
struct CanonicalPackageInput<'a> {
    name: &'a str,
    version: &'a str,
    path: Option<&'a str>,
    git: Option<&'a str>,
    allow: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    content_sha256: Option<&'a str>,
}

#[derive(Serialize)]
struct CanonicalRootCapsInput<'a> {
    vard_version: &'a str,
    allow: &'a [String],
}

fn normalize_allow_list(raw: &[String]) -> Vec<String> {
    let mut allow: Vec<String> = raw
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    allow.sort();
    allow.dedup();
    allow
}

fn format_combined_source(path: Option<&str>, git: Option<&str>) -> Option<String> {
    match (path, git) {
        (Some(p), None) => Some(format!("path:{p}")),
        (None, Some(g)) => Some(format!("git:{g}")),
        (Some(p), Some(g)) => Some(
            serde_json::to_string(&serde_json::json!({ "path": p, "git": g }))
                .unwrap_or_else(|_| format!("path:{p}|git:{g}")),
        ),
        (None, None) => None,
    }
}

fn has_windows_drive_prefix(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn validate_local_dep_rel_path(raw: &str) -> Result<(), String> {
    if raw.is_empty() {
        return Err("Local dependency path must not be empty.".to_string());
    }
    if raw.contains('\0') {
        return Err(format!("Local dependency path '{raw}' contains a NUL byte."));
    }
    if raw.starts_with('/') || raw.starts_with('\\') || Path::new(raw).is_absolute() {
        return Err(format!(
            "Local dependency path '{raw}' must not be an absolute path."
        ));
    }
    if has_windows_drive_prefix(raw) {
        return Err(format!(
            "Local dependency path '{raw}' contains a forbidden drive prefix."
        ));
    }
    if raw.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(format!(
            "Local dependency path '{raw}' contains forbidden parent traversal ('..')."
        ));
    }
    if Path::new(raw).components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return Err(format!(
            "Local dependency path '{raw}' contains forbidden traversal or root component."
        ));
    }
    Ok(())
}

fn read_file_sha256_bounded(path: &Path, remaining_budget: &mut u64) -> Result<String, String> {
    let file = std::fs::File::open(path)
        .map_err(|e| format!("Failed to open '{}': {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed to stat '{}': {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("'{}' is not a regular file.", path.display()));
    }
    let limit = MAX_LOCK_FILE_BYTES.min(*remaining_budget);
    if meta.len() > limit {
        return Err(format!(
            "Local dependency file '{}' exceeds bounded hash size limit ({limit} bytes).",
            path.display()
        ));
    }
    let mut buf = Vec::with_capacity(meta.len().min(limit) as usize);
    file.take(limit + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed to read '{}': {e}", path.display()))?;
    if buf.len() as u64 > limit {
        return Err(format!(
            "Local dependency file '{}' exceeds bounded hash size limit ({limit} bytes).",
            path.display()
        ));
    }
    *remaining_budget = remaining_budget.saturating_sub(buf.len() as u64);
    Ok(sha256_hex(&buf))
}

fn hash_dir_recursive(
    dir: &Path,
    canon_dep_root: &Path,
    depth: usize,
    visited_dirs: &mut BTreeSet<PathBuf>,
    files: &mut BTreeMap<String, String>,
    remaining_budget: &mut u64,
) -> Result<(), String> {
    if depth > MAX_LOCK_DEP_DEPTH {
        return Err(format!(
            "Local dependency directory '{}' exceeds maximum depth ({MAX_LOCK_DEP_DEPTH}).",
            canon_dep_root.display()
        ));
    }
    if !visited_dirs.insert(dir.to_path_buf()) {
        return Ok(());
    }
    let entries = std::fs::read_dir(dir)
        .map_err(|e| format!("Failed to read directory '{}': {e}", dir.display()))?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry =
            entry.map_err(|e| format!("Failed to read entry in '{}': {e}", dir.display()))?;
        paths.push(entry.path());
    }
    paths.sort();

    for path in paths {
        let canon = std::fs::canonicalize(&path)
            .map_err(|e| format!("Failed to canonicalize '{}': {e}", path.display()))?;
        if !canon.starts_with(canon_dep_root) {
            return Err(format!(
                "Local dependency entry '{}' escapes dependency root '{}'.",
                path.display(),
                canon_dep_root.display()
            ));
        }
        if canon.is_dir() {
            hash_dir_recursive(
                &canon,
                canon_dep_root,
                depth + 1,
                visited_dirs,
                files,
                remaining_budget,
            )?;
        } else if canon.is_file() {
            if files.len() >= MAX_LOCK_DEP_FILES {
                return Err(format!(
                    "Local dependency '{}' exceeds maximum file count ({MAX_LOCK_DEP_FILES}).",
                    canon_dep_root.display()
                ));
            }
            let rel = canon
                .strip_prefix(canon_dep_root)
                .map_err(|e| format!("Failed to compute relative path: {e}"))?;
            let rel_key = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let digest = read_file_sha256_bounded(&canon, remaining_budget)?;
            files.insert(rel_key, digest);
        }
    }
    Ok(())
}

fn hash_local_dependency(rel: &str, manifest_dir: &Path) -> Result<Option<String>, String> {
    validate_local_dep_rel_path(rel)?;
    let canon_manifest_dir = std::fs::canonicalize(manifest_dir).map_err(|e| {
        format!(
            "Failed to canonicalize manifest dir '{}': {e}",
            manifest_dir.display()
        )
    })?;
    let candidate = canon_manifest_dir.join(rel);
    match std::fs::symlink_metadata(&candidate) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "Failed to stat local dependency '{}': {e}",
                candidate.display()
            ));
        }
    }
    let canon_target = std::fs::canonicalize(&candidate)
        .map_err(|e| format!("Failed to resolve local dependency '{}': {e}", candidate.display()))?;
    if !canon_target.starts_with(&canon_manifest_dir) {
        return Err(format!(
            "Local dependency '{rel}' escapes manifest directory '{}'.",
            canon_manifest_dir.display()
        ));
    }

    let mut remaining_budget = MAX_LOCK_DEP_TOTAL_BYTES;
    if canon_target.is_file() {
        return Ok(Some(read_file_sha256_bounded(
            &canon_target,
            &mut remaining_budget,
        )?));
    }
    if canon_target.is_dir() {
        let mut visited_dirs = BTreeSet::new();
        let mut files = BTreeMap::new();
        hash_dir_recursive(
            &canon_target,
            &canon_target,
            0,
            &mut visited_dirs,
            &mut files,
            &mut remaining_budget,
        )?;
        let encoded = serde_json::to_string(&files)
            .map_err(|e| format!("Failed to encode local dependency hash map: {e}"))?;
        return Ok(Some(sha256_hex(encoded.as_bytes())));
    }
    Err(format!(
        "Local dependency '{}' is neither a regular file nor a directory.",
        canon_target.display()
    ))
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Lockfile {
    pub fn from_manifest(manifest: &Manifest) -> Self {
        Self::build_from_manifest(manifest, None)
            .expect("building lockfile without manifest_dir cannot fail")
    }

    /// Builds a lockfile anchored to `manifest_dir`, hashing local `path` dependency contents
    /// with bounded reads and canonical directory confinement.
    pub fn from_manifest_at(manifest: &Manifest, manifest_dir: &Path) -> Result<Self, String> {
        Self::build_from_manifest(manifest, Some(manifest_dir))
    }

    fn build_from_manifest(
        manifest: &Manifest,
        manifest_dir: Option<&Path>,
    ) -> Result<Self, String> {
        let root_allow = match &manifest.capabilities {
            Some(caps) => normalize_allow_list(&caps.allow),
            None => Vec::new(),
        };
        let root_canonical = serde_json::to_string(&CanonicalRootCapsInput {
            vard_version: &manifest.package.vard_version,
            allow: &root_allow,
        })
        .map_err(|e| format!("Failed to encode canonical root capabilities: {e}"))?;
        let capabilities_sha256 = sha256_hex(root_canonical.as_bytes());

        let mut packages = BTreeMap::new();
        for (name, spec) in &manifest.dependencies {
            let (version, allow, path, git) = match spec {
                DependencySpec::Version(v) => (v.clone(), Vec::new(), None, None),
                DependencySpec::Detailed(d) => (
                    d.version.clone().unwrap_or_else(|| "0.1.0".to_string()),
                    normalize_allow_list(&d.allow),
                    d.path.clone(),
                    d.git.clone(),
                ),
            };
            let source = format_combined_source(path.as_deref(), git.as_deref());
            let content_sha256 = match (manifest_dir, path.as_deref()) {
                (Some(dir), Some(rel)) => hash_local_dependency(rel, dir)?,
                _ => None,
            };
            let canonical = serde_json::to_string(&CanonicalPackageInput {
                name,
                version: &version,
                path: path.as_deref(),
                git: git.as_deref(),
                allow: &allow,
                content_sha256: content_sha256.as_deref(),
            })
            .map_err(|e| format!("Failed to encode canonical package record for '{name}': {e}"))?;
            let digest = sha256_hex(canonical.as_bytes());
            packages.insert(
                name.clone(),
                LockedPackage {
                    name: name.clone(),
                    version,
                    allow,
                    sha256: digest,
                    source,
                    path,
                    git,
                    content_sha256,
                },
            );
        }

        Ok(Self {
            version: 1,
            vard_version: manifest.package.vard_version.clone(),
            capabilities_allow: Some(root_allow),
            capabilities_sha256: Some(capabilities_sha256),
            packages,
        })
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

    pub fn cache_store_dir() -> Result<PathBuf, String> {
        if let Ok(custom) = std::env::var("VARD_HOME") {
            if !custom.trim().is_empty() {
                return Ok(PathBuf::from(custom).join("cache").join("store").join("v1"));
            }
        }
        let home = std::env::var("HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| std::env::var("USERPROFILE").ok().filter(|s| !s.trim().is_empty()))
            .ok_or_else(|| {
                "Cannot determine cache store directory: VARD_HOME, HOME, and USERPROFILE are unset."
                    .to_string()
            })?;
        Ok(PathBuf::from(home)
            .join(".vard")
            .join("cache")
            .join("store")
            .join("v1"))
    }

    /// Writes deterministic metadata into the global content-addressed store.
    pub fn populate_cache(&self) -> Result<PathBuf, String> {
        let store = Self::cache_store_dir()?;
        std::fs::create_dir_all(&store)
            .map_err(|e| format!("Failed to initialize cache store '{}': {e}", store.display()))?;
        for pkg in self.packages.values() {
            if !is_valid_sha256_hex(&pkg.sha256) {
                return Err(format!(
                    "Invalid sha256 digest '{}' for package '{}': expected 64 lowercase hex characters.",
                    pkg.sha256, pkg.name
                ));
            }
            let entry = store.join(format!("{}.toml", pkg.sha256));
            match std::fs::symlink_metadata(&entry) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                        return Err(format!(
                            "Refusing to overwrite non-regular cache entry '{}'.",
                            entry.display()
                        ));
                    }
                    continue;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(format!(
                        "Failed to inspect cache entry '{}': {e}",
                        entry.display()
                    ));
                }
            }
            let meta = toml::to_string_pretty(pkg)
                .map_err(|e| format!("Failed to serialize cache entry: {e}"))?;
            crate::scaffold::write_file_atomic(&entry, meta.as_bytes())?;
        }
        Ok(store)
    }

    /// Verifies that root capabilities and every locked package field still match `manifest`.
    pub fn verify_against(&self, manifest: &Manifest) -> Vec<String> {
        let expected = Self::from_manifest(manifest);
        self.verify_against_expected(&expected)
    }

    /// Verifies `self` against `manifest` anchored at `manifest_dir`, including local
    /// `path` dependency content hashes.
    pub fn verify_against_at(&self, manifest: &Manifest, manifest_dir: &Path) -> Vec<String> {
        match Self::from_manifest_at(manifest, manifest_dir) {
            Ok(expected) => self.verify_against_expected(&expected),
            Err(e) => vec![format!("Failed to verify local dependencies: {e}")],
        }
    }

    fn verify_against_expected(&self, expected: &Self) -> Vec<String> {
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
        if self.capabilities_allow != expected.capabilities_allow {
            mismatches.push(format!(
                "Root capabilities drift: lock={:?} manifest={:?}",
                self.capabilities_allow, expected.capabilities_allow
            ));
        }
        if self.capabilities_sha256 != expected.capabilities_sha256 {
            mismatches.push(format!(
                "Root capabilities checksum drift: lock={} manifest={}",
                self.capabilities_sha256
                    .as_deref()
                    .map(short_hash)
                    .unwrap_or_else(|| "<missing>".to_string()),
                expected
                    .capabilities_sha256
                    .as_deref()
                    .map(short_hash)
                    .unwrap_or_else(|| "<missing>".to_string()),
            ));
        }
        for (name, exp_pkg) in &expected.packages {
            match self.packages.get(name) {
                None => mismatches.push(format!("Missing dependency '{name}' in vard.lock")),
                Some(actual) => {
                    if actual.name != exp_pkg.name {
                        mismatches.push(format!(
                            "Package name drift for '{name}': lock='{}' manifest='{}'",
                            actual.name, exp_pkg.name
                        ));
                    }
                    if actual.version != exp_pkg.version {
                        mismatches.push(format!(
                            "Package version drift for '{name}': lock='{}' manifest='{}'",
                            actual.version, exp_pkg.version
                        ));
                    }
                    if actual.source != exp_pkg.source {
                        mismatches.push(format!(
                            "Package source drift for '{name}': lock={:?} manifest={:?}",
                            actual.source, exp_pkg.source
                        ));
                    }
                    if actual.path != exp_pkg.path {
                        mismatches.push(format!(
                            "Package path drift for '{name}': lock={:?} manifest={:?}",
                            actual.path, exp_pkg.path
                        ));
                    }
                    if actual.git != exp_pkg.git {
                        mismatches.push(format!(
                            "Package git drift for '{name}': lock={:?} manifest={:?}",
                            actual.git, exp_pkg.git
                        ));
                    }
                    if actual.allow != exp_pkg.allow {
                        mismatches.push(format!(
                            "Package allow drift for '{name}': lock={:?} manifest={:?}",
                            actual.allow, exp_pkg.allow
                        ));
                    }
                    if actual.content_sha256 != exp_pkg.content_sha256 {
                        mismatches.push(format!(
                            "Local dependency content drift for '{name}': lock={:?} manifest={:?}",
                            actual.content_sha256.as_deref().map(short_hash),
                            exp_pkg.content_sha256.as_deref().map(short_hash),
                        ));
                    }
                    if actual.sha256 != exp_pkg.sha256 {
                        mismatches.push(format!(
                            "Checksum/capability drift for '{name}': lock={} manifest={}",
                            short_hash(&actual.sha256),
                            short_hash(&exp_pkg.sha256)
                        ));
                    }
                }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn canonical_hash_avoids_delimiter_collisions() {
        let m1 = Manifest::parse(
            r#"
[package]
name = "app"
version = "0.1.0"
[dependencies]
dep = { version = "1.0.0", allow = ["a,b", "c"] }
"#,
        )
        .unwrap();
        let m2 = Manifest::parse(
            r#"
[package]
name = "app"
version = "0.1.0"
[dependencies]
dep = { version = "1.0.0", allow = ["a", "b,c"] }
"#,
        )
        .unwrap();
        assert_ne!(
            Lockfile::from_manifest(&m1).packages["dep"].sha256,
            Lockfile::from_manifest(&m2).packages["dep"].sha256
        );
    }

    #[test]
    fn tracks_root_capabilities_both_path_and_git_and_trims_allow() {
        let m1 = Manifest::parse(
            r#"
[package]
name = "app"
version = "0.1.0"
[capabilities]
allow = [" env ", "net:api.example.com"]
[dependencies]
dep = { version = "1.0.0", path = "dep", git = "https://example.com/a.git", allow = [" net ", "env"] }
"#,
        )
        .unwrap();
        let m1_norm = Manifest::parse(
            r#"
[package]
name = "app"
version = "0.1.0"
[capabilities]
allow = ["net:api.example.com", "env"]
[dependencies]
dep = { version = "1.0.0", path = "dep", git = "https://example.com/a.git", allow = ["env", "net"] }
"#,
        )
        .unwrap();
        let lock = Lockfile::from_manifest(&m1);
        assert!(lock.verify_against(&m1_norm).is_empty());

        let m_git_changed = Manifest::parse(
            r#"
[package]
name = "app"
version = "0.1.0"
[capabilities]
allow = ["env", "net:api.example.com"]
[dependencies]
dep = { version = "1.0.0", path = "dep", git = "https://evil.example/b.git", allow = ["env", "net"] }
"#,
        )
        .unwrap();
        assert!(!lock.verify_against(&m_git_changed).is_empty());

        let m_root_changed = Manifest::parse(
            r#"
[package]
name = "app"
version = "0.1.0"
[capabilities]
allow = ["env", "net:api.example.com", "files.write"]
[dependencies]
dep = { version = "1.0.0", path = "dep", git = "https://example.com/a.git", allow = ["env", "net"] }
"#,
        )
        .unwrap();
        let drifts = lock.verify_against(&m_root_changed);
        assert!(drifts.iter().any(|d| d.contains("Root capabilities")));
    }

    #[test]
    fn verify_against_checks_all_package_fields() {
        let m = Manifest::parse(
            r#"
[package]
name = "app"
version = "0.1.0"
[dependencies]
dep = { version = "1.0.0", path = "dep", allow = ["env"] }
"#,
        )
        .unwrap();
        let mut lock = Lockfile::from_manifest(&m);
        let pkg = lock.packages.get_mut("dep").unwrap();
        pkg.name = "evil".to_string();
        pkg.version = "9.9.9".to_string();
        pkg.source = Some("evil".to_string());
        pkg.path = Some("other".to_string());
        pkg.git = Some("https://evil.example/r.git".to_string());
        pkg.allow = vec!["net".to_string()];
        let drifts = lock.verify_against(&m);
        assert!(drifts.iter().any(|d| d.contains("name drift")));
        assert!(drifts.iter().any(|d| d.contains("version drift")));
        assert!(drifts.iter().any(|d| d.contains("source drift")));
        assert!(drifts.iter().any(|d| d.contains("path drift")));
        assert!(drifts.iter().any(|d| d.contains("git drift")));
        assert!(drifts.iter().any(|d| d.contains("allow drift")));
    }

    #[test]
    fn from_manifest_at_hashes_local_dependency_contents() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("dep.vd"), "fn a() -> Int:\n    1\n").unwrap();
        let m = Manifest::parse(
            r#"
[package]
name = "app"
version = "0.1.0"
[dependencies]
dep = { path = "dep.vd", allow = [] }
"#,
        )
        .unwrap();
        let lock = Lockfile::from_manifest_at(&m, tmp.path()).unwrap();
        assert!(lock.verify_against_at(&m, tmp.path()).is_empty());

        std::fs::write(tmp.path().join("dep.vd"), "fn a() -> Int:\n    2\n").unwrap();
        let drifts = lock.verify_against_at(&m, tmp.path());
        assert!(drifts.iter().any(|d| d.contains("content drift")));
    }

    #[test]
    fn cache_store_refuses_cwd_fallback_and_rejects_bad_sha256() {
        let _guard = ENV_LOCK.lock().unwrap();
        let prev_vard = std::env::var_os("VARD_HOME");
        let prev_home = std::env::var_os("HOME");
        let prev_user = std::env::var_os("USERPROFILE");

        std::env::remove_var("VARD_HOME");
        std::env::remove_var("HOME");
        std::env::remove_var("USERPROFILE");
        assert!(Lockfile::cache_store_dir().is_err());

        let tmp = tempfile::tempdir().unwrap();
        std::env::set_var("VARD_HOME", tmp.path());
        let m = Manifest::parse(
            r#"
[package]
name = "app"
version = "0.1.0"
[dependencies]
dep = { version = "1.0.0", allow = [] }
"#,
        )
        .unwrap();
        let mut lock = Lockfile::from_manifest(&m);
        lock.packages.get_mut("dep").unwrap().sha256 = "../escape".to_string();
        assert!(lock.populate_cache().is_err());

        // Restore env vars
        if let Some(v) = prev_vard {
            std::env::set_var("VARD_HOME", v);
        } else {
            std::env::remove_var("VARD_HOME");
        }
        if let Some(v) = prev_home {
            std::env::set_var("HOME", v);
        } else {
            std::env::remove_var("HOME");
        }
        if let Some(v) = prev_user {
            std::env::set_var("USERPROFILE", v);
        } else {
            std::env::remove_var("USERPROFILE");
        }
    }
}
