use crate::ast::Capability;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Manifest {
    pub package: PackageInfo,
    #[serde(default)]
    pub capabilities: Option<PackageCapabilities>,
    #[serde(default)]
    pub dependencies: BTreeMap<String, DependencySpec>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PackageInfo {
    pub name: String,
    pub version: String,
    #[serde(default = "default_vard_version")]
    pub vard_version: String,
    #[serde(default)]
    pub entry: Option<String>,
}

fn default_vard_version() -> String {
    "0.1.0".to_string()
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct PackageCapabilities {
    #[serde(default)]
    pub allow: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum DependencySpec {
    Version(String),
    Detailed(DetailedDependency),
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DetailedDependency {
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub git: Option<String>,
    #[serde(default)]
    pub allow: Vec<String>,
}

fn reject_control_chars(value: &str, field: &str) -> Result<(), String> {
    if value
        .chars()
        .any(|c| c.is_ascii_control() || c.is_control())
    {
        return Err(format!(
            "Invalid control character or NUL byte in manifest field '{field}'"
        ));
    }
    Ok(())
}

/// Parsed capability policy enforced by the checker and runtime Capability Arbiter.
#[derive(Debug, Clone, Default)]
pub struct CapabilityPolicy {
    /// If Some, restricts allowed top-level capabilities to this set.
    pub allowed_caps: Option<BTreeSet<Capability>>,
    /// If non-empty, outbound `net` calls are restricted to these hostnames.
    pub allowed_net_hosts: BTreeSet<String>,
    /// True if `net` was explicitly restricted with host scopes (e.g. `net:api.stripe.com`).
    pub net_host_restricted: bool,
    /// Optional directory confinement roots for `files.read:<dir>`.
    pub allowed_read_paths: Vec<PathBuf>,
    pub files_read_restricted: bool,
    /// Optional directory confinement roots for `files.write:<dir>`.
    pub allowed_write_paths: Vec<PathBuf>,
    pub files_write_restricted: bool,
}

impl CapabilityPolicy {
    pub fn unrestricted() -> Self {
        Self::default()
    }

    pub fn from_allow_list(rules: &[String]) -> Result<Self, String> {
        Self::from_allow_list_with_base(rules, None)
    }

    pub fn from_allow_list_with_base(
        rules: &[String],
        base_dir: Option<&Path>,
    ) -> Result<Self, String> {
        let mut allowed_caps = BTreeSet::new();
        let mut allowed_net_hosts = BTreeSet::new();
        let mut net_host_restricted = false;
        let mut bare_net = false;
        let mut allowed_read_paths = Vec::new();
        let mut files_read_restricted = false;
        let mut bare_files_read = false;
        let mut allowed_write_paths = Vec::new();
        let mut files_write_restricted = false;
        let mut bare_files_write = false;

        for rule in rules {
            // Check raw rule before trimming so \t, \r, \n, \0, etc. are rejected.
            reject_control_chars(rule, "allow")?;
            let trimmed = rule.trim();
            if let Some(host) = trimmed.strip_prefix("net:") {
                let normalized = validate_net_host_rule(host)?;
                allowed_caps.insert(Capability::Net);
                allowed_net_hosts.insert(normalized);
                net_host_restricted = true;
            } else if let Some(dir) = trimmed.strip_prefix("files.read:") {
                if dir.is_empty() {
                    return Err("Empty path in 'files.read:' capability rule".to_string());
                }
                reject_control_chars(dir, "files.read")?;
                allowed_caps.insert(Capability::FilesRead);
                allowed_read_paths.push(resolve_policy_root(Path::new(dir), base_dir));
                files_read_restricted = true;
            } else if let Some(dir) = trimmed.strip_prefix("files.write:") {
                if dir.is_empty() {
                    return Err("Empty path in 'files.write:' capability rule".to_string());
                }
                reject_control_chars(dir, "files.write")?;
                allowed_caps.insert(Capability::FilesWrite);
                allowed_write_paths.push(resolve_policy_root(Path::new(dir), base_dir));
                files_write_restricted = true;
            } else if let Some(cap) = Capability::from_dotted(trimmed) {
                match cap {
                    Capability::Net => bare_net = true,
                    Capability::FilesRead => bare_files_read = true,
                    Capability::FilesWrite => bare_files_write = true,
                    _ => {}
                }
                allowed_caps.insert(cap);
            } else {
                return Err(format!(
                    "Unknown capability rule '{trimmed}' in vard.toml (valid: net, net:<host>, files.read, files.read:<dir>, files.write, files.write:<dir>, env)"
                ));
            }
        }

        if bare_net && net_host_restricted {
            return Err(
                "Ambiguous capability policy: do not mix bare 'net' with scoped 'net:<host>' rules"
                    .to_string(),
            );
        }
        if bare_files_read && files_read_restricted {
            return Err(
                "Ambiguous capability policy: do not mix bare 'files.read' with scoped 'files.read:<dir>' rules"
                    .to_string(),
            );
        }
        if bare_files_write && files_write_restricted {
            return Err(
                "Ambiguous capability policy: do not mix bare 'files.write' with scoped 'files.write:<dir>' rules"
                    .to_string(),
            );
        }

        Ok(Self {
            allowed_caps: Some(allowed_caps),
            allowed_net_hosts,
            net_host_restricted,
            allowed_read_paths,
            files_read_restricted,
            allowed_write_paths,
            files_write_restricted,
        })
    }

    pub fn permits(&self, cap: Capability) -> bool {
        match &self.allowed_caps {
            None => true,
            Some(set) => set.contains(&cap),
        }
    }

    pub fn is_net_host_restricted(&self) -> bool {
        self.net_host_restricted && !self.allowed_net_hosts.contains("*")
    }

    /// Returns true only when `host` is a loopback/IP literal explicitly listed
    /// in a scoped `net:<host>` rule (e.g. `net:127.0.0.1`, `net:localhost`, `net:::1`).
    pub fn allows_explicit_local_host(&self, host: &str) -> bool {
        if !self.net_host_restricted {
            return false;
        }
        let target = normalize_host(host);
        if target == "localhost" {
            return self.allowed_net_hosts.contains("localhost");
        }
        if target.parse::<std::net::IpAddr>().is_ok() {
            return self.allowed_net_hosts.contains(&target);
        }
        false
    }

    pub fn permits_host(&self, host: &str) -> bool {
        if !self.permits(Capability::Net) {
            return false;
        }
        if !self.net_host_restricted {
            return true;
        }
        let target = normalize_host(host);
        if target.is_empty()
            || target.chars().any(|c| c.is_control() || c.is_whitespace())
            || target.contains(['/', '\\', '@', '?', '#'])
        {
            return false;
        }
        self.allowed_net_hosts.iter().any(|allowed| {
            if allowed == "*" {
                return true;
            }
            if target == *allowed {
                return true;
            }
            if let Some(suffix) = allowed.strip_prefix("*.") {
                let dot_suffix = format!(".{suffix}");
                return target.ends_with(&dot_suffix) && target.len() > dot_suffix.len();
            }
            false
        })
    }

    /// Validates an HTTP/HTTPS URL against capability, host scope, default port,
    /// and restricted-IP checks (while permitting explicit local hosts like `net:127.0.0.1`).
    pub fn permits_url(&self, raw_url: &str) -> Result<url::Url, String> {
        if !self.permits(Capability::Net) {
            return Err("Network capability 'net' is denied by vard.toml".to_string());
        }
        let parsed = parse_http_url(raw_url)?;
        let host = normalize_host(
            parsed
                .host_str()
                .ok_or_else(|| format!("URL '{raw_url}' is missing a host"))?,
        );
        if !self.permits_host(&host) {
            return Err(format!("Access to host '{host}' is denied by scoped net policy"));
        }
        let explicit_local = self.allows_explicit_local_host(&host);
        let default_port = match parsed.scheme() {
            "https" => 443,
            "http" => 80,
            other => return Err(format!("Unsupported URL scheme '{other}'")),
        };
        if let Some(port) = parsed.port() {
            if port != default_port && !explicit_local {
                return Err(format!(
                    "Access to non-standard port {port} on '{host}' is denied by net policy"
                ));
            }
        }
        if !explicit_local {
            if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                if is_restricted_ip(ip) {
                    return Err(format!("Access to restricted IP '{ip}' is denied"));
                }
            }
        }
        Ok(parsed)
    }

    /// Validates a redirect target URL, refusing HTTPS-to-HTTP protocol downgrades
    /// in addition to all `permits_url` checks.
    pub fn permits_redirect(&self, from_url: &str, to_url: &str) -> Result<url::Url, String> {
        let from = parse_http_url(from_url)?;
        let to = self.permits_url(to_url)?;
        if from.scheme() == "https" && to.scheme() == "http" {
            return Err(format!(
                "Refusing HTTPS-to-HTTP redirect downgrade from '{from_url}' to '{to_url}'"
            ));
        }
        Ok(to)
    }

    /// Confines filesystem operations to scoped directory roots when specified
    /// (`files.read:<dir>` or `files.write:<dir>`), blocking `..` traversal and
    /// symlinks resolving outside allowed roots.
    pub fn permits_path(&self, cap: Capability, raw_path: &str) -> bool {
        self.resolve_permitted_path(cap, raw_path).is_some()
    }

    /// Validates `raw_path` against scoped `files.read:<dir>` / `files.write:<dir>` rules
    /// and returns the resolved symlink-free path for immediate use (minimizing TOCTOU).
    pub fn resolve_permitted_path(&self, cap: Capability, raw_path: &str) -> Option<PathBuf> {
        if !self.permits(cap) {
            return None;
        }
        let (restricted, roots) = match cap {
            Capability::FilesRead => (self.files_read_restricted, &self.allowed_read_paths),
            Capability::FilesWrite => (self.files_write_restricted, &self.allowed_write_paths),
            _ => return Some(PathBuf::from(raw_path)),
        };
        let target = resolve_target_path(Path::new(raw_path))?;
        if !restricted {
            return Some(target);
        }
        if roots.iter().any(|root| target.starts_with(root)) {
            Some(target)
        } else {
            None
        }
    }

    /// Validates `raw_path` for deletion without dereferencing a trailing symlink so
    /// `files.delete` removes the link entry itself while confining the parent directory
    /// to allowed roots.
    pub fn resolve_permitted_delete_path(&self, cap: Capability, raw_path: &str) -> Option<PathBuf> {
        if !self.permits(cap) {
            return None;
        }
        let (restricted, roots) = match cap {
            Capability::FilesRead => (self.files_read_restricted, &self.allowed_read_paths),
            Capability::FilesWrite => (self.files_write_restricted, &self.allowed_write_paths),
            _ => return Some(PathBuf::from(raw_path)),
        };
        let p = Path::new(raw_path);
        let abs = if p.is_absolute() {
            p.to_path_buf()
        } else {
            std::env::current_dir().ok()?.join(p)
        };
        let file_name = match abs.components().next_back()? {
            Component::Normal(name) => name.to_os_string(),
            _ => return None,
        };
        let parent = abs.parent()?;
        let resolved_parent = resolve_target_path(parent)?;
        let candidate = resolved_parent.join(file_name);
        if !restricted || roots.iter().any(|root| candidate.starts_with(root)) {
            Some(candidate)
        } else {
            None
        }
    }
}

fn resolve_policy_root(p: &Path, base_dir: Option<&Path>) -> PathBuf {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else if let Some(base) = base_dir.filter(|b| !b.as_os_str().is_empty()) {
        base.join(p)
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(p)
    };
    if let Ok(canon) = std::fs::canonicalize(&abs) {
        return canon;
    }
    resolve_with_symlinks(&abs).unwrap_or_else(|| canonicalize_existing_prefix(&abs))
}

/// Canonicalizes the deepest existing prefix of `path` and re-appends any
/// non-existent tail components so Windows 8.3 short names (e.g. `RUNNER~1`),
/// casing, and extended-length prefixes (`\\?\`) match identically between
/// policy roots and resolved target paths.
fn canonicalize_existing_prefix(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    let mut suffix = Vec::new();
    let mut cur = path;
    while let Some(name) = cur.file_name() {
        suffix.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent.as_os_str().is_empty() {
            break;
        }
        cur = parent;
        if let Ok(canon) = std::fs::canonicalize(cur) {
            let mut out = canon;
            for seg in suffix.into_iter().rev() {
                out.push(seg);
            }
            return normalize_lexical(&out);
        }
    }
    normalize_lexical(path)
}

const MAX_SYMLINK_HOPS: usize = 40;

enum OwnedComponent {
    Prefix(OsString),
    RootDir(OsString),
    CurDir,
    ParentDir,
    Normal(OsString),
}

impl OwnedComponent {
    fn from_component(c: Component<'_>) -> Self {
        match c {
            Component::Prefix(p) => Self::Prefix(p.as_os_str().to_os_string()),
            Component::RootDir => Self::RootDir(c.as_os_str().to_os_string()),
            Component::CurDir => Self::CurDir,
            Component::ParentDir => Self::ParentDir,
            Component::Normal(s) => Self::Normal(s.to_os_string()),
        }
    }
}

/// Resolves `p` without blindly treating dangling symlinks as non-existent plain files.
/// Any symlink component (including dangling tail symlinks) is dereferenced incrementally
/// before evaluating subsequent `..` segments, up to `MAX_SYMLINK_HOPS`.
fn resolve_target_path(p: &Path) -> Option<PathBuf> {
    let start = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(p)
    };
    resolve_with_symlinks(&start)
}

/// Walks path components incrementally WITHOUT calling `normalize_lexical` first so
/// POSIX `symlink/..` resolves relative to the symlink's target, not its parent.
fn resolve_with_symlinks(path: &Path) -> Option<PathBuf> {
    let mut resolved = PathBuf::new();
    let mut pending: VecDeque<OwnedComponent> = path
        .components()
        .map(OwnedComponent::from_component)
        .collect();
    let mut hops = 0usize;

    while let Some(comp) = pending.pop_front() {
        match comp {
            OwnedComponent::Prefix(p) => resolved.push(p),
            OwnedComponent::RootDir(r) => resolved.push(r),
            OwnedComponent::CurDir => {}
            OwnedComponent::ParentDir => {
                resolved.pop();
            }
            OwnedComponent::Normal(seg) => {
                resolved.push(seg);
                match std::fs::symlink_metadata(&resolved) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        hops += 1;
                        if hops > MAX_SYMLINK_HOPS {
                            return None;
                        }
                        let link_target = std::fs::read_link(&resolved).ok()?;
                        if link_target.is_absolute() {
                            resolved.clear();
                        } else {
                            // Remove the symlink entry itself so relative targets resolve
                            // against the symlink's containing directory.
                            resolved.pop();
                        }
                        let target_comps: Vec<OwnedComponent> = link_target
                            .components()
                            .map(OwnedComponent::from_component)
                            .collect();
                        for tc in target_comps.into_iter().rev() {
                            pending.push_front(tc);
                        }
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return None,
                }
            }
        }
    }

    Some(canonicalize_existing_prefix(&resolved))
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

impl Manifest {
    pub fn load(path: &Path) -> Result<Self, String> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("Failed to read '{}': {e}", path.display()))?;
        Self::parse(&content)
    }

    pub fn parse(toml_str: &str) -> Result<Self, String> {
        let manifest: Self =
            toml::from_str(toml_str).map_err(|e| format!("Invalid vard.toml: {e}"))?;
        manifest.validate()?;
        Ok(manifest)
    }

    fn validate(&self) -> Result<(), String> {
        reject_control_chars(&self.package.name, "package.name")?;
        reject_control_chars(&self.package.version, "package.version")?;
        reject_control_chars(&self.package.vard_version, "package.vard_version")?;
        if let Some(entry) = &self.package.entry {
            reject_control_chars(entry, "package.entry")?;
        }
        if let Some(caps) = &self.capabilities {
            for rule in &caps.allow {
                reject_control_chars(rule, "capabilities.allow")?;
            }
        }
        for (dep_name, spec) in &self.dependencies {
            reject_control_chars(dep_name, "dependencies")?;
            match spec {
                DependencySpec::Version(v) => {
                    reject_control_chars(v, &format!("dependencies.{dep_name}.version"))?;
                }
                DependencySpec::Detailed(d) => {
                    if let Some(v) = &d.version {
                        reject_control_chars(v, &format!("dependencies.{dep_name}.version"))?;
                    }
                    if let Some(p) = &d.path {
                        reject_control_chars(p, &format!("dependencies.{dep_name}.path"))?;
                    }
                    if let Some(g) = &d.git {
                        reject_control_chars(g, &format!("dependencies.{dep_name}.git"))?;
                    }
                    for rule in &d.allow {
                        reject_control_chars(rule, &format!("dependencies.{dep_name}.allow"))?;
                    }
                }
            }
        }
        Ok(())
    }

    pub fn find_upward(start: &Path) -> Result<Option<(PathBuf, Self)>, String> {
        let abs_start = if start.is_absolute() {
            start.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|e| format!("Failed to determine current directory: {e}"))?
                .join(start)
        };
        let canon_start = match std::fs::canonicalize(&abs_start) {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                canonicalize_existing_prefix(&abs_start)
            }
            Err(e) => {
                return Err(format!(
                    "Failed to canonicalize starting path '{}': {e}",
                    abs_start.display()
                ));
            }
        };
        let mut dir = match std::fs::symlink_metadata(&canon_start) {
            Ok(meta) if meta.is_dir() => canon_start,
            Ok(_) => match canon_start.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
                _ => return Ok(None),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if canon_start.extension().is_some() {
                    match canon_start.parent() {
                        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
                        _ => return Ok(None),
                    }
                } else {
                    canon_start
                }
            }
            Err(e) => {
                return Err(format!(
                    "Failed to inspect starting path '{}': {e}",
                    canon_start.display()
                ));
            }
        };
        loop {
            let candidate = dir.join("vard.toml");
            match std::fs::symlink_metadata(&candidate) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        let target_meta = std::fs::metadata(&candidate).map_err(|e| {
                            format!(
                                "Broken or unreadable manifest symlink '{}': {e}",
                                candidate.display()
                            )
                        })?;
                        if !target_meta.is_file() {
                            return Err(format!(
                                "Manifest symlink '{}' does not point to a regular file",
                                candidate.display()
                            ));
                        }
                    } else if !meta.is_file() {
                        return Err(format!(
                            "Expected '{}' to be a regular file, not a directory or special entry",
                            candidate.display()
                        ));
                    }
                    let manifest = Self::load(&candidate)?;
                    return Ok(Some((candidate, manifest)));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(format!(
                        "Failed to inspect manifest candidate '{}': {e}",
                        candidate.display()
                    ));
                }
            }
            if !dir.pop() {
                return Ok(None);
            }
        }
    }

    pub fn policy(&self) -> Result<CapabilityPolicy, String> {
        self.policy_at(None)
    }

    pub fn policy_at(&self, base_dir: Option<&Path>) -> Result<CapabilityPolicy, String> {
        match &self.capabilities {
            Some(caps) => CapabilityPolicy::from_allow_list_with_base(&caps.allow, base_dir),
            None => CapabilityPolicy::from_allow_list(&[]),
        }
    }

    pub fn dependency_policy(&self, pkg: &str) -> Result<Option<CapabilityPolicy>, String> {
        self.dependency_policy_at(pkg, None)
    }

    pub fn dependency_policy_at(
        &self,
        pkg: &str,
        base_dir: Option<&Path>,
    ) -> Result<Option<CapabilityPolicy>, String> {
        let Some(spec) = self.dependencies.get(pkg) else {
            return Ok(None);
        };
        match spec {
            DependencySpec::Version(_) => Ok(Some(CapabilityPolicy::from_allow_list(&[])?)),
            DependencySpec::Detailed(d) => {
                Ok(Some(CapabilityPolicy::from_allow_list_with_base(&d.allow, base_dir)?))
            }
        }
    }

    pub fn is_elevated_capability_rule(rule: &str) -> bool {
        let trimmed = rule.trim();
        if matches!(trimmed, "files.write" | "net" | "env") {
            return true;
        }
        if let Some(host) = trimmed.strip_prefix("net:") {
            let h = host.trim();
            return h == "*" || h == "*.*" || h.starts_with("*.");
        }
        if let Some(dir) = trimmed
            .strip_prefix("files.write:")
            .or_else(|| trimmed.strip_prefix("files.read:"))
        {
            let d = dir.trim();
            let stripped = d.trim_end_matches(['/', '\\']);
            let is_write = trimmed.starts_with("files.write:");
            let normalized = normalize_lexical(Path::new(d));
            let norm_str = normalized.to_string_lossy();
            let norm_is_cwd_or_parent =
                norm_str.is_empty() || norm_str == "." || norm_str == "..";
            return d == "/*"
                || stripped == "/*"
                || d == "*"
                || stripped.is_empty()
                || (stripped.len() == 2
                    && stripped.as_bytes()[0].is_ascii_alphabetic()
                    && stripped.as_bytes()[1] == b':')
                || (is_write
                    && (stripped == "." || stripped == ".." || norm_is_cwd_or_parent));
        }
        false
    }

    pub fn format_nutrition_label(name: &str, version: &str, allow: &[String]) -> String {
        fn pad_chars(text: &str, width: usize) -> String {
            let count = text.chars().count();
            if count >= width {
                text.to_string()
            } else {
                format!("{text}{}", " ".repeat(width - count))
            }
        }

        fn wrap_chars(text: &str, width: usize) -> Vec<String> {
            let chars: Vec<char> = text.chars().collect();
            if chars.is_empty() {
                return vec![String::new()];
            }
            chars
                .chunks(width.max(1))
                .map(|c| c.iter().collect())
                .collect()
        }

        const MIN_INNER: usize = 46;
        const TITLE_PREFIX_LEN: usize = 28; // " SECURITY NUTRITION LABEL: " (27) + trailing " " (1)
        const LABEL_PREFIX_LEN: usize = 17; // " Capabilities : " (16) + trailing " " (1)
        const MAX_AUTO_VAL_WIDTH: usize = 60;

        let title = format!("{name}@{version}");
        let title_len = title.chars().count();
        let max_rule_len = allow.iter().map(|r| r.chars().count()).max().unwrap_or(0);
        let desired_val_width = max_rule_len.clamp(29, MAX_AUTO_VAL_WIDTH);
        let inner = MIN_INNER
            .max(TITLE_PREFIX_LEN + title_len)
            .max(LABEL_PREFIX_LEN + desired_val_width);
        let title_width = inner - TITLE_PREFIX_LEN;
        let val_width = inner - LABEL_PREFIX_LEN;

        let border = "─".repeat(inner);
        let mut out = String::new();
        out.push_str(&format!("┌{border}┐\n"));
        out.push_str(&format!(
            "│ SECURITY NUTRITION LABEL: {} │\n",
            pad_chars(&title, title_width)
        ));
        out.push_str(&format!("├{border}┤\n"));
        if allow.is_empty() {
            out.push_str(&format!(
                "│ Capabilities : {} │\n",
                pad_chars("NONE (pure / zero-trust)", val_width)
            ));
            out.push_str(&format!(
                "│ Risk Level   : {} │\n",
                pad_chars("LOW", val_width)
            ));
        } else {
            let mut first = true;
            for rule in allow {
                for chunk in wrap_chars(rule, val_width) {
                    if first {
                        out.push_str(&format!(
                            "│ Capabilities : {} │\n",
                            pad_chars(&chunk, val_width)
                        ));
                        first = false;
                    } else {
                        out.push_str(&format!(
                            "│                {} │\n",
                            pad_chars(&chunk, val_width)
                        ));
                    }
                }
            }
            let risk = if allow.iter().any(|c| Self::is_elevated_capability_rule(c)) {
                "ELEVATED"
            } else {
                "SCOPED"
            };
            out.push_str(&format!(
                "│ Risk Level   : {} │\n",
                pad_chars(risk, val_width)
            ));
        }
        out.push_str(&format!("└{border}┘\n"));
        out
    }

    pub fn render_toml(&self) -> Result<String, String> {
        toml::to_string_pretty(self).map_err(|e| format!("Failed to serialize vard.toml: {e}"))
    }
}

fn normalize_host(host: &str) -> String {
    let trimmed = host.trim().trim_end_matches('.');
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if let Ok(v6) = inner.parse::<std::net::Ipv6Addr>() {
            return v6.to_string();
        }
        // Preserve brackets on non-IPv6 inputs so malformed bracketed hosts never match plain names.
        return trimmed.to_ascii_lowercase();
    }
    if let Ok(v6) = trimmed.parse::<std::net::Ipv6Addr>() {
        return v6.to_string();
    }
    if let Ok(v4) = trimmed.parse::<std::net::Ipv4Addr>() {
        return v4.to_string();
    }
    trimmed.to_ascii_lowercase()
}

fn validate_hostname_labels(host: &str) -> Result<(), String> {
    if host.is_empty() || host.len() > 253 {
        return Err(format!("Invalid host '{host}' in 'net:' capability rule"));
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(format!(
                "Invalid host label '{label}' in 'net:{host}' capability rule"
            ));
        }
    }
    Ok(())
}

pub fn validate_net_host_rule(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("Empty host in 'net:' capability rule".to_string());
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control())
        || raw.contains(['/', '\\', '?', '#', '@'])
    {
        return Err(format!("Invalid characters in 'net:{raw}' capability rule"));
    }
    if raw.ends_with("..") {
        return Err(format!("Invalid trailing dots in 'net:{raw}' capability rule"));
    }
    let lowered = raw.to_ascii_lowercase();
    let trimmed_dot = lowered.strip_suffix('.').unwrap_or(&lowered);
    if lowered == "*." || trimmed_dot == "*." {
        return Err(format!("Invalid wildcard host rule 'net:{raw}'"));
    }
    if raw == "*" {
        return Ok("*".to_string());
    }
    // Brackets are only permitted around valid IPv6 literals.
    if trimmed_dot.contains(['[', ']']) {
        let Some(inner) = trimmed_dot
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
        else {
            return Err(format!(
                "Invalid bracketed host in 'net:{raw}' capability rule"
            ));
        };
        if inner.contains(['[', ']']) {
            return Err(format!(
                "Invalid bracketed host in 'net:{raw}' capability rule"
            ));
        }
        let Ok(v6) = inner.parse::<std::net::Ipv6Addr>() else {
            return Err(format!(
                "Invalid bracketed host in 'net:{raw}' capability rule: brackets are only allowed for IPv6 literals"
            ));
        };
        return Ok(v6.to_string());
    }
    let normalized = normalize_host(trimmed_dot);
    if let Some(rest) = normalized.strip_prefix("*.") {
        if rest.is_empty() || rest.contains('*') {
            return Err(format!("Invalid wildcard host rule 'net:{raw}'"));
        }
        validate_hostname_labels(rest)?;
        return Ok(format!("*.{rest}"));
    }
    if normalized.contains('*') {
        return Err(format!("Invalid wildcard placement in 'net:{raw}'"));
    }
    if let Ok(ip) = normalized.parse::<std::net::IpAddr>() {
        return Ok(ip.to_string());
    }
    if normalized.contains(':') {
        return Err(format!(
            "Invalid host/port syntax in 'net:{raw}' capability rule"
        ));
    }
    validate_hostname_labels(&normalized)?;
    Ok(normalized)
}

pub fn parse_http_url(raw: &str) -> Result<url::Url, String> {
    if raw.is_empty() {
        return Err("URL must not be empty".to_string());
    }
    if raw.chars().any(|c| c.is_control()) {
        return Err("URL contains control characters".to_string());
    }
    if raw.contains('\\') {
        return Err("URL must not contain backslashes".to_string());
    }
    let parsed = url::Url::parse(raw).map_err(|e| format!("Invalid URL '{raw}': {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "Unsupported URL scheme '{}': only http and https are allowed",
            parsed.scheme()
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("URL userinfo is not permitted".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| format!("URL '{raw}' is missing a host"))?;
    if normalize_host(host).is_empty() {
        return Err(format!("URL '{raw}' has an empty host"));
    }
    Ok(parsed)
}

pub fn extract_url_host(url: &str) -> Option<String> {
    let parsed = parse_http_url(url).ok()?;
    let host = normalize_host(parsed.host_str()?);
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

pub fn is_restricted_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback() // 127.0.0.0/8
                || v4.is_private() // 10/8, 172.16/12, 192.168/16
                || v4.is_link_local() // 169.254.0.0/16
                || v4.is_unspecified() // 0.0.0.0
                || v4.is_broadcast() // 255.255.255.255
                || v4.is_multicast() // 224.0.0.0/4
                || o[0] == 0 // 0.0.0.0/8 ("this network")
                || (o[0] == 100 && (64..=127).contains(&o[1])) // 100.64.0.0/10 (CGNAT / Alibaba 100.100.100.200)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 (IETF protocol assignments)
                || (o[0] == 192 && o[1] == 0 && o[2] == 2) // 192.0.2.0/24 (TEST-NET-1)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 (benchmarking)
                || (o[0] == 198 && o[1] == 51 && o[2] == 100) // 198.51.100.0/24 (TEST-NET-2)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113) // 203.0.113.0/24 (TEST-NET-3)
                || o[0] >= 240 // 240.0.0.0/4 (reserved for future use)
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_restricted_ip(std::net::IpAddr::V4(v4));
            }
            let seg = v6.segments();
            v6.is_loopback() // ::1
                || v6.is_unspecified() // ::
                || v6.is_multicast() // ff00::/8
                || seg[..6] == [0, 0, 0, 0, 0, 0] // ::/96 (IPv4-compatible)
                || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0]) // 64:ff9b::/96 (NAT64 well-known)
                || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001) // 64:ff9b:1::/48 (NAT64 local-use)
                || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0) // 100::/64 (discard-only)
                || (seg[0] == 0x2001 && seg[1] == 0x0000) // 2001::/32 (Teredo)
                || (seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0x0000) // 2001:2::/48 (benchmarking)
                || (seg[0] == 0x2001 && seg[1] == 0x0db8) // 2001:db8::/32 (documentation)
                || seg[0] == 0x2002 // 2002::/16 (6to4)
                || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 (unique local)
                || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 (link-local)
                || (seg[0] & 0xffc0) == 0xfec0 // fec0::/10 (deprecated site-local)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn blocks_all_rfc6890_and_ipv6_special_ranges() {
        for restricted in [
            "0.0.0.0",
            "0.1.2.3",
            "100.64.0.1",
            "100.100.100.200",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.169.254",
            "192.0.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::127.0.0.1",
            "::169.254.169.254",
            "::ffff:100.100.100.200",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::1",
            "100::1",
            "2001::1",
            "2001:2::1",
            "2001:db8::1",
            "2002:7f00:1::",
            "fc00::1",
            "fe80::1",
            "fec0::1",
        ] {
            let ip: IpAddr = restricted.parse().unwrap();
            assert!(is_restricted_ip(ip), "expected {ip} to be restricted");
        }

        for public in ["1.1.1.1", "8.8.8.8", "100.63.255.255", "100.128.0.1", "2606:4700:4700::1111"] {
            let ip: IpAddr = public.parse().unwrap();
            assert!(!is_restricted_ip(ip), "expected {ip} to be public");
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlink_parent_traversal_resolves_against_target() {
        let root = tempfile::tempdir().unwrap();
        let allowed = root.path().join("allowed");
        let etc_like = root.path().join("etc");
        let etc_sub = etc_like.join("subdir");
        std::fs::create_dir_all(&allowed).unwrap();
        std::fs::create_dir_all(&etc_sub).unwrap();
        let secret = etc_like.join("passwd");
        std::fs::write(&secret, "root:x:0:0").unwrap();
        std::fs::write(allowed.join("passwd"), "harmless").unwrap();

        let link = allowed.join("link");
        std::os::unix::fs::symlink(&etc_sub, &link).unwrap();

        let policy =
            CapabilityPolicy::from_allow_list(&[format!("files.read:{}", allowed.display())])
                .unwrap();

        let escape_path = format!("{}/link/../passwd", allowed.display());
        assert!(
            !policy.permits_path(Capability::FilesRead, &escape_path),
            "symlink/../passwd must resolve to etc/passwd and be denied"
        );
        assert!(policy.resolve_permitted_path(Capability::FilesRead, &escape_path).is_none());
    }

    #[test]
    fn rejects_bracketed_non_ipv6_canonicalizes_ipv6_and_mixed_net() {
        assert!(validate_net_host_rule("[example.com]").is_err());
        assert!(validate_net_host_rule("[127.0.0.1]").is_err());
        assert!(validate_net_host_rule("[::1").is_err());
        assert_eq!(validate_net_host_rule("0:0:0:0:0:0:0:1").unwrap(), "::1");
        assert_eq!(validate_net_host_rule("[0:0:0:0:0:0:0:1]").unwrap(), "::1");
        assert!(CapabilityPolicy::from_allow_list(&[
            "net".to_string(),
            "net:api.stripe.com".to_string()
        ])
        .is_err());

        let policy = CapabilityPolicy::from_allow_list(&["net:api.stripe.com".to_string()]).unwrap();
        assert!(policy
            .permits_redirect("https://api.stripe.com/a", "http://api.stripe.com/b")
            .is_err());
        assert!(policy
            .permits_redirect("https://api.stripe.com/a", "https://api.stripe.com/b")
            .is_ok());

        let net_all = CapabilityPolicy::from_allow_list(&["net".to_string()]).unwrap();
        assert!(!net_all.allows_explicit_local_host("127.0.0.1"));
        assert!(!net_all.allows_explicit_local_host("169.254.169.254"));
    }

    #[test]
    fn nutrition_label_never_truncates_and_elevated_normalizes_slashes() {
        assert!(Manifest::is_elevated_capability_rule("files.write:./"));
        assert!(Manifest::is_elevated_capability_rule("files.write:../"));
        assert!(Manifest::is_elevated_capability_rule("files.write:.\\"));
        assert!(Manifest::is_elevated_capability_rule("files.write:..\\"));
        assert!(Manifest::is_elevated_capability_rule("files.write:./."));
        assert!(Manifest::is_elevated_capability_rule("files.write:./.."));
        assert!(Manifest::is_elevated_capability_rule("files.write:out/.."));
        assert!(!Manifest::is_elevated_capability_rule("files.write:./out/"));

        let rules = vec![
            "net:api.stripe.com".to_string(),
            "files.read:/very/deeply/nested/path/that/exceeds/twenty/nine/chars/for/sure".to_string(),
            "files.write:./outputs".to_string(),
        ];
        let label = Manifest::format_nutrition_label("my_pkg", "1.2.3", &rules);
        assert!(!label.contains("..."), "label must not truncate:\n{label}");
        for rule in &rules {
            let flattened: String = label
                .lines()
                .map(|l| l.trim_matches(['│', ' ']))
                .collect::<Vec<_>>()
                .join("");
            assert!(
                flattened.contains(rule),
                "expected full rule '{rule}' in:\n{label}"
            );
        }
        let widths: Vec<usize> = label.lines().map(|l| l.chars().count()).collect();
        assert!(
            widths.iter().all(|&w| w == widths[0]),
            "expected uniform box widths, got {widths:?} in:\n{label}"
        );
    }

    #[test]
    fn rejects_control_chars_in_manifest_and_rules() {
        for bad in [
            "files.read:./data\0",
            "files.write:./out\n",
            "net:api.stripe.com\r",
            "\tnet",
            "env\x7f",
        ] {
            assert!(
                CapabilityPolicy::from_allow_list(&[bad.to_string()]).is_err(),
                "expected error for control char rule {bad:?}"
            );
        }

        for bad_toml in [
            "[package]\nname = \"a\"\nversion = \"1.0\\u0000\"\n",
            "[package]\nname = \"a\"\nversion = \"1.0\"\n[dependencies]\nd = { path = \"./d\\n\" }\n",
            "[package]\nname = \"a\"\nversion = \"1.0\"\n[dependencies]\nd = { git = \"https://ex.com/r\\r\" }\n",
            "[package]\nname = \"a\"\nversion = \"1.0\"\n[capabilities]\nallow = [\"net\\u001b\"]\n",
        ] {
            assert!(
                Manifest::parse(bad_toml).is_err(),
                "expected parse error for {bad_toml:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn find_upward_rejects_broken_symlink_and_directory_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let sub = tmp.path().join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(
            tmp.path().join("vard.toml"),
            "[package]\nname = \"parent\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();

        // Directory named vard.toml must hard-fail
        let dir_manifest = sub.join("vard.toml");
        std::fs::create_dir_all(&dir_manifest).unwrap();
        assert!(Manifest::find_upward(&sub).is_err());
        std::fs::remove_dir(&dir_manifest).unwrap();

        // Broken symlink named vard.toml must hard-fail
        std::os::unix::fs::symlink(tmp.path().join("does_not_exist.toml"), &dir_manifest).unwrap();
        assert!(Manifest::find_upward(&sub).is_err());
    }
}
