use crate::ast::Capability;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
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
    #[serde(default)]
    pub deny: Vec<String>,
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
    /// Optional env variable allowlist (`env:PORT` or `env:APP_*`).
    pub allowed_env_keys: BTreeSet<String>,
    pub env_restricted: bool,
    /// Explicit deny rules (`deny = [...]` in vard.toml) — ALWAYS override `allow`!
    pub denied_caps: BTreeSet<Capability>,
    pub denied_net_hosts: BTreeSet<String>,
    pub denied_read_paths: Vec<PathBuf>,
    pub denied_write_paths: Vec<PathBuf>,
    pub denied_env_keys: BTreeSet<String>,
}

impl CapabilityPolicy {
    pub fn unrestricted() -> Self {
        Self::default()
    }

    pub fn from_allow_list(rules: &[String]) -> Result<Self, String> {
        Self::from_rules(rules, &[])
    }

    pub fn from_rules(allow_rules: &[String], deny_rules: &[String]) -> Result<Self, String> {
        let mut allowed_caps = BTreeSet::new();
        let mut allowed_net_hosts = BTreeSet::new();
        let mut net_host_restricted = false;
        let mut allowed_read_paths = Vec::new();
        let mut files_read_restricted = false;
        let mut allowed_write_paths = Vec::new();
        let mut files_write_restricted = false;
        let mut allowed_env_keys = BTreeSet::new();
        let mut env_restricted = false;

        for rule in allow_rules {
            let trimmed = rule.trim();
            if let Some(host) = trimmed.strip_prefix("net:") {
                if host.is_empty() {
                    return Err("Empty host in 'net:' capability rule".to_string());
                }
                allowed_caps.insert(Capability::Net);
                allowed_net_hosts.insert(host.to_lowercase());
                net_host_restricted = true;
            } else if let Some(dir) = trimmed.strip_prefix("files.read:") {
                if dir.is_empty() {
                    return Err("Empty path in 'files.read:' capability rule".to_string());
                }
                allowed_caps.insert(Capability::FilesRead);
                allowed_read_paths.push(resolve_policy_root(Path::new(dir)));
                files_read_restricted = true;
            } else if let Some(dir) = trimmed.strip_prefix("files.write:") {
                if dir.is_empty() {
                    return Err("Empty path in 'files.write:' capability rule".to_string());
                }
                allowed_caps.insert(Capability::FilesWrite);
                allowed_write_paths.push(resolve_policy_root(Path::new(dir)));
                files_write_restricted = true;
            } else if let Some(key) = trimmed.strip_prefix("env:") {
                if key.is_empty() {
                    return Err("Empty key in 'env:' capability rule".to_string());
                }
                allowed_caps.insert(Capability::Env);
                allowed_env_keys.insert(key.to_string());
                env_restricted = true;
            } else if let Some(cap) = Capability::from_dotted(trimmed) {
                allowed_caps.insert(cap);
            } else {
                return Err(format!(
                    "Unknown capability rule '{trimmed}' in vard.toml (valid: net, net:<host>, files.read, files.read:<dir>, files.write, files.write:<dir>, env, env:<KEY>)"
                ));
            }
        }

        let mut denied_caps = BTreeSet::new();
        let mut denied_net_hosts = BTreeSet::new();
        let mut denied_read_paths = Vec::new();
        let mut denied_write_paths = Vec::new();
        let mut denied_env_keys = BTreeSet::new();

        for rule in deny_rules {
            let trimmed = rule.trim();
            if let Some(host) = trimmed.strip_prefix("net:") {
                denied_net_hosts.insert(host.to_lowercase());
            } else if let Some(dir) = trimmed.strip_prefix("files.read:") {
                denied_read_paths.push(resolve_policy_root(Path::new(dir)));
            } else if let Some(dir) = trimmed.strip_prefix("files.write:") {
                denied_write_paths.push(resolve_policy_root(Path::new(dir)));
            } else if let Some(key) = trimmed.strip_prefix("env:") {
                denied_env_keys.insert(key.to_string());
            } else if let Some(cap) = Capability::from_dotted(trimmed) {
                denied_caps.insert(cap);
            } else {
                return Err(format!("Unknown deny rule '{trimmed}' in vard.toml"));
            }
        }

        Ok(Self {
            allowed_caps: Some(allowed_caps),
            allowed_net_hosts,
            net_host_restricted,
            allowed_read_paths,
            files_read_restricted,
            allowed_write_paths,
            files_write_restricted,
            allowed_env_keys,
            env_restricted,
            denied_caps,
            denied_net_hosts,
            denied_read_paths,
            denied_write_paths,
            denied_env_keys,
        })
    }

    pub fn permits(&self, cap: Capability) -> bool {
        if self.denied_caps.contains(&cap) {
            return false;
        }
        match &self.allowed_caps {
            None => true,
            Some(set) => set.contains(&cap),
        }
    }

    pub fn permits_host(&self, host: &str) -> bool {
        if !self.permits(Capability::Net) {
            return false;
        }
        let target = host.trim_end_matches('.').to_lowercase();
        let matches_rule = |rule: &str| {
            rule == "*"
                || target == rule
                || (rule.starts_with("*.") && target.ends_with(&rule[1..]))
        };
        if self.denied_net_hosts.iter().any(|d| matches_rule(d)) {
            return false;
        }
        if !self.net_host_restricted {
            return true;
        }
        self.allowed_net_hosts.iter().any(|a| matches_rule(a))
    }

    pub fn permits_env(&self, key: &str) -> bool {
        if !self.permits(Capability::Env) {
            return false;
        }
        let matches_key = |rule: &str| {
            if let Some(prefix) = rule.strip_suffix('*') {
                key.starts_with(prefix)
            } else {
                key == rule
            }
        };
        if self.denied_env_keys.iter().any(|d| matches_key(d)) {
            return false;
        }
        if !self.env_restricted {
            return true;
        }
        self.allowed_env_keys.iter().any(|a| matches_key(a))
    }

    /// Confines filesystem operations to scoped directory roots when specified
    /// (`files.read:<dir>` or `files.write:<dir>`), blocking `..` traversal,
    /// `deny` subtrees, and symlinks resolving outside allowed roots.
    pub fn permits_path(&self, cap: Capability, raw_path: &str) -> bool {
        if !self.permits(cap) {
            return false;
        }
        if raw_path.contains('\0') {
            return false;
        }
        let (restricted, roots, deny_roots) = match cap {
            Capability::FilesRead => (self.files_read_restricted, &self.allowed_read_paths, &self.denied_read_paths),
            Capability::FilesWrite => (self.files_write_restricted, &self.allowed_write_paths, &self.denied_write_paths),
            _ => return true,
        };
        if !restricted && deny_roots.is_empty() {
            return true;
        }

        let target = resolve_target_path(Path::new(raw_path));
        let Some(target) = target else {
            return false;
        };
        if deny_roots.iter().any(|d| target.starts_with(d)) {
            return false;
        }
        if !restricted {
            return true;
        }
        roots.iter().any(|root| target.starts_with(root))
    }
}

fn resolve_policy_root(p: &Path) -> PathBuf {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(p)
    };
    std::fs::canonicalize(&abs).unwrap_or_else(|_| normalize_lexical(&abs))
}

fn resolve_target_path(p: &Path) -> Option<PathBuf> {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(p)
    };
    // If file/dir exists, canonicalize follows symlinks so escapes are caught.
    if let Ok(canon) = std::fs::canonicalize(&abs) {
        return Some(canon);
    }
    // For new files (e.g. files.write), canonicalize the deepest existing ancestor.
    let mut suffix = Vec::new();
    let mut cur = abs.as_path();
    while !cur.exists() {
        suffix.push(cur.file_name()?.to_os_string());
        cur = cur.parent()?;
    }
    let mut base = std::fs::canonicalize(cur).ok()?;
    for seg in suffix.into_iter().rev() {
        base.push(seg);
    }
    Some(normalize_lexical(&base))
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
        toml::from_str(toml_str).map_err(|e| format!("Invalid vard.toml: {e}"))
    }

    pub fn find_upward(start: &Path) -> Result<Option<(PathBuf, Self)>, String> {
        let abs_start = if start.is_absolute() {
            start.to_path_buf()
        } else if let Ok(cwd) = std::env::current_dir() {
            normalize_lexical(&cwd.join(start))
        } else {
            start.to_path_buf()
        };
        let mut dir = if abs_start.is_file() {
            match abs_start.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
                _ => return Ok(None),
            }
        } else {
            abs_start
        };
        loop {
            let candidate = dir.join("vard.toml");
            if candidate.is_file() {
                let manifest = Self::load(&candidate)?;
                return Ok(Some((candidate, manifest)));
            }
            if !dir.pop() {
                return Ok(None);
            }
        }
    }

    pub fn policy(&self) -> Result<CapabilityPolicy, String> {
        match &self.capabilities {
            Some(caps) => CapabilityPolicy::from_rules(&caps.allow, &caps.deny),
            None => CapabilityPolicy::from_rules(&[], &[]),
        }
    }

    pub fn dependency_policy(&self, pkg: &str) -> Result<Option<CapabilityPolicy>, String> {
        let Some(spec) = self.dependencies.get(pkg) else {
            return Ok(None);
        };
        match spec {
            DependencySpec::Version(_) => Ok(Some(CapabilityPolicy::from_allow_list(&[])?)),
            DependencySpec::Detailed(d) => Ok(Some(CapabilityPolicy::from_allow_list(&d.allow)?)),
        }
    }

    pub fn format_nutrition_label(name: &str, version: &str, allow: &[String]) -> String {
        let mut out = String::new();
        out.push_str("┌──────────────────────────────────────────────┐\n");
        out.push_str(&format!(
            "│ SECURITY NUTRITION LABEL: {:<18} │\n",
            format!("{name}@{version}")
        ));
        out.push_str("├──────────────────────────────────────────────┤\n");
        if allow.is_empty() {
            out.push_str("│ Capabilities : NONE (pure / zero-trust)      │\n");
            out.push_str("│ Risk Level   : LOW                           │\n");
        } else {
            let joined = allow.join(", ");
            let display = if joined.len() > 29 {
                format!("{}...", &joined[..26])
            } else {
                joined
            };
            out.push_str(&format!("│ Capabilities : {:<29} │\n", display));
            let risk = if allow
                .iter()
                .any(|c| c == "files.write" || c == "net" || c == "env")
            {
                "ELEVATED"
            } else {
                "SCOPED"
            };
            out.push_str(&format!("│ Risk Level   : {:<29} │\n", risk));
        }
        out.push_str("└──────────────────────────────────────────────┘\n");
        out
    }

    pub fn render_toml(&self) -> Result<String, String> {
        toml::to_string_pretty(self).map_err(|e| format!("Failed to serialize vard.toml: {e}"))
    }
}

pub fn extract_url_host(url: &str) -> Option<String> {
    let without_scheme = url
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(url);
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        host_port
            .split(']')
            .next()
            .map(|h| h.trim_start_matches('[').to_string())?
    } else {
        host_port.split(':').next()?.to_string()
    };
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}
