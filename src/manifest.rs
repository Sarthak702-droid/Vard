use crate::ast::Capability;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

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

/// Parsed capability policy enforced by the checker and runtime Capability Arbiter.
#[derive(Debug, Clone, Default)]
pub struct CapabilityPolicy {
    /// If Some, restricts allowed top-level capabilities to this set.
    pub allowed_caps: Option<BTreeSet<Capability>>,
    /// If non-empty, outbound `net` calls are restricted to these hostnames.
    pub allowed_net_hosts: BTreeSet<String>,
    /// True if `net` was explicitly restricted with host scopes (e.g. `net:api.stripe.com`).
    pub net_host_restricted: bool,
}

impl CapabilityPolicy {
    pub fn unrestricted() -> Self {
        Self::default()
    }

    pub fn from_allow_list(rules: &[String]) -> Result<Self, String> {
        let mut allowed_caps = BTreeSet::new();
        let mut allowed_net_hosts = BTreeSet::new();
        let mut net_host_restricted = false;

        for rule in rules {
            let trimmed = rule.trim();
            if let Some(host) = trimmed.strip_prefix("net:") {
                if host.is_empty() {
                    return Err("Empty host in 'net:' capability rule".to_string());
                }
                allowed_caps.insert(Capability::Net);
                allowed_net_hosts.insert(host.to_lowercase());
                net_host_restricted = true;
            } else if let Some(cap) = Capability::from_dotted(trimmed) {
                allowed_caps.insert(cap);
            } else {
                return Err(format!(
                    "Unknown capability rule '{trimmed}' in vard.toml (valid: net, net:<host>, files.read, files.write, env)"
                ));
            }
        }

        Ok(Self {
            allowed_caps: Some(allowed_caps),
            allowed_net_hosts,
            net_host_restricted,
        })
    }

    pub fn permits(&self, cap: Capability) -> bool {
        match &self.allowed_caps {
            None => true,
            Some(set) => set.contains(&cap),
        }
    }

    pub fn permits_host(&self, host: &str) -> bool {
        if !self.permits(Capability::Net) {
            return false;
        }
        if !self.net_host_restricted {
            return true;
        }
        let target = host.to_lowercase();
        self.allowed_net_hosts.iter().any(|allowed| {
            allowed == "*"
                || target == *allowed
                || (allowed.starts_with("*.") && target.ends_with(&allowed[1..]))
        })
    }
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

    pub fn find_upward(start: &Path) -> Option<(PathBuf, Self)> {
        let mut dir = if start.is_file() {
            start.parent()?.to_path_buf()
        } else {
            start.to_path_buf()
        };
        loop {
            let candidate = dir.join("vard.toml");
            if candidate.is_file() {
                let manifest = Self::load(&candidate).ok()?;
                return Some((candidate, manifest));
            }
            if !dir.pop() {
                return None;
            }
        }
    }

    pub fn policy(&self) -> Result<CapabilityPolicy, String> {
        match &self.capabilities {
            Some(caps) => CapabilityPolicy::from_allow_list(&caps.allow),
            None => Ok(CapabilityPolicy::unrestricted()),
        }
    }

    pub fn format_nutrition_label(name: &str, version: &str, allow: &[String]) -> String {
        let mut out = String::new();
        out.push_str("┌──────────────────────────────────────────────┐\n");
        out.push_str(&format!("│ SECURITY NUTRITION LABEL: {:<18} │\n", format!("{name}@{version}")));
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
            let risk = if allow.iter().any(|c| c == "files.write" || c == "net" || c == "env") {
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
