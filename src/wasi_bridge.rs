use crate::ast::Capability;
use crate::manifest::{extract_url_host, CapabilityPolicy};
use serde::{Deserialize, Serialize};

/// Represents a WASI 0.2/0.3 Component Model WIT import request from a guest module.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WitImportRequest {
    pub module_name: String,
    pub interface: String,
    pub operation: String,
    #[serde(default)]
    pub target_url: Option<String>,
    #[serde(default)]
    pub target_path: Option<String>,
}

/// Decision returned by the host Capability Arbiter (Blueprint Page 10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArbiterDecision {
    Allow,
    Deny { code: String, reason: String },
}

/// Evaluates a WIT boundary import request strictly deny-by-default against `vard.toml`.
pub fn arbitrate_wit_import(req: &WitImportRequest, policy: &CapabilityPolicy) -> ArbiterDecision {
    let required = match req.interface.as_str() {
        "wasi:http/outgoing-handler" | "vard:runtime/net" => Some(Capability::Net),
        "wasi:filesystem/types:read" | "vard:runtime/files-read" => Some(Capability::FilesRead),
        "wasi:filesystem/types:write" | "vard:runtime/files-write" => Some(Capability::FilesWrite),
        "wasi:cli/environment" | "vard:runtime/env" => Some(Capability::Env),
        _ => None,
    };

    let Some(cap) = required else {
        return ArbiterDecision::Deny {
            code: "E0402".to_string(),
            reason: format!(
                "WIT interface '{}' is not permitted under deny-by-default sandbox policy",
                req.interface
            ),
        };
    };

    if !policy.permits(cap) {
        return ArbiterDecision::Deny {
            code: "E0402".to_string(),
            reason: format!(
                "Module '{}' requested '{}' ({}) which is denied by vard.toml",
                req.module_name,
                cap.as_str(),
                req.interface
            ),
        };
    }

    if cap == Capability::Net {
        if let Some(url) = &req.target_url {
            match extract_url_host(url) {
                Some(host) if policy.permits_host(&host) => {}
                Some(host) => {
                    return ArbiterDecision::Deny {
                        code: "E0403".to_string(),
                        reason: format!(
                            "Module '{}' denied access to host '{host}' by scoped net policy",
                            req.module_name
                        ),
                    };
                }
                None => {
                    return ArbiterDecision::Deny {
                        code: "E0403".to_string(),
                        reason: format!(
                            "Module '{}' provided invalid or unsupported URL '{url}'",
                            req.module_name
                        ),
                    };
                }
            }
        } else if policy.is_net_host_restricted() {
            return ArbiterDecision::Deny {
                code: "E0403".to_string(),
                reason: format!(
                    "Module '{}' must supply target_url under host-restricted net policy",
                    req.module_name
                ),
            };
        }
    }

    if matches!(cap, Capability::FilesRead | Capability::FilesWrite) {
        if let Some(path) = &req.target_path {
            if !policy.permits_path(cap, path) {
                return ArbiterDecision::Deny {
                    code: "E0403".to_string(),
                    reason: format!(
                        "Module '{}' denied {} access to path '{path}' by scoped filesystem policy",
                        req.module_name,
                        cap.as_str()
                    ),
                };
            }
        } else if (cap == Capability::FilesRead && policy.files_read_restricted)
            || (cap == Capability::FilesWrite && policy.files_write_restricted)
        {
            return ArbiterDecision::Deny {
                code: "E0403".to_string(),
                reason: format!(
                    "Module '{}' must supply target_path under scoped {} policy",
                    req.module_name,
                    cap.as_str()
                ),
            };
        }
    }

    ArbiterDecision::Allow
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_scoped_path_and_fails_closed_on_missing_target() {
        let policy = CapabilityPolicy::from_allow_list(&["files.read:/tmp".to_string()]).unwrap();
        let missing = WitImportRequest {
            module_name: "mod_a".into(),
            interface: "vard:runtime/files-read".into(),
            operation: "read".into(),
            target_url: None,
            target_path: None,
        };
        assert!(matches!(
            arbitrate_wit_import(&missing, &policy),
            ArbiterDecision::Deny { code, .. } if code == "E0403"
        ));

        let outside = WitImportRequest {
            target_path: Some("/etc/passwd".into()),
            ..missing.clone()
        };
        assert!(matches!(
            arbitrate_wit_import(&outside, &policy),
            ArbiterDecision::Deny { code, .. } if code == "E0403"
        ));

        let unknown = WitImportRequest {
            interface: "wasi:sockets/tcp".into(),
            ..missing
        };
        assert!(matches!(
            arbitrate_wit_import(&unknown, &policy),
            ArbiterDecision::Deny { code, .. } if code == "E0402"
        ));
    }
}
