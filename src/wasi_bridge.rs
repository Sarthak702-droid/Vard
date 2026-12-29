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
        match &req.target_url {
            Some(url) => {
                let Some(host) = extract_url_host(url) else {
                    return ArbiterDecision::Deny {
                        code: "E0403".to_string(),
                        reason: format!(
                            "Module '{}' provided invalid or unsupported URL '{url}'",
                            req.module_name
                        ),
                    };
                };
                if !policy.permits_host(&host) {
                    return ArbiterDecision::Deny {
                        code: "E0403".to_string(),
                        reason: format!(
                            "Module '{}' denied access to host '{host}' by scoped net policy",
                            req.module_name
                        ),
                    };
                }
            }
            None if policy.is_net_host_restricted() => {
                return ArbiterDecision::Deny {
                    code: "E0403".to_string(),
                    reason: format!(
                        "Module '{}' omitted target_url under host-restricted net policy",
                        req.module_name
                    ),
                };
            }
            None => {}
        }
    }

    ArbiterDecision::Allow
}
