use crate::ast::Capability;
use crate::manifest::{CapabilityPolicy, Manifest};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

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
    /// Allowed without a canonicalized filesystem target path (e.g. `net` or `env`).
    Allow,
    /// Allowed for a filesystem operation with the symlink-resolved canonical path
    /// that host code MUST use directly to minimize TOCTOU races.
    AllowResolved { resolved_path: PathBuf },
    Deny { code: String, reason: String },
}

impl ArbiterDecision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow | Self::AllowResolved { .. })
    }

    pub fn resolved_path(&self) -> Option<&Path> {
        match self {
            Self::AllowResolved { resolved_path } => Some(resolved_path.as_path()),
            _ => None,
        }
    }
}

/// Strict `(interface, operation)` allowlist mapping to required capability and
/// whether a filesystem write operation uses delete semantics (no trailing symlink deref).
fn classify_wit_operation(interface: &str, operation: &str) -> Option<(Capability, bool)> {
    match (interface, operation) {
        // Network interfaces
        ("vard:runtime/net", "get" | "post" | "request") => Some((Capability::Net, false)),
        ("wasi:http/outgoing-handler", "handle") => Some((Capability::Net, false)),

        // Filesystem read interfaces
        ("vard:runtime/files-read", "read" | "exists" | "list") => {
            Some((Capability::FilesRead, false))
        }
        (
            "wasi:filesystem/types" | "wasi:filesystem/types:read",
            "read"
            | "exists"
            | "list"
            | "read-via-stream"
            | "read-directory"
            | "stat"
            | "stat-at"
            | "readlink-at"
            | "metadata-hash"
            | "metadata-hash-at"
            | "get-flags"
            | "get-type"
            | "is-same-object",
        ) => Some((Capability::FilesRead, false)),

        // Filesystem write interfaces (non-delete)
        ("vard:runtime/files-write", "write" | "append") => Some((Capability::FilesWrite, false)),
        (
            "wasi:filesystem/types" | "wasi:filesystem/types:write",
            "write"
            | "append"
            | "write-via-stream"
            | "append-via-stream"
            | "set-size"
            | "set-times"
            | "set-times-at"
            | "create-directory-at"
            | "link-at"
            | "rename-at"
            | "symlink-at"
            | "sync"
            | "sync-data",
        ) => Some((Capability::FilesWrite, false)),

        // Filesystem delete operations (must use resolve_permitted_delete_path)
        ("vard:runtime/files-write", "delete") => Some((Capability::FilesWrite, true)),
        (
            "wasi:filesystem/types" | "wasi:filesystem/types:write",
            "delete" | "unlink-file-at" | "remove-directory-at",
        ) => Some((Capability::FilesWrite, true)),

        // Environment interfaces
        ("vard:runtime/env", "get" | "has" | "keys") => Some((Capability::Env, false)),
        (
            "wasi:cli/environment",
            "get" | "get-environment" | "get-arguments" | "initial-cwd",
        ) => Some((Capability::Env, false)),

        _ => None,
    }
}

/// Evaluates a WIT boundary import request against per-dependency (or root package)
/// policy declared in `vard.toml`, failing closed for undeclared modules.
pub fn arbitrate_wit_import_with_manifest(
    req: &WitImportRequest,
    manifest: &Manifest,
    base_dir: Option<&Path>,
) -> ArbiterDecision {
    match manifest.dependency_policy_at(&req.module_name, base_dir) {
        Ok(Some(dep_policy)) => arbitrate_wit_import(req, &dep_policy),
        Ok(None) if req.module_name == manifest.package.name => match manifest.policy_at(base_dir) {
            Ok(root_policy) => arbitrate_wit_import(req, &root_policy),
            Err(reason) => ArbiterDecision::Deny {
                code: "E0402".to_string(),
                reason,
            },
        },
        Ok(None) => ArbiterDecision::Deny {
            code: "E0402".to_string(),
            reason: format!(
                "Module '{}' is not declared in vard.toml under deny-by-default sandbox policy",
                req.module_name
            ),
        },
        Err(reason) => ArbiterDecision::Deny {
            code: "E0402".to_string(),
            reason,
        },
    }
}

/// Evaluates a WIT boundary import request strictly deny-by-default against `vard.toml`.
pub fn arbitrate_wit_import(req: &WitImportRequest, policy: &CapabilityPolicy) -> ArbiterDecision {
    let Some((cap, is_delete)) = classify_wit_operation(&req.interface, &req.operation) else {
        return ArbiterDecision::Deny {
            code: "E0402".to_string(),
            reason: format!(
                "WIT operation '{}.{}' is not permitted under deny-by-default sandbox policy",
                req.interface, req.operation
            ),
        };
    };

    if !policy.permits(cap) {
        return ArbiterDecision::Deny {
            code: "E0402".to_string(),
            reason: format!(
                "Module '{}' requested '{}' ({}.{}) which is denied by vard.toml",
                req.module_name,
                cap.as_str(),
                req.interface,
                req.operation
            ),
        };
    }

    if cap == Capability::Net {
        if let Some(url) = &req.target_url {
            // Validates scheme, userinfo, control chars, host scope, default port, and
            // restricted IP literals deterministically (DNS pinning/IP checks happen at dial time).
            if let Err(reason) = policy.permits_url(url) {
                return ArbiterDecision::Deny {
                    code: "E0403".to_string(),
                    reason: format!("Module '{}' denied: {reason}", req.module_name),
                };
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
            if path.is_empty() || path.chars().any(|c| c.is_control()) {
                return ArbiterDecision::Deny {
                    code: "E0403".to_string(),
                    reason: format!(
                        "Module '{}' supplied empty or control-character path for {}",
                        req.module_name,
                        cap.as_str()
                    ),
                };
            }
            let resolved = if is_delete {
                policy.resolve_permitted_delete_path(cap, path)
            } else {
                policy.resolve_permitted_path(cap, path)
            };
            match resolved {
                Some(resolved_path) => {
                    return ArbiterDecision::AllowResolved { resolved_path };
                }
                None => {
                    return ArbiterDecision::Deny {
                        code: "E0403".to_string(),
                        reason: format!(
                            "Module '{}' denied {} access to path '{path}' by scoped filesystem policy",
                            req.module_name,
                            cap.as_str()
                        ),
                    };
                }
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

    #[test]
    fn rejects_mismatched_interface_operations() {
        let policy = CapabilityPolicy::from_allow_list(&[
            "files.read:/tmp".to_string(),
            "files.write:/tmp".to_string(),
        ])
        .unwrap();
        for op in ["write", "append", "delete"] {
            let req = WitImportRequest {
                module_name: "mod_a".into(),
                interface: "vard:runtime/files-read".into(),
                operation: op.into(),
                target_url: None,
                target_path: Some("/tmp/a.txt".into()),
            };
            assert!(
                matches!(arbitrate_wit_import(&req, &policy), ArbiterDecision::Deny { code, .. } if code == "E0402"),
                "files-read must reject operation '{op}'"
            );
        }

        let read_on_write = WitImportRequest {
            module_name: "mod_a".into(),
            interface: "vard:runtime/files-write".into(),
            operation: "read".into(),
            target_url: None,
            target_path: Some("/tmp/a.txt".into()),
        };
        assert!(matches!(
            arbitrate_wit_import(&read_on_write, &policy),
            ArbiterDecision::Deny { code, .. } if code == "E0402"
        ));
    }

    #[test]
    fn supports_wasi_filesystem_types_and_returns_resolved_path() {
        let tmp = tempfile::tempdir().unwrap();
        let policy = CapabilityPolicy::from_allow_list(&[format!(
            "files.read:{}",
            tmp.path().display()
        )])
        .unwrap();
        let ok_file = tmp.path().join("ok.txt");
        std::fs::write(&ok_file, "hi").unwrap();

        let req = WitImportRequest {
            module_name: "guest".into(),
            interface: "wasi:filesystem/types".into(),
            operation: "stat-at".into(),
            target_url: None,
            target_path: Some(ok_file.to_string_lossy().into_owned()),
        };
        let decision = arbitrate_wit_import(&req, &policy);
        assert!(decision.is_allowed(), "expected allow, got {decision:?}");
        assert_eq!(
            decision.resolved_path(),
            Some(std::fs::canonicalize(&ok_file).unwrap().as_path())
        );

        let deny_write = WitImportRequest {
            operation: "unlink-file-at".into(),
            ..req
        };
        assert!(matches!(
            arbitrate_wit_import(&deny_write, &policy),
            ArbiterDecision::Deny { code, .. } if code == "E0402"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn delete_uses_non_dereferencing_symlink_resolution() {
        let allowed = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_file = outside.path().join("secret.txt");
        std::fs::write(&outside_file, "secret").unwrap();
        let link = allowed.path().join("link_to_secret");
        std::os::unix::fs::symlink(&outside_file, &link).unwrap();

        let policy = CapabilityPolicy::from_allow_list(&[format!(
            "files.write:{}",
            allowed.path().display()
        )])
        .unwrap();

        // Writing through the symlink must be denied
        let write_req = WitImportRequest {
            module_name: "guest".into(),
            interface: "vard:runtime/files-write".into(),
            operation: "write".into(),
            target_url: None,
            target_path: Some(link.to_string_lossy().into_owned()),
        };
        assert!(matches!(
            arbitrate_wit_import(&write_req, &policy),
            ArbiterDecision::Deny { code, .. } if code == "E0403"
        ));

        // Deleting the symlink entry itself is allowed and returns the link path, not outside target
        let delete_req = WitImportRequest {
            operation: "delete".into(),
            ..write_req
        };
        let dec = arbitrate_wit_import(&delete_req, &policy);
        assert!(dec.is_allowed(), "expected allow on delete link, got {dec:?}");
        let expected = std::fs::canonicalize(allowed.path())
            .unwrap()
            .join("link_to_secret");
        assert_eq!(dec.resolved_path(), Some(expected.as_path()));
    }

    #[test]
    fn blocks_restricted_ips_and_nonstandard_ports_in_net() {
        let net_all = CapabilityPolicy::from_allow_list(&["net".to_string()]).unwrap();
        for url in [
            "http://169.254.169.254/latest/meta-data/",
            "http://100.100.100.200/latest/meta-data/",
            "http://127.0.0.1/",
            "http://[::1]/",
            "http://[64:ff9b::a9fe:a9fe]/",
            "https://example.com:22/",
        ] {
            let req = WitImportRequest {
                module_name: "m".into(),
                interface: "vard:runtime/net".into(),
                operation: "request".into(),
                target_url: Some(url.into()),
                target_path: None,
            };
            assert!(
                matches!(arbitrate_wit_import(&req, &net_all), ArbiterDecision::Deny { code, .. } if code == "E0403"),
                "expected E0403 for {url}"
            );
        }

        // Explicitly allowed loopback host with ephemeral port remains permitted
        let loopback = CapabilityPolicy::from_allow_list(&["net:127.0.0.1".to_string()]).unwrap();
        let ok = WitImportRequest {
            module_name: "m".into(),
            interface: "vard:runtime/net".into(),
            operation: "get".into(),
            target_url: Some("http://127.0.0.1:12345/ping".into()),
            target_path: None,
        };
        assert_eq!(arbitrate_wit_import(&ok, &loopback), ArbiterDecision::Allow);
    }

    #[test]
    fn arbitrates_using_per_dependency_manifest_policy() {
        let manifest = Manifest::parse(
            r#"
[package]
name = "app"
version = "0.1.0"

[capabilities]
allow = []

[dependencies]
stripe_sdk = { version = "1.0.0", allow = ["net:api.stripe.com"] }
"#,
        )
        .unwrap();

        let allowed = WitImportRequest {
            module_name: "stripe_sdk".into(),
            interface: "vard:runtime/net".into(),
            operation: "post".into(),
            target_url: Some("https://api.stripe.com/v1/charges".into()),
            target_path: None,
        };
        assert_eq!(
            arbitrate_wit_import_with_manifest(&allowed, &manifest, None),
            ArbiterDecision::Allow
        );

        let wrong_host = WitImportRequest {
            target_url: Some("https://evil.example/".into()),
            ..allowed.clone()
        };
        assert!(matches!(
            arbitrate_wit_import_with_manifest(&wrong_host, &manifest, None),
            ArbiterDecision::Deny { code, .. } if code == "E0403"
        ));

        let unknown_mod = WitImportRequest {
            module_name: "rogue_dep".into(),
            ..allowed
        };
        assert!(matches!(
            arbitrate_wit_import_with_manifest(&unknown_mod, &manifest, None),
            ArbiterDecision::Deny { code, .. } if code == "E0402"
        ));
    }
}
