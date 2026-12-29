use crate::ast::{Capability, Item};
use crate::manifest::{CapabilityPolicy, Manifest};
use crate::parser::parse;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

/// A resolved local or manifest-declared `.vd` module with its attenuated policy.
#[derive(Debug, Clone)]
pub struct ResolvedModule {
    pub name: String,
    pub path: PathBuf,
    pub policy: CapabilityPolicy,
    pub imports: Vec<String>,
}

/// Topologically ordered module dependency graph produced by [`resolve_module_graph`].
#[derive(Debug, Clone)]
pub struct ModuleGraph {
    pub modules: BTreeMap<PathBuf, ResolvedModule>,
    /// Dependency-first load order ending with the entry module.
    pub order: Vec<PathBuf>,
}

/// Returns the strict intersection of `parent` and `child` capability policies.
/// A dependency or nested module can only attenuate authority, never escalate it.
pub fn attenuate_policy(parent: &CapabilityPolicy, child: &CapabilityPolicy) -> CapabilityPolicy {
    let allowed_caps = match (&parent.allowed_caps, &child.allowed_caps) {
        (None, None) => None,
        (Some(p), None) => Some(p.clone()),
        (None, Some(c)) => Some(c.clone()),
        (Some(p), Some(c)) => Some(p.intersection(c).copied().collect()),
    };

    let (net_host_restricted, allowed_net_hosts) = if allowed_caps
        .as_ref()
        .map(|s| !s.contains(&Capability::Net))
        .unwrap_or(false)
    {
        (true, BTreeSet::new())
    } else {
        match (parent.net_host_restricted, child.net_host_restricted) {
            (false, false) => (false, BTreeSet::new()),
            (true, false) => (true, parent.allowed_net_hosts.clone()),
            (false, true) => (true, child.allowed_net_hosts.clone()),
            (true, true) => {
                let mut narrowed = BTreeSet::new();
                for ch in &child.allowed_net_hosts {
                    if host_rule_allowed_by(ch, &parent.allowed_net_hosts) {
                        narrowed.insert(ch.clone());
                    }
                }
                for ph in &parent.allowed_net_hosts {
                    if host_rule_allowed_by(ph, &child.allowed_net_hosts) {
                        narrowed.insert(ph.clone());
                    }
                }
                (true, narrowed)
            }
        }
    };

    let (files_read_restricted, allowed_read_paths) = intersect_roots(
        parent.files_read_restricted,
        &parent.allowed_read_paths,
        child.files_read_restricted,
        &child.allowed_read_paths,
        allowed_caps
            .as_ref()
            .map(|s| !s.contains(&Capability::FilesRead))
            .unwrap_or(false),
    );

    let (files_write_restricted, allowed_write_paths) = intersect_roots(
        parent.files_write_restricted,
        &parent.allowed_write_paths,
        child.files_write_restricted,
        &child.allowed_write_paths,
        allowed_caps
            .as_ref()
            .map(|s| !s.contains(&Capability::FilesWrite))
            .unwrap_or(false),
    );

    CapabilityPolicy {
        allowed_caps,
        allowed_net_hosts,
        net_host_restricted,
        allowed_read_paths,
        files_read_restricted,
        allowed_write_paths,
        files_write_restricted,
    }
}

fn host_rule_allowed_by(rule: &str, allowed_set: &BTreeSet<String>) -> bool {
    let r = rule.to_lowercase();
    allowed_set.iter().any(|a| {
        a == "*"
            || r == *a
            || (a.starts_with("*.") && r.ends_with(&a[1..]) && !r.starts_with("*."))
            || (a.starts_with("*.") && r.starts_with("*.") && r[1..].ends_with(&a[1..]))
    })
}

fn intersect_roots(
    p_restricted: bool,
    p_roots: &[PathBuf],
    c_restricted: bool,
    c_roots: &[PathBuf],
    cap_denied: bool,
) -> (bool, Vec<PathBuf>) {
    if cap_denied {
        return (true, Vec::new());
    }
    match (p_restricted, c_restricted) {
        (false, false) => (false, Vec::new()),
        (true, false) => (true, p_roots.to_vec()),
        (false, true) => (true, c_roots.to_vec()),
        (true, true) => {
            let mut out = Vec::new();
            for cr in c_roots {
                if p_roots.iter().any(|pr| cr.starts_with(pr)) {
                    out.push(cr.clone());
                }
            }
            for pr in p_roots {
                if c_roots.iter().any(|cr| pr.starts_with(cr)) && !out.contains(pr) {
                    out.push(pr.clone());
                }
            }
            (true, out)
        }
    }
}

/// Resolves a multi-file `.vd` module graph rooted at `root_dir`, enforcing:
/// - canonical root confinement (no `..` or symlink escapes),
/// - cycle detection with explicit error chain,
/// - strict capability attenuation against the root `manifest` policy.
pub fn resolve_module_graph(
    entry_path: &Path,
    root_dir: &Path,
    manifest: Option<&Manifest>,
) -> Result<ModuleGraph, String> {
    let canon_root = std::fs::canonicalize(root_dir)
        .map_err(|e| format!("Failed to canonicalize root '{}': {e}", root_dir.display()))?;
    let canon_entry = canonical_confined_file(entry_path, &canon_root)?;
    let root_policy = match manifest {
        Some(m) => m.policy_at(Some(&canon_root))?,
        None => CapabilityPolicy::from_allow_list(&[])?,
    };

    let mut modules: BTreeMap<PathBuf, ResolvedModule> = BTreeMap::new();
    let mut order: Vec<PathBuf> = Vec::new();
    let mut active_stack: Vec<PathBuf> = Vec::new();

    visit_module(
        &canon_entry,
        &canon_root,
        manifest,
        &root_policy,
        &mut active_stack,
        &mut modules,
        &mut order,
    )?;

    Ok(ModuleGraph { modules, order })
}

fn canonical_confined_file(path: &Path, canon_root: &Path) -> Result<PathBuf, String> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "Import path '{}' contains forbidden parent traversal ('..').",
            path.display()
        ));
    }
    let canon = std::fs::canonicalize(path)
        .map_err(|e| format!("Failed to resolve module '{}': {e}", path.display()))?;
    if !canon.starts_with(canon_root) {
        return Err(format!(
            "Module '{}' escapes project root '{}'.",
            path.display(),
            canon_root.display()
        ));
    }
    if !canon.is_file() {
        return Err(format!("Module '{}' is not a file.", path.display()));
    }
    Ok(canon)
}

fn visit_module(
    module_path: &Path,
    canon_root: &Path,
    manifest: Option<&Manifest>,
    effective_policy: &CapabilityPolicy,
    active_stack: &mut Vec<PathBuf>,
    modules: &mut BTreeMap<PathBuf, ResolvedModule>,
    order: &mut Vec<PathBuf>,
) -> Result<(), String> {
    if let Some(pos) = active_stack.iter().position(|p| p == module_path) {
        let mut chain: Vec<String> = active_stack[pos..]
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        chain.push(module_path.display().to_string());
        return Err(format!("Cyclic module import detected: {}", chain.join(" -> ")));
    }
    if modules.contains_key(module_path) {
        return Ok(());
    }

    let source = std::fs::read_to_string(module_path)
        .map_err(|e| format!("Failed to read module '{}': {e}", module_path.display()))?;
    let file_label = module_path.display().to_string();
    let (program, diags) = parse(&source, &file_label);
    if let Some(err) = diags.iter().find(|d| d.is_error()) {
        return Err(format!("Parse error in '{}': {}", file_label, err.message));
    }

    let parent_dir = module_path.parent().unwrap_or(canon_root);
    let mut import_names = Vec::new();
    active_stack.push(module_path.to_path_buf());

    for item in &program.items {
        if let Item::Import { module, .. } = item {
            if module.contains("..") {
                active_stack.pop();
                return Err(format!(
                    "Import '{module}' in '{}' contains forbidden '..' traversal.",
                    module_path.display()
                ));
            }
            import_names.push(module.clone());
            let (dep_path, dep_policy) = resolve_import_target(
                module,
                parent_dir,
                canon_root,
                manifest,
                effective_policy,
            )?;
            visit_module(
                &dep_path,
                canon_root,
                manifest,
                &dep_policy,
                active_stack,
                modules,
                order,
            )?;
        }
    }

    active_stack.pop();
    let name = module_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("module")
        .to_string();
    modules.insert(
        module_path.to_path_buf(),
        ResolvedModule {
            name,
            path: module_path.to_path_buf(),
            policy: effective_policy.clone(),
            imports: import_names,
        },
    );
    order.push(module_path.to_path_buf());
    Ok(())
}

fn resolve_import_target(
    module: &str,
    parent_dir: &Path,
    canon_root: &Path,
    manifest: Option<&Manifest>,
    parent_policy: &CapabilityPolicy,
) -> Result<(PathBuf, CapabilityPolicy), String> {
    if module.ends_with(".vd") || module.contains('/') || module.contains('\\') {
        let candidate = parent_dir.join(module);
        let canon = canonical_confined_file(&candidate, canon_root)?;
        return Ok((canon, parent_policy.clone()));
    }

    if let Some(m) = manifest {
        if let Some(dep_policy) = m.dependency_policy_at(module, Some(canon_root))? {
            let attenuated = attenuate_policy(parent_policy, &dep_policy);
            if let Some(crate::manifest::DependencySpec::Detailed(d)) = m.dependencies.get(module) {
                if let Some(rel) = &d.path {
                    let base = canon_root.join(rel);
                    let entry = if base.is_dir() {
                        base.join("main.vd")
                    } else {
                        base
                    };
                    let canon = canonical_confined_file(&entry, canon_root)?;
                    return Ok((canon, attenuated));
                }
            }
            return Err(format!(
                "Dependency '{module}' has no local `path` configured yet (remote package fetching is deferred)."
            ));
        }
        return Err(format!(
            "Undeclared dependency import '{module}' (not in vard.toml [dependencies])."
        ));
    }

    // Fallback: look for `<parent_dir>/<module>.vd`
    let candidate = parent_dir.join(format!("{module}.vd"));
    let canon = canonical_confined_file(&candidate, canon_root)?;
    Ok((canon, parent_policy.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("vard_modloader_{label}_{}_{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn attenuates_capabilities_and_host_scopes() {
        let parent = CapabilityPolicy::from_allow_list(&[
            "net:*.example.com".to_string(),
            "files.read:/tmp".to_string(),
        ])
        .unwrap();
        let child = CapabilityPolicy::from_allow_list(&[
            "net:api.example.com".to_string(),
            "net:evil.org".to_string(),
            "env".to_string(),
        ])
        .unwrap();
        let eff = attenuate_policy(&parent, &child);
        assert!(eff.permits(Capability::Net));
        assert!(!eff.permits(Capability::Env));
        assert!(!eff.permits(Capability::FilesRead));
        assert!(eff.permits_host("api.example.com"));
        assert!(!eff.permits_host("evil.org"));
        assert!(!eff.permits_host("other.example.com"));
    }

    #[test]
    fn resolves_local_modules_and_detects_cycles() {
        let dir = tmp_dir("ok");
        std::fs::write(dir.join("helper.vd"), "fn one() -> Int:\n    1\n").unwrap();
        std::fs::write(dir.join("main.vd"), "import \"helper.vd\"\nfn main():\n    1\n").unwrap();
        let graph = resolve_module_graph(&dir.join("main.vd"), &dir, None).unwrap();
        assert_eq!(graph.order.len(), 2);
        assert_eq!(graph.modules[&graph.order[0]].name, "helper");
        assert_eq!(graph.modules[&graph.order[1]].name, "main");
        let _ = std::fs::remove_dir_all(&dir);

        let cdir = tmp_dir("cycle");
        std::fs::write(cdir.join("a.vd"), "import \"b.vd\"\n").unwrap();
        std::fs::write(cdir.join("b.vd"), "import \"a.vd\"\n").unwrap();
        let err = resolve_module_graph(&cdir.join("a.vd"), &cdir, None).unwrap_err();
        assert!(err.contains("Cyclic module import"), "unexpected err: {err}");
        let _ = std::fs::remove_dir_all(&cdir);
    }

    #[test]
    fn blocks_parent_traversal_imports() {
        let dir = tmp_dir("trav");
        std::fs::write(dir.join("main.vd"), "import \"../secret.vd\"\n").unwrap();
        let err = resolve_module_graph(&dir.join("main.vd"), &dir, None).unwrap_err();
        assert!(err.contains("traversal"), "unexpected err: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
