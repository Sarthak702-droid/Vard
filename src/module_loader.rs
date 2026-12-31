use crate::ast::{Capability, Item};
use crate::manifest::{CapabilityPolicy, Manifest};
use crate::parser::parse;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// Maximum nesting depth allowed when resolving recursive module imports.
const MAX_IMPORT_DEPTH: usize = 32;

/// Maximum byte size allowed when reading a single `.vd` module file.
const MAX_MODULE_FILE_BYTES: u64 = 8 * 1024 * 1024;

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
                        narrowed.insert(ch.to_lowercase());
                    }
                }
                for ph in &parent.allowed_net_hosts {
                    if host_rule_allowed_by(ph, &child.allowed_net_hosts) {
                        narrowed.insert(ph.to_lowercase());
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
    allowed_set.iter().any(|raw| {
        let a = raw.to_lowercase();
        if a == "*" || r == a {
            return true;
        }
        if let Some(suffix) = a.strip_prefix("*.") {
            if suffix.is_empty() {
                return false;
            }
            let dot_suffix = format!(".{suffix}");
            if let Some(r_suffix) = r.strip_prefix("*.") {
                if r_suffix.is_empty() || r_suffix.starts_with('.') {
                    return false;
                }
                let r_dot = format!(".{r_suffix}");
                return r_dot == dot_suffix || r_dot.ends_with(&dot_suffix);
            }
            return r.ends_with(&dot_suffix) && r.len() > dot_suffix.len();
        }
        false
    })
}

fn policy_eq(a: &CapabilityPolicy, b: &CapabilityPolicy) -> bool {
    if a.allowed_caps != b.allowed_caps
        || a.net_host_restricted != b.net_host_restricted
        || a.files_read_restricted != b.files_read_restricted
        || a.files_write_restricted != b.files_write_restricted
    {
        return false;
    }
    let a_hosts: BTreeSet<String> = a.allowed_net_hosts.iter().map(|h| h.to_lowercase()).collect();
    let b_hosts: BTreeSet<String> = b.allowed_net_hosts.iter().map(|h| h.to_lowercase()).collect();
    if a_hosts != b_hosts {
        return false;
    }
    let a_read: BTreeSet<&Path> = a.allowed_read_paths.iter().map(PathBuf::as_path).collect();
    let b_read: BTreeSet<&Path> = b.allowed_read_paths.iter().map(PathBuf::as_path).collect();
    if a_read != b_read {
        return false;
    }
    let a_write: BTreeSet<&Path> = a.allowed_write_paths.iter().map(PathBuf::as_path).collect();
    let b_write: BTreeSet<&Path> = b.allowed_write_paths.iter().map(PathBuf::as_path).collect();
    a_write == b_write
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
/// - canonical root confinement (no `..`, absolute, drive-prefix, or symlink escapes),
/// - cycle detection with explicit error chain,
/// - maximum import depth and bounded module file reads,
/// - strict capability attenuation against the root `manifest` policy (including diamond imports
///   and local `path` dependencies imported directly).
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
        0,
        &mut active_stack,
        &mut modules,
        &mut order,
    )?;

    Ok(ModuleGraph { modules, order })
}

fn has_windows_drive_prefix(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn validate_relative_specifier(raw: &str, context: &str) -> Result<(), String> {
    if raw.is_empty() {
        return Err(format!("{context} must not be empty."));
    }
    if raw.contains('\0') {
        return Err(format!("{context} '{raw}' contains a forbidden NUL byte."));
    }
    if raw.starts_with('/') || raw.starts_with('\\') || Path::new(raw).is_absolute() {
        return Err(format!("{context} '{raw}' must not be an absolute path."));
    }
    if has_windows_drive_prefix(raw) {
        return Err(format!(
            "{context} '{raw}' contains a forbidden drive prefix."
        ));
    }
    if raw.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(format!(
            "{context} '{raw}' contains forbidden parent traversal ('..')."
        ));
    }
    if Path::new(raw).components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return Err(format!(
            "{context} '{raw}' contains forbidden path traversal or root component."
        ));
    }
    Ok(())
}

fn canonical_confined_path(path: &Path, canon_root: &Path) -> Result<PathBuf, String> {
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
    Ok(canon)
}

fn canonical_confined_file(path: &Path, canon_root: &Path) -> Result<PathBuf, String> {
    let canon = canonical_confined_path(path, canon_root)?;
    if !canon.is_file() {
        return Err(format!("Module '{}' is not a file.", path.display()));
    }
    Ok(canon)
}

fn read_module_bounded(path: &Path) -> Result<String, String> {
    let file = std::fs::File::open(path)
        .map_err(|e| format!("Failed to open module '{}': {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed to stat module '{}': {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("Module '{}' is not a regular file.", path.display()));
    }
    if meta.len() > MAX_MODULE_FILE_BYTES {
        return Err(format!(
            "Module '{}' exceeds maximum allowed size ({MAX_MODULE_FILE_BYTES} bytes).",
            path.display()
        ));
    }
    let mut buf = Vec::with_capacity(meta.len().min(MAX_MODULE_FILE_BYTES) as usize);
    file.take(MAX_MODULE_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed to read module '{}': {e}", path.display()))?;
    if buf.len() as u64 > MAX_MODULE_FILE_BYTES {
        return Err(format!(
            "Module '{}' exceeds maximum allowed size ({MAX_MODULE_FILE_BYTES} bytes).",
            path.display()
        ));
    }
    String::from_utf8(buf)
        .map_err(|e| format!("Module '{}' is not valid UTF-8: {e}", path.display()))
}

fn attenuate_matching_local_dep_policy(
    canon_target: &Path,
    canon_root: &Path,
    manifest: Option<&Manifest>,
    parent_policy: &CapabilityPolicy,
) -> Result<CapabilityPolicy, String> {
    let Some(m) = manifest else {
        return Ok(parent_policy.clone());
    };
    let mut policy = parent_policy.clone();
    for (dep_name, spec) in &m.dependencies {
        if let crate::manifest::DependencySpec::Detailed(d) = spec {
            if let Some(rel) = &d.path {
                if validate_relative_specifier(rel, "Dependency path").is_err() {
                    continue;
                }
                let candidate = canon_root.join(rel);
                let Ok(canon_dep) = std::fs::canonicalize(&candidate) else {
                    continue;
                };
                if !canon_dep.starts_with(canon_root) {
                    continue;
                }
                if canon_target.starts_with(&canon_dep) {
                    if let Some(dep_policy) = m.dependency_policy_at(dep_name, Some(canon_root))? {
                        policy = attenuate_policy(&policy, &dep_policy);
                    }
                }
            }
        }
    }
    Ok(policy)
}

#[allow(clippy::too_many_arguments)]
fn visit_module(
    module_path: &Path,
    canon_root: &Path,
    manifest: Option<&Manifest>,
    effective_policy: &CapabilityPolicy,
    depth: usize,
    active_stack: &mut Vec<PathBuf>,
    modules: &mut BTreeMap<PathBuf, ResolvedModule>,
    order: &mut Vec<PathBuf>,
) -> Result<(), String> {
    if depth > MAX_IMPORT_DEPTH {
        return Err(format!(
            "Maximum module import depth ({MAX_IMPORT_DEPTH}) exceeded while resolving '{}'.",
            module_path.display()
        ));
    }
    if let Some(pos) = active_stack.iter().position(|p| p == module_path) {
        let mut chain: Vec<String> = active_stack[pos..]
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        chain.push(module_path.display().to_string());
        return Err(format!("Cyclic module import detected: {}", chain.join(" -> ")));
    }

    // On diamond revisit, intersect the existing module policy with the new caller's policy
    // so an earlier broader caller cannot poison a later narrower caller. If narrowed,
    // propagate the narrower policy down through transitive imports.
    if let Some(existing) = modules.get(module_path) {
        let narrowed = attenuate_policy(&existing.policy, effective_policy);
        if policy_eq(&existing.policy, &narrowed) {
            return Ok(());
        }
        let import_names = existing.imports.clone();
        if let Some(entry) = modules.get_mut(module_path) {
            entry.policy = narrowed.clone();
        }
        let parent_dir = module_path.parent().unwrap_or(canon_root);
        active_stack.push(module_path.to_path_buf());
        let res = (|| -> Result<(), String> {
            for module in &import_names {
                let (dep_path, dep_policy) = resolve_import_target(
                    module,
                    parent_dir,
                    canon_root,
                    manifest,
                    &narrowed,
                )?;
                visit_module(
                    &dep_path,
                    canon_root,
                    manifest,
                    &dep_policy,
                    depth + 1,
                    active_stack,
                    modules,
                    order,
                )?;
            }
            Ok(())
        })();
        active_stack.pop();
        return res;
    }

    let source = read_module_bounded(module_path)?;
    let file_label = module_path.display().to_string();
    let (program, diags) = parse(&source, &file_label);
    if let Some(err) = diags.iter().find(|d| d.is_error()) {
        return Err(format!("Parse error in '{}': {}", file_label, err.message));
    }

    let parent_dir = module_path.parent().unwrap_or(canon_root);
    let mut import_names = Vec::new();
    active_stack.push(module_path.to_path_buf());

    let res = (|| -> Result<(), String> {
        for item in &program.items {
            if let Item::Import { module, .. } = item {
                validate_relative_specifier(
                    module,
                    &format!("Import in '{}'", module_path.display()),
                )?;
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
                    depth + 1,
                    active_stack,
                    modules,
                    order,
                )?;
            }
        }
        Ok(())
    })();
    active_stack.pop();
    res?;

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
    validate_relative_specifier(module, "Import path")?;

    if module.ends_with(".vd") || module.contains('/') || module.contains('\\') {
        let candidate = parent_dir.join(module);
        let canon = canonical_confined_file(&candidate, canon_root)?;
        let policy = attenuate_matching_local_dep_policy(&canon, canon_root, manifest, parent_policy)?;
        return Ok((canon, policy));
    }

    if let Some(m) = manifest {
        if let Some(dep_policy) = m.dependency_policy_at(module, Some(canon_root))? {
            let attenuated = attenuate_policy(parent_policy, &dep_policy);
            if let Some(crate::manifest::DependencySpec::Detailed(d)) = m.dependencies.get(module) {
                if let Some(rel) = &d.path {
                    validate_relative_specifier(rel, &format!("Dependency '{module}' path"))?;
                    let base = canon_root.join(rel);
                    let canon_base = canonical_confined_path(&base, canon_root)?;
                    let entry = if canon_base.is_dir() {
                        canon_base.join("main.vd")
                    } else {
                        canon_base
                    };
                    let canon = canonical_confined_file(&entry, canon_root)?;
                    let final_policy = attenuate_matching_local_dep_policy(
                        &canon,
                        canon_root,
                        Some(m),
                        &attenuated,
                    )?;
                    return Ok((canon, final_policy));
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
    fn host_rule_allowed_by_lowercases_both_and_rejects_bare_dot_suffix() {
        let mut allowed = BTreeSet::new();
        allowed.insert("*.Example.COM".to_string());
        assert!(host_rule_allowed_by("API.example.com", &allowed));
        assert!(host_rule_allowed_by("*.sub.EXAMPLE.com", &allowed));
        assert!(!host_rule_allowed_by(".example.com", &allowed));
        assert!(!host_rule_allowed_by("example.com", &allowed));
        assert!(!host_rule_allowed_by("*..example.com", &allowed));
        assert!(!host_rule_allowed_by("*.", &allowed));

        let mut exact = BTreeSet::new();
        exact.insert("API.Service.Local".to_string());
        assert!(host_rule_allowed_by("api.service.local", &exact));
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
    fn blocks_parent_traversal_absolute_and_drive_imports_but_allows_double_dot_filenames() {
        let dir = tmp_dir("trav");
        std::fs::write(dir.join("main.vd"), "import \"../secret.vd\"\n").unwrap();
        let err = resolve_module_graph(&dir.join("main.vd"), &dir, None).unwrap_err();
        assert!(err.contains("traversal"), "unexpected err: {err}");

        for bad in ["..\\secret.vd", "/etc/passwd.vd", "\\windows\\a.vd", "C:foo.vd", "C:\\foo.vd"] {
            std::fs::write(dir.join("main.vd"), format!("import \"{bad}\"\n")).unwrap();
            let err = resolve_module_graph(&dir.join("main.vd"), &dir, None).unwrap_err();
            assert!(!err.is_empty(), "expected error for {bad}");
        }

        // Filenames containing `..` as part of a normal name component are allowed.
        std::fs::write(dir.join("v1..2.vd"), "fn ver() -> Int:\n    2\n").unwrap();
        std::fs::write(dir.join("main.vd"), "import \"v1..2.vd\"\nfn main():\n    2\n").unwrap();
        let graph = resolve_module_graph(&dir.join("main.vd"), &dir, None).unwrap();
        assert_eq!(graph.order.len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn diamond_import_intersects_policies_instead_of_first_caller_winning() {
        let dir = tmp_dir("diamond");
        std::fs::write(dir.join("leaf.vd"), "fn leaf() -> Int:\n    1\n").unwrap();
        std::fs::write(dir.join("shared.vd"), "import \"leaf.vd\"\nfn s() -> Int:\n    1\n").unwrap();
        std::fs::write(dir.join("dep_a.vd"), "import \"shared.vd\"\nfn a() -> Int:\n    1\n").unwrap();
        std::fs::write(dir.join("dep_b.vd"), "import \"shared.vd\"\nfn b() -> Int:\n    1\n").unwrap();
        std::fs::write(
            dir.join("main.vd"),
            "import \"dep_a\"\nimport \"dep_b\"\nfn main():\n    1\n",
        )
        .unwrap();
        let manifest = Manifest::parse(
            r#"
[package]
name = "diamond"
version = "0.1.0"

[capabilities]
allow = ["net:api.a.com"]

[dependencies]
dep_a = { path = "dep_a.vd", allow = ["net:api.a.com"] }
dep_b = { path = "dep_b.vd", allow = [] }
"#,
        )
        .unwrap();
        let graph = resolve_module_graph(&dir.join("main.vd"), &dir, Some(&manifest)).unwrap();
        let canon_shared = std::fs::canonicalize(dir.join("shared.vd")).unwrap();
        let canon_leaf = std::fs::canonicalize(dir.join("leaf.vd")).unwrap();
        let canon_dep_a = std::fs::canonicalize(dir.join("dep_a.vd")).unwrap();

        assert!(graph.modules[&canon_dep_a].policy.permits_host("api.a.com"));
        assert!(!graph.modules[&canon_shared].policy.permits(Capability::Net));
        assert!(!graph.modules[&canon_leaf].policy.permits(Capability::Net));
        assert_eq!(graph.order.len(), 5);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn direct_path_import_of_local_dependency_still_attenuates_scope() {
        let dir = tmp_dir("direct_dep");
        std::fs::create_dir_all(dir.join("deps/restricted")).unwrap();
        std::fs::write(
            dir.join("deps/restricted/util.vd"),
            "fn helper() -> Int:\n    1\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("main.vd"),
            "import \"deps/restricted/util.vd\"\nfn main():\n    1\n",
        )
        .unwrap();
        let manifest = Manifest::parse(
            r#"
[package]
name = "app"
version = "0.1.0"

[capabilities]
allow = ["net:api.example.com", "env"]

[dependencies]
restricted = { path = "deps/restricted", allow = [] }
"#,
        )
        .unwrap();
        let graph = resolve_module_graph(&dir.join("main.vd"), &dir, Some(&manifest)).unwrap();
        let canon_util = std::fs::canonicalize(dir.join("deps/restricted/util.vd")).unwrap();
        assert!(!graph.modules[&canon_util].policy.permits(Capability::Net));
        assert!(!graph.modules[&canon_util].policy.permits(Capability::Env));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn enforces_max_import_depth() {
        let dir = tmp_dir("depth");
        let total = MAX_IMPORT_DEPTH + 2;
        for i in 0..total {
            let content = if i + 1 < total {
                format!("import \"m{}.vd\"\n", i + 1)
            } else {
                "fn end() -> Int:\n    1\n".to_string()
            };
            std::fs::write(dir.join(format!("m{i}.vd")), content).unwrap();
        }
        let err = resolve_module_graph(&dir.join("m0.vd"), &dir, None).unwrap_err();
        assert!(err.contains("depth"), "unexpected err: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
