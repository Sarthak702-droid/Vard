use crate::manifest::{DependencySpec, DetailedDependency, Manifest};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

const VARD_KEYWORDS: &[&str] = &[
    "fn", "var", "record", "choice", "if", "elif", "else", "for", "while", "in", "is", "and",
    "or", "not", "when", "needs", "import", "allow", "cell", "timeout", "retry", "fuel", "return",
    "break", "continue", "true", "false", "none",
];

const RUST_KEYWORDS: &[&str] = &[
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum", "extern",
    "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub",
    "ref", "return", "self", "Self", "static", "struct", "super", "trait", "true", "type",
    "unsafe", "use", "where", "while", "abstract", "become", "box", "do", "final", "macro",
    "override", "priv", "try", "typeof", "unsized", "virtual", "yield",
];

fn reject_control_chars(label: &str, value: &str) -> Result<(), String> {
    if value.chars().any(|c| c.is_control()) {
        return Err(format!(
            "Invalid {label}: control characters and NUL bytes are not allowed."
        ));
    }
    Ok(())
}

fn quote_display_path(path: &str) -> String {
    let escaped = path.replace('\'', "'\\''");
    format!("'{escaped}'")
}

/// Writes `contents` to `path` atomically by writing to a short unique temp
/// file in the same directory, preserving existing permissions on Unix,
/// syncing the file, renaming over `path`, and fsyncing the parent directory.
pub(crate) fn write_file_atomic(path: &Path, contents: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".vtmp.{}.{seq}", std::process::id()));

    #[cfg(unix)]
    let existing_perms = std::fs::metadata(path).ok().map(|m| m.permissions());

    let write_res = (|| -> io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        #[cfg(unix)]
        if let Some(perms) = existing_perms {
            file.set_permissions(perms)?;
        }
        file.write_all(contents)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("Failed to write temp file '{}': {e}", tmp_path.display()));
    }

    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("Failed to atomically replace '{}': {e}", path.display()));
    }

    #[cfg(unix)]
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

fn validate_package_name(pkg_name: &str) -> Result<(), String> {
    if pkg_name.is_empty() {
        return Err("Package name must not be empty.".to_string());
    }
    let mut chars = pkg_name.chars();
    let first = chars.next().unwrap();
    if !(first.is_ascii_alphabetic() || first == '_') {
        return Err(format!(
            "Invalid package name '{pkg_name}': must start with an ASCII letter or '_'."
        ));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(format!(
            "Invalid package name '{pkg_name}': only ASCII letters, digits, and '_' are allowed."
        ));
    }
    if VARD_KEYWORDS.contains(&pkg_name) || RUST_KEYWORDS.contains(&pkg_name) {
        return Err(format!(
            "Invalid package name '{pkg_name}': reserved Vard or Rust keyword."
        ));
    }
    Ok(())
}

fn escape_vard_string(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('{', "\\{")
        .replace('}', "\\}")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn read_optional_bytes(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("Failed to read '{}': {e}", path.display())),
    }
}

fn restore_optional_bytes(path: &Path, prev: Option<&[u8]>) {
    match prev {
        Some(bytes) => {
            let _ = write_file_atomic(path, bytes);
        }
        None => {
            let _ = std::fs::remove_file(path);
        }
    }
}

pub fn create_project(name: &str) -> Result<(), String> {
    reject_control_chars("project name", name)?;
    let dir = Path::new(name);
    if dir.symlink_metadata().is_ok() {
        return Err(format!("Directory {} already exists.", quote_display_path(name)));
    }
    let raw_name = dir
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("Invalid project directory name {}.", quote_display_path(name)))?;
    let pkg_name = raw_name.replace('-', "_");
    validate_package_name(&pkg_name)?;

    let toml_name = toml::Value::String(pkg_name.clone()).to_string();
    let vard_name = escape_vard_string(&pkg_name);

    std::fs::create_dir_all(dir.join("tests"))
        .map_err(|e| format!("Failed to create project directory: {e}"))?;

    let manifest = format!(
        r#"[package]
name = {toml_name}
version = "0.1.0"
vard_version = "0.1.0"
entry = "main.vd"

[capabilities]
allow = []

[dependencies]
# Example: zero-capability pure dependency
# date_kit = {{ version = "1.2.0", allow = [] }}
# Example: host-scoped network dependency
# stripe_sdk = {{ version = "3.4.1", allow = ["net:api.stripe.com"] }}
"#
    );

    let main_vd = format!(
        r#"# {pkg_name} — Zero-trust Vard application

fn greet(user: Text, formal: Bool = false) -> Text:
    if formal:
        return "Welcome, {{user}}."
    "Hi {{user}}"

fn main():
    task = cell allow [], timeout 2s, retry 1:
        greet("{vard_name}")

    when task:
        Ok(msg):
            terminal.print(msg)
        Broken(err):
            terminal.print("Cell failed safely: {{err.message}}")
"#
    );

    let smoke_test = r#"# Smoke test for project
fn check_math() -> Int:
    2 + 2

fn main():
    result = check_math()
    if result == 4:
        terminal.print("PASS: check_math == 4")
    else:
        sys.panic("Expected 4, got {result}")
"#;

    let gitignore = "dist/\n*.vir.json\n";

    let write_all = (|| -> Result<(), String> {
        write_file_atomic(&dir.join("vard.toml"), manifest.as_bytes())?;
        write_file_atomic(&dir.join("main.vd"), main_vd.as_bytes())?;
        write_file_atomic(&dir.join("tests/smoke.vd"), smoke_test.as_bytes())?;
        write_file_atomic(&dir.join(".gitignore"), gitignore.as_bytes())?;
        Ok(())
    })();

    if let Err(e) = write_all {
        let _ = std::fs::remove_dir_all(dir);
        return Err(e);
    }

    let quoted = quote_display_path(name);
    let main_cmd = quote_display_path(&format!("{name}/main.vd"));
    println!("Created new Vard project {quoted}:");
    println!("  {}/vard.toml", name);
    println!("  {}/main.vd", name);
    println!("  {}/tests/smoke.vd", name);
    println!();
    println!("Next steps:");
    println!("  vard run {main_cmd}");
    println!("  vard check {main_cmd}");
    Ok(())
}

pub fn add_dependency(
    manifest_path: &Path,
    pkg: &str,
    version: &str,
    allow: &[String],
    path_dep: Option<String>,
    assume_yes: bool,
) -> Result<(), String> {
    reject_control_chars("package name", pkg)?;
    reject_control_chars("version", version)?;
    if version.trim().is_empty() {
        return Err("Dependency version must not be empty.".to_string());
    }
    if let Some(ref p) = path_dep {
        reject_control_chars("dependency path", p)?;
    }
    for rule in allow {
        reject_control_chars("capability rule", rule)?;
    }

    let normalized_pkg = pkg.replace('-', "_");
    validate_package_name(&normalized_pkg)?;

    let previous_manifest = read_optional_bytes(manifest_path)?;
    let mut manifest = Manifest::load(manifest_path)?;

    if manifest.dependencies.contains_key(&normalized_pkg)
        || (pkg != normalized_pkg && manifest.dependencies.contains_key(pkg))
    {
        return Err(format!(
            "Dependency '{normalized_pkg}' already exists in {}. Remove or update it explicitly before re-adding.",
            manifest_path.display()
        ));
    }

    let lock_path = manifest_path.with_file_name("vard.lock");
    let previous_lock = read_optional_bytes(&lock_path)?;
    let manifest_dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    if previous_lock.is_some() {
        let existing_lock = crate::lockfile::Lockfile::load(&lock_path)?;
        let drift = existing_lock.verify_against_at(&manifest, manifest_dir);
        if !drift.is_empty() {
            return Err(format!(
                "Refusing to update '{}' while '{}' has drift: {}",
                manifest_path.display(),
                lock_path.display(),
                drift.join("; ")
            ));
        }
    }

    // Validate capability rules before displaying label
    let _ = crate::manifest::CapabilityPolicy::from_allow_list(allow)?;

    let elevated = allow.iter().any(|c| Manifest::is_elevated_capability_rule(c));
    print!("{}", Manifest::format_nutrition_label(&normalized_pkg, version, allow));

    if !assume_yes {
        if elevated {
            print!("WARNING: '{normalized_pkg}' requests ELEVATED/wildcard capabilities. Add to vard.toml? [y/N]: ");
        } else {
            print!("Add '{normalized_pkg}' with these capabilities to vard.toml? [y/N]: ");
        }
        let _ = io::stdout().flush();
        let mut input = String::new();
        io::stdin()
            .read_line(&mut input)
            .map_err(|e| format!("Failed to read confirmation: {e}"))?;
        let answer = input.trim().to_lowercase();
        if answer != "y" && answer != "yes" {
            println!("Aborted. No changes made to vard.toml.");
            return Ok(());
        }
    }

    manifest.dependencies.insert(
        normalized_pkg.clone(),
        DependencySpec::Detailed(DetailedDependency {
            version: Some(version.to_string()),
            path: path_dep,
            git: None,
            allow: allow.to_vec(),
        }),
    );

    let rendered = manifest.render_toml()?;
    write_file_atomic(manifest_path, rendered.as_bytes())?;

    let lock = crate::lockfile::Lockfile::from_manifest_at(&manifest, manifest_dir)?;
    let commit_res = (|| -> Result<std::path::PathBuf, String> {
        lock.write_to(&lock_path)?;
        lock.populate_cache()
    })();

    let store = match commit_res {
        Ok(store) => store,
        Err(e) => {
            restore_optional_bytes(manifest_path, previous_manifest.as_deref());
            restore_optional_bytes(&lock_path, previous_lock.as_deref());
            return Err(e);
        }
    };

    println!("Added '{normalized_pkg}@{version}' to {}.", manifest_path.display());
    println!("Updated {} (cache: {}).", lock_path.display(), store.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("vard_scaffold_test_{label}_{}_{nanos}", std::process::id()))
    }

    #[test]
    fn create_project_rejects_injection_names() {
        assert!(validate_package_name("good_name_1").is_ok());
        assert!(validate_package_name("").is_err());
        assert!(validate_package_name("123bad").is_err());
        assert!(validate_package_name("bad\"name").is_err());
        assert!(validate_package_name("bad{name}").is_err());
        assert!(validate_package_name("bad\nname").is_err());
        assert!(validate_package_name("bad-name").is_err());
        assert!(validate_package_name("cell").is_err());
        assert!(validate_package_name("match").is_err());

        let base = tmp_dir("inject");
        let _ = std::fs::create_dir_all(&base);
        let evil = base.join("evil\"}\n[evil]");
        let err = create_project(evil.to_str().unwrap()).unwrap_err();
        assert!(err.contains("control characters") || err.contains("Invalid package name"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn create_project_valid_name_writes_parseable_manifest_and_code() {
        let base = tmp_dir("valid");
        let proj = base.join("my-app");
        create_project(proj.to_str().unwrap()).unwrap();
        let manifest = Manifest::load(&proj.join("vard.toml")).unwrap();
        assert_eq!(manifest.package.name, "my_app");
        let main_src = std::fs::read_to_string(proj.join("main.vd")).unwrap();
        let (_, ldiags) = crate::lexer::tokenize(&main_src, "main.vd");
        assert!(ldiags.is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn write_file_atomic_replaces_existing_file() {
        let base = tmp_dir("atomic");
        std::fs::create_dir_all(&base).unwrap();
        let target = base.join("vard.toml");
        write_file_atomic(&target, b"first").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "first");
        write_file_atomic(&target, b"second").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "second");
        let entries: Vec<_> = std::fs::read_dir(&base).unwrap().collect();
        assert_eq!(entries.len(), 1);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn add_dependency_rejects_overwrite_and_lock_drift_and_control_chars() {
        let base = tmp_dir("add_dep");
        let proj = base.join("proj");
        create_project(proj.to_str().unwrap()).unwrap();
        let manifest_path = proj.join("vard.toml");
        let lock_path = proj.join("vard.lock");

        assert!(add_dependency(&manifest_path, "foo\0bar", "1.0.0", &[], None, true).is_err());
        assert!(add_dependency(&manifest_path, "foo", "1.0\n0", &[], None, true).is_err());
        assert!(add_dependency(&manifest_path, "fn", "1.0.0", &[], None, true).is_err());

        add_dependency(&manifest_path, "date-kit", "1.0.0", &[], None, true).unwrap();
        let m = Manifest::load(&manifest_path).unwrap();
        assert!(m.dependencies.contains_key("date_kit"));
        assert!(!m.dependencies.contains_key("date-kit"));

        // Reject overwriting existing dependency
        assert!(add_dependency(&manifest_path, "date_kit", "2.0.0", &[], None, true).is_err());
        assert!(add_dependency(&manifest_path, "date-kit", "2.0.0", &[], None, true).is_err());

        // Reject updating when lockfile drifted
        std::fs::write(&lock_path, "version = 1\nvard_version = \"0.1.0\"\n[packages]\n").unwrap();
        assert!(add_dependency(&manifest_path, "other_pkg", "1.0.0", &[], None, true).is_err());

        let _ = std::fs::remove_dir_all(&base);
    }
}
