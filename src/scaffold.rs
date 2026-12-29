use crate::manifest::{DependencySpec, DetailedDependency, Manifest};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Writes `contents` to `path` atomically by writing to a unique temp file in
/// the same directory, syncing, and renaming over `path`.
pub(crate) fn write_file_atomic(path: &Path, contents: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let write_res = (|| -> io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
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
            "Invalid package name '{pkg_name}': only ASCII letters, digits, '_', and '-' are allowed."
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

pub fn create_project(name: &str) -> Result<(), String> {
    let dir = Path::new(name);
    if dir.exists() {
        return Err(format!("Directory '{name}' already exists."));
    }
    let raw_name = dir
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("Invalid project directory name '{name}'."))?;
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

    write_file_atomic(&dir.join("vard.toml"), manifest.as_bytes())?;
    write_file_atomic(&dir.join("main.vd"), main_vd.as_bytes())?;
    write_file_atomic(&dir.join("tests/smoke.vd"), smoke_test.as_bytes())?;
    write_file_atomic(&dir.join(".gitignore"), gitignore.as_bytes())?;

    println!("Created new Vard project '{name}':");
    println!("  {name}/vard.toml");
    println!("  {name}/main.vd");
    println!("  {name}/tests/smoke.vd");
    println!();
    println!("Next steps:");
    println!("  vard run {name}/main.vd");
    println!("  vard check {name}/main.vd");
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
    let normalized_pkg = pkg.replace('-', "_");
    validate_package_name(&normalized_pkg)?;

    let previous_manifest = std::fs::read(manifest_path).ok();
    let mut manifest = Manifest::load(manifest_path)?;

    // Validate capability rules before displaying label
    let _ = crate::manifest::CapabilityPolicy::from_allow_list(allow)?;

    let elevated = allow.iter().any(|c| Manifest::is_elevated_capability_rule(c));
    print!("{}", Manifest::format_nutrition_label(pkg, version, allow));

    if !assume_yes {
        if elevated {
            print!("WARNING: '{pkg}' requests ELEVATED/wildcard capabilities. Add to vard.toml? [y/N]: ");
        } else {
            print!("Add '{pkg}' with these capabilities to vard.toml? [y/N]: ");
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
        pkg.to_string(),
        DependencySpec::Detailed(DetailedDependency {
            version: Some(version.to_string()),
            path: path_dep,
            git: None,
            allow: allow.to_vec(),
        }),
    );

    let rendered = manifest.render_toml()?;
    write_file_atomic(manifest_path, rendered.as_bytes())?;

    let lock = crate::lockfile::Lockfile::from_manifest(&manifest);
    let lock_path = manifest_path.with_file_name("vard.lock");
    if let Err(e) = lock.write_to(&lock_path) {
        if let Some(prev) = previous_manifest {
            let _ = write_file_atomic(manifest_path, &prev);
        }
        return Err(e);
    }
    let store = lock.populate_cache()?;

    println!("Added '{pkg}@{version}' to {}.", manifest_path.display());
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

        let base = tmp_dir("inject");
        let _ = std::fs::create_dir_all(&base);
        let evil = base.join("evil\"}\n[evil]");
        let err = create_project(evil.to_str().unwrap()).unwrap_err();
        assert!(err.contains("Invalid package name"));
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
}
