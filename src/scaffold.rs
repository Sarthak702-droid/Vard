use crate::manifest::{DependencySpec, DetailedDependency, Manifest};
use std::io::{self, Write};
use std::path::Path;

pub fn create_project(name: &str) -> Result<(), String> {
    let dir = Path::new(name);
    if dir.exists() {
        return Err(format!("Directory '{name}' already exists."));
    }
    let pkg_name = dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(name)
        .replace('-', "_");

    std::fs::create_dir_all(dir.join("tests"))
        .map_err(|e| format!("Failed to create project directory: {e}"))?;

    let manifest = format!(
        r#"[package]
name = "{pkg_name}"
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
        greet("{pkg_name}")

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

    std::fs::write(dir.join("vard.toml"), manifest)
        .map_err(|e| format!("Failed to write vard.toml: {e}"))?;
    std::fs::write(dir.join("main.vd"), main_vd)
        .map_err(|e| format!("Failed to write main.vd: {e}"))?;
    std::fs::write(dir.join("tests/smoke.vd"), smoke_test)
        .map_err(|e| format!("Failed to write tests/smoke.vd: {e}"))?;
    std::fs::write(dir.join(".gitignore"), gitignore)
        .map_err(|e| format!("Failed to write .gitignore: {e}"))?;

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
    let mut manifest = Manifest::load(manifest_path)?;

    // Validate capability rules before displaying label
    let _ = crate::manifest::CapabilityPolicy::from_allow_list(allow)?;

    print!("{}", Manifest::format_nutrition_label(pkg, version, allow));

    if !assume_yes {
        print!("Add '{pkg}' with these capabilities to vard.toml? [y/N]: ");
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
    std::fs::write(manifest_path, rendered)
        .map_err(|e| format!("Failed to update '{}': {e}", manifest_path.display()))?;

    let lock = crate::lockfile::Lockfile::from_manifest(&manifest);
    let lock_path = manifest_path.with_file_name("vard.lock");
    lock.write_to(&lock_path)?;
    let store = lock.populate_cache()?;

    println!("Added '{pkg}@{version}' to {}.", manifest_path.display());
    println!("Updated {} (cache: {}).", lock_path.display(), store.display());
    Ok(())
}
