use crate::build_emit;
use crate::checker;
use crate::diagnostics::{self, apply_fixes, Diagnostic};
use crate::formatter;
use crate::lexer;
use crate::manifest::{CapabilityPolicy, Manifest};
use crate::parser;
use crate::runtime;
use crate::scaffold;
use crate::vir;
use clap::{Parser, Subcommand, ValueEnum};
use std::path::{Path, PathBuf};

#[derive(Debug, Parser)]
#[command(
    name = "vard",
    version = "0.1.0",
    about = "Zero-trust, fault-isolated programming that feels like wearing glasses."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Scaffold a new Vard project with vard.toml and main.vd
    New {
        /// Project directory name
        name: String,
    },
    /// Parse, verify types & capabilities, lower to VIR, and execute a .vd file
    Run {
        /// Path to the .vd source file
        file: PathBuf,
        /// Unsafe opt-in: allow all capabilities when running a standalone file without vard.toml
        #[arg(long)]
        allow_all: bool,
    },
    /// Fast static verification of types, capabilities, and manifests
    Check {
        /// .vd file or directory to check
        path: PathBuf,
        /// Emit structured JSON-lines diagnostics for AI agents & tooling
        #[arg(long)]
        json: bool,
        /// Print Stage 1 token stream as JSON
        #[arg(long)]
        emit_tokens: bool,
        /// Print Stage 2 AST as JSON
        #[arg(long)]
        emit_ast: bool,
        /// Print Stage 4 VIR intermediate representation as JSON
        #[arg(long)]
        emit_vir: bool,
        /// Unsafe opt-in: allow all capabilities when checking standalone files without vard.toml
        #[arg(long)]
        allow_all: bool,
    },
    /// Apply machine-applicable remediation fixes (e.g. missing `needs` clauses)
    Fix {
        /// Path to the .vd source file
        file: PathBuf,
        /// Show what would change without modifying the file
        #[arg(long)]
        dry_run: bool,
        /// Unsafe opt-in: allow all capabilities when fixing standalone files without vard.toml
        #[arg(long)]
        allow_all: bool,
    },
    /// Format .vd source files using Vard's 4-space style
    Fmt {
        /// .vd file or directory to format
        path: PathBuf,
        /// Exit non-zero if formatting changes are needed
        #[arg(long)]
        check: bool,
    },
    /// Execute .vd test files in isolated cells and report results
    Test {
        /// Test file or directory (defaults to ./tests)
        #[arg(default_value = "tests")]
        path: PathBuf,
        /// Unsafe opt-in: allow all capabilities when running standalone tests without vard.toml
        #[arg(long)]
        allow_all: bool,
    },
    /// Display a capability nutrition label and add a bounded dependency to vard.toml
    Add {
        /// Package name
        pkg: String,
        /// Package version
        #[arg(long, default_value = "0.1.0")]
        version: String,
        /// Explicit capabilities granted (e.g. --allow net:api.stripe.com)
        #[arg(long = "allow")]
        allow: Vec<String>,
        /// Optional local filesystem path for dependency
        #[arg(long)]
        path: Option<String>,
        /// Skip interactive confirmation prompt
        #[arg(short, long)]
        yes: bool,
    },
    /// Build a verified VIR bundle (default) or Rust preview transpilation
    Build {
        /// Path to the .vd source file
        file: PathBuf,
        /// Output artifact path
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Target format
        #[arg(long, value_enum, default_value = "vir")]
        target: BuildTarget,
        /// Unsafe opt-in: allow all capabilities when building a standalone file without vard.toml
        #[arg(long)]
        allow_all: bool,
    },
    /// Start the Vard Language Server Protocol endpoint (Phase 3 preview)
    Lsp,
    /// Check for Vard toolchain updates
    Upgrade,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum BuildTarget {
    Vir,
    Rust,
}

pub struct CompiledUnit {
    pub file: String,
    pub source: String,
    pub program: crate::ast::Program,
    pub diagnostics: Vec<Diagnostic>,
    pub vir: Option<vir::VirProgram>,
    pub policy: CapabilityPolicy,
}

fn verify_lockfile_diagnostics(manifest_path: &Path, manifest: &Manifest) -> Vec<Diagnostic> {
    let lock_path = manifest_path.with_file_name("vard.lock");
    if !lock_path.is_file() {
        return Vec::new();
    }
    match crate::lockfile::Lockfile::load(&lock_path) {
        Ok(lock) => lock
            .verify_against(manifest)
            .into_iter()
            .map(|drift| {
                Diagnostic::error(
                    "E0501",
                    "Lockfile capability drift detected",
                    lock_path.display().to_string(),
                    crate::diagnostics::Span::empty(),
                    drift,
                    "Re-run `vard add` to regenerate vard.lock after reviewing capability changes.",
                )
            })
            .collect(),
        Err(e) => vec![Diagnostic::error(
            "E0501",
            "Lockfile capability drift detected",
            lock_path.display().to_string(),
            crate::diagnostics::Span::empty(),
            e,
            "Fix or regenerate vard.lock before running or building.",
        )],
    }
}

pub fn compile_file(path: &Path) -> Result<CompiledUnit, String> {
    compile_file_with_options(path, false, true)
}

fn compile_file_with_options(
    path: &Path,
    allow_all_without_manifest: bool,
    check_lockfile: bool,
) -> Result<CompiledUnit, String> {
    let source = std::fs::read_to_string(path)
        .map_err(|e| format!("Failed to read '{}': {e}", path.display()))?;
    let file = path.display().to_string();

    let found_manifest = Manifest::find_upward(path)?;
    let policy = match &found_manifest {
        Some((manifest_path, manifest)) => manifest.policy_at(manifest_path.parent())?,
        None if allow_all_without_manifest => CapabilityPolicy::unrestricted(),
        None => CapabilityPolicy::from_allow_list(&[])?,
    };

    let mut unit = compile_source(&source, &file, &policy);
    if let Some((manifest_path, manifest)) = &found_manifest {
        if check_lockfile {
            let lock_diags = verify_lockfile_diagnostics(manifest_path, manifest);
            if !lock_diags.is_empty() {
                unit.diagnostics.extend(lock_diags);
                unit.vir = None;
            }
        }
        for item in &unit.program.items {
            if let crate::ast::Item::Import { module, span } = item {
                if !module.contains('/')
                    && !module.contains('\\')
                    && !module.ends_with(".vd")
                    && manifest.dependency_policy(module)?.is_none()
                {
                    unit.diagnostics.push(Diagnostic::error(
                        "E0402",
                        format!("Undeclared dependency import '{module}'"),
                        &unit.file,
                        *span,
                        format!("Module '{module}' is not declared under [dependencies] in vard.toml."),
                        format!("Add `{module} = {{ version = \"0.1.0\", allow = [] }}` via `vard add {module}`."),
                    ));
                    unit.vir = None;
                }
            }
        }
    }
    Ok(unit)
}

pub fn compile_source(source: &str, file: &str, policy: &CapabilityPolicy) -> CompiledUnit {
    let (program, mut diagnostics) = parser::parse(source, file);
    let check_res = checker::check_with_policy(&program, file, source, policy);
    diagnostics.extend(check_res.diagnostics);

    let has_errors = diagnostics.iter().any(|d| d.is_error());
    let vir_prog = if has_errors {
        None
    } else {
        Some(vir::lower(&program))
    };

    CompiledUnit {
        file: file.to_string(),
        source: source.to_string(),
        program,
        diagnostics,
        vir: vir_prog,
        policy: policy.clone(),
    }
}

pub fn execute(cli: Cli) -> i32 {
    match cli.command {
        Command::New { name } => match scaffold::create_project(&name) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("error: {e}");
                1
            }
        },
        Command::Run { file, allow_all } => cmd_run(&file, allow_all),
        Command::Check {
            path,
            json,
            emit_tokens,
            emit_ast,
            emit_vir,
            allow_all,
        } => cmd_check(&path, json, emit_tokens, emit_ast, emit_vir, allow_all),
        Command::Fix { file, dry_run, allow_all } => cmd_fix(&file, dry_run, allow_all),
        Command::Fmt { path, check } => cmd_fmt(&path, check),
        Command::Test { path, allow_all } => cmd_test(&path, allow_all),
        Command::Add {
            pkg,
            version,
            allow,
            path,
            yes,
        } => {
            let manifest_path = match Manifest::find_upward(&std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))) {
                Ok(Some((p, _))) => p,
                Ok(None) => PathBuf::from("vard.toml"),
                Err(e) => {
                    eprintln!("error: {e}");
                    return 1;
                }
            };
            match scaffold::add_dependency(&manifest_path, &pkg, &version, &allow, path, yes) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            }
        }
        Command::Build { file, out, target, allow_all } => cmd_build(&file, out.as_deref(), target, allow_all),
        Command::Lsp => crate::lsp::run_stdio_server(),
        Command::Upgrade => cmd_upgrade(),
    }
}

fn cmd_run(file: &Path, allow_all: bool) -> i32 {
    let unit = match compile_file_with_options(file, allow_all, true) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };

    if !unit.diagnostics.is_empty() {
        eprint!("{}", diagnostics::render_all(&unit.diagnostics, &unit.source, false));
    }

    if unit.diagnostics.iter().any(|d| d.is_error()) {
        return 1;
    }

    let Some(vir_prog) = unit.vir else {
        return 1;
    };

    match runtime::run(&vir_prog, &unit.policy) {
        Ok(_) => 0,
        Err(err) => {
            eprintln!("runtime error [{}]: {}", err.kind(), err.message());
            1
        }
    }
}

fn cmd_check(
    path: &Path,
    json: bool,
    emit_tokens: bool,
    emit_ast: bool,
    emit_vir: bool,
    allow_all: bool,
) -> i32 {
    let files = match collect_vd_files(path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };

    if files.is_empty() {
        eprintln!("error: No .vd files found at '{}'", path.display());
        return 1;
    }

    let mut had_error = false;
    // #9: Verify vard.lock integrity/capability drift when present (fail-closed on corrupt vard.toml)
    match Manifest::find_upward(path) {
        Ok(Some((manifest_path, manifest))) => {
            let lock_diags = verify_lockfile_diagnostics(&manifest_path, &manifest);
            if !lock_diags.is_empty() {
                had_error = true;
                for d in lock_diags {
                    if json {
                        println!("{}", d.to_json_line(""));
                    } else {
                        eprintln!("error [{}]: {}", d.code, d.context);
                    }
                }
            }
        }
        Ok(None) => {}
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    }
    for file in files {
        let unit = match compile_file_with_options(&file, allow_all, false) {
            Ok(u) => u,
            Err(e) => {
                eprintln!("error: {e}");
                had_error = true;
                continue;
            }
        };

        if emit_tokens {
            let (tokens, _) = lexer::tokenize(&unit.source, &unit.file);
            println!("{}", serde_json::to_string_pretty(&tokens).unwrap_or_default());
        }
        if emit_ast {
            println!("{}", serde_json::to_string_pretty(&unit.program).unwrap_or_default());
        }
        if emit_vir {
            if let Some(ref v) = unit.vir {
                println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
            }
        }

        if !unit.diagnostics.is_empty() {
            if json {
                print!("{}", diagnostics::render_all(&unit.diagnostics, &unit.source, true));
            } else {
                eprint!("{}", diagnostics::render_all(&unit.diagnostics, &unit.source, false));
            }
        }

        if unit.diagnostics.iter().any(|d| d.is_error()) {
            had_error = true;
        } else if !json && !emit_tokens && !emit_ast && !emit_vir {
            println!("\x1b[38;2;16;185;129m✓\x1b[0m {} — types & capabilities verified", file.display());
        }
    }

    if had_error { 1 } else { 0 }
}

fn cmd_fix(file: &Path, dry_run: bool, allow_all: bool) -> i32 {
    let unit = match compile_file_with_options(file, allow_all, true) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };

    let (fixed, applied) = apply_fixes(&unit.source, &unit.diagnostics);
    if applied == 0 {
        println!("No automatic fixes available for '{}'.", file.display());
        return if unit.diagnostics.iter().any(|d| d.is_error()) {
            1
        } else {
            0
        };
    }

    if dry_run {
        println!("Would apply {applied} fix(es) to '{}':\n", file.display());
        print!("{fixed}");
        return 0;
    }

    if let Err(e) = std::fs::write(file, &fixed) {
        eprintln!("error: Failed to write '{}': {e}", file.display());
        return 1;
    }

    println!("\x1b[38;2;16;185;129m✓\x1b[0m Applied {applied} fix(es) to '{}'.", file.display());
    0
}

fn cmd_fmt(path: &Path, check_only: bool) -> i32 {
    let files = match collect_vd_files(path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };

    let mut unformatted = 0usize;
    for file in files {
        let src = match std::fs::read_to_string(&file) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: Failed to read '{}': {e}", file.display());
                return 1;
            }
        };
        let formatted = formatter::format_source(&src);
        if formatted != src {
            if check_only {
                eprintln!("would reformat: {}", file.display());
                unformatted += 1;
            } else {
                if let Err(e) = std::fs::write(&file, &formatted) {
                    eprintln!("error: Failed to write '{}': {e}", file.display());
                    return 1;
                }
                println!("formatted: {}", file.display());
            }
        }
    }

    if check_only && unformatted > 0 {
        1
    } else {
        0
    }
}

fn cmd_test(path: &Path, allow_all: bool) -> i32 {
    let files = match collect_vd_files(path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };

    if files.is_empty() {
        println!("No .vd test files found at '{}'.", path.display());
        return 0;
    }

    let mut passed = 0usize;
    let mut failed = 0usize;

    for file in files {
        let unit = match compile_file_with_options(&file, allow_all, true) {
            Ok(u) => u,
            Err(e) => {
                eprintln!("\x1b[38;2;239;68;68m✗\x1b[0m {} — {e}", file.display());
                failed += 1;
                continue;
            }
        };

        if unit.diagnostics.iter().any(|d| d.is_error()) {
            eprintln!("\x1b[38;2;239;68;68m✗\x1b[0m {} — check failed", file.display());
            eprint!("{}", diagnostics::render_all(&unit.diagnostics, &unit.source, false));
            failed += 1;
            continue;
        }

        let Some(vir_prog) = unit.vir else {
            failed += 1;
            continue;
        };

        let res = runtime::run_captured_isolated(&vir_prog, &unit.policy);
        match res.outcome {
            Ok(runtime::Value::Broken {
                kind,
                message,
                attempts,
            }) => {
                eprintln!(
                    "\x1b[38;2;239;68;68m✗\x1b[0m {} — unhandled cell Broken [{kind}] {message} (attempts: {attempts})",
                    file.display()
                );
                if !res.stdout.is_empty() {
                    for line in res.stdout.lines() {
                        eprintln!("    {line}");
                    }
                }
                failed += 1;
            }
            Ok(_) => {
                println!("\x1b[38;2;16;185;129m✓\x1b[0m {}", file.display());
                if !res.stdout.is_empty() {
                    for line in res.stdout.lines() {
                        println!("    {line}");
                    }
                }
                passed += 1;
            }
            Err(err) => {
                eprintln!(
                    "\x1b[38;2;239;68;68m✗\x1b[0m {} — [{}] {}",
                    file.display(),
                    err.kind(),
                    err.message()
                );
                if !res.stdout.is_empty() {
                    for line in res.stdout.lines() {
                        eprintln!("    {line}");
                    }
                }
                if !res.stderr.is_empty() {
                    for line in res.stderr.lines() {
                        eprintln!("    {line}");
                    }
                }
                failed += 1;
            }
        }
    }

    println!("\nTest summary: {passed} passed, {failed} failed.");
    if failed > 0 { 1 } else { 0 }
}

fn cmd_build(file: &Path, out: Option<&Path>, target: BuildTarget, allow_all: bool) -> i32 {
    let unit = match compile_file_with_options(file, allow_all, true) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    if !unit.diagnostics.is_empty() {
        eprint!("{}", diagnostics::render_all(&unit.diagnostics, &unit.source, false));
    }
    if unit.diagnostics.iter().any(|d| d.is_error()) {
        return 1;
    }
    let Some(vir_prog) = unit.vir else {
        return 1;
    };

    let result = match target {
        BuildTarget::Vir => build_emit::emit_vir_bundle(&vir_prog, file, out),
        BuildTarget::Rust => build_emit::emit_rust_preview(&vir_prog, file, out),
    };

    match result {
        Ok(path) => {
            println!(
                "\x1b[38;2;16;185;129m✓\x1b[0m Built {} (folded: {}, pruned: {}, cells: {})",
                path.display(),
                vir_prog.stats.constants_folded,
                vir_prog.stats.dead_stmts_pruned,
                vir_prog.stats.cell_boundaries
            );
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

fn collect_vd_files(path: &Path) -> Result<Vec<PathBuf>, String> {
    if path.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    if !path.is_dir() {
        return Err(format!("Path '{}' does not exist.", path.display()));
    }
    let mut files = Vec::new();
    let mut visited = std::collections::BTreeSet::new();
    collect_recursive(path, &mut visited, &mut files)?;
    files.sort();
    Ok(files)
}

fn collect_recursive(
    dir: &Path,
    visited: &mut std::collections::BTreeSet<PathBuf>,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let canon = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    if !visited.insert(canon) {
        return Ok(());
    }
    let entries = std::fs::read_dir(dir)
        .map_err(|e| format!("Failed to read directory '{}': {e}", dir.display()))?;
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let p = entry.path();
        if ft.is_dir() {
            collect_recursive(&p, visited, out)?;
        } else if ft.is_file() && p.extension().and_then(|s| s.to_str()) == Some("vd") {
            out.push(p);
        }
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
const MAX_UPGRADE_METADATA_BYTES: usize = 1024 * 1024;

#[cfg(target_arch = "wasm32")]
fn cmd_upgrade() -> i32 {
    let current = env!("CARGO_PKG_VERSION");
    println!("Current version: vard v{current} (upgrade check unavailable on wasm32)");
    0
}

#[cfg(not(target_arch = "wasm32"))]
fn cmd_upgrade() -> i32 {
    use std::io::Read;

    let current = env!("CARGO_PKG_VERSION");
    println!("Current version: vard v{current}");
    let url = "https://api.github.com/repos/Sarthak702-droid/Vard/releases/latest";
    match ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .get(url)
        .set("User-Agent", "vard-cli")
        .call()
    {
        Ok(resp) => {
            let mut buf = Vec::new();
            let read_ok = resp
                .into_reader()
                .take((MAX_UPGRADE_METADATA_BYTES + 1) as u64)
                .read_to_end(&mut buf)
                .is_ok();
            if read_ok && buf.len() <= MAX_UPGRADE_METADATA_BYTES {
                if let Ok(json) = serde_json::from_slice::<serde_json::Value>(&buf) {
                    if let Some(tag) = json.get("tag_name").and_then(|v| v.as_str()) {
                        let safe_tag: String = tag
                            .chars()
                            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                            .collect();
                        if !safe_tag.is_empty() {
                            println!("Latest release: {safe_tag}");
                            let latest = safe_tag.strip_prefix('v').unwrap_or(&safe_tag);
                            if latest == current {
                                println!("You are already on the latest version.");
                            } else if cfg!(windows) {
                                println!("Upgrade with:");
                                println!("  irm https://raw.githubusercontent.com/Sarthak702-droid/Vard/main/install.ps1 | iex");
                            } else {
                                println!("Upgrade with:");
                                println!("  curl -fsSL https://raw.githubusercontent.com/Sarthak702-droid/Vard/main/install.sh | sh");
                            }
                            return 0;
                        }
                    }
                }
            }
            println!("No published release tag found yet.");
            0
        }
        Err(_) => {
            println!("No published GitHub release available yet (running from source v{current}).");
            0
        }
    }
}
