use crate::build_emit;
use crate::checker;
use crate::diagnostics::{self, apply_fixes, Diagnostic, Span};
use crate::formatter;
use crate::lexer;
use crate::manifest::{CapabilityPolicy, Manifest};
use crate::parser;
use crate::runtime;
use crate::scaffold;
use crate::vir;
use clap::{Parser, Subcommand, ValueEnum};
use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_SOURCE_BYTES: usize = 8 * 1024 * 1024;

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
        /// Unsafe opt-in: allow emitting --target rust preview when capability/isolation features are not enforced
        #[arg(long)]
        unsafe_preview: bool,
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

fn read_source_bounded(path: &Path) -> Result<String, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("Failed to inspect '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("Refusing to read symlink '{}'.", path.display()));
    }
    if !meta.is_file() {
        return Err(format!("Path '{}' is not a regular file.", path.display()));
    }
    if meta.len() > MAX_SOURCE_BYTES as u64 {
        return Err(format!(
            "File '{}' exceeds maximum allowed size of {} bytes.",
            path.display(),
            MAX_SOURCE_BYTES
        ));
    }
    let file = std::fs::File::open(path)
        .map_err(|e| format!("Failed to open '{}': {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take((MAX_SOURCE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed to read '{}': {e}", path.display()))?;
    if buf.len() > MAX_SOURCE_BYTES {
        return Err(format!(
            "File '{}' exceeds maximum allowed size of {} bytes.",
            path.display(),
            MAX_SOURCE_BYTES
        ));
    }
    String::from_utf8(buf)
        .map_err(|e| format!("File '{}' is not valid UTF-8: {e}", path.display()))
}

fn emit_cli_error(json: bool, file: &str, code: &str, message: &str) {
    if json {
        let diag = Diagnostic::error(
            code,
            message,
            file,
            Span::empty(),
            message,
            "Verify the file path, manifest, permissions, and size limits.",
        );
        println!("{}", diag.to_json_line(""));
    } else {
        eprintln!("error: {message}");
    }
}

fn verify_lockfile_diagnostics(manifest_path: &Path, manifest: &Manifest) -> Vec<Diagnostic> {
    let lock_path = manifest_path.with_file_name("vard.lock");
    if !lock_path.is_file() {
        return Vec::new();
    }
    let manifest_dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    match crate::lockfile::Lockfile::load(&lock_path) {
        Ok(lock) => lock
            .verify_against_at(manifest, manifest_dir)
            .into_iter()
            .map(|drift| {
                Diagnostic::error(
                    "E0501",
                    "Lockfile capability drift detected",
                    lock_path.display().to_string(),
                    Span::empty(),
                    drift,
                    "Re-run `vard add` to regenerate vard.lock after reviewing capability changes.",
                )
            })
            .collect(),
        Err(e) => vec![Diagnostic::error(
            "E0501",
            "Lockfile capability drift detected",
            lock_path.display().to_string(),
            Span::empty(),
            e,
            "Fix or regenerate vard.lock before running or building.",
        )],
    }
}

pub fn compile_file(path: &Path) -> Result<CompiledUnit, String> {
    compile_file_with_options(path, false, true, None)
}

fn compile_file_with_options(
    path: &Path,
    allow_all_without_manifest: bool,
    check_lockfile: bool,
    seen_manifests: Option<&mut BTreeSet<PathBuf>>,
) -> Result<CompiledUnit, String> {
    let source = read_source_bounded(path)?;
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
            let key = std::fs::canonicalize(manifest_path)
                .unwrap_or_else(|_| manifest_path.clone());
            let should_verify = seen_manifests.map_or(true, |set| set.insert(key));
            if should_verify {
                let lock_diags = verify_lockfile_diagnostics(manifest_path, manifest);
                if !lock_diags.is_empty() {
                    unit.diagnostics.extend(lock_diags);
                    unit.vir = None;
                }
            }
        }
        for item in &unit.program.items {
            if let crate::ast::Item::Import { module, span } = item {
                if !module.contains('/')
                    && !module.contains('\\')
                    && !module.ends_with(".vd")
                {
                    match manifest.dependency_policy_at(module, manifest_path.parent()) {
                        Ok(None) => {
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
                        Err(e) => {
                            unit.diagnostics.push(Diagnostic::error(
                                "E0402",
                                format!("Invalid dependency policy for '{module}'"),
                                &unit.file,
                                *span,
                                e,
                                "Fix the dependency's `allow` list in vard.toml.",
                            ));
                            unit.vir = None;
                        }
                        Ok(Some(_)) => {}
                    }
                }
            }
        }
        let has_local_import = unit.program.items.iter().any(|item| {
            matches!(
                item,
                crate::ast::Item::Import { module, .. }
                    if (module.ends_with(".vd") || module.contains('/'))
                        && !module.contains('\\')
            )
        });
        if has_local_import
            && !unit
                .diagnostics
                .iter()
                .any(|d| d.code == "E0403" || d.code == "E0402")
        {
            if let Some(root_dir) = manifest_path.parent() {
                if let Err(err) =
                    crate::module_loader::resolve_module_graph(path, root_dir, Some(manifest))
                {
                    unit.diagnostics.push(Diagnostic::error(
                        "E0402",
                        format!("Module graph resolution failed: {err}"),
                        &unit.file,
                        Span::empty(),
                        err,
                        "Ensure imported local .vd modules exist inside the project root and satisfy manifest capability scopes.",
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
        Command::Build {
            file,
            out,
            target,
            allow_all,
            unsafe_preview,
        } => cmd_build(&file, out.as_deref(), target, allow_all, unsafe_preview),
        Command::Lsp => crate::lsp::run_stdio_server(),
        Command::Upgrade => cmd_upgrade(),
    }
}

fn cmd_run(file: &Path, allow_all: bool) -> i32 {
    let unit = match compile_file_with_options(file, allow_all, true, None) {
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

fn emit_json_batch(
    values: Vec<serde_json::Value>,
    multi_file: bool,
    label: &str,
) -> Result<(), String> {
    if multi_file {
        let rendered = serde_json::to_string_pretty(&values)
            .map_err(|e| format!("Failed to serialize {label}: {e}"))?;
        println!("{rendered}");
    } else {
        for v in values {
            let rendered = serde_json::to_string_pretty(&v)
                .map_err(|e| format!("Failed to serialize {label}: {e}"))?;
            println!("{rendered}");
        }
    }
    Ok(())
}

fn cmd_check(
    path: &Path,
    json: bool,
    emit_tokens: bool,
    emit_ast: bool,
    emit_vir: bool,
    allow_all: bool,
) -> i32 {
    let path_display = path.display().to_string();
    let files = match collect_vd_files(path) {
        Ok(f) => f,
        Err(e) => {
            emit_cli_error(json, &path_display, "E0001", &e);
            return 1;
        }
    };

    if files.is_empty() {
        let msg = format!("No .vd files found at '{}'", path.display());
        emit_cli_error(json, &path_display, "E0001", &msg);
        return 1;
    }

    let mut had_error = false;
    let mut seen_manifests = BTreeSet::new();
    let multi_file = files.len() > 1;
    let mut tokens_batch: Vec<serde_json::Value> = Vec::new();
    let mut ast_batch: Vec<serde_json::Value> = Vec::new();
    let mut vir_batch: Vec<serde_json::Value> = Vec::new();

    // Verify root path's vard.lock if present (fail-closed on corrupt vard.toml).
    // Deduplicated against manifests discovered for every individual .vd file below.
    match Manifest::find_upward(path) {
        Ok(Some((manifest_path, manifest))) => {
            let key = std::fs::canonicalize(&manifest_path)
                .unwrap_or_else(|_| manifest_path.clone());
            if seen_manifests.insert(key) {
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
        }
        Ok(None) => {}
        Err(e) => {
            emit_cli_error(json, &path_display, "E0402", &e);
            return 1;
        }
    }

    for file in &files {
        let unit = match compile_file_with_options(file, allow_all, true, Some(&mut seen_manifests)) {
            Ok(u) => u,
            Err(e) => {
                emit_cli_error(json, &file.display().to_string(), "E0001", &e);
                had_error = true;
                continue;
            }
        };

        if emit_tokens {
            let (tokens, _) = lexer::tokenize(&unit.source, &unit.file);
            match serde_json::to_value(&tokens) {
                Ok(val) => tokens_batch.push(val),
                Err(e) => {
                    emit_cli_error(
                        json,
                        &unit.file,
                        "E0002",
                        &format!("Failed to serialize tokens for '{}': {e}", unit.file),
                    );
                    had_error = true;
                }
            }
        }
        if emit_ast {
            match serde_json::to_value(&unit.program) {
                Ok(val) => ast_batch.push(val),
                Err(e) => {
                    emit_cli_error(
                        json,
                        &unit.file,
                        "E0002",
                        &format!("Failed to serialize AST for '{}': {e}", unit.file),
                    );
                    had_error = true;
                }
            }
        }
        if emit_vir {
            if let Some(ref v) = unit.vir {
                match serde_json::to_value(v) {
                    Ok(val) => vir_batch.push(val),
                    Err(e) => {
                        emit_cli_error(
                            json,
                            &unit.file,
                            "E0002",
                            &format!("Failed to serialize VIR for '{}': {e}", unit.file),
                        );
                        had_error = true;
                    }
                }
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

    if emit_tokens {
        if let Err(e) = emit_json_batch(tokens_batch, multi_file, "tokens") {
            emit_cli_error(json, &path_display, "E0002", &e);
            had_error = true;
        }
    }
    if emit_ast {
        if let Err(e) = emit_json_batch(ast_batch, multi_file, "AST") {
            emit_cli_error(json, &path_display, "E0002", &e);
            had_error = true;
        }
    }
    if emit_vir {
        if let Err(e) = emit_json_batch(vir_batch, multi_file, "VIR") {
            emit_cli_error(json, &path_display, "E0002", &e);
            had_error = true;
        }
    }

    if had_error { 1 } else { 0 }
}

fn cmd_fix(file: &Path, dry_run: bool, allow_all: bool) -> i32 {
    let unit = match compile_file_with_options(file, allow_all, true, None) {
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
        let recheck = compile_source(&fixed, &unit.file, &unit.policy);
        let had_non_fixable = unit.diagnostics.iter().any(|d| d.is_error() && d.fix.is_none());
        return if had_non_fixable || recheck.diagnostics.iter().any(|d| d.is_error()) {
            1
        } else {
            0
        };
    }

    if let Err(e) = scaffold::write_file_atomic(file, fixed.as_bytes()) {
        eprintln!("error: Failed to write '{}': {e}", file.display());
        return 1;
    }

    println!("\x1b[38;2;16;185;129m✓\x1b[0m Applied {applied} fix(es) to '{}'.", file.display());
    match compile_file_with_options(file, allow_all, true, None) {
        Ok(after) => {
            if after.diagnostics.iter().any(|d| d.is_error()) {
                eprint!("{}", diagnostics::render_all(&after.diagnostics, &after.source, false));
                1
            } else {
                0
            }
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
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
        let src = match read_source_bounded(&file) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: {e}");
                return 1;
            }
        };
        let formatted = formatter::format_source(&src);
        if formatted != src {
            if check_only {
                eprintln!("would reformat: {}", file.display());
                unformatted += 1;
            } else {
                if let Err(e) = scaffold::write_file_atomic(&file, formatted.as_bytes()) {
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
        eprintln!("error: No .vd test files found at '{}'.", path.display());
        return 1;
    }

    let mut passed = 0usize;
    let mut failed = 0usize;

    for file in files {
        let unit = match compile_file_with_options(&file, allow_all, true, None) {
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

fn cmd_build(
    file: &Path,
    out: Option<&Path>,
    target: BuildTarget,
    allow_all: bool,
    unsafe_preview: bool,
) -> i32 {
    let unit = match compile_file_with_options(file, allow_all, true, None) {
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

    if matches!(target, BuildTarget::Rust) {
        let unsupported = build_emit::unsupported_rust_features(&vir_prog);
        if !unsupported.is_empty() && !unsafe_preview {
            for w in &unsupported {
                eprintln!("error[target=rust]: {w}");
            }
            eprintln!(
                "error: Refusing to emit unsandboxed Rust preview without --unsafe-preview."
            );
            return 1;
        }
    }

    let result = match target {
        BuildTarget::Vir => build_emit::emit_vir_bundle(&vir_prog, file, out),
        BuildTarget::Rust => build_emit::emit_rust_preview_checked(&vir_prog, file, out, unsafe_preview),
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
    let meta = std::fs::symlink_metadata(path)
        .map_err(|_| format!("Path '{}' does not exist.", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("Refusing to follow symlink '{}'.", path.display()));
    }
    if meta.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    if !meta.is_dir() {
        return Err(format!("Path '{}' is not a regular file or directory.", path.display()));
    }
    let mut files = Vec::new();
    let mut visited = BTreeSet::new();
    collect_recursive(path, &mut visited, &mut files)?;
    files.sort();
    Ok(files)
}

fn collect_recursive(
    dir: &Path,
    visited: &mut BTreeSet<PathBuf>,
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

/// Strictly validates a GitHub release tag against `^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`.
fn is_valid_release_tag(tag: &str) -> bool {
    let Some(rest) = tag.strip_prefix('v') else {
        return false;
    };
    let (core, pre) = match rest.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (rest, None),
    };
    let mut parts = core.split('.');
    let Some(major) = parts.next() else { return false };
    let Some(minor) = parts.next() else { return false };
    let Some(patch) = parts.next() else { return false };
    if parts.next().is_some() {
        return false;
    }
    let digits_only = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !digits_only(major) || !digits_only(minor) || !digits_only(patch) {
        return false;
    }
    if let Some(p) = pre {
        if p.is_empty()
            || p.starts_with('.')
            || p.ends_with('.')
            || p.contains("..")
            || !p
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return false;
        }
    }
    true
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
    let current = env!("CARGO_PKG_VERSION");
    println!("Current version: vard v{current}");
    let url = "https://api.github.com/repos/Sarthak702-droid/Vard/releases/latest";
    let config = ureq::Agent::config_builder()
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(std::time::Duration::from_secs(5)))
        .build();
    let agent: ureq::Agent = config.into();
    match agent.get(url).header("User-Agent", "vard-cli").call() {
        Ok(resp) if resp.status().as_u16() == 404 => {
            println!("No published GitHub release available yet (HTTP 404; running from source v{current}).");
            0
        }
        Ok(resp) if !resp.status().is_success() => {
            let code = resp.status().as_u16();
            let reason = resp.status().canonical_reason().unwrap_or("error");
            eprintln!("error: GitHub API returned HTTP {code} ({reason}).");
            1
        }
        Ok(resp) => {
            let mut buf = Vec::new();
            let read_res = resp
                .into_body()
                .into_reader()
                .take((MAX_UPGRADE_METADATA_BYTES + 1) as u64)
                .read_to_end(&mut buf);
            if let Err(e) = read_res {
                eprintln!("error: Failed to read release metadata: {e}");
                return 1;
            }
            if buf.len() > MAX_UPGRADE_METADATA_BYTES {
                eprintln!("error: Release metadata response exceeded maximum allowed size.");
                return 1;
            }
            let json: serde_json::Value = match serde_json::from_slice(&buf) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("error: Invalid JSON in release metadata: {e}");
                    return 1;
                }
            };
            let Some(tag) = json.get("tag_name").and_then(|v| v.as_str()) else {
                eprintln!("error: Release metadata is missing a valid 'tag_name' field.");
                return 1;
            };
            if !is_valid_release_tag(tag) {
                eprintln!("error: Refusing unexpected release tag format '{tag}'.");
                return 1;
            }
            println!("Latest release: {tag}");
            let latest = tag.strip_prefix('v').unwrap_or(tag);
            if latest == current {
                println!("You are already on the latest version.");
            } else if cfg!(windows) {
                println!("Release page: https://github.com/Sarthak702-droid/Vard/releases/tag/{tag}");
                println!("Pinned installer URL:");
                println!("  https://raw.githubusercontent.com/Sarthak702-droid/Vard/{tag}/install.ps1");
                println!("Verify before running:");
                println!("  1. Download the script and release archive from the tag above.");
                println!("  2. Verify provenance with: gh attestation verify <archive> --repo Sarthak702-droid/Vard");
                println!("  3. Verify SHA-256 against the release SHA256SUMS file (Get-FileHash -Algorithm SHA256).");
                println!("  4. Inspect install.ps1 before executing it.");
            } else {
                println!("Release page: https://github.com/Sarthak702-droid/Vard/releases/tag/{tag}");
                println!("Pinned installer URL:");
                println!("  https://raw.githubusercontent.com/Sarthak702-droid/Vard/{tag}/install.sh");
                println!("Verify before running:");
                println!("  1. Download the script and release archive from the tag above.");
                println!("  2. Verify provenance with: gh attestation verify <archive> --repo Sarthak702-droid/Vard");
                println!("  3. Verify SHA-256 against the release SHA256SUMS file (sha256sum -c).");
                println!("  4. Inspect install.sh before running `sh install.sh`.");
            }
            0
        }
        Err(ureq::Error::StatusCode(404)) => {
            println!("No published GitHub release available yet (HTTP 404; running from source v{current}).");
            0
        }
        Err(ureq::Error::StatusCode(code)) => {
            eprintln!("error: GitHub API returned HTTP {code}.");
            1
        }
        Err(e) => {
            eprintln!("error: Failed to check for updates (network/TLS error): {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_tag_validation_strict_semver() {
        assert!(is_valid_release_tag("v0.1.0"));
        assert!(is_valid_release_tag("v1.23.45"));
        assert!(is_valid_release_tag("v1.2.3-rc.1"));
        assert!(is_valid_release_tag("v2.0.0-alpha-1"));
        assert!(!is_valid_release_tag("0.1.0"));
        assert!(!is_valid_release_tag("v1.2"));
        assert!(!is_valid_release_tag("v1.2.3/evil"));
        assert!(!is_valid_release_tag("v1.2.3-../evil"));
        assert!(!is_valid_release_tag("v1.2.3;sh"));
        assert!(!is_valid_release_tag("v1.2.3-"));
        assert!(!is_valid_release_tag("main"));
    }
}
