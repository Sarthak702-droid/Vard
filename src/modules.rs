use crate::ast::{Item, Program};
use crate::diagnostics::{Diagnostic, Span};
use crate::parser;
use crate::stdlib;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Recursively resolves local `.vd` file imports (`import "./helpers.vd"`),
/// merging imported records, choices, and functions into `program` while:
/// - Blocking `..` parent-directory traversal (`E0403`)
/// - Detecting circular imports (`E0404`)
/// - Deduplicating diamond imports
/// - Leaving stdlib imports (`import crypto`, `import std.crypto`) untouched
pub fn resolve_local_imports(
    entry_path: &Path,
    program: &mut Program,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let entry_canon = std::fs::canonicalize(entry_path).unwrap_or_else(|_| entry_path.to_path_buf());
    let mut visited = BTreeSet::new();
    visited.insert(entry_canon.clone());
    let mut stack = BTreeSet::new();
    stack.insert(entry_canon);

    let mut imported_items = Vec::new();
    let base_dir = entry_path.parent().unwrap_or_else(|| Path::new("."));

    collect_imports(
        base_dir,
        &entry_path.display().to_string(),
        program,
        &mut visited,
        &mut stack,
        &mut imported_items,
        diagnostics,
    );

    if !imported_items.is_empty() {
        let existing = std::mem::take(&mut program.items);
        let mut merged = Vec::with_capacity(imported_items.len() + existing.len());
        merged.extend(imported_items);
        merged.extend(existing);
        program.items = merged;
    }
}

fn is_local_module_spec(spec: &str) -> bool {
    spec.ends_with(".vd") || spec.contains('/') || spec.contains('\\')
}

fn collect_imports(
    base_dir: &Path,
    importer_file: &str,
    program: &Program,
    visited: &mut BTreeSet<PathBuf>,
    stack: &mut BTreeSet<PathBuf>,
    out_items: &mut Vec<Item>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    for item in &program.items {
        let Item::Import { module, span } = item else {
            continue;
        };

        if stdlib::is_stdlib_module(module) {
            continue;
        }

        if module.contains("..") {
            diagnostics.push(Diagnostic::error(
                "E0403",
                format!("Suspicious import path '{module}'"),
                importer_file,
                *span,
                "Parent-directory traversal '..' is blocked in module imports.",
                "Import dependencies declared in vard.toml or local paths within the project.",
            ));
            continue;
        }

        if !is_local_module_spec(module) {
            // Bare non-stdlib import: manifest dependency check in cli.rs handles it.
            continue;
        }

        let rel = Path::new(module);
        if rel.is_absolute() {
            diagnostics.push(Diagnostic::error(
                "E0403",
                format!("Absolute import path blocked: '{module}'"),
                importer_file,
                *span,
                "Absolute file imports are blocked for zero-trust portability.",
                "Use a relative path like `import \"./helpers.vd\"`.",
            ));
            continue;
        }

        let candidate = base_dir.join(rel);
        if !candidate.is_file() {
            diagnostics.push(Diagnostic::error(
                "E0302",
                format!("Module file not found: '{module}'"),
                importer_file,
                *span,
                format!("Could not find local module '{}'.", candidate.display()),
                "Check the import path relative to the importing .vd file.",
            ));
            continue;
        }

        let canon = match std::fs::canonicalize(&candidate) {
            Ok(c) => c,
            Err(e) => {
                diagnostics.push(Diagnostic::error(
                    "E0302",
                    format!("Failed to resolve module '{module}'"),
                    importer_file,
                    *span,
                    e.to_string(),
                    "Ensure the module file is readable.",
                ));
                continue;
            }
        };

        if stack.contains(&canon) {
            diagnostics.push(Diagnostic::error(
                "E0404",
                format!("Circular import detected: '{module}'"),
                importer_file,
                *span,
                format!("Module '{}' imports itself directly or indirectly.", candidate.display()),
                "Break the circular dependency between modules.",
            ));
            continue;
        }

        if visited.contains(&canon) {
            continue;
        }

        let src = match std::fs::read_to_string(&candidate) {
            Ok(s) => s,
            Err(e) => {
                diagnostics.push(Diagnostic::error(
                    "E0302",
                    format!("Failed to read module '{module}'"),
                    importer_file,
                    *span,
                    e.to_string(),
                    "Ensure the module file is readable UTF-8 text.",
                ));
                continue;
            }
        };

        let mod_file = candidate.display().to_string();
        let (mod_prog, mod_diags) = parser::parse(&src, &mod_file);
        diagnostics.extend(mod_diags);

        visited.insert(canon.clone());
        stack.insert(canon.clone());

        let child_dir = candidate.parent().unwrap_or(base_dir);
        collect_imports(child_dir, &mod_file, &mod_prog, visited, stack, out_items, diagnostics);

        stack.remove(&canon);

        // Export declarations (records, choices, functions) from the imported module.
        // Skip top-level imperative statements to prevent side effects on import.
        for mod_item in mod_prog.items {
            match mod_item {
                Item::RecordDecl(_) | Item::ChoiceDecl(_) | Item::FnDecl(_) => {
                    out_items.push(mod_item);
                }
                Item::Import { .. } | Item::Stmt(_) => {}
            }
        }
    }
}

/// Checks whether a span is valid; helper for callers.
pub fn empty_import_span() -> Span {
    Span::empty()
}
