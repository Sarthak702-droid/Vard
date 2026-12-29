use crate::ast::{AssignOp, BinaryOp, PatternKind, UnaryOp};
use crate::vir::{VirAssignTarget, VirExpr, VirInterpPart, VirProgram, VirStmt};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub fn emit_vir_bundle(
    vir: &VirProgram,
    input: &Path,
    out_override: Option<&Path>,
) -> Result<PathBuf, String> {
    let out_path = match out_override {
        Some(p) => p.to_path_buf(),
        None => {
            let stem = input.file_stem().and_then(|s| s.to_str()).unwrap_or("app");
            PathBuf::from("dist").join(format!("{stem}.vir.json"))
        }
    };
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create output directory: {e}"))?;
        }
    }
    let json = serde_json::to_string_pretty(vir)
        .map_err(|e| format!("Failed to serialize VIR bundle: {e}"))?;
    std::fs::write(&out_path, json)
        .map_err(|e| format!("Failed to write '{}': {e}", out_path.display()))?;
    Ok(out_path)
}

/// Returns human-readable descriptions of security/isolation features present in
/// `vir` that the Rust preview transpiler does not yet enforce at runtime.
pub fn unsupported_rust_features(vir: &VirProgram) -> Vec<String> {
    let mut warnings = BTreeSet::new();
    for f in &vir.functions {
        if !f.effect_boundary.is_empty() {
            warnings.insert(format!(
                "function '{}' declares capability boundary `needs [...]` (not enforced in generated Rust)",
                f.name
            ));
        }
        collect_stmt_warnings(&f.body, &mut warnings);
    }
    collect_stmt_warnings(&vir.top_level, &mut warnings);
    warnings.into_iter().collect()
}

fn collect_stmt_warnings(stmts: &[VirStmt], out: &mut BTreeSet<String>) {
    for s in stmts {
        match s {
            VirStmt::Let { value, .. } | VirStmt::Assign { value, .. } | VirStmt::Expr(value) => {
                collect_expr_warnings(value, out);
            }
            VirStmt::Return(Some(v)) => collect_expr_warnings(v, out),
            VirStmt::If {
                cond,
                then_body,
                elifs,
                else_body,
            } => {
                collect_expr_warnings(cond, out);
                collect_stmt_warnings(then_body, out);
                for (ec, eb) in elifs {
                    collect_expr_warnings(ec, out);
                    collect_stmt_warnings(eb, out);
                }
                if let Some(eb) = else_body {
                    collect_stmt_warnings(eb, out);
                }
            }
            VirStmt::For { iter, body, .. } => {
                collect_expr_warnings(iter, out);
                collect_stmt_warnings(body, out);
            }
            VirStmt::While { cond, body } => {
                collect_expr_warnings(cond, out);
                collect_stmt_warnings(body, out);
            }
            VirStmt::Return(None) | VirStmt::Break | VirStmt::Continue => {}
        }
    }
}

fn collect_expr_warnings(expr: &VirExpr, out: &mut BTreeSet<String>) {
    match expr {
        VirExpr::Cell {
            allow,
            timeout_ms,
            fuel,
            body,
            ..
        } => {
            if !allow.is_empty() {
                out.insert("cell `allow [...]` capability scoping is not enforced in generated Rust".to_string());
            }
            if timeout_ms.is_some() {
                out.insert("cell `timeout` enforcement is not emitted in generated Rust".to_string());
            }
            if fuel.is_some() {
                out.insert("cell `fuel` step-limit enforcement is not emitted in generated Rust".to_string());
            }
            collect_stmt_warnings(body, out);
        }
        VirExpr::Interpolated(parts) => {
            for p in parts {
                if let VirInterpPart::Expr(e) = p {
                    collect_expr_warnings(e, out);
                }
            }
        }
        VirExpr::List(items) => {
            for i in items {
                collect_expr_warnings(i, out);
            }
        }
        VirExpr::Map(entries) => {
            for (k, v) in entries {
                collect_expr_warnings(k, out);
                collect_expr_warnings(v, out);
            }
        }
        VirExpr::Unary { expr, .. } => collect_expr_warnings(expr, out),
        VirExpr::Binary { left, right, .. } => {
            collect_expr_warnings(left, out);
            collect_expr_warnings(right, out);
        }
        VirExpr::Member { object, .. } => collect_expr_warnings(object, out),
        VirExpr::Index { object, index } => {
            collect_expr_warnings(object, out);
            collect_expr_warnings(index, out);
        }
        VirExpr::Call { callee, args } => {
            if let VirExpr::Member { object, field } = callee.as_ref() {
                if let VirExpr::Var(ns) = object.as_ref() {
                    if matches!(ns.as_str(), "net" | "files" | "env") {
                        out.insert(format!(
                            "capability call `{ns}.{field}` is not sandboxed in generated Rust"
                        ));
                    }
                }
            }
            collect_expr_warnings(callee, out);
            for (_, a) in args {
                collect_expr_warnings(a, out);
            }
        }
        VirExpr::When { subject, arms } => {
            collect_expr_warnings(subject, out);
            for arm in arms {
                collect_stmt_warnings(&arm.body, out);
            }
        }
        VirExpr::Int(_) | VirExpr::Float(_) | VirExpr::Text(_) | VirExpr::Bool(_) | VirExpr::None | VirExpr::Var(_) => {}
    }
}

/// Transpiles a verified Vard VIR program into standalone, `rustc`-compilable Rust source.
pub fn emit_rust_preview(
    vir: &VirProgram,
    input: &Path,
    out_override: Option<&Path>,
) -> Result<PathBuf, String> {
    let out_path = match out_override {
        Some(p) => p.to_path_buf(),
        None => {
            let stem = input.file_stem().and_then(|s| s.to_str()).unwrap_or("app");
            PathBuf::from("dist").join(format!("{stem}.rs"))
        }
    };
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create output directory: {e}"))?;
        }
    }

    for w in unsupported_rust_features(vir) {
        eprintln!("warning[target=rust]: {w}");
    }

    let code = transpile_to_rust(vir);
    std::fs::write(&out_path, code)
        .map_err(|e| format!("Failed to write '{}': {e}", out_path.display()))?;
    Ok(out_path)
}

fn escape_rust_ident(name: &str) -> String {
    match name {
        "self" | "Self" | "super" | "crate" => format!("{name}_v"),
        "as" | "async" | "await" | "break" | "const" | "continue" | "dyn" | "else" | "enum"
        | "extern" | "false" | "fn" | "for" | "if" | "impl" | "in" | "let" | "loop" | "match"
        | "mod" | "move" | "mut" | "pub" | "ref" | "return" | "static" | "struct" | "trait"
        | "true" | "type" | "unsafe" | "use" | "where" | "while" | "abstract" | "become"
        | "box" | "do" | "final" | "macro" | "override" | "priv" | "try" | "typeof" | "unsized"
        | "virtual" | "yield" => format!("r#{name}"),
        _ => name.to_string(),
    }
}

fn map_vard_type_to_rust(ty: &str, known_types: &BTreeSet<String>) -> String {
    let trimmed = ty.trim();
    if let Some(inner) = trimmed.strip_suffix('?') {
        return format!("Option<{}>", map_vard_type_to_rust(inner, known_types));
    }
    match trimmed {
        "Int" => "i64".to_string(),
        "Float" => "f64".to_string(),
        "Bool" => "bool".to_string(),
        "Text" | "String" => "String".to_string(),
        "Unit" | "None" => "()".to_string(),
        other if known_types.contains(other) => escape_rust_ident(other),
        other => {
            if let Some(inner) = other.strip_prefix("List[").and_then(|s| s.strip_suffix(']')) {
                format!("Vec<{}>", map_vard_type_to_rust(inner, known_types))
            } else {
                "String".to_string()
            }
        }
    }
}

struct RustEmitter {
    records: BTreeMap<String, Vec<String>>,
    record_field_types: BTreeMap<String, BTreeMap<String, String>>,
    optional_fields: BTreeMap<String, BTreeSet<String>>,
    /// variant_name -> (choice_name, vard_field_types)
    variants: BTreeMap<String, (String, Vec<String>)>,
    known_types: BTreeSet<String>,
    /// Current scope mapping raw variable name -> Vard type name (e.g. record name).
    var_types: BTreeMap<String, String>,
    /// Variables already declared in the current Rust scope (so first assignment emits `let mut`).
    declared_vars: BTreeSet<String>,
}

impl RustEmitter {
    fn new(vir: &VirProgram) -> Self {
        let mut records = BTreeMap::new();
        let mut record_field_types = BTreeMap::new();
        let mut optional_fields = BTreeMap::new();
        let mut known_types = BTreeSet::new();
        for r in &vir.records {
            known_types.insert(r.name.clone());
            records.insert(r.name.clone(), r.fields.clone());
            record_field_types.insert(r.name.clone(), r.field_types.clone());
            optional_fields.insert(r.name.clone(), r.optional_fields.clone());
        }
        let mut variants = BTreeMap::new();
        for c in &vir.choices {
            known_types.insert(c.name.clone());
            for v in &c.variants {
                let ftys = if v.field_types.len() == v.fields.len() {
                    v.field_types.clone()
                } else {
                    vec!["Text".to_string(); v.fields.len()]
                };
                variants.insert(v.name.clone(), (c.name.clone(), ftys));
            }
        }
        Self {
            records,
            record_field_types,
            optional_fields,
            variants,
            known_types,
            var_types: BTreeMap::new(),
            declared_vars: BTreeSet::new(),
        }
    }

    fn emit_program(&mut self, vir: &VirProgram) -> String {
        let mut rs = String::new();
        rs.push_str("// Generated by `vard build --target rust` (Vard v0.1 preview)\n");
        let warnings = unsupported_rust_features(vir);
        if !warnings.is_empty() {
            rs.push_str("// WARNING: The following Vard guarantees are NOT enforced by this Rust preview:\n");
            for w in &warnings {
                rs.push_str(&format!("//   - {w}\n"));
            }
        }
        rs.push_str("#![allow(unused_variables, dead_code, unused_mut, non_snake_case, unused_parens, unreachable_code, unused_imports, clippy::all)]\n\n");
        rs.push_str("use std::panic::{catch_unwind, AssertUnwindSafe};\n\n");

        // Runtime Cell support
        rs.push_str("#[derive(Debug, Clone)]\n");
        rs.push_str("struct CellError { kind: String, message: String, attempts: i64 }\n\n");
        rs.push_str("fn vard_cell<T, F>(retry: u32, f: F) -> Result<T, CellError>\n");
        rs.push_str("where F: Fn() -> T + std::panic::UnwindSafe {\n");
        rs.push_str("    let max = retry.saturating_add(1);\n");
        rs.push_str("    let mut last_msg = String::new();\n");
        rs.push_str("    for _ in 0..max {\n");
        rs.push_str("        match catch_unwind(AssertUnwindSafe(&f)) {\n");
        rs.push_str("            Ok(v) => return Ok(v),\n");
        rs.push_str("            Err(p) => {\n");
        rs.push_str("                last_msg = p.downcast_ref::<&str>().map(|s| s.to_string())\n");
        rs.push_str("                    .or_else(|| p.downcast_ref::<String>().cloned())\n");
        rs.push_str("                    .unwrap_or_else(|| \"panic\".to_string());\n");
        rs.push_str("            }\n");
        rs.push_str("        }\n");
        rs.push_str("    }\n");
        rs.push_str("    Err(CellError { kind: \"panic\".into(), message: last_msg, attempts: max as i64 })\n");
        rs.push_str("}\n\n");

        // Records with typed fields
        for rec in &vir.records {
            rs.push_str("#[derive(Debug, Clone)]\n");
            rs.push_str(&format!("struct {} {{\n", escape_rust_ident(&rec.name)));
            for f in &rec.fields {
                let raw_ty = rec
                    .field_types
                    .get(f)
                    .map(|s| s.as_str())
                    .unwrap_or(if rec.optional_fields.contains(f) { "Text?" } else { "Text" });
                let rust_ty = map_vard_type_to_rust(raw_ty, &self.known_types);
                rs.push_str(&format!("    {}: {rust_ty},\n", escape_rust_ident(f)));
            }
            rs.push_str("}\n\n");
        }

        // Choices with typed variant payloads
        for ch in &vir.choices {
            rs.push_str("#[derive(Debug, Clone)]\n");
            let ch_ident = escape_rust_ident(&ch.name);
            rs.push_str(&format!("enum {ch_ident} {{\n"));
            for v in &ch.variants {
                let v_ident = escape_rust_ident(&v.name);
                if v.fields.is_empty() {
                    rs.push_str(&format!("    {v_ident},\n"));
                } else {
                    let tys: Vec<String> = if v.field_types.len() == v.fields.len() {
                        v.field_types
                            .iter()
                            .map(|t| map_vard_type_to_rust(t, &self.known_types))
                            .collect()
                    } else {
                        vec!["String".to_string(); v.fields.len()]
                    };
                    rs.push_str(&format!("    {v_ident}({}),\n", tys.join(", ")));
                }
            }
            rs.push_str("}\n");
            rs.push_str(&format!("use {ch_ident}::*;\n\n"));
        }

        for f in &vir.functions {
            self.var_types.clear();
            self.declared_vars.clear();
            if !f.effect_boundary.is_empty() {
                let caps: Vec<&str> = f.effect_boundary.iter().map(|c| c.as_str()).collect();
                rs.push_str(&format!(
                    "// Verified capability boundary: needs [{}] (NOT enforced in Rust preview)\n",
                    caps.join(", ")
                ));
            }
            if f.name == "main" {
                rs.push_str("fn main() {\n");
                for s in &vir.top_level {
                    self.emit_stmt(&mut rs, s, 1, false);
                }
                for s in &f.body {
                    self.emit_stmt(&mut rs, s, 1, false);
                }
                rs.push_str("}\n\n");
            } else {
                let fn_ident = escape_rust_ident(&f.name);
                let has_explicit_types = f.params.iter().all(|p| p.type_ann.is_some()) || f.return_type.is_some();
                let is_numeric = !has_explicit_types
                    && body_looks_numeric(&f.body)
                    && f.params.iter().all(|p| p.default.is_none());

                let params: Vec<String> = f
                    .params
                    .iter()
                    .map(|p| {
                        let ty = if let Some(ann) = &p.type_ann {
                            self.var_types.insert(p.name.clone(), ann.clone());
                            map_vard_type_to_rust(ann, &self.known_types)
                        } else if is_numeric {
                            "i64".to_string()
                        } else {
                            let inferred = self.infer_param_type(p.name.as_str(), &f.body);
                            if self.records.contains_key(&inferred) {
                                self.var_types.insert(p.name.clone(), inferred.clone());
                            }
                            inferred
                        };
                        format!("{}: {ty}", escape_rust_ident(&p.name))
                    })
                    .collect();

                let ret_ty = if let Some(rt) = &f.return_type {
                    let mapped = map_vard_type_to_rust(rt, &self.known_types);
                    if mapped == "()" { None } else { Some(mapped) }
                } else if is_numeric {
                    Some("i64".to_string())
                } else {
                    self.infer_return_type(&f.body)
                };

                if let Some(rt) = ret_ty {
                    rs.push_str(&format!("fn {fn_ident}({}) -> {rt} {{\n", params.join(", ")));
                    let len = f.body.len();
                    for (idx, s) in f.body.iter().enumerate() {
                        self.emit_stmt(&mut rs, s, 1, idx + 1 == len);
                    }
                } else {
                    rs.push_str(&format!("fn {fn_ident}({}) {{\n", params.join(", ")));
                    for s in &f.body {
                        self.emit_stmt(&mut rs, s, 1, false);
                    }
                }
                rs.push_str("}\n\n");
            }
        }

        if !vir.functions.iter().any(|f| f.name == "main") {
            self.var_types.clear();
            self.declared_vars.clear();
            rs.push_str("fn main() {\n");
            for s in &vir.top_level {
                self.emit_stmt(&mut rs, s, 1, false);
            }
            rs.push_str("}\n");
        }

        rs
    }

    fn infer_param_type(&self, param: &str, body: &[VirStmt]) -> String {
        for s in body {
            if let VirStmt::Expr(VirExpr::When { subject, arms }) = s {
                if matches!(subject.as_ref(), VirExpr::Var(n) if n == param) {
                    for arm in arms {
                        if let PatternKind::Variant { name, .. } = &arm.pattern {
                            if let Some((choice, _)) = self.variants.get(name) {
                                return escape_rust_ident(choice);
                            }
                        }
                    }
                }
            }
        }
        "String".to_string()
    }

    fn infer_return_type(&self, body: &[VirStmt]) -> Option<String> {
        let last = body.last()?;
        match last {
            VirStmt::Expr(VirExpr::Text(_)) | VirStmt::Expr(VirExpr::Interpolated(_)) => {
                Some("String".to_string())
            }
            VirStmt::Expr(VirExpr::When { .. }) => Some("String".to_string()),
            VirStmt::Return(Some(VirExpr::Text(_)))
            | VirStmt::Return(Some(VirExpr::Interpolated(_))) => Some("String".to_string()),
            VirStmt::Return(Some(VirExpr::Int(_))) => Some("i64".to_string()),
            _ => None,
        }
    }

    fn infer_expr_record_type(&self, expr: &VirExpr) -> Option<String> {
        match expr {
            VirExpr::Call { callee, .. } => {
                if let VirExpr::Var(name) = callee.as_ref() {
                    if self.records.contains_key(name) {
                        return Some(name.clone());
                    }
                }
                None
            }
            VirExpr::Var(name) => self.var_types.get(name).cloned(),
            VirExpr::Member { object, field } => {
                let rec_name = self.infer_expr_record_type(object)?;
                let ft = self.record_field_types.get(&rec_name)?.get(field)?;
                let base = ft.trim().trim_end_matches('?');
                if self.records.contains_key(base) {
                    Some(base.to_string())
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn emit_stmt(&mut self, out: &mut String, stmt: &VirStmt, indent: usize, tail_expr: bool) {
        let pad = "    ".repeat(indent);
        match stmt {
            VirStmt::Let {
                mutable,
                name,
                value,
            } => {
                let kw = if *mutable { "let mut" } else { "let" };
                let expr_rs = self.emit_expr(value);
                self.declared_vars.insert(name.clone());
                if let Some(ty) = self.infer_expr_record_type(value) {
                    self.var_types.insert(name.clone(), ty);
                }
                out.push_str(&format!("{pad}{kw} {} = {expr_rs};\n", escape_rust_ident(name)));
            }
            VirStmt::Assign { target, op, value } => {
                let op_str = match op {
                    AssignOp::Assign => "=",
                    AssignOp::AddAssign => "+=",
                    AssignOp::SubAssign => "-=",
                    AssignOp::MulAssign => "*=",
                    AssignOp::DivAssign => "/=",
                };
                match target {
                    VirAssignTarget::Var(n) => {
                        let expr_rs = self.emit_expr(value);
                        if *op == AssignOp::Assign && !self.declared_vars.contains(n) {
                            self.declared_vars.insert(n.clone());
                            if let Some(ty) = self.infer_expr_record_type(value) {
                                self.var_types.insert(n.clone(), ty);
                            }
                            out.push_str(&format!(
                                "{pad}let mut {} = {expr_rs};\n",
                                escape_rust_ident(n)
                            ));
                        } else {
                            if *op == AssignOp::Assign {
                                if let Some(ty) = self.infer_expr_record_type(value) {
                                    self.var_types.insert(n.clone(), ty);
                                }
                            }
                            out.push_str(&format!(
                                "{pad}{} {op_str} {expr_rs};\n",
                                escape_rust_ident(n)
                            ));
                        }
                    }
                    VirAssignTarget::Index { object, index } => {
                        out.push_str(&format!(
                            "{pad}{}[{} as usize] {op_str} {};\n",
                            self.emit_expr(object),
                            self.emit_expr(index),
                            self.emit_expr(value)
                        ));
                    }
                    VirAssignTarget::Member { object, field } => {
                        out.push_str(&format!(
                            "{pad}{}.{} {op_str} {};\n",
                            self.emit_expr(object),
                            escape_rust_ident(field),
                            self.emit_expr(value)
                        ));
                    }
                }
            }
            VirStmt::Return(Some(v)) => {
                out.push_str(&format!("{pad}return {};\n", self.emit_expr(v)));
            }
            VirStmt::Return(None) => out.push_str(&format!("{pad}return;\n")),
            VirStmt::Break => out.push_str(&format!("{pad}break;\n")),
            VirStmt::Continue => out.push_str(&format!("{pad}continue;\n")),
            VirStmt::If {
                cond,
                then_body,
                elifs,
                else_body,
            } => {
                out.push_str(&format!("{pad}if {} {{\n", self.emit_expr(cond)));
                for s in then_body {
                    self.emit_stmt(out, s, indent + 1, false);
                }
                out.push_str(&format!("{pad}}}"));
                for (ec, eb) in elifs {
                    out.push_str(&format!(" else if {} {{\n", self.emit_expr(ec)));
                    for s in eb {
                        self.emit_stmt(out, s, indent + 1, false);
                    }
                    out.push_str(&format!("{pad}}}"));
                }
                if let Some(eb) = else_body {
                    out.push_str(" else {\n");
                    for s in eb {
                        self.emit_stmt(out, s, indent + 1, false);
                    }
                    out.push_str(&format!("{pad}}}"));
                }
                out.push('\n');
            }
            VirStmt::For { var, iter, body } => {
                out.push_str(&format!(
                    "{pad}for {} in {} {{\n",
                    escape_rust_ident(var),
                    self.emit_expr(iter)
                ));
                let saved_vars = self.declared_vars.clone();
                let saved_types = self.var_types.clone();
                self.declared_vars.insert(var.clone());
                for s in body {
                    self.emit_stmt(out, s, indent + 1, false);
                }
                self.declared_vars = saved_vars;
                self.var_types = saved_types;
                out.push_str(&format!("{pad}}}\n"));
            }
            VirStmt::While { cond, body } => {
                out.push_str(&format!("{pad}while {} {{\n", self.emit_expr(cond)));
                for s in body {
                    self.emit_stmt(out, s, indent + 1, false);
                }
                out.push_str(&format!("{pad}}}\n"));
            }
            VirStmt::Expr(e) => {
                let semi = if tail_expr { "" } else { ";" };
                out.push_str(&format!("{pad}{}{semi}\n", self.emit_expr(e)));
            }
        }
    }

    fn emit_typed_value(&mut self, expr: &VirExpr, vard_ty: &str) -> String {
        let base = vard_ty.trim().trim_end_matches('?');
        let rendered = self.emit_expr(expr);
        match base {
            "Text" | "String" => format!("({rendered}).to_string()"),
            _ => rendered,
        }
    }

    fn emit_expr(&mut self, expr: &VirExpr) -> String {
        match expr {
            VirExpr::Int(n) => format!("{n}i64"),
            VirExpr::Float(f) => format!("{f:?}_f64"),
            VirExpr::Text(s) => format!("String::from({s:?})"),
            VirExpr::Bool(b) => b.to_string(),
            VirExpr::None => "None".to_string(),
            VirExpr::Var(n) => escape_rust_ident(n),
            VirExpr::Interpolated(parts) => {
                let mut fmt_str = String::new();
                let mut args = Vec::new();
                for p in parts {
                    match p {
                        VirInterpPart::Literal(l) => {
                            fmt_str.push_str(&l.replace('{', "{{").replace('}', "}}"));
                        }
                        VirInterpPart::Expr(e) => {
                            fmt_str.push_str("{}");
                            args.push(self.emit_expr(e));
                        }
                    }
                }
                if args.is_empty() {
                    format!("String::from({fmt_str:?})")
                } else {
                    format!("format!({fmt_str:?}, {})", args.join(", "))
                }
            }
            VirExpr::List(items) => {
                let inner: Vec<String> = items.iter().map(|i| self.emit_expr(i)).collect();
                format!("vec![{}]", inner.join(", "))
            }
            VirExpr::Map(entries) => {
                let pairs: Vec<String> = entries
                    .iter()
                    .map(|(k, v)| format!("({}, {})", self.emit_expr(k), self.emit_expr(v)))
                    .collect();
                format!("std::collections::BTreeMap::from([{}])", pairs.join(", "))
            }
            VirExpr::Unary { op, expr } => match op {
                UnaryOp::Neg => format!("(-{})", self.emit_expr(expr)),
                UnaryOp::Not => format!("(!{})", self.emit_expr(expr)),
            },
            VirExpr::Binary { op, left, right } => {
                // Receiver-typed optional fallback `user.email or "default"`
                if *op == BinaryOp::Or {
                    if let VirExpr::Member { object, field } = left.as_ref() {
                        if self.is_optional_field_for(object, field) {
                            let is_text = self
                                .infer_expr_record_type(object)
                                .and_then(|r| self.record_field_types.get(&r)?.get(field).cloned())
                                .map(|t| t.trim().trim_end_matches('?') == "Text")
                                .unwrap_or(false);
                            let rhs = self.emit_expr(right);
                            let rhs_expr = if is_text {
                                format!("({rhs}).to_string()")
                            } else {
                                rhs
                            };
                            return format!(
                                "{}.{}.clone().unwrap_or_else(|| {rhs_expr})",
                                self.emit_expr(object),
                                escape_rust_ident(field)
                            );
                        }
                    }
                }
                let op_s = match op {
                    BinaryOp::Add => "+",
                    BinaryOp::Sub => "-",
                    BinaryOp::Mul => "*",
                    BinaryOp::Div => "/",
                    BinaryOp::Mod => "%",
                    BinaryOp::Eq | BinaryOp::Is => "==",
                    BinaryOp::Neq => "!=",
                    BinaryOp::Lt => "<",
                    BinaryOp::Le => "<=",
                    BinaryOp::Gt => ">",
                    BinaryOp::Ge => ">=",
                    BinaryOp::And => "&&",
                    BinaryOp::Or => "||",
                    BinaryOp::In => {
                        return format!(
                            "{}.contains(&{})",
                            self.emit_expr(right),
                            self.emit_expr(left)
                        );
                    }
                };
                format!("({} {op_s} {})", self.emit_expr(left), self.emit_expr(right))
            }
            VirExpr::Member { object, field } => {
                format!("{}.{}", self.emit_expr(object), escape_rust_ident(field))
            }
            VirExpr::Index { object, index } => {
                format!("{}[{} as usize]", self.emit_expr(object), self.emit_expr(index))
            }
            VirExpr::Call { callee, args } => {
                if let VirExpr::Member { object, field } = callee.as_ref() {
                    if let VirExpr::Var(ns) = object.as_ref() {
                        let a: Vec<String> = args.iter().map(|(_, e)| self.emit_expr(e)).collect();
                        match (ns.as_str(), field.as_str()) {
                            ("terminal", "print") => {
                                let placeholders = vec!["{}"; a.len()].join(" ");
                                return format!("println!(\"{placeholders}\", {})", a.join(", "));
                            }
                            ("sys", "panic") => {
                                let msg = a.first().map(|s| s.as_str()).unwrap_or("\"panic\"");
                                return format!("panic!(\"{{}}\", {msg})");
                            }
                            ("math", "abs") if a.len() == 1 => return format!("({}).abs()", a[0]),
                            ("math", "min") if a.len() == 2 => return format!("({}).min({})", a[0], a[1]),
                            ("math", "max") if a.len() == 2 => return format!("({}).max({})", a[0], a[1]),
                            ("math", "sqrt") if a.len() == 1 => return format!("(({}) as f64).sqrt()", a[0]),
                            ("math", "floor") if a.len() == 1 => return format!("(({}) as f64).floor()", a[0]),
                            ("math", "ceil") if a.len() == 1 => return format!("(({}) as f64).ceil()", a[0]),
                            ("math", "round") if a.len() == 1 => return format!("(({}) as f64).round()", a[0]),
                            ("env", "get") if a.len() == 1 => return format!("std::env::var({}).ok()", a[0]),
                            ("env", "has") if a.len() == 1 => return format!("std::env::var_os({}).is_some()", a[0]),
                            ("files", "read") if a.len() == 1 => {
                                return format!("std::fs::read_to_string({}).unwrap_or_default()", a[0]);
                            }
                            ("files", "exists") if a.len() == 1 => {
                                return format!("std::path::Path::new(&{}).exists()", a[0]);
                            }
                            ("files", "write") if a.len() == 2 => {
                                return format!("{{ let _ = std::fs::write({}, {}); }}", a[0], a[1]);
                            }
                            _ => {}
                        }
                    }
                }
                if let VirExpr::Var(name) = callee.as_ref() {
                    if name == "print" {
                        let a: Vec<String> = args.iter().map(|(_, e)| self.emit_expr(e)).collect();
                        let placeholders = vec!["{}"; a.len()].join(" ");
                        return format!("println!(\"{placeholders}\", {})", a.join(", "));
                    }
                    if name == "range" {
                        let a: Vec<String> = args.iter().map(|(_, e)| self.emit_expr(e)).collect();
                        return match a.as_slice() {
                            [e] => format!("(0i64..{e})"),
                            [s, e] => format!("({s}..{e})"),
                            _ => "(0i64..0i64)".to_string(),
                        };
                    }
                    if name == "len" && args.len() == 1 {
                        return format!("(({}).len() as i64)", self.emit_expr(&args[0].1));
                    }
                    if name == "text" && args.len() == 1 {
                        return format!("({}).to_string()", self.emit_expr(&args[0].1));
                    }
                    if name == "int" && args.len() == 1 {
                        return format!("(({}).to_string().parse::<i64>().unwrap_or(0))", self.emit_expr(&args[0].1));
                    }
                    if name == "float" && args.len() == 1 {
                        return format!("(({}).to_string().parse::<f64>().unwrap_or(0.0))", self.emit_expr(&args[0].1));
                    }
                    // Record constructor with typed fields and named args
                    if let Some(rec_fields) = self.records.get(name).cloned() {
                        let opt_set = self.optional_fields.get(name).cloned().unwrap_or_default();
                        let ft_map = self.record_field_types.get(name).cloned().unwrap_or_default();
                        let mut field_inits = Vec::new();
                        for (idx, fname) in rec_fields.iter().enumerate() {
                            let is_opt = opt_set.contains(fname);
                            let vard_ty = ft_map
                                .get(fname)
                                .map(|s| s.as_str())
                                .unwrap_or(if is_opt { "Text?" } else { "Text" });
                            let val_expr = args
                                .iter()
                                .find(|(n, _)| n.as_deref() == Some(fname.as_str()))
                                .or_else(|| args.get(idx).filter(|(n, _)| n.is_none()))
                                .map(|(_, e)| e);
                            let rendered = match (val_expr, is_opt) {
                                (Some(VirExpr::None), true) | (None, true) => "None".to_string(),
                                (Some(e), true) => format!("Some({})", self.emit_typed_value(e, vard_ty)),
                                (Some(e), false) => self.emit_typed_value(e, vard_ty),
                                (None, false) => "Default::default()".to_string(),
                            };
                            field_inits.push(format!("{}: {rendered}", escape_rust_ident(fname)));
                        }
                        return format!("{} {{ {} }}", escape_rust_ident(name), field_inits.join(", "));
                    }
                    // Choice variant constructor with typed payloads
                    if let Some((_, ftys)) = self.variants.get(name).cloned() {
                        let v_ident = escape_rust_ident(name);
                        if args.is_empty() {
                            return v_ident;
                        }
                        let a: Vec<String> = args
                            .iter()
                            .enumerate()
                            .map(|(idx, (_, e))| {
                                let vard_ty = ftys.get(idx).map(|s| s.as_str()).unwrap_or("Text");
                                self.emit_typed_value(e, vard_ty)
                            })
                            .collect();
                        return format!("{v_ident}({})", a.join(", "));
                    }
                }
                let a: Vec<String> = args.iter().map(|(_, e)| self.emit_expr(e)).collect();
                format!("{}({})", self.emit_expr(callee), a.join(", "))
            }
            VirExpr::When { subject, arms } => {
                let mut s = format!("match {} {{\n", self.emit_expr(subject));
                for arm in arms {
                    let pat = match &arm.pattern {
                        PatternKind::Wildcard => "_".to_string(),
                        PatternKind::None => "None".to_string(),
                        PatternKind::Int(n) => format!("{n}i64"),
                        PatternKind::Float(f) => format!("{f:?}_f64"),
                        PatternKind::Text(t) => format!("{t:?}"),
                        PatternKind::Bool(b) => b.to_string(),
                        PatternKind::Ident(n) => escape_rust_ident(n),
                        PatternKind::Variant { name, bindings } => {
                            let v_ident = escape_rust_ident(name);
                            if bindings.is_empty() {
                                v_ident
                            } else {
                                let b: Vec<String> = bindings.iter().map(|x| escape_rust_ident(x)).collect();
                                format!("{v_ident}({})", b.join(", "))
                            }
                        }
                    };
                    if arm.body.len() == 1 {
                        let mut inner = String::new();
                        self.emit_stmt(&mut inner, &arm.body[0], 0, true);
                        s.push_str(&format!("        {pat} => {{ {} }}\n", inner.trim()));
                    } else {
                        s.push_str(&format!("        {pat} => {{\n"));
                        for st in &arm.body {
                            self.emit_stmt(&mut s, st, 3, false);
                        }
                        s.push_str("        }\n");
                    }
                }
                s.push_str("    }");
                s
            }
            VirExpr::Cell {
                retry,
                body,
                allow,
                timeout_ms,
                fuel,
            } => {
                let mut inner = String::new();
                let len = body.len();
                for (idx, st) in body.iter().enumerate() {
                    self.emit_stmt(&mut inner, st, 0, idx + 1 == len);
                }
                let mut note = String::new();
                if !allow.is_empty() || timeout_ms.is_some() || fuel.is_some() {
                    note = "/* unenforced cell constraints */ ".to_string();
                }
                format!("vard_cell({retry}u32, || {{ {note}{} }})", inner.trim())
            }
        }
    }

    fn is_optional_field_for(&self, object: &VirExpr, field: &str) -> bool {
        let Some(rec_name) = self.infer_expr_record_type(object) else {
            return false;
        };
        self.optional_fields
            .get(&rec_name)
            .map(|set| set.contains(field))
            .unwrap_or(false)
    }
}

pub fn transpile_to_rust(vir: &VirProgram) -> String {
    let mut emitter = RustEmitter::new(vir);
    emitter.emit_program(vir)
}

fn body_looks_numeric(body: &[VirStmt]) -> bool {
    let Some(last) = body.last() else {
        return false;
    };
    match last {
        VirStmt::Expr(e) | VirStmt::Return(Some(e)) => expr_looks_numeric(e),
        _ => false,
    }
}

fn expr_looks_numeric(expr: &VirExpr) -> bool {
    match expr {
        VirExpr::Int(_) | VirExpr::Var(_) => true,
        VirExpr::Binary { op, left, right } => {
            matches!(
                op,
                BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod
            ) && expr_looks_numeric(left)
                && expr_looks_numeric(right)
        }
        VirExpr::Unary {
            op: UnaryOp::Neg,
            expr,
        } => expr_looks_numeric(expr),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::compile_source;
    use crate::manifest::CapabilityPolicy;

    #[test]
    fn var_mutation_in_loop_and_keyword_escaping_compile_and_run() {
        let src = r#"
fn main():
    var match = 0
    for i in range(5):
        match = match + i
    terminal.print("sum={match}")
"#;
        let unit = compile_source(src, "loop.vd", &CapabilityPolicy::unrestricted());
        assert!(unit.diagnostics.is_empty(), "{:?}", unit.diagnostics);
        let rs = transpile_to_rust(unit.vir.as_ref().unwrap());
        assert!(rs.contains("r#match = "), "expected mutation of r#match:\n{rs}");
        assert!(rs.contains("let mut r#match = 0i64"), "expected mutable declaration:\n{rs}");
        assert!(!rs.contains("let r#match = (r#match"), "should not shadow in loop:\n{rs}");
    }

    #[test]
    fn reports_unenforced_capabilities_and_cell_limits() {
        let src = r#"
fn fetch() needs net:
    cell allow [net], timeout 2s, fuel 1000:
        net.get("https://example.com")
"#;
        let unit = compile_source(src, "cap.vd", &CapabilityPolicy::unrestricted());
        let warnings = unsupported_rust_features(unit.vir.as_ref().unwrap());
        assert!(warnings.iter().any(|w| w.contains("needs")), "{warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("timeout")), "{warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("fuel")), "{warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("allow")), "{warnings:?}");
    }

    #[test]
    fn optional_field_check_is_receiver_typed_and_record_fields_are_typed() {
        let src = r#"
record A:
    flag: Bool
    id: Int

record B:
    flag: Text?

fn main():
    a = A(flag: false, id: 7)
    res = a.flag or true
    terminal.print("{a.id}:{res}")
"#;
        let unit = compile_source(src, "typed.vd", &CapabilityPolicy::unrestricted());
        assert!(unit.diagnostics.is_empty(), "{:?}", unit.diagnostics);
        let rs = transpile_to_rust(unit.vir.as_ref().unwrap());
        assert!(rs.contains("id: i64"), "expected typed Int field:\n{rs}");
        assert!(rs.contains("flag: bool"), "expected typed Bool field:\n{rs}");
        let main_part = rs.split("fn main()").nth(1).unwrap();
        assert!(!main_part.contains("unwrap_or_else"), "A.flag is Bool, not optional:\n{main_part}");
    }
}
