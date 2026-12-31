use crate::ast::{AssignOp, BinaryOp, PatternKind, UnaryOp};
use crate::vir::{VirAssignTarget, VirExpr, VirInterpPart, VirParam, VirProgram, VirStmt};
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
    crate::scaffold::write_file_atomic(&out_path, json.as_bytes())?;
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
                out.insert(
                    "cell `allow [...]` capability scoping is not enforced in generated Rust"
                        .to_string(),
                );
            }
            if timeout_ms.is_some() {
                out.insert("cell `timeout` enforcement is not emitted in generated Rust".to_string());
            }
            if fuel.is_some() {
                out.insert(
                    "cell `fuel` step-limit enforcement is not emitted in generated Rust"
                        .to_string(),
                );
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
                    if matches!(ns.as_str(), "net" | "http" | "files" | "env") {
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
        VirExpr::Int(_)
        | VirExpr::Float(_)
        | VirExpr::Text(_)
        | VirExpr::Bool(_)
        | VirExpr::None
        | VirExpr::Var(_) => {}
    }
}

/// Transpiles a verified Vard VIR program into standalone, `rustc`-compilable Rust source,
/// failing closed if `vir` uses capability/isolation guarantees the Rust preview does not enforce.
///
/// For programs using unenforceable features, callers must explicitly opt in via
/// [`emit_rust_preview_checked`] with `allow_unsafe_preview = true`.
pub fn emit_rust_preview(
    vir: &VirProgram,
    input: &Path,
    out_override: Option<&Path>,
) -> Result<PathBuf, String> {
    emit_rust_preview_checked(vir, input, out_override, false)
}

/// Transpiles a verified Vard VIR program into standalone, `rustc`-compilable Rust source,
/// writing atomically via [`crate::scaffold::write_file_atomic`].
///
/// When `unsupported_rust_features(vir)` is non-empty and `allow_unsafe_preview` is `false`,
/// this returns an `Err` refusing to emit unsandboxed code. Passing `allow_unsafe_preview = true`
/// emits the file with an explicit security disclaimer header listing every unenforced guarantee.
pub fn emit_rust_preview_checked(
    vir: &VirProgram,
    input: &Path,
    out_override: Option<&Path>,
    allow_unsafe_preview: bool,
) -> Result<PathBuf, String> {
    let warnings = unsupported_rust_features(vir);
    if !warnings.is_empty() && !allow_unsafe_preview {
        let mut msg = String::from(
            "Refusing to emit unsandboxed Rust preview (`--target rust`) because this program uses guarantees not enforced by generated Rust:\n",
        );
        for w in &warnings {
            msg.push_str(&format!("  - {w}\n"));
        }
        msg.push_str("Pass `--unsafe-preview` (or call `emit_rust_preview_checked(..., true)`) to acknowledge and emit anyway.");
        return Err(msg);
    }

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

    for w in &warnings {
        eprintln!("warning[target=rust]: {w}");
    }

    let code = transpile_to_rust_with_options(vir, allow_unsafe_preview && !warnings.is_empty());
    crate::scaffold::write_file_atomic(&out_path, code.as_bytes())?;
    Ok(out_path)
}

fn escape_rust_ident(name: &str) -> String {
    if let Some(rest) = name.strip_prefix("__vard_") {
        return format!("__vard_u_{rest}");
    }
    match name {
        "self" | "Self" | "super" | "crate" => format!("__vard_kw_{name}"),
        "as" | "async" | "await" | "break" | "const" | "continue" | "dyn" | "else" | "enum"
        | "extern" | "false" | "fn" | "for" | "if" | "impl" | "in" | "let" | "loop" | "match"
        | "mod" | "move" | "mut" | "pub" | "ref" | "return" | "static" | "struct" | "trait"
        | "true" | "type" | "unsafe" | "use" | "where" | "while" | "abstract" | "become"
        | "box" | "do" | "final" | "macro" | "override" | "priv" | "try" | "typeof" | "unsized"
        | "virtual" | "yield" => format!("r#{name}"),
        _ => name.to_string(),
    }
}

fn format_f64(f: f64) -> String {
    if f.is_nan() {
        "f64::NAN".to_string()
    } else if f.is_infinite() {
        if f.is_sign_positive() {
            "f64::INFINITY".to_string()
        } else {
            "f64::NEG_INFINITY".to_string()
        }
    } else {
        let s = format!("{f:?}");
        if s.contains('.') || s.contains('e') || s.contains('E') {
            format!("{s}_f64")
        } else {
            format!("{s}.0_f64")
        }
    }
}

fn split_generic_args(inner: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in inner.char_indices() {
        match ch {
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                let piece = inner[start..idx].trim();
                if !piece.is_empty() {
                    parts.push(piece);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn parse_generic<'a>(ty: &'a str, name: &str) -> Option<Vec<&'a str>> {
    let prefix = format!("{name}[");
    let rest = ty.trim().strip_prefix(&prefix)?;
    let inner = rest.strip_suffix(']')?;
    Some(split_generic_args(inner))
}

fn map_vard_type_to_rust(ty: &str, known_types: &BTreeSet<String>) -> String {
    let trimmed = ty.trim();
    if let Some(inner) = trimmed.strip_suffix('?') {
        return format!("Option<{}>", map_vard_type_to_rust(inner, known_types));
    }
    if let Some(args) = parse_generic(trimmed, "List") {
        let elem = args.first().copied().unwrap_or("Text");
        return format!("Vec<{}>", map_vard_type_to_rust(elem, known_types));
    }
    if let Some(args) = parse_generic(trimmed, "Map") {
        let k = args.first().copied().unwrap_or("Text");
        let v = args.get(1).copied().unwrap_or("Text");
        return format!(
            "std::collections::BTreeMap<{}, {}>",
            map_vard_type_to_rust(k, known_types),
            map_vard_type_to_rust(v, known_types)
        );
    }
    if let Some(args) = parse_generic(trimmed, "Result") {
        let ok = args.first().copied().unwrap_or("Text");
        let err = args.get(1).copied().unwrap_or("CellError");
        return format!(
            "std::result::Result<{}, {}>",
            map_vard_type_to_rust(ok, known_types),
            map_vard_type_to_rust(err, known_types)
        );
    }
    if let Some(args) = parse_generic(trimmed, "Option") {
        let inner = args.first().copied().unwrap_or("Text");
        return format!("Option<{}>", map_vard_type_to_rust(inner, known_types));
    }
    match trimmed {
        "Int" => "i64".to_string(),
        "Float" => "f64".to_string(),
        "Bool" => "bool".to_string(),
        "Text" | "String" => "String".to_string(),
        "Unit" | "None" | "none" => "()".to_string(),
        "List" => "Vec<String>".to_string(),
        "Map" => "std::collections::BTreeMap<String, String>".to_string(),
        "Result" => "std::result::Result<String, __vard_CellError>".to_string(),
        "Json" => "__vard_Json".to_string(),
        "Response" => "__vard_Response".to_string(),
        other if known_types.contains(other) => escape_rust_ident(other),
        "CellError" => "__vard_CellError".to_string(),
        _ => "String".to_string(),
    }
}

fn is_text_vard_type(ty: &str) -> bool {
    matches!(ty.trim(), "Text" | "String")
}

fn is_int_vard_type(ty: &str) -> bool {
    ty.trim() == "Int"
}

fn is_float_vard_type(ty: &str) -> bool {
    ty.trim() == "Float"
}

fn is_optional_vard_type(ty: &str) -> bool {
    let t = ty.trim();
    t.ends_with('?') || parse_generic(t, "Option").is_some()
}

fn unwrap_optional_vard_type(ty: &str) -> Option<&str> {
    let t = ty.trim();
    if let Some(inner) = t.strip_suffix('?') {
        return Some(inner.trim());
    }
    if let Some(args) = parse_generic(t, "Option") {
        return args.first().copied();
    }
    None
}

fn is_map_vard_type(ty: &str) -> bool {
    let t = ty.trim();
    t == "Map" || parse_generic(t, "Map").is_some()
}

fn map_value_vard_type(ty: &str) -> Option<String> {
    let t = ty.trim();
    if let Some(args) = parse_generic(t, "Map") {
        return args.get(1).map(|s| s.to_string());
    }
    if t == "Map" {
        return Some("Text".to_string());
    }
    None
}

fn is_list_vard_type(ty: &str) -> bool {
    let t = ty.trim();
    t == "List" || parse_generic(t, "List").is_some()
}

fn list_elem_vard_type(ty: &str) -> Option<String> {
    let t = ty.trim();
    if let Some(args) = parse_generic(t, "List") {
        return args.first().map(|s| s.to_string());
    }
    None
}

fn result_ok_err_types(ty: &str) -> Option<(String, String)> {
    let t = ty.trim();
    if let Some(args) = parse_generic(t, "Result") {
        let ok = args.first().copied().unwrap_or("Unknown").to_string();
        let err = args.get(1).copied().unwrap_or("CellError").to_string();
        return Some((ok, err));
    }
    if t == "Result" {
        return Some(("Unknown".to_string(), "CellError".to_string()));
    }
    None
}

#[derive(Clone)]
struct VariantInfo {
    choice: String,
    field_names: Vec<String>,
    field_types: Vec<String>,
}

struct RustEmitter {
    records: BTreeMap<String, Vec<String>>,
    record_field_types: BTreeMap<String, BTreeMap<String, String>>,
    optional_fields: BTreeMap<String, BTreeSet<String>>,
    /// variant_name -> definitions (supports multiple choices sharing variant names)
    variants: BTreeMap<String, Vec<VariantInfo>>,
    /// choice_name -> variant names
    choice_names: BTreeSet<String>,
    known_types: BTreeSet<String>,
    /// function_name -> params
    fn_params: BTreeMap<String, Vec<VirParam>>,
    /// function_name -> inferred/declared Vard return type
    fn_return_types: BTreeMap<String, String>,
    /// Inferred parameter types gathered from call sites: fn_name -> param_name -> Vard type
    callsite_param_types: BTreeMap<String, BTreeMap<String, String>>,
    /// Module-level immutable const bindings hoisted from `vir.top_level`
    module_const_types: BTreeMap<String, String>,
    /// Names of module-level `const &str` bindings (emitted as `String::from(ident)` when referenced)
    const_str_vars: BTreeSet<String>,
    /// Current scope mapping raw variable name -> Vard type name.
    var_types: BTreeMap<String, String>,
    /// Variables already declared in the current Rust scope (so first assignment emits `let mut`).
    declared_vars: BTreeSet<String>,
    /// Whether generated code needs `__vard_Json` helper.
    uses_json: bool,
    /// Whether generated code needs `__vard_Response` helper.
    uses_response: bool,
    /// Whether generated code needs file helpers.
    uses_files: bool,
}

impl RustEmitter {
    fn new(vir: &VirProgram) -> Self {
        let mut records = BTreeMap::new();
        let mut record_field_types = BTreeMap::new();
        let mut optional_fields = BTreeMap::new();
        let mut known_types = BTreeSet::new();
        let mut uses_json = false;
        let mut uses_response = false;

        for r in &vir.records {
            known_types.insert(r.name.clone());
            records.insert(r.name.clone(), r.fields.clone());
            record_field_types.insert(r.name.clone(), r.field_types.clone());
            optional_fields.insert(r.name.clone(), r.optional_fields.clone());
            for ty in r.field_types.values() {
                if ty.contains("Json") {
                    uses_json = true;
                }
                if ty.contains("Response") {
                    uses_response = true;
                    uses_json = true;
                }
            }
        }
        let mut variants: BTreeMap<String, Vec<VariantInfo>> = BTreeMap::new();
        let mut choice_names = BTreeSet::new();
        for c in &vir.choices {
            known_types.insert(c.name.clone());
            choice_names.insert(c.name.clone());
            for v in &c.variants {
                let ftys = if v.field_types.len() == v.fields.len() {
                    v.field_types.clone()
                } else {
                    vec!["Text".to_string(); v.fields.len()]
                };
                for ty in &ftys {
                    if ty.contains("Json") {
                        uses_json = true;
                    }
                    if ty.contains("Response") {
                        uses_response = true;
                        uses_json = true;
                    }
                }
                variants.entry(v.name.clone()).or_default().push(VariantInfo {
                    choice: c.name.clone(),
                    field_names: v.fields.clone(),
                    field_types: ftys,
                });
            }
        }

        let mut fn_params = BTreeMap::new();
        let mut fn_return_types = BTreeMap::new();
        for f in &vir.functions {
            fn_params.insert(f.name.clone(), f.params.clone());
            if let Some(rt) = &f.return_type {
                fn_return_types.insert(f.name.clone(), rt.clone());
                if rt.contains("Json") {
                    uses_json = true;
                }
                if rt.contains("Response") {
                    uses_response = true;
                    uses_json = true;
                }
            }
            for p in &f.params {
                if let Some(ann) = &p.type_ann {
                    if ann.contains("Json") {
                        uses_json = true;
                    }
                    if ann.contains("Response") {
                        uses_response = true;
                        uses_json = true;
                    }
                }
            }
        }

        let mut uses_files = false;
        scan_stmts_features(&vir.top_level, &mut uses_json, &mut uses_response, &mut uses_files);
        for f in &vir.functions {
            scan_stmts_features(&f.body, &mut uses_json, &mut uses_response, &mut uses_files);
        }
        if uses_response {
            uses_json = true;
        }

        Self {
            records,
            record_field_types,
            optional_fields,
            variants,
            choice_names,
            known_types,
            fn_params,
            fn_return_types,
            callsite_param_types: BTreeMap::new(),
            module_const_types: BTreeMap::new(),
            const_str_vars: BTreeSet::new(),
            var_types: BTreeMap::new(),
            declared_vars: BTreeSet::new(),
            uses_json,
            uses_response,
            uses_files,
        }
    }

    fn is_const_literal(expr: &VirExpr) -> Option<String> {
        match expr {
            VirExpr::Int(_) => Some("Int".to_string()),
            VirExpr::Float(_) => Some("Float".to_string()),
            VirExpr::Bool(_) => Some("Bool".to_string()),
            VirExpr::Text(_) => Some("Text".to_string()),
            VirExpr::Unary {
                op: UnaryOp::Neg,
                expr,
            } => match expr.as_ref() {
                VirExpr::Int(_) => Some("Int".to_string()),
                VirExpr::Float(_) => Some("Float".to_string()),
                _ => None,
            },
            _ => None,
        }
    }

    fn emit_const_expr(expr: &VirExpr) -> String {
        match expr {
            VirExpr::Int(n) => format!("{n}i64"),
            VirExpr::Float(f) => format_f64(*f),
            VirExpr::Bool(b) => b.to_string(),
            VirExpr::Text(s) => format!("{s:?}"),
            VirExpr::Unary {
                op: UnaryOp::Neg,
                expr,
            } => match expr.as_ref() {
                VirExpr::Int(n) => format!("(-{n}i64)"),
                VirExpr::Float(f) => format!("(-{})", format_f64(*f)),
                _ => "0i64".to_string(),
            },
            _ => "0i64".to_string(),
        }
    }

    fn precompute_module_consts(&mut self, vir: &VirProgram) {
        for s in &vir.top_level {
            if let VirStmt::Let {
                mutable: false,
                name,
                value,
            } = s
            {
                if let Some(ty) = Self::is_const_literal(value) {
                    if ty == "Text" {
                        self.const_str_vars.insert(name.clone());
                    }
                    self.module_const_types.insert(name.clone(), ty);
                }
            }
        }
    }

    fn collect_callsite_types(&mut self, vir: &VirProgram) {
        // Two simple passes so local bindings & call chains refine unannotated params.
        for _ in 0..2 {
            let mut tmp_vars = BTreeMap::new();
            for (k, v) in &self.module_const_types {
                tmp_vars.insert(k.clone(), v.clone());
            }
            self.var_types = tmp_vars;
            self.scan_callsite_stmts(&vir.top_level);
            for f in &vir.functions {
                self.var_types.clear();
                for p in &f.params {
                    if let Some(ann) = &p.type_ann {
                        self.var_types.insert(p.name.clone(), ann.clone());
                    } else if let Some(inferred) = self
                        .callsite_param_types
                        .get(&f.name)
                        .and_then(|m| m.get(&p.name))
                        .cloned()
                    {
                        self.var_types.insert(p.name.clone(), inferred);
                    } else if let Some(def) = &p.default {
                        if let Some(dt) = self.infer_expr_type(def) {
                            self.var_types.insert(p.name.clone(), dt);
                        }
                    }
                }
                self.scan_callsite_stmts(&f.body);
                if !self.fn_return_types.contains_key(&f.name) {
                    if let Some(rt) = self.infer_body_vard_return_type(&f.body) {
                        self.fn_return_types.insert(f.name.clone(), rt);
                    }
                }
            }
        }
        self.var_types.clear();
    }

    fn scan_callsite_stmts(&mut self, stmts: &[VirStmt]) {
        for s in stmts {
            match s {
                VirStmt::Let { name, value, .. } => {
                    self.scan_callsite_expr(value);
                    if let Some(ty) = self.infer_expr_type(value) {
                        self.var_types.insert(name.clone(), ty);
                    }
                }
                VirStmt::Assign { target, value, .. } => {
                    self.scan_callsite_expr(value);
                    if let VirAssignTarget::Var(n) = target {
                        if let Some(ty) = self.infer_expr_type(value) {
                            self.var_types.insert(n.clone(), ty);
                        }
                    }
                }
                VirStmt::Expr(e) | VirStmt::Return(Some(e)) => self.scan_callsite_expr(e),
                VirStmt::If {
                    cond,
                    then_body,
                    elifs,
                    else_body,
                } => {
                    self.scan_callsite_expr(cond);
                    let saved = self.var_types.clone();
                    self.scan_callsite_stmts(then_body);
                    self.var_types = saved.clone();
                    for (ec, eb) in elifs {
                        self.scan_callsite_expr(ec);
                        self.scan_callsite_stmts(eb);
                        self.var_types = saved.clone();
                    }
                    if let Some(eb) = else_body {
                        self.scan_callsite_stmts(eb);
                        self.var_types = saved;
                    }
                }
                VirStmt::For { var, iter, body } => {
                    self.scan_callsite_expr(iter);
                    let saved = self.var_types.clone();
                    if let Some(elem_ty) = self.infer_for_elem_type(iter) {
                        self.var_types.insert(var.clone(), elem_ty);
                    }
                    self.scan_callsite_stmts(body);
                    self.var_types = saved;
                }
                VirStmt::While { cond, body } => {
                    self.scan_callsite_expr(cond);
                    let saved = self.var_types.clone();
                    self.scan_callsite_stmts(body);
                    self.var_types = saved;
                }
                VirStmt::Return(None) | VirStmt::Break | VirStmt::Continue => {}
            }
        }
    }

    fn scan_callsite_expr(&mut self, expr: &VirExpr) {
        match expr {
            VirExpr::Call { callee, args } => {
                if let VirExpr::Var(fname) = callee.as_ref() {
                    if let Some(params) = self.fn_params.get(fname).cloned() {
                        let mapped = map_call_args_to_params(args, &params);
                        for (idx, p) in params.iter().enumerate() {
                            if let Some(Some(arg_expr)) = mapped.get(idx) {
                                if let Some(ty) = self.infer_expr_type(arg_expr) {
                                    if ty != "none" && ty != "Unknown" {
                                        self.callsite_param_types
                                            .entry(fname.clone())
                                            .or_default()
                                            .entry(p.name.clone())
                                            .or_insert(ty);
                                    }
                                }
                            }
                        }
                    }
                }
                self.scan_callsite_expr(callee);
                for (_, a) in args {
                    self.scan_callsite_expr(a);
                }
            }
            VirExpr::Interpolated(parts) => {
                for p in parts {
                    if let VirInterpPart::Expr(e) = p {
                        self.scan_callsite_expr(e);
                    }
                }
            }
            VirExpr::List(items) => {
                for i in items {
                    self.scan_callsite_expr(i);
                }
            }
            VirExpr::Map(entries) => {
                for (k, v) in entries {
                    self.scan_callsite_expr(k);
                    self.scan_callsite_expr(v);
                }
            }
            VirExpr::Unary { expr, .. } => self.scan_callsite_expr(expr),
            VirExpr::Binary { left, right, .. } => {
                self.scan_callsite_expr(left);
                self.scan_callsite_expr(right);
            }
            VirExpr::Member { object, .. } => self.scan_callsite_expr(object),
            VirExpr::Index { object, index } => {
                self.scan_callsite_expr(object);
                self.scan_callsite_expr(index);
            }
            VirExpr::When { subject, arms } => {
                self.scan_callsite_expr(subject);
                let subj_ty = self.infer_expr_type(subject);
                for arm in arms {
                    let saved = self.var_types.clone();
                    self.bind_pattern_types(&arm.pattern, subj_ty.as_deref());
                    self.scan_callsite_stmts(&arm.body);
                    self.var_types = saved;
                }
            }
            VirExpr::Cell { body, .. } => {
                let saved = self.var_types.clone();
                self.scan_callsite_stmts(body);
                self.var_types = saved;
            }
            VirExpr::Int(_)
            | VirExpr::Float(_)
            | VirExpr::Text(_)
            | VirExpr::Bool(_)
            | VirExpr::None
            | VirExpr::Var(_) => {}
        }
    }

    fn emit_program(&mut self, vir: &VirProgram, unsafe_preview_ack: bool) -> String {
        self.precompute_module_consts(vir);
        self.collect_callsite_types(vir);

        let mut rs = String::new();
        rs.push_str("// Generated by `vard build --target rust` (Vard v0.1 preview)\n");
        let warnings = unsupported_rust_features(vir);
        if !warnings.is_empty() {
            if unsafe_preview_ack {
                rs.push_str(
                    "// UNSAFE PREVIEW (`--unsafe-preview`): Sandbox and capability enforcement are DISABLED.\n",
                );
            }
            rs.push_str(
                "// WARNING: The following Vard guarantees are NOT enforced by this Rust preview:\n",
            );
            for w in &warnings {
                rs.push_str(&format!("//   - {w}\n"));
            }
            rs.push_str(
                "// No capability firewall, OS/thread isolation, timeout preemption, or fuel metering is generated.\n",
            );
        }
        rs.push_str("#![allow(unused_variables, dead_code, unused_mut, non_snake_case, non_upper_case_globals, non_camel_case_types, unused_parens, unreachable_code, unused_imports, clippy::all)]\n\n");

        self.emit_runtime_helpers(&mut rs);

        // Records with typed fields and PartialEq
        for rec in &vir.records {
            rs.push_str("#[derive(Debug, Clone, PartialEq)]\n");
            rs.push_str(&format!("struct {} {{\n", escape_rust_ident(&rec.name)));
            for f in &rec.fields {
                let raw_ty = rec
                    .field_types
                    .get(f)
                    .map(|s| s.as_str())
                    .unwrap_or(if rec.optional_fields.contains(f) {
                        "Text?"
                    } else {
                        "Text"
                    });
                let rust_ty = map_vard_type_to_rust(raw_ty, &self.known_types);
                rs.push_str(&format!("    {}: {rust_ty},\n", escape_rust_ident(f)));
            }
            rs.push_str("}\n\n");
        }

        // Choices with typed variant payloads — qualified at use sites (no `use Enum::*;`).
        for ch in &vir.choices {
            rs.push_str("#[derive(Debug, Clone, PartialEq)]\n");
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
            rs.push_str("}\n\n");
        }

        // Hoist immutable literal top-level bindings to module scope.
        let mut main_top_stmts = Vec::new();
        for s in &vir.top_level {
            if let VirStmt::Let {
                mutable: false,
                name,
                value,
            } = s
            {
                if let Some(ty) = Self::is_const_literal(value) {
                    let rust_ty = if ty == "Text" {
                        "&str".to_string()
                    } else {
                        map_vard_type_to_rust(&ty, &self.known_types)
                    };
                    rs.push_str(&format!(
                        "const {}: {rust_ty} = {};\n",
                        escape_rust_ident(name),
                        Self::emit_const_expr(value)
                    ));
                    continue;
                }
            }
            main_top_stmts.push(s);
        }
        if vir.top_level.len() != main_top_stmts.len() {
            rs.push('\n');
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
                for s in &main_top_stmts {
                    self.emit_stmt(&mut rs, s, 1, false);
                }
                for s in &f.body {
                    self.emit_stmt(&mut rs, s, 1, false);
                }
                rs.push_str("}\n\n");
            } else {
                self.emit_function(&mut rs, f);
            }
        }

        if !vir.functions.iter().any(|f| f.name == "main") {
            self.var_types.clear();
            self.declared_vars.clear();
            rs.push_str("fn main() {\n");
            for s in &main_top_stmts {
                self.emit_stmt(&mut rs, s, 1, false);
            }
            rs.push_str("}\n");
        }

        rs
    }

    fn emit_runtime_helpers(&self, rs: &mut String) {
        rs.push_str(
            r#"#[derive(Debug, Clone, PartialEq)]
struct __vard_CellError { kind: String, message: String, attempts: i64 }

fn __vard_cell<T, F>(retry: u32, mut f: F) -> std::result::Result<T, __vard_CellError>
where F: FnMut() -> T + std::panic::UnwindSafe {
    let max = retry.saturating_add(1);
    let mut last_msg = String::new();
    for _ in 0..max {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(&mut f)) {
            Ok(v) => return Ok(v),
            Err(p) => {
                last_msg = p.downcast_ref::<&str>().map(|s| s.to_string())
                    .or_else(|| p.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "panic".to_string());
            }
        }
    }
    Err(__vard_CellError { kind: "panic".into(), message: last_msg, attempts: max as i64 })
}

fn __vard_checked_add(a: i64, b: i64) -> i64 {
    a.checked_add(b).unwrap_or_else(|| panic!("Integer addition overflow"))
}
fn __vard_checked_sub(a: i64, b: i64) -> i64 {
    a.checked_sub(b).unwrap_or_else(|| panic!("Integer subtraction overflow"))
}
fn __vard_checked_mul(a: i64, b: i64) -> i64 {
    a.checked_mul(b).unwrap_or_else(|| panic!("Integer multiplication overflow"))
}
fn __vard_checked_div(a: i64, b: i64) -> i64 {
    if b == 0 { panic!("Division by zero"); }
    a.checked_div(b).unwrap_or_else(|| panic!("Integer division overflow"))
}
fn __vard_checked_rem(a: i64, b: i64) -> i64 {
    if b == 0 { panic!("Modulo by zero"); }
    a.checked_rem(b).unwrap_or_else(|| panic!("Integer modulo overflow"))
}
fn __vard_checked_neg(a: i64) -> i64 {
    a.checked_neg().unwrap_or_else(|| panic!("Integer negation overflow"))
}
fn __vard_checked_abs(a: i64) -> i64 {
    a.checked_abs().unwrap_or_else(|| panic!("Integer abs overflow"))
}
fn __vard_floor(x: f64) -> i64 {
    if !x.is_finite() { panic!("math.floor: value is not finite"); }
    x.floor() as i64
}
fn __vard_ceil(x: f64) -> i64 {
    if !x.is_finite() { panic!("math.ceil: value is not finite"); }
    x.ceil() as i64
}
fn __vard_parse_int(s: &str) -> i64 {
    s.trim().parse::<i64>().unwrap_or_else(|_| panic!("Cannot parse '{}' as Int", s))
}
fn __vard_parse_float(s: &str) -> f64 {
    s.trim().parse::<f64>().unwrap_or_else(|_| panic!("Cannot parse '{}' as Float", s))
}
fn __vard_index_list<T: Clone>(list: &[T], i: i64) -> T {
    let actual = if i < 0 { (list.len() as i128) + (i as i128) } else { i as i128 };
    if actual < 0 || actual >= list.len() as i128 {
        panic!("Index {} out of bounds (len {})", i, list.len());
    }
    list[actual as usize].clone()
}
fn __vard_index_list_mut<T>(list: &mut [T], i: i64) -> &mut T {
    let actual = if i < 0 { (list.len() as i128) + (i as i128) } else { i as i128 };
    if actual < 0 || actual >= list.len() as i128 {
        panic!("Index {} out of bounds (len {})", i, list.len());
    }
    &mut list[actual as usize]
}
fn __vard_index_text(s: &str, i: i64) -> String {
    let chars: Vec<char> = s.chars().collect();
    let actual = if i < 0 { (chars.len() as i128) + (i as i128) } else { i as i128 };
    if actual < 0 || actual >= chars.len() as i128 {
        panic!("Index {} out of bounds (len {})", i, chars.len());
    }
    chars[actual as usize].to_string()
}
fn __vard_sleep(ms: i64) {
    if ms > 0 {
        std::thread::sleep(std::time::Duration::from_millis(ms as u64));
    }
}

"#,
        );

        if self.uses_files {
            rs.push_str(
                r#"fn __vard_files_read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("Failed to read '{}': {}", path, e))
}
fn __vard_files_write(path: &str, content: &str) {
    std::fs::write(path, content).unwrap_or_else(|e| panic!("Failed to write '{}': {}", path, e));
}
fn __vard_files_append(path: &str, content: &str) {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap_or_else(|e| panic!("Failed to open '{}': {}", path, e));
    f.write_all(content.as_bytes())
        .unwrap_or_else(|e| panic!("Failed to append '{}': {}", path, e));
}
fn __vard_files_delete(path: &str) {
    std::fs::remove_file(path).unwrap_or_else(|e| panic!("Failed to delete '{}': {}", path, e));
}
fn __vard_files_list(path: &str) -> Vec<String> {
    let entries = std::fs::read_dir(path)
        .unwrap_or_else(|e| panic!("Failed to list '{}': {}", path, e));
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().to_str().map(|s| s.to_string()))
        .collect();
    names.sort();
    names
}

"#,
            );
        }

        if self.uses_json {
            rs.push_str(
                r#"#[derive(Debug, Clone, PartialEq)]
struct __vard_Json { raw: String }
impl std::fmt::Display for __vard_Json {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.raw)
    }
}
impl __vard_Json {
    fn field_slice(&self, key: &str) -> Option<&str> {
        let needle = format!("\"{}\"", key);
        let pos = self.raw.find(&needle)?;
        let rest = self.raw[pos + needle.len()..].trim_start();
        let val = rest.strip_prefix(':')?.trim_start();
        Some(val)
    }
    fn get_text(&self, key: &str) -> String {
        let val = self.field_slice(key)
            .unwrap_or_else(|| panic!("JSON key '{}' is not Text", key));
        let inner = val.strip_prefix('"')
            .unwrap_or_else(|| panic!("JSON key '{}' is not Text", key));
        let mut out = String::new();
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            match c {
                '"' => return out,
                '\\' => match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some(other) => out.push(other),
                    None => break,
                },
                other => out.push(other),
            }
        }
        panic!("JSON key '{}' has unterminated string", key)
    }
    fn get_int(&self, key: &str) -> i64 {
        let val = self.field_slice(key)
            .unwrap_or_else(|| panic!("JSON key '{}' is not an Int", key));
        let tok: String = val.chars().take_while(|c| c.is_ascii_digit() || *c == '-').collect();
        tok.parse::<i64>().unwrap_or_else(|_| panic!("JSON key '{}' is not an Int", key))
    }
    fn get_float(&self, key: &str) -> f64 {
        let val = self.field_slice(key)
            .unwrap_or_else(|| panic!("JSON key '{}' is not a Float", key));
        let tok: String = val.chars().take_while(|c| c.is_ascii_digit() || matches!(c, '-' | '+' | '.' | 'e' | 'E')).collect();
        tok.parse::<f64>().unwrap_or_else(|_| panic!("JSON key '{}' is not a Float", key))
    }
    fn get_bool(&self, key: &str) -> bool {
        let val = self.field_slice(key)
            .unwrap_or_else(|| panic!("JSON key '{}' is not a Bool", key));
        if val.starts_with("true") { true }
        else if val.starts_with("false") { false }
        else { panic!("JSON key '{}' is not a Bool", key) }
    }
    fn has(&self, key: &str) -> bool {
        self.field_slice(key).is_some()
    }
}
fn __vard_json_parse(raw: &str) -> __vard_Json {
    let t = raw.trim();
    if t.is_empty() || !matches!(t.as_bytes()[0], b'{' | b'[' | b'"' | b't' | b'f' | b'n' | b'-' | b'0'..=b'9') {
        panic!("Invalid JSON: {}", raw);
    }
    __vard_Json { raw: t.to_string() }
}

"#,
            );
        }

        if self.uses_response {
            rs.push_str(
                r#"#[derive(Debug, Clone, PartialEq)]
struct __vard_Response { ok: bool, status: i64, body: String, json: __vard_Json }
impl std::fmt::Display for __vard_Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Response(status: {}, ok: {})", self.status, self.ok)
    }
}

"#,
            );
        }
    }

    fn emit_function(&mut self, rs: &mut String, f: &crate::vir::VirFn) {
        let fn_ident = escape_rust_ident(&f.name);
        let has_explicit_types =
            f.params.iter().all(|p| p.type_ann.is_some()) || f.return_type.is_some();
        let is_numeric = !has_explicit_types
            && body_looks_numeric(&f.body)
            && f.params.iter().all(|p| p.default.is_none());

        let mut generics: Vec<String> = Vec::new();
        let mut param_vard_types: BTreeMap<String, String> = BTreeMap::new();
        let mut params: Vec<String> = Vec::new();

        for p in &f.params {
            self.declared_vars.insert(p.name.clone());
            let rust_ty = if let Some(ann) = &p.type_ann {
                self.var_types.insert(p.name.clone(), ann.clone());
                param_vard_types.insert(p.name.clone(), ann.clone());
                map_vard_type_to_rust(ann, &self.known_types)
            } else if is_numeric {
                self.var_types.insert(p.name.clone(), "Int".to_string());
                param_vard_types.insert(p.name.clone(), "Int".to_string());
                "i64".to_string()
            } else if let Some(inferred_vard) = self.infer_param_vard_type(&f.name, p, &f.body) {
                self.var_types.insert(p.name.clone(), inferred_vard.clone());
                param_vard_types.insert(p.name.clone(), inferred_vard.clone());
                map_vard_type_to_rust(&inferred_vard, &self.known_types)
            } else {
                let gname = format!("__vard_T{}", generics.len());
                generics.push(format!("{gname}: std::fmt::Display + Clone"));
                param_vard_types.insert(p.name.clone(), format!("__GENERIC:{gname}"));
                gname
            };
            params.push(format!("{}: {rust_ty}", escape_rust_ident(&p.name)));
        }

        let ret_ty = if let Some(rt) = &f.return_type {
            let mapped = map_vard_type_to_rust(rt, &self.known_types);
            if mapped == "()" {
                None
            } else {
                Some(mapped)
            }
        } else if is_numeric {
            Some("i64".to_string())
        } else if let Some(inferred_vard) = self.infer_body_vard_return_type(&f.body) {
            let mapped = map_vard_type_to_rust(&inferred_vard, &self.known_types);
            if mapped == "()" {
                None
            } else {
                Some(mapped)
            }
        } else if let Some(VirStmt::Expr(VirExpr::Var(n)) | VirStmt::Return(Some(VirExpr::Var(n)))) =
            f.body.last()
        {
            param_vard_types
                .get(n)
                .and_then(|t| t.strip_prefix("__GENERIC:"))
                .map(str::to_string)
        } else {
            None
        };

        let gen_sig = if generics.is_empty() {
            String::new()
        } else {
            format!("<{}>", generics.join(", "))
        };

        if let Some(rt) = ret_ty {
            rs.push_str(&format!(
                "fn {fn_ident}{gen_sig}({}) -> {rt} {{\n",
                params.join(", ")
            ));
            let len = f.body.len();
            for (idx, s) in f.body.iter().enumerate() {
                self.emit_stmt(rs, s, 1, idx + 1 == len);
            }
        } else {
            rs.push_str(&format!("fn {fn_ident}{gen_sig}({}) {{\n", params.join(", ")));
            for s in &f.body {
                self.emit_stmt(rs, s, 1, false);
            }
        }
        rs.push_str("}\n\n");
    }

    fn infer_param_vard_type(&self, fn_name: &str, param: &VirParam, body: &[VirStmt]) -> Option<String> {
        let pname = param.name.as_str();
        // 1. Structural evidence in body
        if let Some(ty) = infer_param_from_stmts(pname, body, &self.variants, &self.records, &self.record_field_types) {
            return Some(ty);
        }
        // 2. Call-site evidence
        if let Some(ty) = self
            .callsite_param_types
            .get(fn_name)
            .and_then(|m| m.get(pname))
        {
            return Some(ty.clone());
        }
        // 3. Default value type
        if let Some(def) = &param.default {
            if let Some(ty) = self.infer_expr_type(def) {
                if ty != "none" && ty != "Unknown" {
                    return Some(ty);
                }
            }
        }
        None
    }

    fn infer_body_vard_return_type(&self, body: &[VirStmt]) -> Option<String> {
        let mut found: Vec<String> = Vec::new();
        let mut saved_types = self.var_types.clone();
        self.collect_return_types_in_block(body, true, &mut saved_types, &mut found);
        merge_vard_types(&found)
    }

    fn collect_return_types_in_block(
        &self,
        stmts: &[VirStmt],
        is_tail: bool,
        env: &mut BTreeMap<String, String>,
        out: &mut Vec<String>,
    ) {
        let len = stmts.len();
        for (idx, s) in stmts.iter().enumerate() {
            let last = is_tail && idx + 1 == len;
            match s {
                VirStmt::Let { name, value, .. } => {
                    if let Some(ty) = self.infer_expr_type_with_env(value, env) {
                        env.insert(name.clone(), ty);
                    }
                }
                VirStmt::Assign {
                    target: VirAssignTarget::Var(name),
                    op: AssignOp::Assign,
                    value,
                } => {
                    if let Some(ty) = self.infer_expr_type_with_env(value, env) {
                        env.insert(name.clone(), ty);
                    }
                }
                VirStmt::Return(Some(e)) => {
                    if let Some(ty) = self.infer_expr_type_with_env(e, env) {
                        out.push(ty);
                    }
                }
                VirStmt::If {
                    then_body,
                    elifs,
                    else_body,
                    ..
                } => {
                    let mut tb_env = env.clone();
                    self.collect_return_types_in_block(then_body, last && else_body.is_some(), &mut tb_env, out);
                    for (_, eb) in elifs {
                        let mut e_env = env.clone();
                        self.collect_return_types_in_block(eb, last && else_body.is_some(), &mut e_env, out);
                    }
                    if let Some(eb) = else_body {
                        let mut el_env = env.clone();
                        self.collect_return_types_in_block(eb, last, &mut el_env, out);
                    }
                }
                VirStmt::For { var, iter, body } => {
                    let mut f_env = env.clone();
                    if let Some(elem_ty) = self.infer_for_elem_type_with_env(iter, env) {
                        f_env.insert(var.clone(), elem_ty);
                    }
                    self.collect_return_types_in_block(body, false, &mut f_env, out);
                }
                VirStmt::While { body, .. } => {
                    let mut w_env = env.clone();
                    self.collect_return_types_in_block(body, false, &mut w_env, out);
                }
                VirStmt::Expr(e) if last => {
                    if let Some(ty) = self.infer_expr_type_with_env(e, env) {
                        out.push(ty);
                    }
                }
                _ => {}
            }
        }
    }

    fn infer_expr_type(&self, expr: &VirExpr) -> Option<String> {
        self.infer_expr_type_with_env(expr, &self.var_types)
    }

    fn infer_expr_type_with_env(
        &self,
        expr: &VirExpr,
        env: &BTreeMap<String, String>,
    ) -> Option<String> {
        match expr {
            VirExpr::Int(_) => Some("Int".to_string()),
            VirExpr::Float(_) => Some("Float".to_string()),
            VirExpr::Text(_) | VirExpr::Interpolated(_) => Some("Text".to_string()),
            VirExpr::Bool(_) => Some("Bool".to_string()),
            VirExpr::None => Some("none".to_string()),
            VirExpr::Var(n) => {
                if let Some(t) = env.get(n) {
                    return Some(t.clone());
                }
                if let Some(t) = self.module_const_types.get(n) {
                    return Some(t.clone());
                }
                if let Some(defs) = self.variants.get(n) {
                    if defs.len() == 1 && defs[0].field_names.is_empty() {
                        return Some(defs[0].choice.clone());
                    }
                }
                None
            }
            VirExpr::List(items) => {
                let mut elem_tys = Vec::new();
                for it in items {
                    if let Some(t) = self.infer_expr_type_with_env(it, env) {
                        elem_tys.push(t);
                    }
                }
                let elem = merge_vard_types(&elem_tys).unwrap_or_else(|| "Text".to_string());
                Some(format!("List[{elem}]"))
            }
            VirExpr::Map(entries) => {
                let mut val_tys = Vec::new();
                for (_, v) in entries {
                    if let Some(t) = self.infer_expr_type_with_env(v, env) {
                        val_tys.push(t);
                    }
                }
                let val = merge_vard_types(&val_tys).unwrap_or_else(|| "Text".to_string());
                Some(format!("Map[Text, {val}]"))
            }
            VirExpr::Unary { op, expr } => match op {
                UnaryOp::Not => Some("Bool".to_string()),
                UnaryOp::Neg => self.infer_expr_type_with_env(expr, env),
            },
            VirExpr::Binary { op, left, right } => match op {
                BinaryOp::Eq
                | BinaryOp::Is
                | BinaryOp::Neq
                | BinaryOp::Lt
                | BinaryOp::Le
                | BinaryOp::Gt
                | BinaryOp::Ge
                | BinaryOp::And
                | BinaryOp::In => Some("Bool".to_string()),
                BinaryOp::Or => {
                    let lt = self.infer_expr_type_with_env(left, env);
                    let rt = self.infer_expr_type_with_env(right, env);
                    if let Some(ref l) = lt {
                        if let Some(inner) = unwrap_optional_vard_type(l) {
                            if let Some(ref r) = rt {
                                if is_optional_vard_type(r) {
                                    return Some(r.clone());
                                }
                            }
                            return Some(inner.to_string());
                        }
                        if l == "none" {
                            return rt;
                        }
                        if l == "Bool" {
                            return Some("Bool".to_string());
                        }
                    }
                    rt.or(lt)
                }
                BinaryOp::Add => {
                    let lt = self.infer_expr_type_with_env(left, env);
                    let rt = self.infer_expr_type_with_env(right, env);
                    match (lt.as_deref(), rt.as_deref()) {
                        (Some("Text"), _) | (_, Some("Text")) => Some("Text".to_string()),
                        (Some(l), _) if is_list_vard_type(l) => Some(l.to_string()),
                        (_, Some(r)) if is_list_vard_type(r) => Some(r.to_string()),
                        (Some("Float"), _) | (_, Some("Float")) => Some("Float".to_string()),
                        (Some("Int"), Some("Int")) => Some("Int".to_string()),
                        _ => lt.or(rt),
                    }
                }
                BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod => {
                    let lt = self.infer_expr_type_with_env(left, env);
                    let rt = self.infer_expr_type_with_env(right, env);
                    match (lt.as_deref(), rt.as_deref()) {
                        (Some("Float"), _) | (_, Some("Float")) => Some("Float".to_string()),
                        (Some("Int"), Some("Int")) => Some("Int".to_string()),
                        _ => None,
                    }
                }
            },
            VirExpr::Member { object, field } => {
                let obj_ty = self.infer_expr_type_with_env(object, env)?;
                let base = obj_ty.trim().trim_end_matches('?');
                if base == "CellError" {
                    return match field.as_str() {
                        "kind" | "message" => Some("Text".to_string()),
                        "attempts" => Some("Int".to_string()),
                        _ => None,
                    };
                }
                if base == "Response" {
                    return match field.as_str() {
                        "ok" => Some("Bool".to_string()),
                        "status" => Some("Int".to_string()),
                        "body" => Some("Text".to_string()),
                        "json" => Some("Json".to_string()),
                        _ => None,
                    };
                }
                self.record_field_types
                    .get(base)
                    .and_then(|m| m.get(field))
                    .cloned()
            }
            VirExpr::Index { object, .. } => {
                let obj_ty = self.infer_expr_type_with_env(object, env)?;
                if is_map_vard_type(&obj_ty) {
                    let v = map_value_vard_type(&obj_ty).unwrap_or_else(|| "Text".to_string());
                    if is_optional_vard_type(&v) {
                        return Some(v);
                    }
                    return Some(format!("{v}?"));
                }
                if is_text_vard_type(&obj_ty) {
                    return Some("Text".to_string());
                }
                list_elem_vard_type(&obj_ty)
            }
            VirExpr::Call { callee, args } => {
                if let VirExpr::Member { object, field } = callee.as_ref() {
                    if let VirExpr::Var(ns) = object.as_ref() {
                        match (ns.as_str(), field.as_str()) {
                            ("terminal", "print" | "eprint")
                            | ("files", "write" | "append" | "delete")
                            | ("sys", "sleep" | "panic") => return Some("Unit".to_string()),
                            ("files", "read") => return Some("Text".to_string()),
                            ("files", "exists") | ("env", "has") => return Some("Bool".to_string()),
                            ("files", "list") | ("env", "keys") => {
                                return Some("List[Text]".to_string())
                            }
                            ("env", "get") => return Some("Text?".to_string()),
                            ("json", "parse") => return Some("Json".to_string()),
                            ("math", "floor" | "ceil") => return Some("Int".to_string()),
                            ("math", "sqrt" | "round") => return Some("Float".to_string()),
                            ("math", "abs") => {
                                if let Some((_, a)) = args.first() {
                                    return self.infer_expr_type_with_env(a, env);
                                }
                                return None;
                            }
                            ("math", "min" | "max") => {
                                if args.len() == 2 {
                                    let t0 = self.infer_expr_type_with_env(&args[0].1, env);
                                    let t1 = self.infer_expr_type_with_env(&args[1].1, env);
                                    return if t0.as_deref() == Some("Int")
                                        && t1.as_deref() == Some("Int")
                                    {
                                        Some("Int".to_string())
                                    } else {
                                        Some("Float".to_string())
                                    };
                                }
                                return None;
                            }
                            _ => {}
                        }
                    }
                    // Method call return types
                    if let Some(obj_ty) = self.infer_expr_type_with_env(object, env) {
                        let base = obj_ty.trim();
                        match (base, field.as_str()) {
                            ("Json", "get_int") => return Some("Int".to_string()),
                            ("Json", "get_float") => return Some("Float".to_string()),
                            ("Json", "get_text") => return Some("Text".to_string()),
                            ("Json", "get_bool" | "has") => return Some("Bool".to_string()),
                            ("Text", "len") => return Some("Int".to_string()),
                            ("Text", "upper" | "lower" | "trim" | "replace") => {
                                return Some("Text".to_string())
                            }
                            ("Text", "split") => return Some("List[Text]".to_string()),
                            ("Text", "contains" | "starts_with" | "ends_with") => {
                                return Some("Bool".to_string())
                            }
                            (t, "len") if is_list_vard_type(t) || is_map_vard_type(t) => {
                                return Some("Int".to_string())
                            }
                            (t, "contains") if is_list_vard_type(t) => {
                                return Some("Bool".to_string())
                            }
                            (t, "join") if is_list_vard_type(t) => {
                                return Some("Text".to_string())
                            }
                            _ => {}
                        }
                    }
                }
                if let VirExpr::Var(name) = callee.as_ref() {
                    match name.as_str() {
                        "print" => return Some("Unit".to_string()),
                        "len" | "int" => return Some("Int".to_string()),
                        "float" => return Some("Float".to_string()),
                        "text" => return Some("Text".to_string()),
                        "range" => return Some("List[Int]".to_string()),
                        "Ok" if !self.variants.contains_key("Ok") => {
                            let inner = args
                                .first()
                                .and_then(|(_, e)| self.infer_expr_type_with_env(e, env))
                                .unwrap_or_else(|| "Unknown".to_string());
                            return Some(format!("Result[{inner}, CellError]"));
                        }
                        "Broken" if !self.variants.contains_key("Broken") => {
                            return Some("Result[Unknown, CellError]".to_string());
                        }
                        _ => {}
                    }
                    if self.records.contains_key(name) {
                        return Some(name.clone());
                    }
                    if let Some(defs) = self.variants.get(name) {
                        if defs.len() == 1 {
                            return Some(defs[0].choice.clone());
                        }
                    }
                    if let Some(rt) = self.fn_return_types.get(name) {
                        return Some(rt.clone());
                    }
                }
                None
            }
            VirExpr::When { subject, arms } => {
                let subj_ty = self.infer_expr_type_with_env(subject, env);
                let mut arm_tys = Vec::new();
                for arm in arms {
                    let mut arm_env = env.clone();
                    self.bind_pattern_types_in_env(&arm.pattern, subj_ty.as_deref(), &mut arm_env);
                    self.collect_return_types_in_block(&arm.body, true, &mut arm_env, &mut arm_tys);
                }
                merge_vard_types(&arm_tys)
            }
            VirExpr::Cell { body, .. } => {
                let mut c_env = env.clone();
                let mut ok_tys = Vec::new();
                self.collect_return_types_in_block(body, true, &mut c_env, &mut ok_tys);
                let ok = merge_vard_types(&ok_tys).unwrap_or_else(|| "Unknown".to_string());
                Some(format!("Result[{ok}, CellError]"))
            }
        }
    }

    fn infer_for_elem_type(&self, iter: &VirExpr) -> Option<String> {
        self.infer_for_elem_type_with_env(iter, &self.var_types)
    }

    fn infer_for_elem_type_with_env(
        &self,
        iter: &VirExpr,
        env: &BTreeMap<String, String>,
    ) -> Option<String> {
        if let VirExpr::Call { callee, .. } = iter {
            if matches!(callee.as_ref(), VirExpr::Var(n) if n == "range") {
                return Some("Int".to_string());
            }
        }
        let it_ty = self.infer_expr_type_with_env(iter, env)?;
        if is_text_vard_type(&it_ty) {
            return Some("Text".to_string());
        }
        if is_map_vard_type(&it_ty) {
            return Some("Text".to_string());
        }
        list_elem_vard_type(&it_ty)
    }

    fn is_option_expr(&self, expr: &VirExpr) -> bool {
        if matches!(expr, VirExpr::None) {
            return true;
        }
        if let Some(ty) = self.infer_expr_type(expr) {
            return is_optional_vard_type(&ty);
        }
        false
    }

    fn bind_pattern_types(&mut self, pat: &PatternKind, subj_ty: Option<&str>) {
        let mut env = std::mem::take(&mut self.var_types);
        self.bind_pattern_types_in_env(pat, subj_ty, &mut env);
        self.var_types = env;
    }

    fn bind_pattern_types_in_env(
        &self,
        pat: &PatternKind,
        subj_ty: Option<&str>,
        env: &mut BTreeMap<String, String>,
    ) {
        match pat {
            PatternKind::Ident(n) => {
                if let Some(st) = subj_ty {
                    env.insert(n.clone(), st.to_string());
                }
            }
            PatternKind::Variant { name, bindings } => {
                let is_result_subj = subj_ty.and_then(result_ok_err_types).is_some();
                if is_result_subj || (!self.variants.contains_key(name) && matches!(name.as_str(), "Ok" | "Broken")) {
                    if name == "Ok" {
                        if let (Some((ok_ty, _)), Some(b)) =
                            (subj_ty.and_then(result_ok_err_types), bindings.first())
                        {
                            if ok_ty != "Unknown" {
                                env.insert(b.clone(), ok_ty);
                            }
                        }
                    } else if name == "Broken" {
                        if let Some(b) = bindings.first() {
                            env.insert(b.clone(), "CellError".to_string());
                        }
                    }
                    return;
                }
                if let Some(info) = self.resolve_variant(name, subj_ty) {
                    for (idx, b) in bindings.iter().enumerate() {
                        if let Some(ft) = info.field_types.get(idx) {
                            env.insert(b.clone(), ft.clone());
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn resolve_variant<'a>(&'a self, name: &str, expected_choice: Option<&str>) -> Option<&'a VariantInfo> {
        let defs = self.variants.get(name)?;
        if let Some(ec) = expected_choice {
            let base = ec.trim().trim_end_matches('?');
            if let Some(found) = defs.iter().find(|d| d.choice == base) {
                return Some(found);
            }
        }
        defs.first()
    }

    fn is_result_variant_pattern(&self, name: &str, subj_ty: Option<&str>) -> bool {
        if !matches!(name, "Ok" | "Broken") {
            return false;
        }
        if let Some(st) = subj_ty {
            if result_ok_err_types(st).is_some() {
                return true;
            }
            let base = st.trim().trim_end_matches('?');
            if self.choice_names.contains(base) {
                return false;
            }
        }
        // Prefer built-in Result Ok/Broken when no matching user choice variant exists.
        !self.variants.contains_key(name)
    }

    fn with_scope<F>(&mut self, f: F)
    where
        F: FnOnce(&mut Self),
    {
        let saved_vars = self.declared_vars.clone();
        let saved_types = self.var_types.clone();
        f(self);
        self.declared_vars = saved_vars;
        self.var_types = saved_types;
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
                let expr_ty = self.infer_expr_type(value);
                let expr_rs = self.emit_expr(value);
                self.declared_vars.insert(name.clone());
                if let Some(ty) = expr_ty {
                    self.var_types.insert(name.clone(), ty);
                } else {
                    self.var_types.remove(name);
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
                        let expr_ty = self.infer_expr_type(value);
                        let expr_rs = self.emit_expr(value);
                        if *op == AssignOp::Assign && !self.declared_vars.contains(n) {
                            self.declared_vars.insert(n.clone());
                            if let Some(ty) = expr_ty {
                                self.var_types.insert(n.clone(), ty);
                            } else {
                                self.var_types.remove(n);
                            }
                            out.push_str(&format!(
                                "{pad}let mut {} = {expr_rs};\n",
                                escape_rust_ident(n)
                            ));
                        } else if *op == AssignOp::AddAssign {
                            let target_ty = self.var_types.get(n).cloned();
                            if target_ty.as_deref().map(is_text_vard_type).unwrap_or(false) {
                                out.push_str(&format!(
                                    "{pad}{}.push_str(&({expr_rs}).to_string());\n",
                                    escape_rust_ident(n)
                                ));
                            } else if target_ty.as_deref().map(is_list_vard_type).unwrap_or(false) {
                                out.push_str(&format!(
                                    "{pad}{}.extend({expr_rs});\n",
                                    escape_rust_ident(n)
                                ));
                            } else {
                                out.push_str(&format!(
                                    "{pad}{} {op_str} {expr_rs};\n",
                                    escape_rust_ident(n)
                                ));
                            }
                        } else {
                            if *op == AssignOp::Assign {
                                if let Some(ty) = expr_ty {
                                    self.var_types.insert(n.clone(), ty);
                                } else {
                                    self.var_types.remove(n);
                                }
                            }
                            out.push_str(&format!(
                                "{pad}{} {op_str} {expr_rs};\n",
                                escape_rust_ident(n)
                            ));
                        }
                    }
                    VirAssignTarget::Index { object, index } => {
                        let obj_ty = self.infer_expr_type(object);
                        let obj_rs = self.emit_expr(object);
                        let idx_rs = self.emit_expr(index);
                        let val_rs = self.emit_expr(value);
                        if obj_ty.as_deref().map(is_map_vard_type).unwrap_or(false) {
                            if *op == AssignOp::Assign {
                                out.push_str(&format!(
                                    "{pad}{obj_rs}.insert(({idx_rs}).to_string(), {val_rs});\n"
                                ));
                            } else {
                                out.push_str(&format!(
                                    "{pad}if let Some(__vard_v) = {obj_rs}.get_mut(&({idx_rs}).to_string()) {{ *__vard_v {op_str} {val_rs}; }}\n"
                                ));
                            }
                        } else {
                            out.push_str(&format!(
                                "{pad}*__vard_index_list_mut(&mut {obj_rs}, {idx_rs}) {op_str} {val_rs};\n"
                            ));
                        }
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
                let branch_tail = tail_expr && else_body.is_some();
                let tlen = then_body.len();
                self.with_scope(|this| {
                    for (idx, s) in then_body.iter().enumerate() {
                        this.emit_stmt(out, s, indent + 1, branch_tail && idx + 1 == tlen);
                    }
                });
                out.push_str(&format!("{pad}}}"));
                for (ec, eb) in elifs {
                    out.push_str(&format!(" else if {} {{\n", self.emit_expr(ec)));
                    let elen = eb.len();
                    self.with_scope(|this| {
                        for (idx, s) in eb.iter().enumerate() {
                            this.emit_stmt(out, s, indent + 1, branch_tail && idx + 1 == elen);
                        }
                    });
                    out.push_str(&format!("{pad}}}"));
                }
                if let Some(eb) = else_body {
                    out.push_str(" else {\n");
                    let elen = eb.len();
                    self.with_scope(|this| {
                        for (idx, s) in eb.iter().enumerate() {
                            this.emit_stmt(out, s, indent + 1, tail_expr && idx + 1 == elen);
                        }
                    });
                    out.push_str(&format!("{pad}}}"));
                }
                out.push('\n');
            }
            VirStmt::For { var, iter, body } => {
                let iter_ty = self.infer_expr_type(iter);
                let is_range = matches!(
                    iter,
                    VirExpr::Call { callee, .. } if matches!(callee.as_ref(), VirExpr::Var(n) if n == "range")
                );
                let iter_rs = self.emit_expr(iter);
                let iter_expr_rs = if is_range {
                    iter_rs
                } else if iter_ty.as_deref().map(is_text_vard_type).unwrap_or(false) {
                    format!("({iter_rs}).chars().map(|__vard_c| __vard_c.to_string())")
                } else if iter_ty.as_deref().map(is_map_vard_type).unwrap_or(false) {
                    format!("({iter_rs}).keys().cloned()")
                } else if matches!(iter, VirExpr::Var(_) | VirExpr::Member { .. }) {
                    format!("({iter_rs}).clone()")
                } else {
                    iter_rs
                };
                out.push_str(&format!(
                    "{pad}for {} in {iter_expr_rs} {{\n",
                    escape_rust_ident(var),
                ));
                let elem_ty = self.infer_for_elem_type(iter);
                self.with_scope(|this| {
                    this.declared_vars.insert(var.clone());
                    if let Some(et) = elem_ty {
                        this.var_types.insert(var.clone(), et);
                    } else {
                        this.var_types.remove(var);
                    }
                    for s in body {
                        this.emit_stmt(out, s, indent + 1, false);
                    }
                });
                out.push_str(&format!("{pad}}}\n"));
            }
            VirStmt::While { cond, body } => {
                out.push_str(&format!("{pad}while {} {{\n", self.emit_expr(cond)));
                self.with_scope(|this| {
                    for s in body {
                        this.emit_stmt(out, s, indent + 1, false);
                    }
                });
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
        let is_ref_expr = matches!(expr, VirExpr::Var(_) | VirExpr::Member { .. });
        match base {
            "Text" | "String" => {
                if matches!(expr, VirExpr::Text(_) | VirExpr::Interpolated(_)) {
                    rendered
                } else if self.infer_expr_type(expr).as_deref().map(is_text_vard_type).unwrap_or(false) {
                    if is_ref_expr {
                        format!("({rendered}).clone()")
                    } else {
                        rendered
                    }
                } else {
                    format!("({rendered}).to_string()")
                }
            }
            "Int" | "Float" | "Bool" | "Unit" => rendered,
            _ if is_ref_expr => format!("({rendered}).clone()"),
            _ => rendered,
        }
    }

    fn emit_expr(&mut self, expr: &VirExpr) -> String {
        match expr {
            VirExpr::Int(n) => format!("{n}i64"),
            VirExpr::Float(f) => format_f64(*f),
            VirExpr::Text(s) => format!("String::from({s:?})"),
            VirExpr::Bool(b) => b.to_string(),
            VirExpr::None => "None".to_string(),
            VirExpr::Var(n) => {
                if !self.declared_vars.contains(n) {
                    if self.const_str_vars.contains(n) {
                        return format!("String::from({})", escape_rust_ident(n));
                    }
                    if self.module_const_types.contains_key(n) {
                        return escape_rust_ident(n);
                    }
                    if let Some(defs) = self.variants.get(n) {
                        if defs[0].field_names.is_empty() {
                            return format!(
                                "{}::{}",
                                escape_rust_ident(&defs[0].choice),
                                escape_rust_ident(n)
                            );
                        }
                    }
                }
                escape_rust_ident(n)
            }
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
                UnaryOp::Neg => {
                    if self.infer_expr_type(expr).as_deref().map(is_int_vard_type).unwrap_or(false) {
                        format!("__vard_checked_neg({})", self.emit_expr(expr))
                    } else {
                        format!("(-{})", self.emit_expr(expr))
                    }
                }
                UnaryOp::Not => format!("(!{})", self.emit_expr(expr)),
            },
            VirExpr::Binary { op, left, right } => {
                if *op == BinaryOp::Or && self.is_option_expr(left) {
                    if matches!(left.as_ref(), VirExpr::None) {
                        return format!("({})", self.emit_expr(right));
                    }
                    let left_ty = self.infer_expr_type(left);
                    let is_text_inner = left_ty
                        .as_deref()
                        .and_then(unwrap_optional_vard_type)
                        .map(is_text_vard_type)
                        .unwrap_or(false);
                    let rhs_is_opt = self.is_option_expr(right);
                    let lhs_rs = self.emit_expr(left);
                    let rhs_rs = self.emit_expr(right);
                    if rhs_is_opt {
                        return format!("({lhs_rs}).clone().or_else(|| {rhs_rs})");
                    }
                    let rhs_expr = if is_text_inner
                        && !matches!(right.as_ref(), VirExpr::Text(_) | VirExpr::Interpolated(_))
                        && !self
                            .infer_expr_type(right)
                            .as_deref()
                            .map(is_text_vard_type)
                            .unwrap_or(false)
                    {
                        format!("({rhs_rs}).to_string()")
                    } else {
                        rhs_rs
                    };
                    return format!("({lhs_rs}).clone().unwrap_or_else(|| {rhs_expr})");
                }

                if *op == BinaryOp::In {
                    let rty = self.infer_expr_type(right);
                    let l_rs = self.emit_expr(left);
                    let r_rs = self.emit_expr(right);
                    if rty.as_deref().map(is_map_vard_type).unwrap_or(false) {
                        return format!("{r_rs}.contains_key(&({l_rs}).to_string())");
                    }
                    if rty.as_deref().map(is_text_vard_type).unwrap_or(false) {
                        return format!("{r_rs}.contains(&({l_rs}).to_string())");
                    }
                    return format!("{r_rs}.contains(&{l_rs})");
                }

                let lty = self.infer_expr_type(left);
                let rty = self.infer_expr_type(right);
                let l_rs = self.emit_expr(left);
                let r_rs = self.emit_expr(right);

                if *op == BinaryOp::Add {
                    if lty.as_deref().map(is_text_vard_type).unwrap_or(false)
                        || rty.as_deref().map(is_text_vard_type).unwrap_or(false)
                    {
                        return format!("format!(\"{{}}{{}}\", {l_rs}, {r_rs})");
                    }
                    if lty.as_deref().map(is_list_vard_type).unwrap_or(false)
                        || rty.as_deref().map(is_list_vard_type).unwrap_or(false)
                    {
                        return format!("[({l_rs}).clone(), ({r_rs}).clone()].concat()");
                    }
                }

                let both_int = lty.as_deref().map(is_int_vard_type).unwrap_or(false)
                    && rty.as_deref().map(is_int_vard_type).unwrap_or(false);
                if both_int {
                    match op {
                        BinaryOp::Add => return format!("__vard_checked_add({l_rs}, {r_rs})"),
                        BinaryOp::Sub => return format!("__vard_checked_sub({l_rs}, {r_rs})"),
                        BinaryOp::Mul => return format!("__vard_checked_mul({l_rs}, {r_rs})"),
                        BinaryOp::Div => return format!("__vard_checked_div({l_rs}, {r_rs})"),
                        BinaryOp::Mod => return format!("__vard_checked_rem({l_rs}, {r_rs})"),
                        _ => {}
                    }
                }

                let mixed_num = (lty.as_deref().map(is_int_vard_type).unwrap_or(false)
                    && rty.as_deref().map(is_float_vard_type).unwrap_or(false))
                    || (lty.as_deref().map(is_float_vard_type).unwrap_or(false)
                        && rty.as_deref().map(is_int_vard_type).unwrap_or(false));
                if mixed_num
                    && matches!(
                        op,
                        BinaryOp::Add
                            | BinaryOp::Sub
                            | BinaryOp::Mul
                            | BinaryOp::Div
                            | BinaryOp::Mod
                            | BinaryOp::Lt
                            | BinaryOp::Le
                            | BinaryOp::Gt
                            | BinaryOp::Ge
                    )
                {
                    let op_s = binary_op_str(*op);
                    return format!("(({l_rs}) as f64 {op_s} ({r_rs}) as f64)");
                }

                let op_s = binary_op_str(*op);
                format!("({l_rs} {op_s} {r_rs})")
            }
            VirExpr::Member { object, field } => {
                format!("{}.{}", self.emit_expr(object), escape_rust_ident(field))
            }
            VirExpr::Index { object, index } => {
                let obj_ty = self.infer_expr_type(object);
                let obj_rs = self.emit_expr(object);
                let idx_rs = self.emit_expr(index);
                if obj_ty.as_deref().map(is_map_vard_type).unwrap_or(false) {
                    format!("{obj_rs}.get(&({idx_rs}).to_string()).cloned()")
                } else if obj_ty.as_deref().map(is_text_vard_type).unwrap_or(false) {
                    format!("__vard_index_text(&{obj_rs}, {idx_rs})")
                } else {
                    format!("__vard_index_list(&{obj_rs}, {idx_rs})")
                }
            }
            VirExpr::Call { callee, args } => self.emit_call(callee, args),
            VirExpr::When { subject, arms } => {
                let subj_ty = self.infer_expr_type(subject);
                let mut s = format!("match {} {{\n", self.emit_expr(subject));
                for arm in arms {
                    let pat = self.emit_pattern(&arm.pattern, subj_ty.as_deref());
                    let body_len = arm.body.len();
                    let mut arm_rs = String::new();
                    self.with_scope(|this| {
                        this.bind_pattern_types(&arm.pattern, subj_ty.as_deref());
                        if body_len == 1 {
                            this.emit_stmt(&mut arm_rs, &arm.body[0], 0, true);
                        } else {
                            for (idx, st) in arm.body.iter().enumerate() {
                                this.emit_stmt(&mut arm_rs, st, 3, idx + 1 == body_len);
                            }
                        }
                    });
                    if body_len == 1 {
                        s.push_str(&format!("        {pat} => {{ {} }}\n", arm_rs.trim()));
                    } else {
                        s.push_str(&format!("        {pat} => {{\n{arm_rs}        }}\n"));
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
                self.with_scope(|this| {
                    for (idx, st) in body.iter().enumerate() {
                        this.emit_stmt(&mut inner, st, 0, idx + 1 == len);
                    }
                });
                let mut note = String::new();
                if !allow.is_empty() || timeout_ms.is_some() || fuel.is_some() {
                    note = "/* unenforced cell constraints */ ".to_string();
                }
                format!("__vard_cell({retry}u32, || {{ {note}{} }})", inner.trim())
            }
        }
    }

    fn emit_pattern(&self, pat: &PatternKind, subj_ty: Option<&str>) -> String {
        match pat {
            PatternKind::Wildcard => "_".to_string(),
            PatternKind::None => "None".to_string(),
            PatternKind::Int(n) => format!("{n}i64"),
            PatternKind::Float(f) => format_f64(*f),
            PatternKind::Text(t) => format!("{t:?}"),
            PatternKind::Bool(b) => b.to_string(),
            PatternKind::Ident(n) => escape_rust_ident(n),
            PatternKind::Variant { name, bindings } => {
                let b_rs: Vec<String> = bindings.iter().map(|x| escape_rust_ident(x)).collect();
                if self.is_result_variant_pattern(name, subj_ty) {
                    let rust_v = if name == "Ok" { "Ok" } else { "Err" };
                    return if b_rs.is_empty() {
                        format!("{rust_v}(_)")
                    } else {
                        format!("{rust_v}({})", b_rs.join(", "))
                    };
                }
                if let Some(info) = self.resolve_variant(name, subj_ty) {
                    let qual = format!(
                        "{}::{}",
                        escape_rust_ident(&info.choice),
                        escape_rust_ident(name)
                    );
                    return if b_rs.is_empty() {
                        qual
                    } else {
                        format!("{qual}({})", b_rs.join(", "))
                    };
                }
                let v_ident = escape_rust_ident(name);
                if b_rs.is_empty() {
                    v_ident
                } else {
                    format!("{v_ident}({})", b_rs.join(", "))
                }
            }
        }
    }

    fn emit_call(&mut self, callee: &VirExpr, args: &[(Option<String>, VirExpr)]) -> String {
        if let VirExpr::Member { object, field } = callee {
            if let VirExpr::Var(ns) = object.as_ref() {
                if !self.declared_vars.contains(ns) {
                    let a: Vec<String> = args.iter().map(|(_, e)| self.emit_expr(e)).collect();
                    match (ns.as_str(), field.as_str()) {
                        ("terminal", "print") => {
                            let placeholders = vec!["{}"; a.len()].join(" ");
                            return format!("println!(\"{placeholders}\", {})", a.join(", "));
                        }
                        ("terminal", "eprint") => {
                            let placeholders = vec!["{}"; a.len()].join(" ");
                            return format!("eprintln!(\"{placeholders}\", {})", a.join(", "));
                        }
                        ("sys", "panic") => {
                            let msg = a.first().map(|s| s.as_str()).unwrap_or("\"panic\"");
                            return format!("panic!(\"{{}}\", {msg})");
                        }
                        ("sys", "sleep") if a.len() == 1 => {
                            return format!("__vard_sleep({})", a[0]);
                        }
                        ("math", "abs") if a.len() == 1 => {
                            let is_int = self
                                .infer_expr_type(&args[0].1)
                                .as_deref()
                                .map(is_int_vard_type)
                                .unwrap_or(false);
                            return if is_int {
                                format!("__vard_checked_abs({})", a[0])
                            } else {
                                format!("({}).abs()", a[0])
                            };
                        }
                        ("math", "min") if a.len() == 2 => {
                            let both_int = self
                                .infer_expr_type(&args[0].1)
                                .as_deref()
                                .map(is_int_vard_type)
                                .unwrap_or(false)
                                && self
                                    .infer_expr_type(&args[1].1)
                                    .as_deref()
                                    .map(is_int_vard_type)
                                    .unwrap_or(false);
                            return if both_int {
                                format!("({}).min({})", a[0], a[1])
                            } else {
                                format!("(({}) as f64).min(({}) as f64)", a[0], a[1])
                            };
                        }
                        ("math", "max") if a.len() == 2 => {
                            let both_int = self
                                .infer_expr_type(&args[0].1)
                                .as_deref()
                                .map(is_int_vard_type)
                                .unwrap_or(false)
                                && self
                                    .infer_expr_type(&args[1].1)
                                    .as_deref()
                                    .map(is_int_vard_type)
                                    .unwrap_or(false);
                            return if both_int {
                                format!("({}).max({})", a[0], a[1])
                            } else {
                                format!("(({}) as f64).max(({}) as f64)", a[0], a[1])
                            };
                        }
                        ("math", "sqrt") if a.len() == 1 => {
                            return format!("(({}) as f64).sqrt()", a[0]);
                        }
                        ("math", "floor") if a.len() == 1 => {
                            return format!("__vard_floor(({}) as f64)", a[0]);
                        }
                        ("math", "ceil") if a.len() == 1 => {
                            return format!("__vard_ceil(({}) as f64)", a[0]);
                        }
                        ("math", "round") if a.len() == 1 => {
                            return format!("(({}) as f64).round()", a[0]);
                        }
                        ("env", "get") if a.len() == 1 => {
                            return format!("std::env::var(&({}).to_string()).ok()", a[0]);
                        }
                        ("env", "has") if a.len() == 1 => {
                            return format!("std::env::var_os(&({}).to_string()).is_some()", a[0]);
                        }
                        ("env", "keys") if a.is_empty() => {
                            return "{ let mut __vard_k: Vec<String> = std::env::vars().map(|(k, _)| k).collect(); __vard_k.sort(); __vard_k }".to_string();
                        }
                        ("files", "read") if a.len() == 1 => {
                            return format!("__vard_files_read(&({}).to_string())", a[0]);
                        }
                        ("files", "exists") if a.len() == 1 => {
                            return format!(
                                "std::path::Path::new(&({}).to_string()).exists()",
                                a[0]
                            );
                        }
                        ("files", "list") if a.len() == 1 => {
                            return format!("__vard_files_list(&({}).to_string())", a[0]);
                        }
                        ("files", "write") if a.len() == 2 => {
                            return format!(
                                "__vard_files_write(&({}).to_string(), &({}).to_string())",
                                a[0], a[1]
                            );
                        }
                        ("files", "append") if a.len() == 2 => {
                            return format!(
                                "__vard_files_append(&({}).to_string(), &({}).to_string())",
                                a[0], a[1]
                            );
                        }
                        ("files", "delete") if a.len() == 1 => {
                            return format!("__vard_files_delete(&({}).to_string())", a[0]);
                        }
                        ("json", "parse") if a.len() == 1 => {
                            return format!("__vard_json_parse(&({}).to_string())", a[0]);
                        }
                        _ => {}
                    }
                }
            }
            // Method call helpers matching runtime semantics
            let obj_ty = self.infer_expr_type(object);
            let obj_rs = self.emit_expr(object);
            let a: Vec<String> = args.iter().map(|(_, e)| self.emit_expr(e)).collect();
            match field.as_str() {
                "len" if a.is_empty() => {
                    return if obj_ty.as_deref().map(is_text_vard_type).unwrap_or(false) {
                        format!("(({obj_rs}).chars().count() as i64)")
                    } else {
                        format!("(({obj_rs}).len() as i64)")
                    };
                }
                "upper" if a.is_empty() => return format!("({obj_rs}).to_uppercase()"),
                "lower" if a.is_empty() => return format!("({obj_rs}).to_lowercase()"),
                "trim" if a.is_empty() => return format!("({obj_rs}).trim().to_string()"),
                "split" if a.len() == 1 => {
                    return format!(
                        "({obj_rs}).split(&({}).to_string()).map(|__vard_p| __vard_p.to_string()).collect::<Vec<String>>()",
                        a[0]
                    );
                }
                "replace" if a.len() == 2 => {
                    return format!(
                        "({obj_rs}).replace(&({}).to_string(), &({}).to_string())",
                        a[0], a[1]
                    );
                }
                "starts_with" if a.len() == 1 => {
                    return format!("({obj_rs}).starts_with(&({}).to_string())", a[0]);
                }
                "ends_with" if a.len() == 1 => {
                    return format!("({obj_rs}).ends_with(&({}).to_string())", a[0]);
                }
                "join" if a.len() == 1 => {
                    return format!("({obj_rs}).join(&({}).to_string())", a[0]);
                }
                _ if obj_ty.as_deref() == Some("Json") => {
                    if let ("get_text" | "get_int" | "get_float" | "get_bool" | "has", [k]) =
                        (field.as_str(), a.as_slice())
                    {
                        return format!("({obj_rs}).{field}(&({k}).to_string())");
                    }
                }
                _ => {}
            }
            return format!("{obj_rs}.{}({})", escape_rust_ident(field), a.join(", "));
        }

        if let VirExpr::Var(name) = callee {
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
                let is_text = self
                    .infer_expr_type(&args[0].1)
                    .as_deref()
                    .map(is_text_vard_type)
                    .unwrap_or(false);
                let inner = self.emit_expr(&args[0].1);
                return if is_text {
                    format!("(({inner}).chars().count() as i64)")
                } else {
                    format!("(({inner}).len() as i64)")
                };
            }
            if name == "text" && args.len() == 1 {
                return format!("({}).to_string()", self.emit_expr(&args[0].1));
            }
            if name == "int" && args.len() == 1 {
                let arg = &args[0].1;
                let ty = self.infer_expr_type(arg);
                let inner = self.emit_expr(arg);
                return match ty.as_deref() {
                    Some("Int") => format!("({inner})"),
                    Some("Float") => format!("(({inner}) as i64)"),
                    Some("Bool") => format!("(if {inner} {{ 1i64 }} else {{ 0i64 }})"),
                    _ => format!("__vard_parse_int(&({inner}).to_string())"),
                };
            }
            if name == "float" && args.len() == 1 {
                let arg = &args[0].1;
                let ty = self.infer_expr_type(arg);
                let inner = self.emit_expr(arg);
                return match ty.as_deref() {
                    Some("Float") => format!("({inner})"),
                    Some("Int") => format!("(({inner}) as f64)"),
                    _ => format!("__vard_parse_float(&({inner}).to_string())"),
                };
            }
            // Built-in Result constructors (when not shadowed by a user choice variant)
            if name == "Ok" && !self.variants.contains_key("Ok") && args.len() == 1 {
                return format!("Ok({})", self.emit_expr(&args[0].1));
            }
            if name == "Broken" && !self.variants.contains_key("Broken") {
                let msg = args
                    .first()
                    .map(|(_, e)| format!("({}).to_string()", self.emit_expr(e)))
                    .unwrap_or_else(|| "String::new()".to_string());
                return format!(
                    "Err(__vard_CellError {{ kind: String::from(\"error\"), message: {msg}, attempts: 1i64 }})"
                );
            }
            // Record constructor with typed fields, named args, and no double-Some wrapping.
            if let Some(rec_fields) = self.records.get(name).cloned() {
                let opt_set = self.optional_fields.get(name).cloned().unwrap_or_default();
                let ft_map = self
                    .record_field_types
                    .get(name)
                    .cloned()
                    .unwrap_or_default();
                let mapped = map_named_and_positional(args, &rec_fields);
                let mut field_inits = Vec::new();
                for (idx, fname) in rec_fields.iter().enumerate() {
                    let is_opt = opt_set.contains(fname);
                    let vard_ty = ft_map
                        .get(fname)
                        .map(|s| s.as_str())
                        .unwrap_or(if is_opt { "Text?" } else { "Text" });
                    let val_expr = mapped.get(idx).copied().flatten();
                    let rendered = match (val_expr, is_opt) {
                        (Some(VirExpr::None), true) | (None, true) => "None".to_string(),
                        (Some(e), true) => {
                            if self.is_option_expr(e) {
                                if matches!(e, VirExpr::Var(_) | VirExpr::Member { .. }) {
                                    format!("({}).clone()", self.emit_expr(e))
                                } else {
                                    self.emit_expr(e)
                                }
                            } else {
                                format!("Some({})", self.emit_typed_value(e, vard_ty))
                            }
                        }
                        (Some(e), false) => self.emit_typed_value(e, vard_ty),
                        (None, false) => "Default::default()".to_string(),
                    };
                    field_inits.push(format!("{}: {rendered}", escape_rust_ident(fname)));
                }
                return format!(
                    "{} {{ {} }}",
                    escape_rust_ident(name),
                    field_inits.join(", ")
                );
            }
            // Choice variant constructor (qualified, supports named args)
            if let Some(info) = self.resolve_variant(name, None).cloned() {
                let qual = format!(
                    "{}::{}",
                    escape_rust_ident(&info.choice),
                    escape_rust_ident(name)
                );
                if args.is_empty() && info.field_names.is_empty() {
                    return qual;
                }
                let mapped = map_named_and_positional(args, &info.field_names);
                let a: Vec<String> = info
                    .field_names
                    .iter()
                    .enumerate()
                    .map(|(idx, _)| {
                        let vard_ty = info.field_types.get(idx).map(|s| s.as_str()).unwrap_or("Text");
                        match mapped.get(idx).copied().flatten() {
                            Some(e) => self.emit_typed_value(e, vard_ty),
                            None => "Default::default()".to_string(),
                        }
                    })
                    .collect();
                return format!("{qual}({})", a.join(", "));
            }
            // User function call: map named args to positions & fill omitted default params.
            if let Some(params) = self.fn_params.get(name).cloned() {
                let mapped = map_call_args_to_params(args, &params);
                let mut rendered_args = Vec::with_capacity(params.len());
                for (idx, p) in params.iter().enumerate() {
                    let arg_expr = mapped
                        .get(idx)
                        .copied()
                        .flatten()
                        .or(p.default.as_ref());
                    let rendered = match arg_expr {
                        Some(e) => {
                            if let Some(ann) = &p.type_ann {
                                if is_optional_vard_type(ann) {
                                    if matches!(e, VirExpr::None) {
                                        "None".to_string()
                                    } else if self.is_option_expr(e) {
                                        if matches!(e, VirExpr::Var(_) | VirExpr::Member { .. }) {
                                            format!("({}).clone()", self.emit_expr(e))
                                        } else {
                                            self.emit_expr(e)
                                        }
                                    } else {
                                        format!("Some({})", self.emit_typed_value(e, ann))
                                    }
                                } else {
                                    self.emit_typed_value(e, ann)
                                }
                            } else if matches!(e, VirExpr::Var(_) | VirExpr::Member { .. }) {
                                format!("({}).clone()", self.emit_expr(e))
                            } else {
                                self.emit_expr(e)
                            }
                        }
                        None => "Default::default()".to_string(),
                    };
                    rendered_args.push(rendered);
                }
                return format!("{}({})", escape_rust_ident(name), rendered_args.join(", "));
            }
        }
        let a: Vec<String> = args.iter().map(|(_, e)| self.emit_expr(e)).collect();
        format!("{}({})", self.emit_expr(callee), a.join(", "))
    }
}

fn binary_op_str(op: BinaryOp) -> &'static str {
    match op {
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
        BinaryOp::In => "==",
    }
}

fn map_named_and_positional<'a>(
    args: &'a [(Option<String>, VirExpr)],
    field_names: &[String],
) -> Vec<Option<&'a VirExpr>> {
    let mut slots: Vec<Option<&'a VirExpr>> = vec![None; field_names.len()];
    // Place named args first.
    for (name, expr) in args {
        if let Some(n) = name {
            if let Some(pos) = field_names.iter().position(|f| f == n) {
                slots[pos] = Some(expr);
            }
        }
    }
    // Fill remaining empty slots with positional args in order.
    let mut next_slot = 0usize;
    for (name, expr) in args {
        if name.is_none() {
            while next_slot < slots.len() && slots[next_slot].is_some() {
                next_slot += 1;
            }
            if next_slot < slots.len() {
                slots[next_slot] = Some(expr);
                next_slot += 1;
            }
        }
    }
    slots
}

fn map_call_args_to_params<'a>(
    args: &'a [(Option<String>, VirExpr)],
    params: &[VirParam],
) -> Vec<Option<&'a VirExpr>> {
    let names: Vec<String> = params.iter().map(|p| p.name.clone()).collect();
    map_named_and_positional(args, &names)
}

fn merge_vard_types(tys: &[String]) -> Option<String> {
    let mut concrete: Option<String> = None;
    let mut saw_none = false;
    for t in tys {
        let tr = t.trim();
        if tr.is_empty() || tr == "Unknown" {
            continue;
        }
        if tr == "none" {
            saw_none = true;
            continue;
        }
        if concrete.is_none() {
            concrete = Some(tr.to_string());
        } else if let Some(ref cur) = concrete {
            if cur == "Int" && tr == "Float" {
                concrete = Some("Float".to_string());
            } else if cur == "Unit" && tr != "Unit" {
                concrete = Some(tr.to_string());
            }
        }
    }
    match (concrete, saw_none) {
        (Some(c), true) if !is_optional_vard_type(&c) => Some(format!("{c}?")),
        (Some(c), _) => Some(c),
        (None, true) => Some("Text?".to_string()),
        (None, false) => None,
    }
}

fn scan_stmts_features(
    stmts: &[VirStmt],
    uses_json: &mut bool,
    uses_response: &mut bool,
    uses_files: &mut bool,
) {
    for s in stmts {
        match s {
            VirStmt::Let { value, .. } | VirStmt::Assign { value, .. } | VirStmt::Expr(value) => {
                scan_expr_features(value, uses_json, uses_response, uses_files);
            }
            VirStmt::Return(Some(v)) => scan_expr_features(v, uses_json, uses_response, uses_files),
            VirStmt::If {
                cond,
                then_body,
                elifs,
                else_body,
            } => {
                scan_expr_features(cond, uses_json, uses_response, uses_files);
                scan_stmts_features(then_body, uses_json, uses_response, uses_files);
                for (ec, eb) in elifs {
                    scan_expr_features(ec, uses_json, uses_response, uses_files);
                    scan_stmts_features(eb, uses_json, uses_response, uses_files);
                }
                if let Some(eb) = else_body {
                    scan_stmts_features(eb, uses_json, uses_response, uses_files);
                }
            }
            VirStmt::For { iter, body, .. } => {
                scan_expr_features(iter, uses_json, uses_response, uses_files);
                scan_stmts_features(body, uses_json, uses_response, uses_files);
            }
            VirStmt::While { cond, body } => {
                scan_expr_features(cond, uses_json, uses_response, uses_files);
                scan_stmts_features(body, uses_json, uses_response, uses_files);
            }
            VirStmt::Return(None) | VirStmt::Break | VirStmt::Continue => {}
        }
    }
}

fn scan_expr_features(
    expr: &VirExpr,
    uses_json: &mut bool,
    uses_response: &mut bool,
    uses_files: &mut bool,
) {
    match expr {
        VirExpr::Call { callee, args } => {
            if let VirExpr::Member { object, field } = callee.as_ref() {
                if let VirExpr::Var(ns) = object.as_ref() {
                    match (ns.as_str(), field.as_str()) {
                        ("json", "parse") => *uses_json = true,
                        ("net" | "http", _) => {
                            *uses_response = true;
                            *uses_json = true;
                        }
                        ("files", "read" | "write" | "append" | "delete" | "list") => {
                            *uses_files = true;
                        }
                        _ => {}
                    }
                }
            }
            scan_expr_features(callee, uses_json, uses_response, uses_files);
            for (_, a) in args {
                scan_expr_features(a, uses_json, uses_response, uses_files);
            }
        }
        VirExpr::Interpolated(parts) => {
            for p in parts {
                if let VirInterpPart::Expr(e) = p {
                    scan_expr_features(e, uses_json, uses_response, uses_files);
                }
            }
        }
        VirExpr::List(items) => {
            for i in items {
                scan_expr_features(i, uses_json, uses_response, uses_files);
            }
        }
        VirExpr::Map(entries) => {
            for (k, v) in entries {
                scan_expr_features(k, uses_json, uses_response, uses_files);
                scan_expr_features(v, uses_json, uses_response, uses_files);
            }
        }
        VirExpr::Unary { expr, .. } => {
            scan_expr_features(expr, uses_json, uses_response, uses_files);
        }
        VirExpr::Binary { left, right, .. } => {
            scan_expr_features(left, uses_json, uses_response, uses_files);
            scan_expr_features(right, uses_json, uses_response, uses_files);
        }
        VirExpr::Member { object, .. } => {
            scan_expr_features(object, uses_json, uses_response, uses_files);
        }
        VirExpr::Index { object, index } => {
            scan_expr_features(object, uses_json, uses_response, uses_files);
            scan_expr_features(index, uses_json, uses_response, uses_files);
        }
        VirExpr::When { subject, arms } => {
            scan_expr_features(subject, uses_json, uses_response, uses_files);
            for arm in arms {
                scan_stmts_features(&arm.body, uses_json, uses_response, uses_files);
            }
        }
        VirExpr::Cell { body, .. } => {
            scan_stmts_features(body, uses_json, uses_response, uses_files);
        }
        VirExpr::Int(_)
        | VirExpr::Float(_)
        | VirExpr::Text(_)
        | VirExpr::Bool(_)
        | VirExpr::None
        | VirExpr::Var(_) => {}
    }
}

fn infer_param_from_stmts(
    param: &str,
    stmts: &[VirStmt],
    variants: &BTreeMap<String, Vec<VariantInfo>>,
    records: &BTreeMap<String, Vec<String>>,
    _record_field_types: &BTreeMap<String, BTreeMap<String, String>>,
) -> Option<String> {
    for s in stmts {
        match s {
            VirStmt::If {
                cond,
                then_body,
                elifs,
                else_body,
            } => {
                if matches!(cond, VirExpr::Var(n) if n == param) {
                    return Some("Bool".to_string());
                }
                if let Some(t) = infer_param_from_expr(param, cond, variants, records) {
                    return Some(t);
                }
                if let Some(t) = infer_param_from_stmts(param, then_body, variants, records, _record_field_types) {
                    return Some(t);
                }
                for (ec, eb) in elifs {
                    if let Some(t) = infer_param_from_expr(param, ec, variants, records) {
                        return Some(t);
                    }
                    if let Some(t) = infer_param_from_stmts(param, eb, variants, records, _record_field_types) {
                        return Some(t);
                    }
                }
                if let Some(eb) = else_body {
                    if let Some(t) = infer_param_from_stmts(param, eb, variants, records, _record_field_types) {
                        return Some(t);
                    }
                }
            }
            VirStmt::While { cond, body } => {
                if matches!(cond, VirExpr::Var(n) if n == param) {
                    return Some("Bool".to_string());
                }
                if let Some(t) = infer_param_from_expr(param, cond, variants, records) {
                    return Some(t);
                }
                if let Some(t) = infer_param_from_stmts(param, body, variants, records, _record_field_types) {
                    return Some(t);
                }
            }
            VirStmt::For { iter, body, .. } => {
                if let Some(t) = infer_param_from_expr(param, iter, variants, records) {
                    return Some(t);
                }
                if let Some(t) = infer_param_from_stmts(param, body, variants, records, _record_field_types) {
                    return Some(t);
                }
            }
            VirStmt::Let { value, .. } | VirStmt::Assign { value, .. } | VirStmt::Expr(value) => {
                if let Some(t) = infer_param_from_expr(param, value, variants, records) {
                    return Some(t);
                }
            }
            VirStmt::Return(Some(v)) => {
                if let Some(t) = infer_param_from_expr(param, v, variants, records) {
                    return Some(t);
                }
            }
            VirStmt::Return(None) | VirStmt::Break | VirStmt::Continue => {}
        }
    }
    None
}

fn infer_param_from_expr(
    param: &str,
    expr: &VirExpr,
    variants: &BTreeMap<String, Vec<VariantInfo>>,
    records: &BTreeMap<String, Vec<String>>,
) -> Option<String> {
    match expr {
        VirExpr::When { subject, arms } => {
            if matches!(subject.as_ref(), VirExpr::Var(n) if n == param) {
                for arm in arms {
                    if let PatternKind::Variant { name, .. } = &arm.pattern {
                        if let Some(defs) = variants.get(name) {
                            if defs.len() == 1 {
                                return Some(defs[0].choice.clone());
                            }
                        }
                    }
                }
            }
            infer_param_from_expr(param, subject, variants, records)
        }
        VirExpr::Unary {
            op: UnaryOp::Not,
            expr,
        } if matches!(expr.as_ref(), VirExpr::Var(n) if n == param) => Some("Bool".to_string()),
        VirExpr::Binary { op, left, right } => {
            if matches!(op, BinaryOp::And)
                && (matches!(left.as_ref(), VirExpr::Var(n) if n == param)
                    || matches!(right.as_ref(), VirExpr::Var(n) if n == param))
            {
                return Some("Bool".to_string());
            }
            if matches!(
                op,
                BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod
            ) {
                if matches!(left.as_ref(), VirExpr::Var(n) if n == param)
                    && matches!(right.as_ref(), VirExpr::Float(_))
                {
                    return Some("Float".to_string());
                }
                if matches!(left.as_ref(), VirExpr::Var(n) if n == param)
                    && matches!(right.as_ref(), VirExpr::Int(_))
                {
                    return Some("Int".to_string());
                }
            }
            if matches!(op, BinaryOp::Add)
                && ((matches!(left.as_ref(), VirExpr::Var(n) if n == param)
                    && matches!(right.as_ref(), VirExpr::Text(_) | VirExpr::Interpolated(_)))
                    || (matches!(right.as_ref(), VirExpr::Var(n) if n == param)
                        && matches!(left.as_ref(), VirExpr::Text(_) | VirExpr::Interpolated(_))))
            {
                return Some("Text".to_string());
            }
            infer_param_from_expr(param, left, variants, records)
                .or_else(|| infer_param_from_expr(param, right, variants, records))
        }
        VirExpr::Member { object, field } => {
            if matches!(object.as_ref(), VirExpr::Var(n) if n == param) {
                let matching: Vec<&String> = records
                    .iter()
                    .filter(|(_, fields)| fields.contains(field))
                    .map(|(name, _)| name)
                    .collect();
                if matching.len() == 1 {
                    return Some(matching[0].clone());
                }
            }
            infer_param_from_expr(param, object, variants, records)
        }
        VirExpr::Call { callee, args } => {
            if let VirExpr::Member { object, field } = callee.as_ref() {
                if matches!(object.as_ref(), VirExpr::Var(n) if n == param)
                    && matches!(
                        field.as_str(),
                        "upper" | "lower" | "trim" | "split" | "replace" | "starts_with" | "ends_with"
                    )
                {
                    return Some("Text".to_string());
                }
            }
            if matches!(callee.as_ref(), VirExpr::Var(n) if n == "range")
                && args
                    .iter()
                    .any(|(_, e)| matches!(e, VirExpr::Var(n) if n == param))
            {
                return Some("Int".to_string());
            }
            for (_, a) in args {
                if let Some(t) = infer_param_from_expr(param, a, variants, records) {
                    return Some(t);
                }
            }
            None
        }
        _ => None,
    }
}

pub fn transpile_to_rust(vir: &VirProgram) -> String {
    transpile_to_rust_with_options(vir, false)
}

fn transpile_to_rust_with_options(vir: &VirProgram, unsafe_preview_ack: bool) -> String {
    let mut emitter = RustEmitter::new(vir);
    emitter.emit_program(vir, unsafe_preview_ack)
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

    #[test]
    fn emit_rust_preview_refuses_unsandboxed_by_default_and_allows_checked() {
        let src = r#"
fn main():
    task = cell allow [], timeout 1s, retry 0:
        "ok"
    when task:
        Ok(v): terminal.print(v)
        Broken(err): terminal.print(err.message)
"#;
        let unit = compile_source(src, "gate.vd", &CapabilityPolicy::unrestricted());
        assert!(unit.diagnostics.is_empty(), "{:?}", unit.diagnostics);
        let vir = unit.vir.as_ref().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("gate.rs");

        let denied = emit_rust_preview(vir, Path::new("gate.vd"), Some(&out));
        assert!(denied.is_err(), "expected fail-closed refusal");
        assert!(!out.exists(), "must not create file when denied");

        let allowed = emit_rust_preview_checked(vir, Path::new("gate.vd"), Some(&out), true);
        assert!(allowed.is_ok(), "{allowed:?}");
        let contents = std::fs::read_to_string(&out).unwrap();
        assert!(contents.contains("UNSAFE PREVIEW"), "{contents}");
        assert!(contents.contains("timeout"), "{contents}");
    }

    #[test]
    fn named_and_default_args_and_qualified_choices_compile() {
        let src = r#"
choice Status:
    Some(code: Int)
    Err(msg: Text)

record CellError:
    custom: Int

fn greet(user: Text, formal: Bool = false) -> Text:
    if formal:
        return "Welcome, {user}."
    "Hi {user}"

fn describe(s: Status) -> Text:
    when s:
        Some(code): "some:{code}"
        Err(msg): "err:{msg}"

fn main():
    self = "me"
    self_v = "other"
    ce = CellError(custom: 9)
    terminal.print("{self}:{self_v}:{ce.custom}")
    terminal.print(greet("demo"))
    terminal.print(greet(formal: true, user: "Ada"))
    terminal.print(describe(Some(code: 200)))
    terminal.print(describe(Err(msg: "bad")))
"#;
        let unit = compile_source(src, "named.vd", &CapabilityPolicy::unrestricted());
        assert!(unit.diagnostics.is_empty(), "{:?}", unit.diagnostics);
        let rs = transpile_to_rust(unit.vir.as_ref().unwrap());
        assert!(!rs.contains("use Status::*"), "must not glob-import choices:\n{rs}");
        assert!(rs.contains("Status::Some"), "expected qualified variant:\n{rs}");
        assert!(rs.contains("__vard_kw_self"), "expected safe self escape:\n{rs}");
        assert!(rs.contains("self_v"), "self_v must not collide:\n{rs}");
        assert!(rs.contains("fn __vard_cell"), "expected prefixed cell helper:\n{rs}");
        assert!(rs.contains("FnMut()"), "cell must accept FnMut:\n{rs}");

        let tmp = tempfile::tempdir().unwrap();
        let rs_path = tmp.path().join("named.rs");
        let bin_path = tmp.path().join("named_bin");
        std::fs::write(&rs_path, &rs).unwrap();
        let comp = std::process::Command::new("rustc")
            .args([rs_path.to_str().unwrap(), "-o", bin_path.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            comp.status.success(),
            "rustc failed:\n{}\n--- generated ---\n{rs}",
            String::from_utf8_lossy(&comp.stderr)
        );
        let run = std::process::Command::new(&bin_path).output().unwrap();
        let stdout = String::from_utf8_lossy(&run.stdout);
        assert!(stdout.contains("me:other:9"), "unexpected stdout: {stdout}");
        assert!(stdout.contains("Hi demo"), "unexpected stdout: {stdout}");
        assert!(stdout.contains("Welcome, Ada."), "unexpected stdout: {stdout}");
        assert!(stdout.contains("some:200"), "unexpected stdout: {stdout}");
        assert!(stdout.contains("err:bad"), "unexpected stdout: {stdout}");
    }

    #[test]
    fn non_finite_floats_and_scope_isolation_and_semantics() {
        let src = r#"
record BoxRec:
    val: Text?

fn main():
    # Branch scope isolation
    if true:
        temp = 10
    temp = 20

    # String & List concat, map `in`, text/map iteration, negative indexing
    s = "hi " + "there"
    l = [1, 2] + [3]
    m = {"a": 1, "b": 2}
    has_a = "a" in m
    var chars_count = 0
    for ch in "éà":
        chars_count += 1
    var key_count = 0
    for k in m:
        key_count += 1
    last = l[-1]
    fl = math.floor(3.9)
    cl = math.ceil(3.1)
    n = int(" 42 ")
    b = int(true)
    existing: Text? = "hello"
    br = BoxRec(val: existing)
    fb = br.val or "fallback"
    terminal.print("{temp}|{s}|{last}|{has_a}|{chars_count}|{key_count}|{fl}|{cl}|{n}|{b}|{fb}")
"#;
        let unit = compile_source(src, "sem.vd", &CapabilityPolicy::unrestricted());
        assert!(unit.diagnostics.is_empty(), "{:?}", unit.diagnostics);
        let rs = transpile_to_rust(unit.vir.as_ref().unwrap());
        assert!(!rs.contains("Some(Some("), "must not double-wrap Option:\n{rs}");
        assert!(rs.contains("contains_key"), "map `in` must use contains_key:\n{rs}");

        let tmp = tempfile::tempdir().unwrap();
        let rs_path = tmp.path().join("sem.rs");
        let bin_path = tmp.path().join("sem_bin");
        std::fs::write(&rs_path, &rs).unwrap();
        let comp = std::process::Command::new("rustc")
            .args([rs_path.to_str().unwrap(), "-o", bin_path.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            comp.status.success(),
            "rustc failed:\n{}\n--- generated ---\n{rs}",
            String::from_utf8_lossy(&comp.stderr)
        );
        let run = std::process::Command::new(&bin_path).output().unwrap();
        let stdout = String::from_utf8_lossy(&run.stdout);
        assert!(
            stdout.contains("20|hi there|3|true|2|2|3|4|42|1|hello"),
            "unexpected stdout: {stdout}"
        );
    }

    #[test]
    fn non_finite_float_formatting() {
        assert_eq!(format_f64(f64::INFINITY), "f64::INFINITY");
        assert_eq!(format_f64(f64::NEG_INFINITY), "f64::NEG_INFINITY");
        assert_eq!(format_f64(f64::NAN), "f64::NAN");
        assert_eq!(format_f64(3.0), "3.0_f64");
        assert_eq!(format_f64(3.25), "3.25_f64");
    }

    #[test]
    fn scaffold_demo_and_examples_compile_with_rustc() {
        let demo_src = r#"
fn greet(user: Text, formal: Bool = false) -> Text:
    if formal:
        return "Welcome, {user}."
    "Hi {user}"

fn main():
    task = cell allow [], timeout 2s, retry 1:
        greet("demo")

    when task:
        Ok(msg):
            terminal.print(msg)
        Broken(err):
            terminal.print("Cell failed safely: {err.message}")
"#;
        let tmp = tempfile::tempdir().unwrap();
        for (name, src) in [
            ("demo", demo_src.to_string()),
            ("ex02", std::fs::read_to_string("examples/02_variables_and_functions.vd").unwrap()),
            ("ex03", std::fs::read_to_string("examples/03_records_and_choices.vd").unwrap()),
            ("ex04", std::fs::read_to_string("examples/04_option_fallbacks.vd").unwrap()),
            ("ex06", std::fs::read_to_string("examples/06_cells_and_recovery.vd").unwrap()),
            ("env_files", r#"
fn main() needs env, files.read, files.write:
    h = env.get("HOSTNAME") or "localhost"
    terminal.eprint("host={h}")
    sys.sleep(0)
    ex = files.exists("llms.txt")
    terminal.print("exists={ex}")
"#.to_string()),
            ("ex08", std::fs::read_to_string("examples/08_collections_and_loops.vd").unwrap()),
            ("ex10", std::fs::read_to_string("examples/10_agent_plugin_sandbox.vd").unwrap()),
        ] {
            let unit = compile_source(&src, &format!("{name}.vd"), &CapabilityPolicy::unrestricted());
            assert!(unit.diagnostics.is_empty(), "{name}: {:?}", unit.diagnostics);
            let rs = transpile_to_rust(unit.vir.as_ref().unwrap());
            let rs_path = tmp.path().join(format!("{name}.rs"));
            let bin_path = tmp.path().join(format!("{name}_bin"));
            std::fs::write(&rs_path, &rs).unwrap();
            let comp = std::process::Command::new("rustc")
                .args([rs_path.to_str().unwrap(), "-o", bin_path.to_str().unwrap()])
                .output()
                .unwrap();
            assert!(
                comp.status.success(),
                "{name} rustc failed:\n{}\n--- generated ---\n{rs}",
                String::from_utf8_lossy(&comp.stderr)
            );
        }
    }
}
