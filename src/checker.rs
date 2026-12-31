use crate::ast::*;
use crate::diagnostics::{Diagnostic, Span, SuggestedFix};
use crate::manifest::{extract_url_host, CapabilityPolicy};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const MAX_TYPE_DEPTH: usize = 128;
const BUILTIN_FNS: &[&str] = &[
    "print",
    "len",
    "text",
    "int",
    "float",
    "range",
    "Ok",
    "Broken",
    "CellError",
];

#[derive(Debug, Clone, PartialEq)]
pub enum Ty {
    Int,
    Float,
    Text,
    Bool,
    Unit,
    None,
    List(Box<Ty>),
    Map(Box<Ty>, Box<Ty>),
    Optional(Box<Ty>),
    Result(Box<Ty>, Box<Ty>),
    Record(String),
    Choice(String),
    Json,
    Response,
    CellError,
    Unknown,
}

impl Ty {
    pub fn display(&self) -> String {
        match self {
            Ty::Int => "Int".into(),
            Ty::Float => "Float".into(),
            Ty::Text => "Text".into(),
            Ty::Bool => "Bool".into(),
            Ty::Unit => "Unit".into(),
            Ty::None => "none".into(),
            Ty::List(t) => format!("List[{}]", t.display()),
            Ty::Map(k, v) => format!("Map[{}, {}]", k.display(), v.display()),
            Ty::Optional(t) => format!("{}?", t.display()),
            Ty::Result(ok, err) => format!("Result[{}, {}]", ok.display(), err.display()),
            Ty::Record(n) | Ty::Choice(n) => n.clone(),
            Ty::Json => "Json".into(),
            Ty::Response => "Response".into(),
            Ty::CellError => "CellError".into(),
            Ty::Unknown => "Unknown".into(),
        }
    }

    pub fn is_compatible(&self, expected: &Ty) -> bool {
        if *self == Ty::Unknown || *expected == Ty::Unknown {
            return true;
        }
        if self == expected {
            return true;
        }
        match (self, expected) {
            (Ty::None, Ty::Optional(_)) => true,
            (inner, Ty::Optional(exp)) => inner.is_compatible(exp),
            (Ty::Int, Ty::Float) => true,
            (Ty::List(a), Ty::List(b)) => a.is_compatible(b),
            (Ty::Map(ka, va), Ty::Map(kb, vb)) => ka.is_compatible(kb) && va.is_compatible(vb),
            (Ty::Result(oa, ea), Ty::Result(ob, eb)) => oa.is_compatible(ob) && ea.is_compatible(eb),
            _ => false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FnSig {
    pub name: String,
    pub params: Vec<(String, Ty, bool)>, // (name, ty, has_default)
    pub return_type: Ty,
    pub needs: BTreeSet<Capability>,
    pub header_colon_pos: usize,
}

#[derive(Debug, Clone)]
struct Binding {
    ty: Ty,
    mutable: bool,
}

#[derive(Debug, Clone)]
enum CapContext {
    TopLevel,
    Function {
        name: String,
        caps: BTreeSet<Capability>,
        header_colon_pos: usize,
        needs_meta: Option<NeedsClauseMeta>,
    },
    Cell {
        caps: BTreeSet<Capability>,
    },
}

struct PendingFnFix {
    name: String,
    first_diag_idx: usize,
    missing_caps: BTreeSet<Capability>,
    header_colon_pos: usize,
    needs_meta: Option<NeedsClauseMeta>,
}

pub struct CheckResult {
    pub diagnostics: Vec<Diagnostic>,
    pub fn_caps: BTreeMap<String, BTreeSet<Capability>>,
    pub record_names: BTreeSet<String>,
    pub choice_names: BTreeSet<String>,
}

pub fn check(program: &Program, file: &str, source: &str) -> CheckResult {
    check_with_policy(program, file, source, &CapabilityPolicy::unrestricted())
}

pub fn check_with_policy(
    program: &Program,
    file: &str,
    _source: &str,
    policy: &CapabilityPolicy,
) -> CheckResult {
    let mut checker = Checker {
        file: file.to_string(),
        policy: policy.clone(),
        records: HashMap::new(),
        choices: HashMap::new(),
        variants: HashMap::new(),
        functions: HashMap::new(),
        scopes: vec![HashMap::new()],
        cap_stack: vec![CapContext::TopLevel],
        pending_fn_fixes: BTreeMap::new(),
        loop_depth: 0,
        current_return: None,
        diagnostics: Vec::new(),
    };
    checker.collect_declarations(program);
    checker.check_program(program);
    checker.flush_pending_fn_fixes();

    let fn_caps = checker
        .functions
        .iter()
        .map(|(k, v)| (k.clone(), v.needs.clone()))
        .collect();
    let record_names = checker.records.keys().cloned().collect();
    let choice_names = checker.choices.keys().cloned().collect();

    CheckResult {
        diagnostics: checker.diagnostics,
        fn_caps,
        record_names,
        choice_names,
    }
}

type FieldList = Vec<(String, Ty)>;
type ChoiceVariants = Vec<(String, FieldList)>;

struct Checker {
    file: String,
    policy: CapabilityPolicy,
    records: HashMap<String, FieldList>,
    choices: HashMap<String, ChoiceVariants>,
    /// variant_name -> (choice_name, fields)
    variants: HashMap<String, (String, FieldList)>,
    functions: HashMap<String, FnSig>,
    scopes: Vec<HashMap<String, Binding>>,
    cap_stack: Vec<CapContext>,
    /// Coalesced missing-capability auto-fixes keyed by function header anchor offset.
    pending_fn_fixes: BTreeMap<usize, PendingFnFix>,
    loop_depth: usize,
    current_return: Option<Ty>,
    diagnostics: Vec<Diagnostic>,
}

fn assign_root_ident(expr: &Expr) -> Option<&str> {
    match &expr.kind {
        ExprKind::Ident(name) => Some(name.as_str()),
        ExprKind::Index { object, .. } | ExprKind::Member { object, .. } => {
            assign_root_ident(object)
        }
        _ => None,
    }
}

impl Checker {
    fn resolve_type(&self, te: &TypeExpr) -> Ty {
        self.resolve_type_depth(te, 0)
    }

    fn resolve_type_depth(&self, te: &TypeExpr, depth: usize) -> Ty {
        if depth >= MAX_TYPE_DEPTH {
            return Ty::Unknown;
        }
        match te {
            TypeExpr::Unit => Ty::Unit,
            TypeExpr::Optional(inner) => {
                Ty::Optional(Box::new(self.resolve_type_depth(inner, depth + 1)))
            }
            TypeExpr::Named(name) => match name.as_str() {
                "Int" => Ty::Int,
                "Float" => Ty::Float,
                "Text" => Ty::Text,
                "Bool" => Ty::Bool,
                "Unit" => Ty::Unit,
                "List" => Ty::List(Box::new(Ty::Unknown)),
                "Map" => Ty::Map(Box::new(Ty::Unknown), Box::new(Ty::Unknown)),
                "Json" => Ty::Json,
                "Response" => Ty::Response,
                "CellError" => Ty::CellError,
                other if self.records.contains_key(other) => Ty::Record(other.to_string()),
                other if self.choices.contains_key(other) => Ty::Choice(other.to_string()),
                _ => Ty::Unknown,
            },
            TypeExpr::Generic(name, args) => match name.as_str() {
                "List" => {
                    let inner = args
                        .first()
                        .map(|a| self.resolve_type_depth(a, depth + 1))
                        .unwrap_or(Ty::Unknown);
                    Ty::List(Box::new(inner))
                }
                "Map" => {
                    let k = args
                        .first()
                        .map(|a| self.resolve_type_depth(a, depth + 1))
                        .unwrap_or(Ty::Unknown);
                    let v = args
                        .get(1)
                        .map(|a| self.resolve_type_depth(a, depth + 1))
                        .unwrap_or(Ty::Unknown);
                    Ty::Map(Box::new(k), Box::new(v))
                }
                "Result" => {
                    let ok = args
                        .first()
                        .map(|a| self.resolve_type_depth(a, depth + 1))
                        .unwrap_or(Ty::Unknown);
                    let err = args
                        .get(1)
                        .map(|a| self.resolve_type_depth(a, depth + 1))
                        .unwrap_or(Ty::CellError);
                    Ty::Result(Box::new(ok), Box::new(err))
                }
                _ => Ty::Unknown,
            },
        }
    }

    fn unify_types(&self, a: &Ty, b: &Ty) -> Option<Ty> {
        if *a == Ty::Unknown {
            return Some(b.clone());
        }
        if *b == Ty::Unknown {
            return Some(a.clone());
        }
        if a == b {
            return Some(a.clone());
        }
        match (a, b) {
            (Ty::Int, Ty::Float) | (Ty::Float, Ty::Int) => Some(Ty::Float),
            (Ty::None, Ty::Optional(inner)) | (Ty::Optional(inner), Ty::None) => {
                Some(Ty::Optional(inner.clone()))
            }
            (Ty::None, other) | (other, Ty::None) => Some(Ty::Optional(Box::new(other.clone()))),
            (Ty::Optional(inner), other) | (other, Ty::Optional(inner)) => {
                self.unify_types(inner, other)
                    .map(|u| Ty::Optional(Box::new(u)))
            }
            (Ty::List(x), Ty::List(y)) => {
                self.unify_types(x, y).map(|u| Ty::List(Box::new(u)))
            }
            (Ty::Map(k1, v1), Ty::Map(k2, v2)) => {
                let ku = self.unify_types(k1, k2)?;
                let vu = self.unify_types(v1, v2)?;
                Some(Ty::Map(Box::new(ku), Box::new(vu)))
            }
            (Ty::Result(o1, e1), Ty::Result(o2, e2)) => {
                let ou = self.unify_types(o1, o2)?;
                let eu = self.unify_types(e1, e2)?;
                Some(Ty::Result(Box::new(ou), Box::new(eu)))
            }
            _ => None,
        }
    }

    fn collect_declarations(&mut self, program: &Program) {
        // First pass: register record and choice names so types can mutually reference.
        for item in &program.items {
            match item {
                Item::RecordDecl(r) => {
                    if self.records.contains_key(&r.name) || self.choices.contains_key(&r.name) {
                        self.diagnostics.push(Diagnostic::error(
                            "E0308",
                            format!("Duplicate type declaration '{}'", r.name),
                            &self.file,
                            r.span,
                            format!("Type '{}' is already defined in this module.", r.name),
                            "Rename or remove the duplicate declaration.",
                        ));
                    } else {
                        self.records.insert(r.name.clone(), Vec::new());
                    }
                }
                Item::ChoiceDecl(c) => {
                    if self.records.contains_key(&c.name) || self.choices.contains_key(&c.name) {
                        self.diagnostics.push(Diagnostic::error(
                            "E0308",
                            format!("Duplicate type declaration '{}'", c.name),
                            &self.file,
                            c.span,
                            format!("Type '{}' is already defined in this module.", c.name),
                            "Rename or remove the duplicate declaration.",
                        ));
                    } else {
                        self.choices.insert(c.name.clone(), Vec::new());
                    }
                }
                _ => {}
            }
        }

        // Second pass: validate and resolve field types & variants (keep first declaration only).
        let mut seen_records: BTreeSet<String> = BTreeSet::new();
        let mut seen_choices: BTreeSet<String> = BTreeSet::new();
        for item in &program.items {
            match item {
                Item::RecordDecl(r) => {
                    if !self.records.contains_key(&r.name) || !seen_records.insert(r.name.clone()) {
                        continue;
                    }
                    let mut seen_fields: BTreeSet<String> = BTreeSet::new();
                    let mut fields: Vec<(String, Ty)> = Vec::new();
                    for f in &r.fields {
                        if !seen_fields.insert(f.name.clone()) {
                            self.diagnostics.push(Diagnostic::error(
                                "E0308",
                                format!("Duplicate field '{}' in record '{}'", f.name, r.name),
                                &self.file,
                                f.span,
                                format!("Record '{}' already defines field '{}'.", r.name, f.name),
                                "Rename or remove the duplicate field.",
                            ));
                            continue;
                        }
                        self.validate_type_expr(&f.type_ann, f.span);
                        fields.push((f.name.clone(), self.resolve_type(&f.type_ann)));
                    }
                    self.records.insert(r.name.clone(), fields);
                }
                Item::ChoiceDecl(c) => {
                    if !self.choices.contains_key(&c.name) || !seen_choices.insert(c.name.clone()) {
                        continue;
                    }
                    let mut vars = Vec::new();
                    for v in &c.variants {
                        if matches!(v.name.as_str(), "Ok" | "Broken") {
                            self.diagnostics.push(Diagnostic::error(
                                "E0308",
                                format!("Cannot redefine built-in variant '{}'", v.name),
                                &self.file,
                                v.span,
                                format!("'{}' is reserved for built-in Result values.", v.name),
                                "Choose a different variant name.",
                            ));
                            continue;
                        }
                        if let Some((prev_choice, _)) = self.variants.get(&v.name) {
                            self.diagnostics.push(Diagnostic::error(
                                "E0308",
                                format!("Duplicate variant '{}'", v.name),
                                &self.file,
                                v.span,
                                format!(
                                    "Variant '{}' is already defined in choice '{}'.",
                                    v.name, prev_choice
                                ),
                                "Variant names must be unique across choices in a module.",
                            ));
                            continue;
                        }
                        let mut seen_fields: BTreeSet<String> = BTreeSet::new();
                        let mut fields: Vec<(String, Ty)> = Vec::new();
                        for f in &v.fields {
                            if !seen_fields.insert(f.name.clone()) {
                                self.diagnostics.push(Diagnostic::error(
                                    "E0308",
                                    format!(
                                        "Duplicate field '{}' in variant '{}'",
                                        f.name, v.name
                                    ),
                                    &self.file,
                                    f.span,
                                    format!(
                                        "Variant '{}' already defines field '{}'.",
                                        v.name, f.name
                                    ),
                                    "Rename or remove the duplicate field.",
                                ));
                                continue;
                            }
                            self.validate_type_expr(&f.type_ann, f.span);
                            fields.push((f.name.clone(), self.resolve_type(&f.type_ann)));
                        }
                        self.variants
                            .insert(v.name.clone(), (c.name.clone(), fields.clone()));
                        vars.push((v.name.clone(), fields));
                    }
                    self.choices.insert(c.name.clone(), vars);
                }
                _ => {}
            }
        }

        // Third pass: collect function signatures.
        for item in &program.items {
            if let Item::FnDecl(f) = item {
                if BUILTIN_FNS.contains(&f.name.as_str()) {
                    self.diagnostics.push(Diagnostic::error(
                        "E0308",
                        format!("Cannot redefine built-in '{}'", f.name),
                        &self.file,
                        f.name_span,
                        format!("'{}' shadows a built-in function or constructor.", f.name),
                        "Rename the function to avoid shadowing built-ins.",
                    ));
                    continue;
                }
                if self.functions.contains_key(&f.name) {
                    self.diagnostics.push(Diagnostic::error(
                        "E0308",
                        format!("Duplicate function declaration '{}'", f.name),
                        &self.file,
                        f.name_span,
                        format!("Function '{}' is already defined.", f.name),
                        "Rename or remove the duplicate function.",
                    ));
                    continue;
                }
                let params = f
                    .params
                    .iter()
                    .map(|p| {
                        let ty = p
                            .type_ann
                            .as_ref()
                            .map(|t| self.resolve_type(t))
                            .unwrap_or(Ty::Unknown);
                        (p.name.clone(), ty, p.default.is_some())
                    })
                    .collect();
                let return_type = f
                    .return_type
                    .as_ref()
                    .map(|t| self.resolve_type(t))
                    .unwrap_or(Ty::Unit);
                let needs = f.needs.iter().map(|c| c.cap).collect();
                self.functions.insert(
                    f.name.clone(),
                    FnSig {
                        name: f.name.clone(),
                        params,
                        return_type,
                        needs,
                        header_colon_pos: f.header_colon_pos,
                    },
                );
            }
        }
    }

    fn validate_type_expr(&mut self, te: &TypeExpr, span: Span) {
        self.validate_type_expr_depth(te, span, 0);
    }

    fn validate_type_expr_depth(&mut self, te: &TypeExpr, span: Span, depth: usize) {
        if depth >= MAX_TYPE_DEPTH {
            self.diagnostics.push(Diagnostic::error(
                "E0302",
                format!("Type nesting exceeds maximum depth ({MAX_TYPE_DEPTH})"),
                &self.file,
                span,
                "Deeply nested type annotations cannot be validated safely.",
                "Simplify or flatten the type annotation.",
            ));
            return;
        }
        match te {
            TypeExpr::Unit => {}
            TypeExpr::Optional(inner) => self.validate_type_expr_depth(inner, span, depth + 1),
            TypeExpr::Named(name) => {
                let known = matches!(
                    name.as_str(),
                    "Int"
                        | "Float"
                        | "Text"
                        | "Bool"
                        | "Unit"
                        | "List"
                        | "Map"
                        | "Json"
                        | "Response"
                        | "CellError"
                ) || self.records.contains_key(name)
                    || self.choices.contains_key(name);
                if !known {
                    self.diagnostics.push(Diagnostic::error(
                        "E0302",
                        format!("Unknown type '{name}'"),
                        &self.file,
                        span,
                        format!("Type '{name}' is not a built-in type, record, or choice."),
                        "Use a valid type name (e.g. Int, Float, Text, Bool, List, Map, Json, Response, CellError) or define it.",
                    ));
                }
            }
            TypeExpr::Generic(name, args) => {
                match name.as_str() {
                    "List" => {
                        if args.len() != 1 {
                            self.diagnostics.push(Diagnostic::error(
                                "E0302",
                                format!("Generic type 'List' expects 1 type argument, got {}", args.len()),
                                &self.file,
                                span,
                                "List takes a single element type argument.",
                                "Use `List[T]`.",
                            ));
                        }
                    }
                    "Map" => {
                        if args.len() != 2 {
                            self.diagnostics.push(Diagnostic::error(
                                "E0302",
                                format!("Generic type 'Map' expects 2 type arguments, got {}", args.len()),
                                &self.file,
                                span,
                                "Map takes a key type and a value type argument.",
                                "Use `Map[K, V]`.",
                            ));
                        }
                    }
                    "Result" => {
                        if args.is_empty() || args.len() > 2 {
                            self.diagnostics.push(Diagnostic::error(
                                "E0302",
                                format!("Generic type 'Result' expects 1 or 2 type arguments, got {}", args.len()),
                                &self.file,
                                span,
                                "Result takes an ok type and optional error type argument.",
                                "Use `Result[T, E]`.",
                            ));
                        }
                    }
                    _ => {
                        self.diagnostics.push(Diagnostic::error(
                            "E0302",
                            format!("Unknown generic type '{name}'"),
                            &self.file,
                            span,
                            format!("Generic type '{name}' is not supported."),
                            "Use List[T], Map[K, V], or Result[T, E].",
                        ));
                    }
                }
                for a in args {
                    self.validate_type_expr_depth(a, span, depth + 1);
                }
            }
        }
    }

    fn flush_pending_fn_fixes(&mut self) {
        let pending = std::mem::take(&mut self.pending_fn_fixes);
        for (_, fix_info) in pending {
            if fix_info.missing_caps.is_empty() {
                continue;
            }
            let mut sorted: Vec<&'static str> =
                fix_info.missing_caps.iter().map(|c| c.as_str()).collect();
            sorted.sort_unstable();
            let caps_str = sorted.join(", ");

            let replacement = if let Some(meta) = fix_info.needs_meta {
                if !meta.non_empty {
                    caps_str.clone()
                } else if meta.trailing_comma {
                    format!(" {caps_str}")
                } else {
                    format!(", {caps_str}")
                }
            } else {
                format!(" needs {caps_str}")
            };

            let insert_pos = fix_info
                .needs_meta
                .map(|m| m.insert_pos)
                .unwrap_or(fix_info.header_colon_pos);
            let description = if fix_info.needs_meta.is_some() {
                format!("Add '{caps_str}' to `needs` clause of '{}'", fix_info.name)
            } else {
                format!("Add `needs {caps_str}` to function '{}'", fix_info.name)
            };

            if let Some(diag) = self.diagnostics.get_mut(fix_info.first_diag_idx) {
                diag.fix = Some(SuggestedFix {
                    start: insert_pos,
                    end: insert_pos,
                    replacement,
                    description,
                });
            }
        }
    }

    fn check_program(&mut self, program: &Program) {
        // Verify `import` declarations against manifest capability policy bounds
        for item in &program.items {
            if let Item::Import { module, span } = item {
                let has_drive_prefix = module.len() >= 2
                    && module.as_bytes()[0].is_ascii_alphabetic()
                    && module.as_bytes()[1] == b':';
                let has_parent_traversal = module.split(['/', '\\']).any(|seg| seg == "..");
                let unsafe_import = module.is_empty()
                    || has_parent_traversal
                    || module.starts_with('/')
                    || module.starts_with('\\')
                    || module.contains('\\')
                    || module.contains('\0')
                    || has_drive_prefix;
                if unsafe_import {
                    self.diagnostics.push(Diagnostic::error(
                        "E0403",
                        format!("Suspicious import path '{module}'"),
                        &self.file,
                        *span,
                        "Absolute paths, drive prefixes, backslashes, and parent-directory traversal '..' are blocked in module imports.",
                        "Import dependencies declared in vard.toml or relative local paths within the project.",
                    ));
                }
            }
        }
        // Check top-level statements first so top-level bindings are visible in functions.
        for item in &program.items {
            if let Item::Stmt(stmt) = item {
                self.check_stmt(stmt);
            }
        }
        // Check function bodies (skip duplicates and shadowed built-ins).
        let mut seen_fns: BTreeSet<String> = BTreeSet::new();
        for item in &program.items {
            if let Item::FnDecl(f) = item {
                if BUILTIN_FNS.contains(&f.name.as_str()) || !seen_fns.insert(f.name.clone()) {
                    continue;
                }
                self.check_fn_decl(f);
            }
        }
    }

    fn push_scope(&mut self) {
        self.scopes.push(HashMap::new());
    }

    fn pop_scope(&mut self) {
        self.scopes.pop();
    }

    fn define(&mut self, name: String, ty: Ty, mutable: bool) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name, Binding { ty, mutable });
        }
    }

    fn lookup(&self, name: &str) -> Option<&Binding> {
        for scope in self.scopes.iter().rev() {
            if let Some(b) = scope.get(name) {
                return Some(b);
            }
        }
        None
    }

    fn stmt_always_returns(&self, stmt: &Stmt) -> bool {
        match &stmt.kind {
            StmtKind::Return(_) => true,
            StmtKind::If {
                then_body,
                elifs,
                else_body: Some(eb),
                ..
            } => {
                self.block_always_returns(then_body)
                    && elifs.iter().all(|(_, b)| self.block_always_returns(b))
                    && self.block_always_returns(eb)
            }
            StmtKind::Expr(e) => {
                if let ExprKind::When { arms, .. } = &e.kind {
                    !arms.is_empty() && arms.iter().all(|a| self.block_always_returns(&a.body))
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    fn block_always_returns(&self, stmts: &[Stmt]) -> bool {
        stmts.iter().any(|s| self.stmt_always_returns(s))
    }

    fn check_fn_decl(&mut self, f: &FnDecl) {
        // First validate params and check default expressions in the OUTER scope
        // so defaults cannot reference earlier or later parameters.
        let mut seen_params: BTreeSet<String> = BTreeSet::new();
        let mut seen_default = false;
        let mut param_bindings: Vec<(String, Ty)> = Vec::new();
        for p in &f.params {
            if !seen_params.insert(p.name.clone()) {
                self.diagnostics.push(Diagnostic::error(
                    "E0308",
                    format!("Duplicate parameter '{}' in function '{}'", p.name, f.name),
                    &self.file,
                    p.span,
                    format!("Function '{}' already has a parameter named '{}'.", f.name, p.name),
                    "Rename or remove the duplicate parameter.",
                ));
            }
            if p.default.is_some() {
                seen_default = true;
            } else if seen_default {
                self.diagnostics.push(Diagnostic::error(
                    "E0305",
                    format!("Required parameter '{}' after default parameter", p.name),
                    &self.file,
                    p.span,
                    "Required parameters must appear before parameters with default values.",
                    "Move required parameters before defaulted parameters or add a default value.",
                ));
            }
            if let Some(t) = &p.type_ann {
                self.validate_type_expr(t, p.span);
            }
            let pty = p
                .type_ann
                .as_ref()
                .map(|t| self.resolve_type(t))
                .unwrap_or(Ty::Unknown);
            if let Some(def) = &p.default {
                let dty = self.check_expr(def);
                if pty != Ty::Unknown && !dty.is_compatible(&pty) {
                    self.diagnostics.push(Diagnostic::error(
                        "E0301",
                        format!("Default value type mismatch for parameter '{}'", p.name),
                        &self.file,
                        def.span,
                        format!("Expected {}, found {}.", pty.display(), dty.display()),
                        format!("Provide a default value of type {}.", pty.display()),
                    ));
                }
            }
            param_bindings.push((p.name.clone(), pty));
        }

        self.push_scope();
        let mut defined_params: BTreeSet<String> = BTreeSet::new();
        for (pname, pty) in param_bindings {
            if defined_params.insert(pname.clone()) {
                self.define(pname, pty, false);
            }
        }

        // Validate declared needs against manifest policy
        for c in &f.needs {
            if !self.policy.permits(c.cap) {
                self.diagnostics.push(Diagnostic::error(
                    "E0402",
                    format!("Capability '{}' denied by vard.toml", c.cap.as_str()),
                    &self.file,
                    c.span,
                    format!(
                        "Function '{}' requests '{}', which is not allowed by the package manifest.",
                        f.name,
                        c.cap.as_str()
                    ),
                    format!(
                        "Add \"{}\" to `[capabilities] allow = [...]` in vard.toml.",
                        c.cap.as_str()
                    ),
                ));
            }
        }

        if let Some(t) = &f.return_type {
            self.validate_type_expr(t, f.span);
        }
        let ret_ty = f
            .return_type
            .as_ref()
            .map(|t| self.resolve_type(t))
            .unwrap_or(Ty::Unit);
        let prev_ret = self.current_return.replace(ret_ty.clone());

        self.cap_stack.push(CapContext::Function {
            name: f.name.clone(),
            caps: f.needs.iter().map(|c| c.cap).collect(),
            header_colon_pos: f.header_colon_pos,
            needs_meta: f.needs_meta,
        });

        let body_ty = self.check_block(&f.body);

        if ret_ty != Ty::Unit && !f.body.is_empty() && !body_ty.is_compatible(&ret_ty) {
            let last_span = f.body.last().map(|s| s.span).unwrap_or(f.span);
            if !self.block_always_returns(&f.body) {
                self.diagnostics.push(Diagnostic::error(
                    "E0307",
                    format!("Return type mismatch in function '{}'", f.name),
                    &self.file,
                    last_span,
                    format!(
                        "Function '{}' declares return type {}, but body evaluates to {}.",
                        f.name,
                        ret_ty.display(),
                        body_ty.display()
                    ),
                    format!("Return a value of type {}.", ret_ty.display()),
                ));
            }
        }

        self.cap_stack.pop();
        self.current_return = prev_ret;
        self.pop_scope();
    }

    fn check_block(&mut self, stmts: &[Stmt]) -> Ty {
        let mut last = Ty::Unit;
        for s in stmts {
            last = self.check_stmt(s);
        }
        last
    }

    fn check_assign_op(
        &mut self,
        op: AssignOp,
        target_ty: &Ty,
        value_ty: &Ty,
        span: Span,
        target_desc: &str,
    ) {
        if *target_ty == Ty::Unknown || *value_ty == Ty::Unknown {
            return;
        }
        match op {
            AssignOp::Assign => {
                if !value_ty.is_compatible(target_ty) {
                    self.diagnostics.push(Diagnostic::error(
                        "E0301",
                        format!("Type mismatch assigning to {target_desc}"),
                        &self.file,
                        span,
                        format!(
                            "Target {target_desc} has type {}, cannot assign {}.",
                            target_ty.display(),
                            value_ty.display()
                        ),
                        format!("Assign a value of type {}.", target_ty.display()),
                    ));
                }
            }
            AssignOp::AddAssign => {
                let ok = match (target_ty, value_ty) {
                    (Ty::Int, Ty::Int)
                    | (Ty::Float, Ty::Float)
                    | (Ty::Float, Ty::Int)
                    | (Ty::Text, Ty::Text) => true,
                    (Ty::List(a), Ty::List(b)) => b.is_compatible(a),
                    _ => false,
                };
                if !ok {
                    self.diagnostics.push(Diagnostic::error(
                        "E0301",
                        format!("Invalid '+=' operands for {target_desc}"),
                        &self.file,
                        span,
                        format!(
                            "Cannot apply '+=' with {} to {} of type {}.",
                            value_ty.display(),
                            target_desc,
                            target_ty.display()
                        ),
                        format!("Use a compatible value for '+=' with {}.", target_ty.display()),
                    ));
                }
            }
            AssignOp::SubAssign | AssignOp::MulAssign | AssignOp::DivAssign => {
                let ok = matches!(
                    (target_ty, value_ty),
                    (Ty::Int, Ty::Int) | (Ty::Float, Ty::Float) | (Ty::Float, Ty::Int)
                );
                if !ok {
                    let sym = match op {
                        AssignOp::SubAssign => "-=",
                        AssignOp::MulAssign => "*=",
                        AssignOp::DivAssign => "/=",
                        _ => "=",
                    };
                    self.diagnostics.push(Diagnostic::error(
                        "E0301",
                        format!("Invalid '{sym}' operands for {target_desc}"),
                        &self.file,
                        span,
                        format!(
                            "Cannot apply '{sym}' with {} to {} of type {}.",
                            value_ty.display(),
                            target_desc,
                            target_ty.display()
                        ),
                        "Compound arithmetic assignment requires numeric operands.",
                    ));
                }
            }
        }
    }

    fn check_stmt(&mut self, stmt: &Stmt) -> Ty {
        match &stmt.kind {
            StmtKind::Let {
                mutable,
                name,
                type_ann,
                value,
            } => {
                let vty = self.check_expr(value);
                let final_ty = if let Some(ann) = type_ann {
                    self.validate_type_expr(ann, stmt.span);
                    let expected = self.resolve_type(ann);
                    if !vty.is_compatible(&expected) {
                        self.diagnostics.push(Diagnostic::error(
                            "E0301",
                            format!("Type mismatch in binding '{name}'"),
                            &self.file,
                            value.span,
                            format!("Expected {}, found {}.", expected.display(), vty.display()),
                            format!("Change the value to {} or update the type annotation.", expected.display()),
                        ));
                    }
                    expected
                } else {
                    vty
                };
                self.define(name.clone(), final_ty, *mutable);
                Ty::Unit
            }
            StmtKind::Assign { target, op, value } => {
                let vty = self.check_expr(value);
                match target {
                    AssignTarget::Var(name) => {
                        if let Some(existing) = self.lookup(name).cloned() {
                            if !existing.mutable {
                                self.diagnostics.push(Diagnostic::error(
                                    "E0303",
                                    format!("Cannot reassign immutable binding '{name}'"),
                                    &self.file,
                                    stmt.span,
                                    format!("'{name}' is immutable by default in Vard."),
                                    format!("Declare it as mutable with `var {name} = ...` or bind a new name."),
                                ));
                            } else {
                                self.check_assign_op(
                                    *op,
                                    &existing.ty,
                                    &vty,
                                    value.span,
                                    &format!("'{name}'"),
                                );
                            }
                        } else if *op == AssignOp::Assign {
                            // First assignment creates an immutable binding!
                            self.define(name.clone(), vty, false);
                        } else {
                            self.diagnostics.push(Diagnostic::error(
                                "E0302",
                                format!("Undefined variable '{name}'"),
                                &self.file,
                                stmt.span,
                                format!("Cannot update '{name}' before it is declared."),
                                format!("Declare `var {name} = ...` before using compound assignment."),
                            ));
                        }
                    }
                    AssignTarget::Index { object, index } => {
                        if let Some(root) = assign_root_ident(object) {
                            let root = root.to_string();
                            if let Some(existing) = self.lookup(&root) {
                                if !existing.mutable {
                                    self.diagnostics.push(Diagnostic::error(
                                        "E0303",
                                        format!("Cannot mutate index of immutable binding '{root}'"),
                                        &self.file,
                                        stmt.span,
                                        format!("'{root}' is immutable by default in Vard."),
                                        format!("Declare it as mutable with `var {root} = ...` before mutating elements."),
                                    ));
                                }
                            }
                        }
                        let obj_ty = self.check_expr(object);
                        let idx_ty = self.check_expr(index);
                        let target_ty = match obj_ty {
                            Ty::List(elem) => {
                                if idx_ty != Ty::Unknown && idx_ty != Ty::Int {
                                    self.diagnostics.push(Diagnostic::error(
                                        "E0301",
                                        "List index must be Int",
                                        &self.file,
                                        index.span,
                                        format!("Expected Int index, found {}.", idx_ty.display()),
                                        "Use an integer index.",
                                    ));
                                }
                                *elem
                            }
                            Ty::Map(k, v) => {
                                if idx_ty != Ty::Unknown
                                    && *k != Ty::Unknown
                                    && !idx_ty.is_compatible(&k)
                                {
                                    self.diagnostics.push(Diagnostic::error(
                                        "E0301",
                                        "Map key type mismatch",
                                        &self.file,
                                        index.span,
                                        format!(
                                            "Expected {} key, found {}.",
                                            k.display(),
                                            idx_ty.display()
                                        ),
                                        format!("Use a key of type {}.", k.display()),
                                    ));
                                }
                                *v
                            }
                            Ty::Text => {
                                self.diagnostics.push(Diagnostic::error(
                                    "E0301",
                                    "Cannot assign into immutable Text value",
                                    &self.file,
                                    stmt.span,
                                    "Text values are immutable and do not support index assignment.",
                                    "Construct a new Text value instead.",
                                ));
                                Ty::Unknown
                            }
                            Ty::Unknown => Ty::Unknown,
                            other => {
                                self.diagnostics.push(Diagnostic::error(
                                    "E0301",
                                    format!("Type {} is not index-assignable", other.display()),
                                    &self.file,
                                    stmt.span,
                                    "Only List and Map values support index assignment.",
                                    "Assign to a List or Map element instead.",
                                ));
                                Ty::Unknown
                            }
                        };
                        self.check_assign_op(*op, &target_ty, &vty, value.span, "indexed element");
                    }
                    AssignTarget::Member { object, field } => {
                        if let Some(root) = assign_root_ident(object) {
                            let root = root.to_string();
                            if let Some(existing) = self.lookup(&root) {
                                if !existing.mutable {
                                    self.diagnostics.push(Diagnostic::error(
                                        "E0303",
                                        format!("Cannot mutate field of immutable binding '{root}'"),
                                        &self.file,
                                        stmt.span,
                                        format!("'{root}' is immutable by default in Vard."),
                                        format!("Declare it as mutable with `var {root} = ...` before mutating fields."),
                                    ));
                                }
                            }
                        }
                        let obj_ty = self.check_expr(object);
                        let target_ty = match obj_ty {
                            Ty::Record(rname) => {
                                if let Some(fields) = self.records.get(&rname) {
                                    if let Some((_, fty)) = fields.iter().find(|(n, _)| n == field)
                                    {
                                        fty.clone()
                                    } else {
                                        self.diagnostics.push(Diagnostic::error(
                                            "E0306",
                                            format!("Unknown field '{field}' on record '{rname}'"),
                                            &self.file,
                                            stmt.span,
                                            format!("Record '{rname}' has no field named '{field}'."),
                                            "Check the record definition for valid field names.",
                                        ));
                                        Ty::Unknown
                                    }
                                } else {
                                    Ty::Unknown
                                }
                            }
                            Ty::Unknown => Ty::Unknown,
                            other => {
                                self.diagnostics.push(Diagnostic::error(
                                    "E0306",
                                    format!(
                                        "Cannot assign field '{field}' on type {}",
                                        other.display()
                                    ),
                                    &self.file,
                                    stmt.span,
                                    "Field assignment is only supported on record values.",
                                    "Ensure the target expression evaluates to a record.",
                                ));
                                Ty::Unknown
                            }
                        };
                        self.check_assign_op(
                            *op,
                            &target_ty,
                            &vty,
                            value.span,
                            &format!("field '{field}'"),
                        );
                    }
                }
                Ty::Unit
            }
            StmtKind::Return(opt) => {
                let rty = opt
                    .as_ref()
                    .map(|e| self.check_expr(e))
                    .unwrap_or(Ty::Unit);
                if let Some(expected) = &self.current_return {
                    if !rty.is_compatible(expected) {
                        self.diagnostics.push(Diagnostic::error(
                            "E0307",
                            "Return type mismatch",
                            &self.file,
                            stmt.span,
                            format!("Expected {}, found {}.", expected.display(), rty.display()),
                            format!("Return a value of type {}.", expected.display()),
                        ));
                    }
                }
                rty
            }
            StmtKind::Break | StmtKind::Continue => {
                if self.loop_depth == 0 {
                    self.diagnostics.push(Diagnostic::error(
                        "E0301",
                        "Loop control statement outside loop",
                        &self.file,
                        stmt.span,
                        "Use of `break` or `continue` outside a `for` or `while` loop.",
                        "Move this statement inside a loop body.",
                    ));
                }
                Ty::Unit
            }
            StmtKind::If {
                cond,
                then_body,
                elifs,
                else_body,
            } => {
                let cty = self.check_expr(cond);
                if cty != Ty::Unknown && cty != Ty::Bool {
                    self.diagnostics.push(Diagnostic::error(
                        "E0301",
                        "Condition must be Bool",
                        &self.file,
                        cond.span,
                        format!("Found {} where Bool was expected.", cty.display()),
                        "Use a boolean expression or comparison.",
                    ));
                }
                self.push_scope();
                let then_ty = self.check_block(then_body);
                self.pop_scope();
                let then_returns = self.block_always_returns(then_body);

                let mut elif_results = Vec::new();
                for (ec, eb) in elifs {
                    let ecty = self.check_expr(ec);
                    if ecty != Ty::Unknown && ecty != Ty::Bool {
                        self.diagnostics.push(Diagnostic::error(
                            "E0301",
                            "Condition must be Bool",
                            &self.file,
                            ec.span,
                            format!("Found {} where Bool was expected.", ecty.display()),
                            "Use a boolean expression or comparison.",
                        ));
                    }
                    self.push_scope();
                    let ety = self.check_block(eb);
                    self.pop_scope();
                    elif_results.push((ety, ec.span, self.block_always_returns(eb)));
                }

                if let Some(eb) = else_body {
                    self.push_scope();
                    let else_ty = self.check_block(eb);
                    self.pop_scope();
                    let else_returns = self.block_always_returns(eb);

                    let mut result = Ty::Unit;
                    let mut saw_unit = false;
                    let mut branches: Vec<(Ty, Span, bool)> = Vec::with_capacity(elif_results.len() + 2);
                    branches.push((then_ty, cond.span, then_returns));
                    branches.extend(elif_results);
                    branches.push((else_ty, stmt.span, else_returns));

                    for (bty, bspan, brets) in branches {
                        if brets {
                            continue;
                        }
                        if bty == Ty::Unit {
                            saw_unit = true;
                            continue;
                        }
                        if result == Ty::Unit {
                            result = bty;
                        } else if let Some(u) = self.unify_types(&result, &bty) {
                            result = u;
                        } else {
                            self.diagnostics.push(Diagnostic::error(
                                "E0301",
                                "Incompatible 'if' branch types",
                                &self.file,
                                bspan,
                                format!(
                                    "This branch evaluates to {}, expected {}.",
                                    bty.display(),
                                    result.display()
                                ),
                                "Return compatible types from all `if`/`elif`/`else` branches.",
                            ));
                        }
                    }
                    if saw_unit {
                        Ty::Unit
                    } else {
                        result
                    }
                } else {
                    Ty::Unit
                }
            }
            StmtKind::For { var, iter, body } => {
                let ity = self.check_expr(iter);
                let elem_ty = match ity {
                    Ty::List(inner) => *inner,
                    Ty::Text => Ty::Text,
                    Ty::Map(k, _) => *k,
                    Ty::Unknown => Ty::Unknown,
                    other => {
                        self.diagnostics.push(Diagnostic::error(
                            "E0301",
                            format!("Type {} is not iterable", other.display()),
                            &self.file,
                            iter.span,
                            "`for` loops iterate over List, Map, or Text values.",
                            "Pass a collection or use `range(n)`.",
                        ));
                        Ty::Unknown
                    }
                };
                self.push_scope();
                self.define(var.clone(), elem_ty, false);
                self.loop_depth += 1;
                self.check_block(body);
                self.loop_depth -= 1;
                self.pop_scope();
                Ty::Unit
            }
            StmtKind::While { cond, body } => {
                let cty = self.check_expr(cond);
                if cty != Ty::Unknown && cty != Ty::Bool {
                    self.diagnostics.push(Diagnostic::error(
                        "E0301",
                        "Loop condition must be Bool",
                        &self.file,
                        cond.span,
                        format!("Found {} where Bool was expected.", cty.display()),
                        "Use a boolean condition for `while`.",
                    ));
                }
                self.push_scope();
                self.loop_depth += 1;
                self.check_block(body);
                self.loop_depth -= 1;
                self.pop_scope();
                Ty::Unit
            }
            StmtKind::Expr(e) => self.check_expr(e),
        }
    }

    fn require_capability(&mut self, cap: Capability, span: Span, action_desc: &str) {
        if !self.policy.permits(cap) {
            self.diagnostics.push(Diagnostic::error(
                "E0402",
                format!("Capability '{}' denied by vard.toml", cap.as_str()),
                &self.file,
                span,
                format!(
                    "{action_desc} requires '{}' capability, which is blocked by vard.toml.",
                    cap.as_str()
                ),
                format!(
                    "Add \"{}\" to `[capabilities] allow = [...]` in vard.toml.",
                    cap.as_str()
                ),
            ));
            return;
        }

        let frames = self.cap_stack.clone();
        let mut saw_boundary = false;
        for ctx in frames.iter().rev() {
            match ctx {
                CapContext::Cell { caps } => {
                    saw_boundary = true;
                    if !caps.contains(&cap) {
                        self.diagnostics.push(Diagnostic::error(
                            "E0405",
                            "Capability not granted to cell",
                            &self.file,
                            span,
                            format!(
                                "{action_desc} requires '{}', but this cell does not allow it.",
                                cap.as_str()
                            ),
                            format!(
                                "Add '{}' to the enclosing `cell allow [...]` list.",
                                cap.as_str()
                            ),
                        ));
                    }
                }
                CapContext::Function {
                    name,
                    caps,
                    header_colon_pos,
                    needs_meta,
                } => {
                    saw_boundary = true;
                    if !caps.contains(&cap) {
                        let diag_idx = self.diagnostics.len();
                        self.diagnostics.push(Diagnostic::error(
                            "E0401",
                            "Undeclared capability access",
                            &self.file,
                            span,
                            format!("{action_desc} requires '{}' capability.", cap.as_str()),
                            format!(
                                "Add 'needs {}' to function '{name}' signature or enclose call in 'cell allow [{}]:'",
                                cap.as_str(),
                                cap.as_str()
                            ),
                        ));
                        let entry = self
                            .pending_fn_fixes
                            .entry(*header_colon_pos)
                            .or_insert_with(|| PendingFnFix {
                                name: name.clone(),
                                first_diag_idx: diag_idx,
                                missing_caps: BTreeSet::new(),
                                header_colon_pos: *header_colon_pos,
                                needs_meta: *needs_meta,
                            });
                        entry.missing_caps.insert(cap);
                    }
                }
                CapContext::TopLevel => {}
            }
        }

        if !saw_boundary {
            self.diagnostics.push(Diagnostic::error(
                "E0401",
                "Undeclared capability access",
                &self.file,
                span,
                format!("{action_desc} requires '{}' capability.", cap.as_str()),
                format!(
                    "Wrap this call in `cell allow [{}]:` or move it inside a function declaring `needs {}`.",
                    cap.as_str(),
                    cap.as_str()
                ),
            ));
        }
    }

    fn check_url_policy(&mut self, args: &[CallArg], url_index: usize, span: Span) {
        if !self.policy.net_host_restricted {
            return;
        }
        let url_arg = args
            .iter()
            .find(|a| a.name.as_deref() == Some("url"))
            .or_else(|| args.get(url_index).filter(|a| a.name.is_none()));
        if let Some(arg) = url_arg {
            if let ExprKind::Text(url) = &arg.value.kind {
                if let Some(host) = extract_url_host(url) {
                    if !self.policy.permits_host(&host) {
                        let allowed: Vec<_> =
                            self.policy.allowed_net_hosts.iter().cloned().collect();
                        self.diagnostics.push(Diagnostic::error(
                            "E0403",
                            format!("Network host '{host}' denied by vard.toml"),
                            &self.file,
                            span,
                            format!(
                                "Manifest allows only [{}], not '{host}'.",
                                allowed.join(", ")
                            ),
                            format!(
                                "Add \"net:{host}\" to `allow` in vard.toml if this host is trusted."
                            ),
                        ));
                    }
                }
            }
        }
    }

    fn check_path_policy(&mut self, cap: Capability, args: &[CallArg], span: Span) {
        self.check_path_policy_inner(cap, args, span, false);
    }

    fn check_path_policy_inner(
        &mut self,
        cap: Capability,
        args: &[CallArg],
        span: Span,
        is_delete: bool,
    ) {
        if let Some(first) = args.first() {
            if let ExprKind::Text(p) = &first.value.kind {
                let allowed = if is_delete {
                    self.policy.resolve_permitted_delete_path(cap, p).is_some()
                } else {
                    self.policy.permits_path(cap, p)
                };
                if !allowed {
                    self.diagnostics.push(Diagnostic::error(
                        "E0403",
                        format!("Path '{p}' denied by scoped '{}' policy", cap.as_str()),
                        &self.file,
                        span,
                        format!(
                            "Manifest restricts '{}' paths and '{p}' is outside allowed roots.",
                            cap.as_str()
                        ),
                        format!(
                            "Add an allowed directory root such as \"{}:./data\" in vard.toml.",
                            cap.as_str()
                        ),
                    ));
                }
            }
        }
    }

    fn check_expr(&mut self, expr: &Expr) -> Ty {
        match &expr.kind {
            ExprKind::Int(_) => Ty::Int,
            ExprKind::Float(_) => Ty::Float,
            ExprKind::Text(_) => Ty::Text,
            ExprKind::Interpolated(parts) => {
                for p in parts {
                    if let InterpPart::Expr(e) = p {
                        let _ = self.check_expr(e);
                    }
                }
                Ty::Text
            }
            ExprKind::Bool(_) => Ty::Bool,
            ExprKind::None => Ty::None,
            ExprKind::Ident(name) => {
                if let Some(b) = self.lookup(name) {
                    return b.ty.clone();
                }
                // Check unit variant constructor without parens (e.g., `Pending`)
                if let Some((choice_name, fields)) = self.variants.get(name) {
                    if fields.is_empty() {
                        return Ty::Choice(choice_name.clone());
                    }
                    let needed = fields.len();
                    self.diagnostics.push(Diagnostic::error(
                        "E0305",
                        format!("Variant '{name}' requires arguments"),
                        &self.file,
                        expr.span,
                        format!("Variant '{name}' expects {needed} argument(s)."),
                        format!("Construct it with `{name}(...)`."),
                    ));
                    return Ty::Choice(choice_name.clone());
                }
                // Known module namespaces
                if matches!(
                    name.as_str(),
                    "terminal" | "net" | "files" | "env" | "json" | "math" | "sys"
                ) {
                    return Ty::Unknown;
                }
                if self.functions.contains_key(name) {
                    self.diagnostics.push(Diagnostic::error(
                        "E0301",
                        format!("Function '{name}' cannot be used as a value"),
                        &self.file,
                        expr.span,
                        "First-class function values are not supported.",
                        format!("Call '{name}' directly with `{name}(...)`."),
                    ));
                    return Ty::Unknown;
                }
                if self.records.contains_key(name) {
                    self.diagnostics.push(Diagnostic::error(
                        "E0301",
                        format!("Record type '{name}' cannot be used as a value"),
                        &self.file,
                        expr.span,
                        "Record constructors must be invoked with arguments.",
                        format!("Construct it with `{name}(...)`."),
                    ));
                    return Ty::Unknown;
                }
                self.diagnostics.push(Diagnostic::error(
                    "E0302",
                    format!("Undefined identifier '{name}'"),
                    &self.file,
                    expr.span,
                    format!("'{name}' is not defined in this scope."),
                    format!("Check spelling or declare `{name} = ...` before using it."),
                ));
                Ty::Unknown
            }
            ExprKind::List(items) => {
                let mut elem_ty: Option<Ty> = None;
                for item in items {
                    let t = self.check_expr(item);
                    elem_ty = Some(match elem_ty {
                        None => t,
                        Some(prev) => self.unify_types(&prev, &t).unwrap_or(Ty::Unknown),
                    });
                }
                Ty::List(Box::new(elem_ty.unwrap_or(Ty::Unknown)))
            }
            ExprKind::Map(entries) => {
                let mut kty: Option<Ty> = None;
                let mut vty: Option<Ty> = None;
                for (k, v) in entries {
                    let kt = self.check_expr(k);
                    let vt = self.check_expr(v);
                    kty = Some(match kty {
                        None => kt,
                        Some(prev) => self.unify_types(&prev, &kt).unwrap_or(Ty::Unknown),
                    });
                    vty = Some(match vty {
                        None => vt,
                        Some(prev) => self.unify_types(&prev, &vt).unwrap_or(Ty::Unknown),
                    });
                }
                Ty::Map(
                    Box::new(kty.unwrap_or(Ty::Unknown)),
                    Box::new(vty.unwrap_or(Ty::Unknown)),
                )
            }
            ExprKind::Unary { op, expr: inner } => {
                let t = self.check_expr(inner);
                match op {
                    UnaryOp::Neg => match t {
                        Ty::Int => Ty::Int,
                        Ty::Float => Ty::Float,
                        Ty::Unknown => Ty::Unknown,
                        other => {
                            self.diagnostics.push(Diagnostic::error(
                                "E0301",
                                format!("Cannot negate value of type {}", other.display()),
                                &self.file,
                                expr.span,
                                "Unary '-' only applies to Int or Float.",
                                "Pass a numeric expression.",
                            ));
                            Ty::Unknown
                        }
                    },
                    UnaryOp::Not => Ty::Bool,
                }
            }
            ExprKind::Binary { op, left, right } => {
                let lt = self.check_expr(left);
                let rt = self.check_expr(right);
                match op {
                    BinaryOp::Add => match (lt, rt) {
                        (Ty::Int, Ty::Int) => Ty::Int,
                        (Ty::Float, Ty::Float) | (Ty::Int, Ty::Float) | (Ty::Float, Ty::Int) => {
                            Ty::Float
                        }
                        (Ty::Text, Ty::Text) => Ty::Text,
                        (Ty::List(a), Ty::List(b)) => {
                            if let Some(u) = self.unify_types(&a, &b) {
                                Ty::List(Box::new(u))
                            } else {
                                self.diagnostics.push(Diagnostic::error(
                                    "E0301",
                                    format!(
                                        "Cannot concatenate List[{}] and List[{}]",
                                        a.display(),
                                        b.display()
                                    ),
                                    &self.file,
                                    expr.span,
                                    "Both lists must have compatible element types.",
                                    "Convert elements to a common type before concatenating.",
                                ));
                                Ty::Unknown
                            }
                        }
                        (Ty::Unknown, t) | (t, Ty::Unknown) => t,
                        (a, b) => {
                            self.diagnostics.push(Diagnostic::error(
                                "E0301",
                                format!("Cannot add {} and {}", a.display(), b.display()),
                                &self.file,
                                expr.span,
                                "Use '+' on matching numeric, Text, or List values.",
                                "Convert operands to compatible types (e.g., string interpolation \"{a}{b}\").",
                            ));
                            Ty::Unknown
                        }
                    },
                    BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod => {
                        match (lt, rt) {
                            (Ty::Int, Ty::Int) => Ty::Int,
                            (Ty::Float, Ty::Float)
                            | (Ty::Int, Ty::Float)
                            | (Ty::Float, Ty::Int) => Ty::Float,
                            (Ty::Unknown, t) | (t, Ty::Unknown) => t,
                            (a, b) => {
                                self.diagnostics.push(Diagnostic::error(
                                    "E0301",
                                    format!(
                                        "Arithmetic operator cannot combine {} and {}",
                                        a.display(),
                                        b.display()
                                    ),
                                    &self.file,
                                    expr.span,
                                    "Arithmetic requires Int or Float operands.",
                                    "Ensure both sides are numeric.",
                                ));
                                Ty::Unknown
                            }
                        }
                    }
                    BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => {
                        let ok = matches!(
                            (&lt, &rt),
                            (Ty::Int, Ty::Int)
                                | (Ty::Float, Ty::Float)
                                | (Ty::Int, Ty::Float)
                                | (Ty::Float, Ty::Int)
                                | (Ty::Text, Ty::Text)
                                | (Ty::Unknown, _)
                                | (_, Ty::Unknown)
                        );
                        if !ok {
                            self.diagnostics.push(Diagnostic::error(
                                "E0301",
                                format!(
                                    "Cannot compare {} and {} with ordering operator",
                                    lt.display(),
                                    rt.display()
                                ),
                                &self.file,
                                expr.span,
                                "Ordering operators (<, <=, >, >=) require matching numeric or Text operands.",
                                "Convert operands to comparable types before ordering.",
                            ));
                        }
                        Ty::Bool
                    }
                    BinaryOp::In => {
                        let ok = matches!(rt, Ty::List(_) | Ty::Map(_, _) | Ty::Text | Ty::Unknown);
                        if !ok {
                            self.diagnostics.push(Diagnostic::error(
                                "E0301",
                                format!(
                                    "Right-hand side of `in` must be List, Map, or Text, found {}",
                                    rt.display()
                                ),
                                &self.file,
                                right.span,
                                "Membership checks only work on List, Map, or Text values.",
                                "Pass a List, Map, or Text on the right-hand side of `in`.",
                            ));
                        }
                        Ty::Bool
                    }
                    BinaryOp::Eq | BinaryOp::Neq | BinaryOp::Is => Ty::Bool,
                    BinaryOp::And => Ty::Bool,
                    BinaryOp::Or => match lt {
                        // Optional fallback: `email or "default"` unwraps `T?` to `T`!
                        Ty::Optional(inner) => {
                            if inner.is_compatible(&rt) || rt.is_compatible(&inner) {
                                *inner
                            } else {
                                rt
                            }
                        }
                        Ty::None => rt,
                        Ty::Bool => Ty::Bool,
                        Ty::Unknown => {
                            if rt == Ty::Bool {
                                Ty::Bool
                            } else {
                                rt
                            }
                        }
                        other => other,
                    },
                }
            }
            ExprKind::Member { object, field } => {
                // Skip module namespace checks here; handled in Call.
                if let ExprKind::Ident(ns) = &object.kind {
                    if matches!(
                        ns.as_str(),
                        "terminal" | "net" | "files" | "env" | "json" | "math" | "sys"
                    ) {
                        return Ty::Unknown;
                    }
                }
                let obj_ty = self.check_expr(object);
                match obj_ty {
                    Ty::Record(rname) => {
                        if let Some(fields) = self.records.get(&rname) {
                            if let Some((_, fty)) = fields.iter().find(|(n, _)| n == field) {
                                return fty.clone();
                            }
                            self.diagnostics.push(Diagnostic::error(
                                "E0306",
                                format!("Unknown field '{field}' on record '{rname}'"),
                                &self.file,
                                expr.span,
                                format!("Record '{rname}' has no field '{field}'."),
                                "Check the record declaration for valid field names.",
                            ));
                        }
                        Ty::Unknown
                    }
                    Ty::Response => match field.as_str() {
                        "json" => Ty::Json,
                        "body" | "text" => Ty::Text,
                        "status" => Ty::Int,
                        "ok" => Ty::Bool,
                        _ => Ty::Unknown,
                    },
                    Ty::CellError => match field.as_str() {
                        "message" | "kind" => Ty::Text,
                        "attempts" => Ty::Int,
                        _ => Ty::Unknown,
                    },
                    _ => Ty::Unknown,
                }
            }
            ExprKind::Index { object, index } => {
                let obj_ty = self.check_expr(object);
                let idx_ty = self.check_expr(index);
                match obj_ty {
                    Ty::List(inner) => {
                        if idx_ty != Ty::Unknown && idx_ty != Ty::Int {
                            self.diagnostics.push(Diagnostic::error(
                                "E0301",
                                "List index must be Int",
                                &self.file,
                                index.span,
                                format!("Expected Int index, found {}.", idx_ty.display()),
                                "Use an integer index.",
                            ));
                        }
                        *inner
                    }
                    Ty::Map(k, val) => {
                        if idx_ty != Ty::Unknown && *k != Ty::Unknown && !idx_ty.is_compatible(&k) {
                            self.diagnostics.push(Diagnostic::error(
                                "E0301",
                                "Map key type mismatch",
                                &self.file,
                                index.span,
                                format!(
                                    "Expected {} key, found {}.",
                                    k.display(),
                                    idx_ty.display()
                                ),
                                format!("Use a key of type {}.", k.display()),
                            ));
                        }
                        Ty::Optional(val)
                    }
                    Ty::Text => {
                        if idx_ty != Ty::Unknown && idx_ty != Ty::Int {
                            self.diagnostics.push(Diagnostic::error(
                                "E0301",
                                "Text index must be Int",
                                &self.file,
                                index.span,
                                format!("Expected Int index, found {}.", idx_ty.display()),
                                "Use an integer index.",
                            ));
                        }
                        Ty::Text
                    }
                    Ty::Unknown | Ty::Json => Ty::Unknown,
                    other => {
                        self.diagnostics.push(Diagnostic::error(
                            "E0301",
                            format!("Type {} is not indexable", other.display()),
                            &self.file,
                            expr.span,
                            "Only List, Map, Text, and Json values can be indexed.",
                            "Remove the indexing operator or index a collection.",
                        ));
                        Ty::Unknown
                    }
                }
            }
            ExprKind::Call { callee, args } => self.check_call(callee, args, expr.span),
            ExprKind::When { subject, arms } => {
                let subj_ty = self.check_expr(subject);
                self.check_when(&subj_ty, arms, expr.span)
            }
            ExprKind::Cell { allow, body, .. } => {
                let enclosing_cell_caps = self.cap_stack.iter().rev().find_map(|ctx| match ctx {
                    CapContext::Cell { caps } => Some(caps.clone()),
                    _ => None,
                });
                let enclosing_fn = self.cap_stack.iter().rev().find_map(|ctx| match ctx {
                    CapContext::Function { name, caps, .. } => Some((name.clone(), caps.clone())),
                    _ => None,
                });
                for c in allow {
                    if !self.policy.permits(c.cap) {
                        self.diagnostics.push(Diagnostic::error(
                            "E0402",
                            format!("Capability '{}' denied by vard.toml", c.cap.as_str()),
                            &self.file,
                            c.span,
                            format!(
                                "Cell requests '{}', which is blocked by the package manifest.",
                                c.cap.as_str()
                            ),
                            format!(
                                "Add \"{}\" to `[capabilities] allow = [...]` in vard.toml.",
                                c.cap.as_str()
                            ),
                        ));
                    } else if enclosing_cell_caps
                        .as_ref()
                        .is_some_and(|parent_caps| !parent_caps.contains(&c.cap))
                    {
                        self.diagnostics.push(Diagnostic::error(
                            "E0405",
                            "Nested cell exceeds enclosing cell capabilities",
                            &self.file,
                            c.span,
                            format!(
                                "Nested cell requests '{}', which is not allowed by the enclosing cell.",
                                c.cap.as_str()
                            ),
                            format!(
                                "Remove '{}' from the inner cell or add it to the enclosing `cell allow [...]`.",
                                c.cap.as_str()
                            ),
                        ));
                    } else if let Some((fn_name, fn_caps)) = &enclosing_fn {
                        if !fn_caps.contains(&c.cap) {
                            self.diagnostics.push(Diagnostic::error(
                                "E0403",
                                "Cell exceeds enclosing function capabilities",
                                &self.file,
                                c.span,
                                format!(
                                    "Cell requests '{}', which is not declared in function '{}' `needs`.",
                                    c.cap.as_str(),
                                    fn_name
                                ),
                                format!(
                                    "A cell cannot escalate beyond its enclosing function's `needs`; add 'needs {}' to function '{fn_name}' or remove '{}' from `cell allow [...]`.",
                                    c.cap.as_str(),
                                    c.cap.as_str()
                                ),
                            ));
                        }
                    }
                }
                let caps: BTreeSet<Capability> = allow.iter().map(|c| c.cap).collect();
                self.push_scope();
                self.cap_stack.push(CapContext::Cell { caps });
                let body_ty = self.check_block(body);
                self.cap_stack.pop();
                self.pop_scope();
                Ty::Result(Box::new(body_ty), Box::new(Ty::CellError))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_arguments)]
    fn check_constructor_or_fn_args(
        &mut self,
        kind_label: &str,
        callee_name: &str,
        fields: &[(String, Ty, bool)], // (name, ty, optional_or_has_default)
        args: &[CallArg],
        arg_tys: &[Ty],
        span: Span,
        forbid_mixed: bool,
        unknown_code: &str,
        unknown_label: &str,
    ) {
        let has_positional = args.iter().any(|a| a.name.is_none());
        let has_named = args.iter().any(|a| a.name.is_some());
        if forbid_mixed && has_positional && has_named {
            self.diagnostics.push(Diagnostic::error(
                "E0201",
                format!("Cannot mix positional and named arguments in {kind_label} '{callee_name}'"),
                &self.file,
                span,
                "Use either all positional arguments or all named arguments.",
                format!("Pass all fields by name or all fields positionally to '{callee_name}'."),
            ));
        }

        let mut bound_indices: BTreeSet<usize> = BTreeSet::new();
        let mut seen_names: BTreeSet<String> = BTreeSet::new();
        let mut extra_positional = false;

        for (idx, arg) in args.iter().enumerate() {
            let aty = &arg_tys[idx];
            if let Some(aname) = &arg.name {
                if !seen_names.insert(aname.clone()) {
                    self.diagnostics.push(Diagnostic::error(
                        "E0305",
                        format!("Duplicate {unknown_label} '{aname}' in {kind_label} '{callee_name}'"),
                        &self.file,
                        arg.span,
                        format!("'{aname}' was provided more than once."),
                        format!("Remove the duplicate '{aname}' argument."),
                    ));
                    continue;
                }
                if let Some((fidx, (fname, fty, _))) = fields
                    .iter()
                    .enumerate()
                    .find(|(_, (n, _, _))| n == aname)
                {
                    if !bound_indices.insert(fidx) {
                        self.diagnostics.push(Diagnostic::error(
                            "E0305",
                            format!(
                                "{unknown_label} '{aname}' provided both positionally and by name in {kind_label} '{callee_name}'"
                            ),
                            &self.file,
                            arg.span,
                            format!("'{aname}' was already bound by a positional argument."),
                            format!("Remove either the positional argument or `{aname}: ...`."),
                        ));
                    } else if *fty != Ty::Unknown && *aty != Ty::Unknown && !aty.is_compatible(fty) {
                        self.diagnostics.push(Diagnostic::error(
                            "E0301",
                            format!("Argument type mismatch for {unknown_label} '{fname}' in '{callee_name}'"),
                            &self.file,
                            arg.value.span,
                            format!("Expected {}, found {}.", fty.display(), aty.display()),
                            format!("Pass a value of type {} for '{fname}'.", fty.display()),
                        ));
                    }
                } else {
                    self.diagnostics.push(Diagnostic::error(
                        unknown_code,
                        format!("Unknown {unknown_label} '{aname}' in {kind_label} '{callee_name}'"),
                        &self.file,
                        arg.span,
                        format!("{kind_label} '{callee_name}' does not have a {unknown_label} named '{aname}'."),
                        format!("Check the declaration of '{callee_name}' for valid names."),
                    ));
                }
            } else if let Some((fname, fty, _)) = fields.get(idx) {
                bound_indices.insert(idx);
                if *fty != Ty::Unknown && *aty != Ty::Unknown && !aty.is_compatible(fty) {
                    self.diagnostics.push(Diagnostic::error(
                        "E0301",
                        format!("Argument type mismatch for {unknown_label} '{fname}' in '{callee_name}'"),
                        &self.file,
                        arg.value.span,
                        format!("Expected {}, found {}.", fty.display(), aty.display()),
                        format!("Pass a value of type {} for '{fname}'.", fty.display()),
                    ));
                }
            } else {
                extra_positional = true;
            }
        }

        if extra_positional {
            self.diagnostics.push(Diagnostic::error(
                "E0305",
                format!("Too many arguments for {kind_label} '{callee_name}'"),
                &self.file,
                span,
                format!(
                    "Expected at most {} argument(s), got {}.",
                    fields.len(),
                    args.len()
                ),
                "Remove extra arguments.",
            ));
        }

        for (idx, (fname, fty, is_optional)) in fields.iter().enumerate() {
            if !*is_optional && !bound_indices.contains(&idx) {
                self.diagnostics.push(Diagnostic::error(
                    "E0305",
                    format!("Missing {unknown_label} '{fname}' in {kind_label} '{callee_name}'"),
                    &self.file,
                    span,
                    format!(
                        "Required {unknown_label} '{fname}: {}' was not provided.",
                        fty.display()
                    ),
                    format!("Provide '{fname}' when calling '{callee_name}'."),
                ));
            }
        }
    }

    fn check_call(&mut self, callee: &Expr, args: &[CallArg], span: Span) -> Ty {
        let mut seen_named = false;
        for arg in args {
            if arg.name.is_some() {
                seen_named = true;
            } else if seen_named {
                self.diagnostics.push(Diagnostic::error(
                    "E0201",
                    "Positional argument after named argument",
                    &self.file,
                    arg.value.span,
                    "Positional arguments must appear before named arguments.",
                    "Move positional arguments before named arguments or name all trailing arguments.",
                ));
            }
        }
        // Module function call: `net.get(...)`, `files.read(...)`, `terminal.print(...)`, etc.
        if let ExprKind::Member { object, field } = &callee.kind {
            if let ExprKind::Ident(ns) = &object.kind {
                if self.lookup(ns).is_none() {
                    let arg_tys: Vec<Ty> = args.iter().map(|a| self.check_expr(&a.value)).collect();
                    match (ns.as_str(), field.as_str()) {
                        ("terminal", "print") | ("terminal", "eprint") => return Ty::Unit,
                        ("net", "get") | ("net", "post") | ("net", "request") => {
                            self.require_capability(
                                Capability::Net,
                                span,
                                &format!("Call to 'net.{field}'"),
                            );
                            let url_index = if field == "request" { 1 } else { 0 };
                            self.check_url_policy(args, url_index, span);
                            return Ty::Response;
                        }
                        ("files", "read") => {
                            self.require_capability(
                                Capability::FilesRead,
                                span,
                                "Call to 'files.read'",
                            );
                            self.check_path_policy(Capability::FilesRead, args, span);
                            return Ty::Text;
                        }
                        ("files", "exists") => {
                            self.require_capability(
                                Capability::FilesRead,
                                span,
                                "Call to 'files.exists'",
                            );
                            self.check_path_policy(Capability::FilesRead, args, span);
                            return Ty::Bool;
                        }
                        ("files", "list") => {
                            self.require_capability(
                                Capability::FilesRead,
                                span,
                                "Call to 'files.list'",
                            );
                            self.check_path_policy(Capability::FilesRead, args, span);
                            return Ty::List(Box::new(Ty::Text));
                        }
                        ("files", "write") | ("files", "append") | ("files", "delete") => {
                            self.require_capability(
                                Capability::FilesWrite,
                                span,
                                &format!("Call to 'files.{field}'"),
                            );
                            self.check_path_policy_inner(
                                Capability::FilesWrite,
                                args,
                                span,
                                field == "delete",
                            );
                            return Ty::Unit;
                        }
                        ("env", "get") => {
                            self.require_capability(Capability::Env, span, "Call to 'env.get'");
                            return Ty::Optional(Box::new(Ty::Text));
                        }
                        ("env", "has") => {
                            self.require_capability(Capability::Env, span, "Call to 'env.has'");
                            return Ty::Bool;
                        }
                        ("env", "keys") => {
                            self.require_capability(Capability::Env, span, "Call to 'env.keys'");
                            return Ty::List(Box::new(Ty::Text));
                        }
                        ("json", "parse") => return Ty::Json,
                        ("math", "abs") => {
                            return arg_tys.first().cloned().unwrap_or(Ty::Float);
                        }
                        ("math", "floor") | ("math", "ceil") => return Ty::Int,
                        ("math", "sqrt") => return Ty::Float,
                        ("math", "min") | ("math", "max") => {
                            return arg_tys.first().cloned().unwrap_or(Ty::Float);
                        }
                        ("sys", "panic") => return Ty::Unknown,
                        ("sys", "sleep") => return Ty::Unit,
                        _ => {}
                    }
                }
            }

            // Method call on an object value
            let obj_ty = self.check_expr(object);
            for a in args {
                let _ = self.check_expr(&a.value);
            }
            return match (&obj_ty, field.as_str()) {
                (Ty::Json, "get_int") => Ty::Int,
                (Ty::Json, "get_float") => Ty::Float,
                (Ty::Json, "get_text") => Ty::Text,
                (Ty::Json, "get_bool") => Ty::Bool,
                (Ty::Json, "has") => Ty::Bool,
                (Ty::Text, "len") | (Ty::List(_), "len") | (Ty::Map(_, _), "len") => Ty::Int,
                (Ty::Text, "upper")
                | (Ty::Text, "lower")
                | (Ty::Text, "trim")
                | (Ty::Text, "replace") => Ty::Text,
                (Ty::Text, "split") => Ty::List(Box::new(Ty::Text)),
                (Ty::Text, "contains")
                | (Ty::Text, "starts_with")
                | (Ty::Text, "ends_with")
                | (Ty::List(_), "contains")
                | (Ty::Map(_, _), "contains") => Ty::Bool,
                (Ty::List(_), "join") => Ty::Text,
                (_, "to_text") => Ty::Text,
                (_, "to_int") => Ty::Int,
                (_, "to_float") => Ty::Float,
                _ => Ty::Unknown,
            };
        }

        // Direct call: user function, record constructor, choice variant, or builtin.
        let call_arg_tys: Vec<Ty> = args.iter().map(|a| self.check_expr(&a.value)).collect();

        if let ExprKind::Ident(name) = &callee.kind {
            // Builtins
            match name.as_str() {
                "print" => return Ty::Unit,
                "len" => return Ty::Int,
                "text" => return Ty::Text,
                "int" => return Ty::Int,
                "float" => return Ty::Float,
                "range" => return Ty::List(Box::new(Ty::Int)),
                "Ok" => return Ty::Result(Box::new(Ty::Unknown), Box::new(Ty::CellError)),
                "Broken" => return Ty::Result(Box::new(Ty::Unknown), Box::new(Ty::CellError)),
                "CellError" => return Ty::CellError,
                _ => {}
            }

            // Record constructor
            if let Some(fields) = self.records.get(name).cloned() {
                let spec: Vec<(String, Ty, bool)> = fields
                    .into_iter()
                    .map(|(n, ty)| {
                        let opt = matches!(ty, Ty::Optional(_));
                        (n, ty, opt)
                    })
                    .collect();
                self.check_constructor_or_fn_args(
                    "record",
                    name,
                    &spec,
                    args,
                    &call_arg_tys,
                    span,
                    true,
                    "E0306",
                    "field",
                );
                return Ty::Record(name.clone());
            }

            // Choice variant constructor
            if let Some((choice_name, fields)) = self.variants.get(name).cloned() {
                let spec: Vec<(String, Ty, bool)> = fields
                    .into_iter()
                    .map(|(n, ty)| (n, ty, false))
                    .collect();
                self.check_constructor_or_fn_args(
                    "variant",
                    name,
                    &spec,
                    args,
                    &call_arg_tys,
                    span,
                    false,
                    "E0306",
                    "field",
                );
                return Ty::Choice(choice_name);
            }

            // User-defined function
            if let Some(sig) = self.functions.get(name).cloned() {
                self.check_constructor_or_fn_args(
                    "function",
                    name,
                    &sig.params,
                    args,
                    &call_arg_tys,
                    span,
                    false,
                    "E0306",
                    "parameter",
                );
                // Check capability requirements!
                for cap in sig.needs {
                    self.require_capability(cap, span, &format!("Function '{name}'"));
                }
                return sig.return_type;
            }

            if let Some(existing) = self.lookup(name) {
                self.diagnostics.push(Diagnostic::error(
                    "E0301",
                    format!("'{name}' of type {} is not callable", existing.ty.display()),
                    &self.file,
                    callee.span,
                    "Only functions, methods, record constructors, and choice variants can be called.",
                    "Remove the call parentheses or call a function name.",
                ));
                return Ty::Unknown;
            }

            self.diagnostics.push(Diagnostic::error(
                "E0302",
                format!("Undefined function '{name}'"),
                &self.file,
                callee.span,
                format!("No function, record, or variant named '{name}' is defined."),
                "Check the name or define the function before calling it.",
            ));
            return Ty::Unknown;
        }

        // Non-identifier, non-member callee (e.g., `arr[0]()`, `(1 + 2)()`)
        let _ = self.check_expr(callee);
        self.diagnostics.push(Diagnostic::error(
            "E0301",
            "Expression is not callable",
            &self.file,
            callee.span,
            "Only functions, methods, record constructors, and choice variants can be called.",
            "Call a named function, method, record, or variant directly.",
        ));
        Ty::Unknown
    }

    fn check_when(&mut self, subj_ty: &Ty, arms: &[WhenArm], span: Span) -> Ty {
        let mut has_wildcard = false;
        let mut covered_variants: BTreeSet<String> = BTreeSet::new();
        let mut covered_bools: BTreeSet<bool> = BTreeSet::new();
        let mut covered_none = false;
        let mut result_ty = Ty::Unknown;

        let match_ty = match subj_ty {
            Ty::Optional(inner) => inner.as_ref(),
            other => other,
        };

        for arm in arms {
            self.push_scope();
            match &arm.pattern.kind {
                PatternKind::Wildcard => {
                    has_wildcard = true;
                }
                PatternKind::Ident(b) => {
                    has_wildcard = true;
                    self.define(b.clone(), subj_ty.clone(), false);
                }
                PatternKind::None => {
                    covered_none = true;
                }
                PatternKind::Bool(b) => {
                    if matches!(match_ty, Ty::Bool | Ty::Unknown) {
                        covered_bools.insert(*b);
                    }
                }
                PatternKind::Variant { name, bindings } => {
                    if name == "Ok" || name == "Broken" {
                        if !matches!(match_ty, Ty::Result(_, _) | Ty::Unknown) {
                            self.diagnostics.push(Diagnostic::error(
                                "E0301",
                                format!(
                                    "Pattern '{name}' can only match Result values, found {}",
                                    subj_ty.display()
                                ),
                                &self.file,
                                arm.pattern.span,
                                "The `Ok` and `Broken` patterns match cell Result values.",
                                "Use a pattern matching the subject's type or a wildcard `_:` arm.",
                            ));
                        } else {
                            covered_variants.insert(name.clone());
                        }
                        if bindings.len() != 1 {
                            self.diagnostics.push(Diagnostic::error(
                                "E0305",
                                format!(
                                    "Pattern '{name}' expects 1 binding, got {}",
                                    bindings.len()
                                ),
                                &self.file,
                                arm.pattern.span,
                                format!("Use `{name}(value):` to bind the payload."),
                                format!("Provide exactly 1 binding in `{name}(...)`."),
                            ));
                        }
                        if let Some(b) = bindings.first() {
                            let bty = if name == "Ok" {
                                match match_ty {
                                    Ty::Result(ok, _) => *ok.clone(),
                                    _ => Ty::Unknown,
                                }
                            } else {
                                Ty::CellError
                            };
                            self.define(b.clone(), bty, false);
                        }
                    } else if let Some((choice_name, fields)) = self.variants.get(name).cloned() {
                        match match_ty {
                            Ty::Choice(expected_choice) if expected_choice != &choice_name => {
                                self.diagnostics.push(Diagnostic::error(
                                    "E0301",
                                    format!(
                                        "Variant '{name}' belongs to choice '{choice_name}', not '{expected_choice}'"
                                    ),
                                    &self.file,
                                    arm.pattern.span,
                                    format!(
                                        "Subject has choice type '{expected_choice}', which does not contain '{name}'."
                                    ),
                                    format!("Use a variant of '{expected_choice}'."),
                                ));
                            }
                            Ty::Choice(_) | Ty::Unknown => {
                                covered_variants.insert(name.clone());
                            }
                            other => {
                                self.diagnostics.push(Diagnostic::error(
                                    "E0301",
                                    format!(
                                        "Variant pattern '{name}' cannot match type {}",
                                        other.display()
                                    ),
                                    &self.file,
                                    arm.pattern.span,
                                    format!("Variant '{name}' belongs to choice '{choice_name}'."),
                                    "Use a pattern compatible with the subject type.",
                                ));
                            }
                        }
                        if bindings.len() != fields.len() {
                            self.diagnostics.push(Diagnostic::error(
                                "E0305",
                                format!(
                                    "Variant pattern '{name}' expects {} binding(s), got {}",
                                    fields.len(),
                                    bindings.len()
                                ),
                                &self.file,
                                arm.pattern.span,
                                "The number of bindings must match the variant's field count.",
                                format!(
                                    "Bind all {} field(s) of variant '{name}'.",
                                    fields.len()
                                ),
                            ));
                        }
                        for (idx, b) in bindings.iter().enumerate() {
                            let bty = fields
                                .get(idx)
                                .map(|(_, t)| t.clone())
                                .unwrap_or(Ty::Unknown);
                            self.define(b.clone(), bty, false);
                        }
                    } else {
                        self.diagnostics.push(Diagnostic::error(
                            "E0306",
                            format!("Unknown variant '{name}' in 'when' pattern"),
                            &self.file,
                            arm.pattern.span,
                            format!("No variant named '{name}' is declared."),
                            "Check the variant name or use a lowercase binding / `_:` wildcard.",
                        ));
                        for b in bindings {
                            self.define(b.clone(), Ty::Unknown, false);
                        }
                    }
                }
                PatternKind::Int(_) | PatternKind::Float(_) | PatternKind::Text(_) => {}
            }
            let arm_ty = self.check_block(&arm.body);
            if result_ty == Ty::Unknown {
                result_ty = arm_ty;
            } else if arm_ty != Ty::Unknown && result_ty != Ty::Unit && arm_ty != Ty::Unit {
                if let Some(unified) = self.unify_types(&result_ty, &arm_ty) {
                    result_ty = unified;
                } else {
                    self.diagnostics.push(Diagnostic::error(
                        "E0301",
                        "Incompatible 'when' arm types",
                        &self.file,
                        arm.pattern.span,
                        format!(
                            "This arm evaluates to {}, expected {}.",
                            arm_ty.display(),
                            result_ty.display()
                        ),
                        "Return compatible types from all arms of a `when` expression.",
                    ));
                }
            }
            self.pop_scope();
        }

        // Exhaustiveness checking!
        if !has_wildcard {
            match subj_ty {
                Ty::Choice(cname) => {
                    if let Some(vars) = self.choices.get(cname) {
                        let missing: Vec<String> = vars
                            .iter()
                            .filter(|(vn, _)| !covered_variants.contains(vn))
                            .map(|(vn, _)| vn.clone())
                            .collect();
                        if !missing.is_empty() {
                            self.diagnostics.push(Diagnostic::error(
                                "E0304",
                                format!("Non-exhaustive 'when' match on choice '{cname}'"),
                                &self.file,
                                span,
                                format!("Missing variant(s): {}.", missing.join(", ")),
                                "Add arms for all missing variants or add a wildcard `_:` arm.",
                            ));
                        }
                    }
                }
                Ty::Result(_, _) => {
                    let mut missing = Vec::new();
                    if !covered_variants.contains("Ok") {
                        missing.push("Ok");
                    }
                    if !covered_variants.contains("Broken") {
                        missing.push("Broken");
                    }
                    if !missing.is_empty() {
                        self.diagnostics.push(Diagnostic::error(
                            "E0304",
                            "Non-exhaustive 'when' match on cell Result",
                            &self.file,
                            span,
                            format!("Missing arm(s): {}.", missing.join(", ")),
                            "Handle both `Ok(value):` and `Broken(err):` arms.",
                        ));
                    }
                }
                Ty::Bool => {
                    if !(covered_bools.contains(&true) && covered_bools.contains(&false)) {
                        self.diagnostics.push(Diagnostic::error(
                            "E0304",
                            "Non-exhaustive 'when' match on Bool",
                            &self.file,
                            span,
                            "Both `true` and `false` must be handled.",
                            "Add the missing boolean arm or a wildcard `_:` arm.",
                        ));
                    }
                }
                Ty::Optional(inner) => {
                    let mut missing: Vec<String> = Vec::new();
                    if !covered_none {
                        missing.push("none".to_string());
                    }
                    match inner.as_ref() {
                        Ty::Bool => {
                            if !covered_bools.contains(&true) {
                                missing.push("true".to_string());
                            }
                            if !covered_bools.contains(&false) {
                                missing.push("false".to_string());
                            }
                        }
                        Ty::Choice(cname) => {
                            if let Some(vars) = self.choices.get(cname) {
                                for (vn, _) in vars {
                                    if !covered_variants.contains(vn) {
                                        missing.push(vn.clone());
                                    }
                                }
                            }
                        }
                        Ty::Result(_, _) => {
                            if !covered_variants.contains("Ok") {
                                missing.push("Ok".to_string());
                            }
                            if !covered_variants.contains("Broken") {
                                missing.push("Broken".to_string());
                            }
                        }
                        Ty::None | Ty::Unit => {}
                        _ => {
                            missing.push("non-none values".to_string());
                        }
                    }
                    if !missing.is_empty() {
                        self.diagnostics.push(Diagnostic::error(
                            "E0304",
                            "Non-exhaustive 'when' match on optional value",
                            &self.file,
                            span,
                            format!("Missing case(s): {}.", missing.join(", ")),
                            "Handle both `none:` and all non-`none` cases (or add a wildcard `_:` arm).",
                        ));
                    }
                }
                Ty::None => {
                    if !covered_none {
                        self.diagnostics.push(Diagnostic::error(
                            "E0304",
                            "Non-exhaustive 'when' match on none",
                            &self.file,
                            span,
                            "The `none` case is not covered.",
                            "Add a `none:` arm or a wildcard `_:` arm.",
                        ));
                    }
                }
                Ty::Int
                | Ty::Float
                | Ty::Text
                | Ty::Record(_)
                | Ty::Json
                | Ty::List(_)
                | Ty::Map(_, _)
                | Ty::Unit
                | Ty::Response
                | Ty::CellError
                | Ty::Unknown => {
                    self.diagnostics.push(Diagnostic::error(
                        "E0304",
                        format!("Non-exhaustive 'when' match on {}", subj_ty.display()),
                        &self.file,
                        span,
                        format!(
                            "Matching type {} requires a catch-all arm.",
                            subj_ty.display()
                        ),
                        "Add a wildcard `_:` arm to handle all remaining values.",
                    ));
                }
            }
        }

        result_ty
    }
}
