use crate::ast::*;
use crate::diagnostics::{Diagnostic, Span, SuggestedFix};
use crate::manifest::{extract_url_host, CapabilityPolicy};
use std::collections::{BTreeMap, BTreeSet, HashMap};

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
        loop_depth: 0,
        current_return: None,
        diagnostics: Vec::new(),
    };
    checker.collect_declarations(program);
    checker.check_program(program);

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
    loop_depth: usize,
    current_return: Option<Ty>,
    diagnostics: Vec<Diagnostic>,
}

impl Checker {
    fn resolve_type(&self, te: &TypeExpr) -> Ty {
        match te {
            TypeExpr::Unit => Ty::Unit,
            TypeExpr::Optional(inner) => Ty::Optional(Box::new(self.resolve_type(inner))),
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
                    let inner = args.first().map(|a| self.resolve_type(a)).unwrap_or(Ty::Unknown);
                    Ty::List(Box::new(inner))
                }
                "Map" => {
                    let k = args.first().map(|a| self.resolve_type(a)).unwrap_or(Ty::Unknown);
                    let v = args.get(1).map(|a| self.resolve_type(a)).unwrap_or(Ty::Unknown);
                    Ty::Map(Box::new(k), Box::new(v))
                }
                "Result" => {
                    let ok = args.first().map(|a| self.resolve_type(a)).unwrap_or(Ty::Unknown);
                    let err = args.get(1).map(|a| self.resolve_type(a)).unwrap_or(Ty::CellError);
                    Ty::Result(Box::new(ok), Box::new(err))
                }
                _ => Ty::Unknown,
            },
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

        // Second pass: resolve field types & variants.
        for item in &program.items {
            match item {
                Item::RecordDecl(r) => {
                    let fields: Vec<(String, Ty)> = r
                        .fields
                        .iter()
                        .map(|f| (f.name.clone(), self.resolve_type(&f.type_ann)))
                        .collect();
                    self.records.insert(r.name.clone(), fields);
                }
                Item::ChoiceDecl(c) => {
                    let mut vars = Vec::new();
                    for v in &c.variants {
                        let fields: Vec<(String, Ty)> = v
                            .fields
                            .iter()
                            .map(|f| (f.name.clone(), self.resolve_type(&f.type_ann)))
                            .collect();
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
        match te {
            TypeExpr::Unit => {}
            TypeExpr::Optional(inner) => self.validate_type_expr(inner, span),
            TypeExpr::Named(name) => {
                let known = matches!(
                    name.as_str(),
                    "Int" | "Float" | "Text" | "Bool" | "Unit" | "List" | "Map" | "Json" | "Response" | "CellError"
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
                if !matches!(name.as_str(), "List" | "Map" | "Result") {
                    self.diagnostics.push(Diagnostic::error(
                        "E0302",
                        format!("Unknown generic type '{name}'"),
                        &self.file,
                        span,
                        format!("Generic type '{name}' is not supported."),
                        "Use List[T], Map[K, V], or Result[T, E].",
                    ));
                }
                for a in args {
                    self.validate_type_expr(a, span);
                }
            }
        }
    }

    fn check_program(&mut self, program: &Program) {
        // Verify `import` declarations against manifest capability policy bounds
        for item in &program.items {
            if let Item::Import { module, span } = item {
                let has_drive_prefix = module.as_bytes().len() >= 2
                    && module.as_bytes()[0].is_ascii_alphabetic()
                    && module.as_bytes()[1] == b':';
                let unsafe_import = module.is_empty()
                    || module.contains("..")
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
        // Check function bodies.
        for item in &program.items {
            if let Item::FnDecl(f) = item {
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

    fn check_fn_decl(&mut self, f: &FnDecl) {
        self.push_scope();
        for p in &f.params {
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
            self.define(p.name.clone(), pty, false);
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
            // Skip error if the last statement is a return (already checked) or an if with returns
            let last_is_control = matches!(
                f.body.last().map(|s| &s.kind),
                Some(StmtKind::Return(_))
                    | Some(StmtKind::If {
                        else_body: Some(_),
                        ..
                    })
            );
            if !last_is_control {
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
                            } else if *op == AssignOp::Assign
                                && !vty.is_compatible(&existing.ty)
                            {
                                self.diagnostics.push(Diagnostic::error(
                                    "E0301",
                                    format!("Type mismatch assigning to '{name}'"),
                                    &self.file,
                                    value.span,
                                    format!(
                                        "Variable '{name}' has type {}, cannot assign {}.",
                                        existing.ty.display(),
                                        vty.display()
                                    ),
                                    format!("Assign a value of type {}.", existing.ty.display()),
                                ));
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
                        if let ExprKind::Ident(name) = &object.kind {
                            if let Some(existing) = self.lookup(name) {
                                if !existing.mutable {
                                    self.diagnostics.push(Diagnostic::error(
                                        "E0303",
                                        format!("Cannot mutate index of immutable binding '{name}'"),
                                        &self.file,
                                        stmt.span,
                                        format!("'{name}' is immutable by default in Vard."),
                                        format!("Declare it as mutable with `var {name} = ...` before mutating elements."),
                                    ));
                                }
                            }
                        }
                        let _ = self.check_expr(object);
                        let _ = self.check_expr(index);
                    }
                    AssignTarget::Member { object, field } => {
                        let obj_ty = self.check_expr(object);
                        if let Ty::Record(rname) = obj_ty {
                            if let Some(fields) = self.records.get(&rname) {
                                if !fields.iter().any(|(n, _)| n == field) {
                                    self.diagnostics.push(Diagnostic::error(
                                        "E0306",
                                        format!("Unknown field '{field}' on record '{rname}'"),
                                        &self.file,
                                        stmt.span,
                                        format!("Record '{rname}' has no field named '{field}'."),
                                        "Check the record definition for valid field names.",
                                    ));
                                }
                            }
                        }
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
                let mut result = self.check_block(then_body);
                self.pop_scope();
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
                    let _ = self.check_block(eb);
                    self.pop_scope();
                }
                if let Some(eb) = else_body {
                    self.push_scope();
                    let ety = self.check_block(eb);
                    self.pop_scope();
                    if result == Ty::Unit {
                        result = ety;
                    }
                } else {
                    result = Ty::Unit;
                }
                result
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
                format!("{action_desc} requires '{}' capability, which is blocked by vard.toml.", cap.as_str()),
                format!("Add \"{}\" to `[capabilities] allow = [...]` in vard.toml.", cap.as_str()),
            ));
            return;
        }

        let ctx = self.cap_stack.last().cloned().unwrap_or(CapContext::TopLevel);
        match ctx {
            CapContext::Function {
                name,
                caps,
                header_colon_pos,
                needs_meta,
            } => {
                if !caps.contains(&cap) {
                    let fix = if let Some(meta) = needs_meta {
                        let replacement = if !meta.non_empty {
                            cap.as_str().to_string()
                        } else if meta.trailing_comma {
                            format!(" {}", cap.as_str())
                        } else {
                            format!(", {}", cap.as_str())
                        };
                        SuggestedFix {
                            start: meta.insert_pos,
                            end: meta.insert_pos,
                            replacement,
                            description: format!("Add '{}' to `needs` clause of '{name}'", cap.as_str()),
                        }
                    } else {
                        SuggestedFix {
                            start: header_colon_pos,
                            end: header_colon_pos,
                            replacement: format!(" needs {}", cap.as_str()),
                            description: format!("Add `needs {}` to function '{name}'", cap.as_str()),
                        }
                    };
                    self.diagnostics.push(
                        Diagnostic::error(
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
                        )
                        .with_fix(fix),
                    );
                }
            }
            CapContext::Cell { caps, .. } => {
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
                        format!("Add '{}' to the enclosing `cell allow [...]` list.", cap.as_str()),
                    ));
                }
            }
            CapContext::TopLevel => {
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
    }

    fn check_url_policy(&mut self, args: &[CallArg], span: Span) {
        if !self.policy.net_host_restricted {
            return;
        }
        if let Some(first) = args.first() {
            if let ExprKind::Text(url) = &first.value.kind {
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
                            format!("Add \"net:{host}\" to `allow` in vard.toml if this host is trusted."),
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
                        format!("Manifest restricts '{}' paths and '{p}' is outside allowed roots.", cap.as_str()),
                        format!("Add an allowed directory root such as \"{}:./data\" in vard.toml.", cap.as_str()),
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
                }
                // Known module namespaces
                if matches!(
                    name.as_str(),
                    "terminal" | "net" | "files" | "env" | "json" | "math" | "sys"
                ) {
                    return Ty::Unknown;
                }
                if self.functions.contains_key(name) || self.records.contains_key(name) {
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
                let mut elem_ty = Ty::Unknown;
                for item in items {
                    let t = self.check_expr(item);
                    if elem_ty == Ty::Unknown {
                        elem_ty = t;
                    }
                }
                Ty::List(Box::new(elem_ty))
            }
            ExprKind::Map(entries) => {
                let mut kty = Ty::Unknown;
                let mut vty = Ty::Unknown;
                for (k, v) in entries {
                    let kt = self.check_expr(k);
                    let vt = self.check_expr(v);
                    if kty == Ty::Unknown {
                        kty = kt;
                    }
                    if vty == Ty::Unknown {
                        vty = vt;
                    }
                }
                Ty::Map(Box::new(kty), Box::new(vty))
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
                        (Ty::List(a), Ty::List(_)) => Ty::List(a),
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
                    BinaryOp::Eq
                    | BinaryOp::Neq
                    | BinaryOp::Lt
                    | BinaryOp::Le
                    | BinaryOp::Gt
                    | BinaryOp::Ge
                    | BinaryOp::In
                    | BinaryOp::Is => Ty::Bool,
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
                let _ = self.check_expr(index);
                match obj_ty {
                    Ty::List(inner) => *inner,
                    Ty::Map(_, val) => Ty::Optional(val),
                    Ty::Text => Ty::Text,
                    _ => Ty::Unknown,
                }
            }
            ExprKind::Call { callee, args } => self.check_call(callee, args, expr.span),
            ExprKind::When { subject, arms } => {
                let subj_ty = self.check_expr(subject);
                self.check_when(&subj_ty, arms, expr.span)
            }
            ExprKind::Cell {
                allow,
                body,
                ..
            } => {
                let enclosing_cell_caps = self.cap_stack.iter().rev().find_map(|ctx| match ctx {
                    CapContext::Cell { caps } => Some(caps),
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
                    } else if let Some(parent_caps) = enclosing_cell_caps {
                        if !parent_caps.contains(&c.cap) {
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
                            self.check_url_policy(args, span);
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
                            self.require_capability(
                                Capability::Env,
                                span,
                                "Call to 'env.get'",
                            );
                            return Ty::Optional(Box::new(Ty::Text));
                        }
                        ("env", "has") => {
                            self.require_capability(
                                Capability::Env,
                                span,
                                "Call to 'env.has'",
                            );
                            return Ty::Bool;
                        }
                        ("env", "keys") => {
                            self.require_capability(
                                Capability::Env,
                                span,
                                "Call to 'env.keys'",
                            );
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
                let has_named = args.iter().any(|a| a.name.is_some());
                if has_named {
                    for a in args {
                        if let Some(aname) = &a.name {
                            if !fields.iter().any(|(fn_, _)| fn_ == aname) {
                                self.diagnostics.push(Diagnostic::error(
                                    "E0306",
                                    format!("Unknown field '{aname}' in record '{name}'"),
                                    &self.file,
                                    a.span,
                                    format!("Record '{name}' does not have a field named '{aname}'."),
                                    "Use only declared field names when constructing this record.",
                                ));
                            }
                        }
                    }
                    for (fname, fty) in &fields {
                        let supplied = args.iter().any(|a| a.name.as_deref() == Some(fname));
                        if !supplied && !matches!(fty, Ty::Optional(_)) {
                            self.diagnostics.push(Diagnostic::error(
                                "E0305",
                                format!("Missing field '{fname}' in record '{name}'"),
                                &self.file,
                                span,
                                format!("Required field '{fname}: {}' was not provided.", fty.display()),
                                format!("Add `{fname}: <value>` to the constructor call."),
                            ));
                        }
                    }
                } else if args.len() > fields.len() {
                    self.diagnostics.push(Diagnostic::error(
                        "E0305",
                        format!("Too many arguments for record '{name}'"),
                        &self.file,
                        span,
                        format!("Expected at most {} fields, got {}.", fields.len(), args.len()),
                        "Remove extra constructor arguments.",
                    ));
                }
                return Ty::Record(name.clone());
            }

            // Choice variant constructor
            if let Some((choice_name, fields)) = self.variants.get(name).cloned() {
                if args.len() != fields.len() {
                    self.diagnostics.push(Diagnostic::error(
                        "E0305",
                        format!("Wrong number of arguments for variant '{name}'"),
                        &self.file,
                        span,
                        format!("Variant '{name}' expects {} argument(s), got {}.", fields.len(), args.len()),
                        "Match the variant payload definition.",
                    ));
                }
                return Ty::Choice(choice_name);
            }

            // User-defined function
            if let Some(sig) = self.functions.get(name).cloned() {
                let required = sig.params.iter().filter(|(_, _, d)| !*d).count();
                if args.len() < required || args.len() > sig.params.len() {
                    self.diagnostics.push(Diagnostic::error(
                        "E0305",
                        format!("Wrong number of arguments calling '{name}'"),
                        &self.file,
                        span,
                        format!(
                            "Function '{name}' expects {}..={} argument(s), got {}.",
                            required,
                            sig.params.len(),
                            args.len()
                        ),
                        "Check the function parameter list.",
                    ));
                }
                // Check argument types against declared parameter types
                for (idx, arg) in args.iter().enumerate() {
                    let aty = &call_arg_tys[idx];
                    let param = if let Some(aname) = &arg.name {
                        sig.params.iter().find(|(pn, _, _)| pn == aname)
                    } else {
                        sig.params.get(idx)
                    };
                    if let Some((pname, pty, _)) = param {
                        if *pty != Ty::Unknown && *aty != Ty::Unknown && !aty.is_compatible(pty) {
                            self.diagnostics.push(Diagnostic::error(
                                "E0301",
                                format!("Argument type mismatch for parameter '{pname}' in '{name}'"),
                                &self.file,
                                arg.value.span,
                                format!(
                                    "Expected {}, found {}.",
                                    pty.display(),
                                    aty.display()
                                ),
                                format!("Pass a value of type {} for '{pname}'.", pty.display()),
                            ));
                        }
                    }
                }
                // Check capability requirements!
                for cap in sig.needs {
                    self.require_capability(
                        cap,
                        span,
                        &format!("Function '{name}'"),
                    );
                }
                return sig.return_type;
            }

            self.diagnostics.push(Diagnostic::error(
                "E0302",
                format!("Undefined function '{name}'"),
                &self.file,
                callee.span,
                format!("No function, record, or variant named '{name}' is defined."),
                "Check the name or define the function before calling it.",
            ));
        }

        Ty::Unknown
    }

    fn check_when(&mut self, subj_ty: &Ty, arms: &[WhenArm], span: Span) -> Ty {
        let mut has_wildcard = false;
        let mut covered_variants: BTreeSet<String> = BTreeSet::new();
        let mut covered_bools: BTreeSet<bool> = BTreeSet::new();
        let mut covered_none = false;
        let mut result_ty = Ty::Unknown;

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
                    covered_bools.insert(*b);
                }
                PatternKind::Variant { name, bindings } => {
                    covered_variants.insert(name.clone());
                    if name == "Ok" {
                        if let Some(b) = bindings.first() {
                            let ok_ty = match subj_ty {
                                Ty::Result(ok, _) => *ok.clone(),
                                _ => Ty::Unknown,
                            };
                            self.define(b.clone(), ok_ty, false);
                        }
                    } else if name == "Broken" {
                        if let Some(b) = bindings.first() {
                            self.define(b.clone(), Ty::CellError, false);
                        }
                    } else if let Some((_, fields)) = self.variants.get(name).cloned() {
                        for (idx, b) in bindings.iter().enumerate() {
                            let bty = fields
                                .get(idx)
                                .map(|(_, t)| t.clone())
                                .unwrap_or(Ty::Unknown);
                            self.define(b.clone(), bty, false);
                        }
                    } else {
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
            } else if arm_ty != Ty::Unknown
                && result_ty != Ty::Unit
                && arm_ty != Ty::Unit
                && !arm_ty.is_compatible(&result_ty)
                && !result_ty.is_compatible(&arm_ty)
            {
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
                Ty::Optional(_) => {
                    if !covered_none {
                        self.diagnostics.push(Diagnostic::error(
                            "E0304",
                            "Non-exhaustive 'when' match on optional value",
                            &self.file,
                            span,
                            "The `none` case is not covered.",
                            "Add a `none:` arm or a wildcard `_:` arm.",
                        ));
                    }
                }
                Ty::Int | Ty::Float | Ty::Text => {
                    self.diagnostics.push(Diagnostic::error(
                        "E0304",
                        format!("Non-exhaustive 'when' match on {}", subj_ty.display()),
                        &self.file,
                        span,
                        format!("Matching open type {} requires a catch-all arm.", subj_ty.display()),
                        "Add a wildcard `_:` arm to handle all remaining values.",
                    ));
                }
                _ => {}
            }
        }

        result_ty
    }
}
