use crate::ast::*;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

const MAX_TYPE_DEPTH: usize = 128;

#[derive(Debug, Clone, Serialize)]
pub struct VirProgram {
    pub records: Vec<VirRecord>,
    pub choices: Vec<VirChoice>,
    pub functions: Vec<VirFn>,
    #[serde(default)]
    pub imports: Vec<String>,
    pub top_level: Vec<VirStmt>,
    pub stats: VirStats,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct VirStats {
    pub constants_folded: usize,
    pub dead_stmts_pruned: usize,
    pub cell_boundaries: usize,
    pub effectful_functions: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct VirRecord {
    pub name: String,
    pub fields: Vec<String>,
    pub optional_fields: BTreeSet<String>,
    #[serde(default)]
    pub field_types: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VirChoice {
    pub name: String,
    pub variants: Vec<VirVariant>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VirVariant {
    pub name: String,
    pub fields: Vec<String>,
    #[serde(default)]
    pub field_types: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VirFn {
    pub name: String,
    pub params: Vec<VirParam>,
    #[serde(default)]
    pub return_type: Option<String>,
    pub effect_boundary: BTreeSet<Capability>,
    pub body: Vec<VirStmt>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VirParam {
    pub name: String,
    #[serde(default)]
    pub type_ann: Option<String>,
    pub default: Option<VirExpr>,
}

pub fn format_type_expr(ty: &TypeExpr) -> String {
    format_type_expr_depth(ty, 0)
}

fn format_type_expr_depth(ty: &TypeExpr, depth: usize) -> String {
    if depth >= MAX_TYPE_DEPTH {
        return "...".to_string();
    }
    match ty {
        TypeExpr::Named(name) => name.clone(),
        TypeExpr::Optional(inner) => format!("{}?", format_type_expr_depth(inner, depth + 1)),
        TypeExpr::Generic(name, args) => {
            let inner: Vec<String> = args
                .iter()
                .map(|a| format_type_expr_depth(a, depth + 1))
                .collect();
            format!("{name}[{}]", inner.join(", "))
        }
        TypeExpr::Unit => "Unit".to_string(),
    }
}

#[derive(Debug, Clone, Serialize)]
pub enum VirStmt {
    Let {
        mutable: bool,
        name: String,
        value: VirExpr,
    },
    Assign {
        target: VirAssignTarget,
        op: AssignOp,
        value: VirExpr,
    },
    Return(Option<VirExpr>),
    Break,
    Continue,
    If {
        cond: VirExpr,
        then_body: Vec<VirStmt>,
        elifs: Vec<(VirExpr, Vec<VirStmt>)>,
        else_body: Option<Vec<VirStmt>>,
    },
    For {
        var: String,
        iter: VirExpr,
        body: Vec<VirStmt>,
    },
    While {
        cond: VirExpr,
        body: Vec<VirStmt>,
    },
    Expr(VirExpr),
}

#[derive(Debug, Clone, Serialize)]
pub enum VirAssignTarget {
    Var(String),
    Index { object: VirExpr, index: VirExpr },
    Member { object: VirExpr, field: String },
}

#[derive(Debug, Clone, Serialize)]
pub enum VirExpr {
    Int(i64),
    Float(f64),
    Text(String),
    Interpolated(Vec<VirInterpPart>),
    Bool(bool),
    None,
    Var(String),
    List(Vec<VirExpr>),
    Map(Vec<(VirExpr, VirExpr)>),
    Unary {
        op: UnaryOp,
        expr: Box<VirExpr>,
    },
    Binary {
        op: BinaryOp,
        left: Box<VirExpr>,
        right: Box<VirExpr>,
    },
    Member {
        object: Box<VirExpr>,
        field: String,
    },
    Index {
        object: Box<VirExpr>,
        index: Box<VirExpr>,
    },
    Call {
        callee: Box<VirExpr>,
        args: Vec<(Option<String>, VirExpr)>,
    },
    When {
        subject: Box<VirExpr>,
        arms: Vec<VirWhenArm>,
    },
    Cell {
        allow: BTreeSet<Capability>,
        timeout_ms: Option<u64>,
        retry: u32,
        fuel: Option<u64>,
        body: Vec<VirStmt>,
    },
}

#[derive(Debug, Clone, Serialize)]
pub enum VirInterpPart {
    Literal(String),
    Expr(VirExpr),
}

#[derive(Debug, Clone, Serialize)]
pub struct VirWhenArm {
    pub pattern: PatternKind,
    pub body: Vec<VirStmt>,
}

fn contains_binding(stmts: &[Stmt]) -> bool {
    stmts.iter().any(|s| {
        matches!(
            s.kind,
            StmtKind::Let { .. }
                | StmtKind::Assign {
                    target: AssignTarget::Var(_),
                    op: AssignOp::Assign,
                    ..
                }
        )
    })
}

fn block_terminates(stmts: &[VirStmt]) -> bool {
    for stmt in stmts {
        match stmt {
            VirStmt::Return(_) | VirStmt::Break | VirStmt::Continue => return true,
            VirStmt::If {
                cond,
                then_body,
                elifs,
                else_body,
            } => {
                if matches!(cond, VirExpr::Bool(true)) {
                    if block_terminates(then_body) {
                        return true;
                    }
                } else if let Some(eb) = else_body {
                    if block_terminates(then_body)
                        && elifs.iter().all(|(_, b)| block_terminates(b))
                        && block_terminates(eb)
                    {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

pub fn lower(program: &Program) -> VirProgram {
    let mut ctx = Lowerer {
        stats: VirStats::default(),
    };

    let mut records = Vec::new();
    let mut choices = Vec::new();
    let mut functions = Vec::new();
    let mut imports = Vec::new();
    let mut raw_top = Vec::new();
    let mut seen_types = BTreeSet::new();
    let mut seen_fns = BTreeSet::new();

    for item in &program.items {
        match item {
            Item::RecordDecl(r) => {
                if !seen_types.insert(r.name.clone()) {
                    continue;
                }
                let mut optional_fields = BTreeSet::new();
                let mut field_types = BTreeMap::new();
                let fields = r
                    .fields
                    .iter()
                    .map(|f| {
                        if matches!(f.type_ann, TypeExpr::Optional(_)) {
                            optional_fields.insert(f.name.clone());
                        }
                        field_types.insert(f.name.clone(), format_type_expr(&f.type_ann));
                        f.name.clone()
                    })
                    .collect();
                records.push(VirRecord {
                    name: r.name.clone(),
                    fields,
                    optional_fields,
                    field_types,
                });
            }
            Item::ChoiceDecl(c) => {
                if !seen_types.insert(c.name.clone()) {
                    continue;
                }
                let variants = c
                    .variants
                    .iter()
                    .map(|v| VirVariant {
                        name: v.name.clone(),
                        fields: v.fields.iter().map(|f| f.name.clone()).collect(),
                        field_types: v
                            .fields
                            .iter()
                            .map(|f| format_type_expr(&f.type_ann))
                            .collect(),
                    })
                    .collect();
                choices.push(VirChoice {
                    name: c.name.clone(),
                    variants,
                });
            }
            Item::FnDecl(f) => {
                if !seen_fns.insert(f.name.clone()) {
                    continue;
                }
                let effect_boundary: BTreeSet<Capability> =
                    f.needs.iter().map(|c| c.cap).collect();
                if !effect_boundary.is_empty() {
                    ctx.stats.effectful_functions += 1;
                }
                let params = f
                    .params
                    .iter()
                    .map(|p| VirParam {
                        name: p.name.clone(),
                        type_ann: p.type_ann.as_ref().map(format_type_expr),
                        default: p.default.as_ref().map(|d| ctx.lower_expr(d)),
                    })
                    .collect();
                let return_type = f.return_type.as_ref().map(format_type_expr);
                let body = ctx.lower_block(&f.body);
                functions.push(VirFn {
                    name: f.name.clone(),
                    params,
                    return_type,
                    effect_boundary,
                    body,
                });
            }
            Item::Import { module, .. } => imports.push(module.clone()),
            Item::Stmt(s) => raw_top.push(s.clone()),
        }
    }

    let top_level = ctx.lower_block(&raw_top);

    VirProgram {
        records,
        choices,
        functions,
        imports,
        top_level,
        stats: ctx.stats,
    }
}

struct Lowerer {
    stats: VirStats,
}

impl Lowerer {
    fn emit_unconditional_branch(
        &mut self,
        branch: &[Stmt],
        out: &mut Vec<VirStmt>,
    ) -> bool {
        let mut lowered = self.lower_block(branch);
        let term = block_terminates(&lowered);
        if contains_binding(branch) {
            // Keep child scope intact when branch binds/shadows variables.
            out.push(VirStmt::If {
                cond: VirExpr::Bool(true),
                then_body: lowered,
                elifs: Vec::new(),
                else_body: None,
            });
        } else {
            out.append(&mut lowered);
        }
        term
    }

    fn lower_block(&mut self, stmts: &[Stmt]) -> Vec<VirStmt> {
        let mut out = Vec::new();
        let mut terminated = false;

        for s in stmts {
            if terminated {
                self.stats.dead_stmts_pruned += 1;
                continue;
            }
            match &s.kind {
                StmtKind::If {
                    cond,
                    then_body,
                    elifs,
                    else_body,
                } => {
                    let c = self.lower_expr(cond);
                    // Dead-branch pruning for constant conditions
                    if let VirExpr::Bool(true) = c {
                        self.stats.dead_stmts_pruned +=
                            elifs.len() + usize::from(else_body.is_some());
                        if self.emit_unconditional_branch(then_body, &mut out) {
                            terminated = true;
                        }
                        continue;
                    }
                    if let VirExpr::Bool(false) = c {
                        self.stats.dead_stmts_pruned += 1;
                        let mut first_live: Option<(VirExpr, Vec<VirStmt>)> = None;
                        let mut remaining_elifs: Vec<(VirExpr, Vec<VirStmt>)> = Vec::new();
                        let mut effective_else: Option<Vec<VirStmt>> = None;
                        let mut handled_unconditionally = false;

                        for (idx, (ec, eb)) in elifs.iter().enumerate() {
                            let lowered_ec = self.lower_expr(ec);
                            if let VirExpr::Bool(false) = lowered_ec {
                                self.stats.dead_stmts_pruned += 1;
                                continue;
                            }
                            if let VirExpr::Bool(true) = lowered_ec {
                                self.stats.dead_stmts_pruned +=
                                    (elifs.len() - idx - 1) + usize::from(else_body.is_some());
                                if first_live.is_none() {
                                    if self.emit_unconditional_branch(eb, &mut out) {
                                        terminated = true;
                                    }
                                    handled_unconditionally = true;
                                } else {
                                    effective_else = Some(self.lower_block(eb));
                                }
                                break;
                            }
                            let lowered_eb = self.lower_block(eb);
                            if first_live.is_none() {
                                first_live = Some((lowered_ec, lowered_eb));
                            } else {
                                remaining_elifs.push((lowered_ec, lowered_eb));
                            }
                        }

                        if !handled_unconditionally {
                            if let Some((first_c, first_b)) = first_live {
                                let final_else = effective_else
                                    .or_else(|| else_body.as_ref().map(|b| self.lower_block(b)));
                                let if_stmt = VirStmt::If {
                                    cond: first_c,
                                    then_body: first_b,
                                    elifs: remaining_elifs,
                                    else_body: final_else,
                                };
                                if block_terminates(std::slice::from_ref(&if_stmt)) {
                                    terminated = true;
                                }
                                out.push(if_stmt);
                            } else if let Some(eb) = else_body {
                                if self.emit_unconditional_branch(eb, &mut out) {
                                    terminated = true;
                                }
                            }
                        }
                        continue;
                    }

                    let lowered_then = self.lower_block(then_body);
                    let mut lowered_elifs: Vec<(VirExpr, Vec<VirStmt>)> = Vec::new();
                    let mut effective_else: Option<Vec<VirStmt>> = None;
                    for (idx, (ec, eb)) in elifs.iter().enumerate() {
                        let lowered_ec = self.lower_expr(ec);
                        if let VirExpr::Bool(false) = lowered_ec {
                            self.stats.dead_stmts_pruned += 1;
                            continue;
                        }
                        if let VirExpr::Bool(true) = lowered_ec {
                            self.stats.dead_stmts_pruned +=
                                (elifs.len() - idx - 1) + usize::from(else_body.is_some());
                            effective_else = Some(self.lower_block(eb));
                            break;
                        }
                        lowered_elifs.push((lowered_ec, self.lower_block(eb)));
                    }
                    let final_else = effective_else
                        .or_else(|| else_body.as_ref().map(|b| self.lower_block(b)));
                    let if_stmt = VirStmt::If {
                        cond: c,
                        then_body: lowered_then,
                        elifs: lowered_elifs,
                        else_body: final_else,
                    };
                    if block_terminates(std::slice::from_ref(&if_stmt)) {
                        terminated = true;
                    }
                    out.push(if_stmt);
                }
                StmtKind::Return(val) => {
                    out.push(VirStmt::Return(val.as_ref().map(|v| self.lower_expr(v))));
                    terminated = true;
                }
                StmtKind::Break => {
                    out.push(VirStmt::Break);
                    terminated = true;
                }
                StmtKind::Continue => {
                    out.push(VirStmt::Continue);
                    terminated = true;
                }
                StmtKind::Let {
                    mutable,
                    name,
                    value,
                    ..
                } => {
                    out.push(VirStmt::Let {
                        mutable: *mutable,
                        name: name.clone(),
                        value: self.lower_expr(value),
                    });
                }
                StmtKind::Assign { target, op, value } => {
                    let vtarget = match target {
                        AssignTarget::Var(n) => VirAssignTarget::Var(n.clone()),
                        AssignTarget::Index { object, index } => VirAssignTarget::Index {
                            object: self.lower_expr(object),
                            index: self.lower_expr(index),
                        },
                        AssignTarget::Member { object, field } => VirAssignTarget::Member {
                            object: self.lower_expr(object),
                            field: field.clone(),
                        },
                    };
                    out.push(VirStmt::Assign {
                        target: vtarget,
                        op: *op,
                        value: self.lower_expr(value),
                    });
                }
                StmtKind::For { var, iter, body } => {
                    out.push(VirStmt::For {
                        var: var.clone(),
                        iter: self.lower_expr(iter),
                        body: self.lower_block(body),
                    });
                }
                StmtKind::While { cond, body } => {
                    let c = self.lower_expr(cond);
                    if let VirExpr::Bool(false) = c {
                        self.stats.dead_stmts_pruned += 1;
                        continue;
                    }
                    out.push(VirStmt::While {
                        cond: c,
                        body: self.lower_block(body),
                    });
                }
                StmtKind::Expr(e) => {
                    out.push(VirStmt::Expr(self.lower_expr(e)));
                }
            }
        }

        out
    }

    fn lower_expr(&mut self, expr: &Expr) -> VirExpr {
        match &expr.kind {
            ExprKind::Int(v) => VirExpr::Int(*v),
            ExprKind::Float(v) => VirExpr::Float(*v),
            ExprKind::Text(s) => VirExpr::Text(s.clone()),
            ExprKind::Bool(b) => VirExpr::Bool(*b),
            ExprKind::None => VirExpr::None,
            ExprKind::Ident(n) => VirExpr::Var(n.clone()),
            ExprKind::Interpolated(parts) => {
                let lowered: Vec<VirInterpPart> = parts
                    .iter()
                    .map(|p| match p {
                        InterpPart::Literal(l) => VirInterpPart::Literal(l.clone()),
                        InterpPart::Expr(e) => VirInterpPart::Expr(self.lower_expr(e)),
                    })
                    .collect();
                // Fold all-literal interpolated strings
                if lowered
                    .iter()
                    .all(|p| matches!(p, VirInterpPart::Literal(_)))
                {
                    let s: String = lowered
                        .into_iter()
                        .filter_map(|p| match p {
                            VirInterpPart::Literal(l) => Some(l),
                            _ => None,
                        })
                        .collect();
                    self.stats.constants_folded += 1;
                    VirExpr::Text(s)
                } else {
                    VirExpr::Interpolated(lowered)
                }
            }
            ExprKind::List(items) => {
                VirExpr::List(items.iter().map(|i| self.lower_expr(i)).collect())
            }
            ExprKind::Map(entries) => VirExpr::Map(
                entries
                    .iter()
                    .map(|(k, v)| (self.lower_expr(k), self.lower_expr(v)))
                    .collect(),
            ),
            ExprKind::Unary { op, expr } => {
                let inner = self.lower_expr(expr);
                match (op, &inner) {
                    (UnaryOp::Neg, VirExpr::Int(n)) => {
                        if let Some(neg) = n.checked_neg() {
                            self.stats.constants_folded += 1;
                            VirExpr::Int(neg)
                        } else {
                            VirExpr::Unary {
                                op: *op,
                                expr: Box::new(inner),
                            }
                        }
                    }
                    (UnaryOp::Neg, VirExpr::Float(f)) if (-f).is_finite() => {
                        self.stats.constants_folded += 1;
                        VirExpr::Float(-f)
                    }
                    (UnaryOp::Not, VirExpr::Bool(b)) => {
                        self.stats.constants_folded += 1;
                        VirExpr::Bool(!b)
                    }
                    _ => VirExpr::Unary {
                        op: *op,
                        expr: Box::new(inner),
                    },
                }
            }
            ExprKind::Binary { op, left, right } => {
                let l = self.lower_expr(left);
                let r = self.lower_expr(right);
                if let Some(folded) = fold_binary(*op, &l, &r) {
                    self.stats.constants_folded += 1;
                    folded
                } else {
                    VirExpr::Binary {
                        op: *op,
                        left: Box::new(l),
                        right: Box::new(r),
                    }
                }
            }
            ExprKind::Member { object, field } => VirExpr::Member {
                object: Box::new(self.lower_expr(object)),
                field: field.clone(),
            },
            ExprKind::Index { object, index } => VirExpr::Index {
                object: Box::new(self.lower_expr(object)),
                index: Box::new(self.lower_expr(index)),
            },
            ExprKind::Call { callee, args } => VirExpr::Call {
                callee: Box::new(self.lower_expr(callee)),
                args: args
                    .iter()
                    .map(|a| (a.name.clone(), self.lower_expr(&a.value)))
                    .collect(),
            },
            ExprKind::When { subject, arms } => VirExpr::When {
                subject: Box::new(self.lower_expr(subject)),
                arms: arms
                    .iter()
                    .map(|a| VirWhenArm {
                        pattern: a.pattern.kind.clone(),
                        body: self.lower_block(&a.body),
                    })
                    .collect(),
            },
            ExprKind::Cell {
                allow,
                timeout_ms,
                retry,
                fuel,
                body,
            } => {
                self.stats.cell_boundaries += 1;
                VirExpr::Cell {
                    allow: allow.iter().map(|c| c.cap).collect(),
                    timeout_ms: *timeout_ms,
                    retry: *retry,
                    fuel: *fuel,
                    body: self.lower_block(body),
                }
            }
        }
    }
}

fn fold_binary(op: BinaryOp, left: &VirExpr, right: &VirExpr) -> Option<VirExpr> {
    match (op, left, right) {
        (BinaryOp::Add, VirExpr::Int(a), VirExpr::Int(b)) => Some(VirExpr::Int(a.checked_add(*b)?)),
        (BinaryOp::Sub, VirExpr::Int(a), VirExpr::Int(b)) => Some(VirExpr::Int(a.checked_sub(*b)?)),
        (BinaryOp::Mul, VirExpr::Int(a), VirExpr::Int(b)) => Some(VirExpr::Int(a.checked_mul(*b)?)),
        (BinaryOp::Div, VirExpr::Int(a), VirExpr::Int(b)) if *b != 0 => {
            Some(VirExpr::Int(a.checked_div(*b)?))
        }
        (BinaryOp::Mod, VirExpr::Int(a), VirExpr::Int(b)) if *b != 0 => {
            Some(VirExpr::Int(a.checked_rem(*b)?))
        }
        (BinaryOp::Add, VirExpr::Float(a), VirExpr::Float(b)) => {
            let v = a + b;
            v.is_finite().then_some(VirExpr::Float(v))
        }
        (BinaryOp::Sub, VirExpr::Float(a), VirExpr::Float(b)) => {
            let v = a - b;
            v.is_finite().then_some(VirExpr::Float(v))
        }
        (BinaryOp::Mul, VirExpr::Float(a), VirExpr::Float(b)) => {
            let v = a * b;
            v.is_finite().then_some(VirExpr::Float(v))
        }
        (BinaryOp::Div, VirExpr::Float(a), VirExpr::Float(b)) if *b != 0.0 => {
            let v = a / b;
            v.is_finite().then_some(VirExpr::Float(v))
        }
        (BinaryOp::Add, VirExpr::Text(a), VirExpr::Text(b)) => {
            Some(VirExpr::Text(format!("{a}{b}")))
        }
        (BinaryOp::And, VirExpr::Bool(a), VirExpr::Bool(b)) => Some(VirExpr::Bool(*a && *b)),
        (BinaryOp::Or, VirExpr::Bool(a), VirExpr::Bool(b)) => Some(VirExpr::Bool(*a || *b)),
        (BinaryOp::Eq, VirExpr::Int(a), VirExpr::Int(b)) => Some(VirExpr::Bool(a == b)),
        (BinaryOp::Neq, VirExpr::Int(a), VirExpr::Int(b)) => Some(VirExpr::Bool(a != b)),
        (BinaryOp::Lt, VirExpr::Int(a), VirExpr::Int(b)) => Some(VirExpr::Bool(a < b)),
        (BinaryOp::Le, VirExpr::Int(a), VirExpr::Int(b)) => Some(VirExpr::Bool(a <= b)),
        (BinaryOp::Gt, VirExpr::Int(a), VirExpr::Int(b)) => Some(VirExpr::Bool(a > b)),
        (BinaryOp::Ge, VirExpr::Int(a), VirExpr::Int(b)) => Some(VirExpr::Bool(a >= b)),
        _ => None,
    }
}
