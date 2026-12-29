use crate::diagnostics::Span;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub enum Capability {
    Net,
    FilesRead,
    FilesWrite,
    Env,
}

impl Capability {
    pub fn as_str(&self) -> &'static str {
        match self {
            Capability::Net => "net",
            Capability::FilesRead => "files.read",
            Capability::FilesWrite => "files.write",
            Capability::Env => "env",
        }
    }

    pub fn from_dotted(s: &str) -> Option<Self> {
        match s {
            "net" => Some(Capability::Net),
            "files.read" => Some(Capability::FilesRead),
            "files.write" => Some(Capability::FilesWrite),
            "env" => Some(Capability::Env),
            _ => None,
        }
    }

    pub fn all() -> &'static [Capability] {
        &[
            Capability::Net,
            Capability::FilesRead,
            Capability::FilesWrite,
            Capability::Env,
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SpannedCap {
    pub cap: Capability,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Program {
    pub items: Vec<Item>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum Item {
    FnDecl(FnDecl),
    RecordDecl(RecordDecl),
    ChoiceDecl(ChoiceDecl),
    Import { module: String, span: Span },
    Stmt(Stmt),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NeedsClauseMeta {
    pub insert_pos: usize,
    pub non_empty: bool,
    pub trailing_comma: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FnDecl {
    pub name: String,
    pub params: Vec<Param>,
    pub return_type: Option<TypeExpr>,
    pub needs: Vec<SpannedCap>,
    pub body: Vec<Stmt>,
    pub span: Span,
    /// Byte offset right before the `:` of the function header, used by `vard fix`.
    pub header_colon_pos: usize,
    /// Precise insertion anchor for `vard fix` when a `needs` clause is already present.
    #[serde(skip)]
    pub needs_meta: Option<NeedsClauseMeta>,
    pub name_span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Param {
    pub name: String,
    pub type_ann: Option<TypeExpr>,
    pub default: Option<Expr>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RecordDecl {
    pub name: String,
    pub fields: Vec<FieldDecl>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FieldDecl {
    pub name: String,
    pub type_ann: TypeExpr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ChoiceDecl {
    pub name: String,
    pub variants: Vec<VariantDecl>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VariantDecl {
    pub name: String,
    pub fields: Vec<FieldDecl>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum TypeExpr {
    Named(String),
    Optional(Box<TypeExpr>),
    Generic(String, Vec<TypeExpr>),
    Unit,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Stmt {
    pub kind: StmtKind,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum StmtKind {
    Let {
        mutable: bool,
        name: String,
        type_ann: Option<TypeExpr>,
        value: Expr,
    },
    Assign {
        target: AssignTarget,
        op: AssignOp,
        value: Expr,
    },
    Return(Option<Expr>),
    Break,
    Continue,
    If {
        cond: Expr,
        then_body: Vec<Stmt>,
        elifs: Vec<(Expr, Vec<Stmt>)>,
        else_body: Option<Vec<Stmt>>,
    },
    For {
        var: String,
        iter: Expr,
        body: Vec<Stmt>,
    },
    While {
        cond: Expr,
        body: Vec<Stmt>,
    },
    Expr(Expr),
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum AssignTarget {
    Var(String),
    Index { object: Expr, index: Expr },
    Member { object: Expr, field: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum AssignOp {
    Assign,
    AddAssign,
    SubAssign,
    MulAssign,
    DivAssign,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Expr {
    pub kind: ExprKind,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum ExprKind {
    Int(i64),
    Float(f64),
    Text(String),
    Interpolated(Vec<InterpPart>),
    Bool(bool),
    None,
    Ident(String),
    List(Vec<Expr>),
    Map(Vec<(Expr, Expr)>),
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Binary {
        op: BinaryOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Member {
        object: Box<Expr>,
        field: String,
    },
    Index {
        object: Box<Expr>,
        index: Box<Expr>,
    },
    Call {
        callee: Box<Expr>,
        args: Vec<CallArg>,
    },
    When {
        subject: Box<Expr>,
        arms: Vec<WhenArm>,
    },
    Cell {
        allow: Vec<SpannedCap>,
        timeout_ms: Option<u64>,
        retry: u32,
        fuel: Option<u64>,
        body: Vec<Stmt>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum InterpPart {
    Literal(String),
    Expr(Expr),
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CallArg {
    pub name: Option<String>,
    pub value: Expr,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum UnaryOp {
    Neg,
    Not,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    In,
    Is,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct WhenArm {
    pub pattern: Pattern,
    pub body: Vec<Stmt>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Pattern {
    pub kind: PatternKind,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum PatternKind {
    Wildcard,
    None,
    Int(i64),
    Float(f64),
    Text(String),
    Bool(bool),
    Variant {
        name: String,
        bindings: Vec<String>,
    },
    Ident(String),
}
