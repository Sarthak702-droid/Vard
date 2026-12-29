use crate::ast::{AssignOp, BinaryOp, Capability, PatternKind, UnaryOp};
use crate::audit::AuditLogger;
use crate::manifest::{extract_url_host, CapabilityPolicy};
use crate::security::{
    reject_null_byte, reject_symlink_target, safe_atomic_write,
    validate_http_headers, validate_http_method, validate_http_url, validate_json_safety,
    validate_safe_path, SecretVault, MAX_HTTP_REQUEST_BYTES,
};
use crate::vir::*;
use std::collections::{BTreeMap, BTreeSet, HashMap};
#[cfg(not(target_arch = "wasm32"))]
use std::io::Read;
use std::io::Write;
const MAX_CALL_DEPTH: usize = 128;
#[cfg(not(target_arch = "wasm32"))]
const MAX_REDIRECTS: usize = 5;
#[cfg(not(target_arch = "wasm32"))]
const MAX_HTTP_BODY_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_CELL_MEMORY_LIMIT: usize = 16 * 1024 * 1024;

#[cfg(not(target_arch = "wasm32"))]
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::mpsc;
use std::sync::Arc;
use std::sync::Mutex;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Duration;
use std::time::Instant;

#[cfg(not(target_arch = "wasm32"))]
thread_local! {
    static IN_VARD_CELL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(not(target_arch = "wasm32"))]
static CELL_HOOK_INIT: std::sync::Once = std::sync::Once::new();

#[cfg(not(target_arch = "wasm32"))]
fn ensure_cell_panic_hook() {
    CELL_HOOK_INIT.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let inside_cell = IN_VARD_CELL.with(|f| f.get());
            if !inside_cell {
                prev(info);
            }
        }));
    });
}


#[derive(Debug, Clone)]
pub enum Value {
    Int(i64),
    Float(f64),
    Text(String),
    Bool(bool),
    Unit,
    None,
    List(Vec<Value>),
    Map(BTreeMap<String, Value>),
    Record {
        name: String,
        fields: BTreeMap<String, Value>,
    },
    Variant {
        choice: String,
        name: String,
        fields: Vec<(String, Value)>,
    },
    Ok(Box<Value>),
    Broken {
        kind: String,
        message: String,
        attempts: u32,
    },
    Response {
        status: i64,
        body: String,
        ok: bool,
    },
    Json(serde_json::Value),
    /// Taint-tracked credential: always renders as [REDACTED] in display/repr/logs/JSON.
    Secret(String),
}

impl Value {
    pub fn display(&self) -> String {
        match self {
            Value::Int(n) => n.to_string(),
            Value::Float(f) => {
                if f.fract() == 0.0 && f.is_finite() {
                    format!("{f:.1}")
                } else {
                    f.to_string()
                }
            }
            Value::Text(s) => s.clone(),
            Value::Bool(b) => b.to_string(),
            Value::Unit => "()".to_string(),
            Value::None => "none".to_string(),
            Value::List(items) => {
                let inner: Vec<String> = items.iter().map(|i| i.repr()).collect();
                format!("[{}]", inner.join(", "))
            }
            Value::Map(map) => {
                let inner: Vec<String> = map
                    .iter()
                    .map(|(k, v)| format!("\"{k}\": {}", v.repr()))
                    .collect();
                format!("{{{}}}", inner.join(", "))
            }
            Value::Record { name, fields } => {
                let inner: Vec<String> = fields
                    .iter()
                    .map(|(k, v)| format!("{k}: {}", v.repr()))
                    .collect();
                format!("{name}({})", inner.join(", "))
            }
            Value::Variant { name, fields, .. } => {
                if fields.is_empty() {
                    name.clone()
                } else {
                    let inner: Vec<String> = fields
                        .iter()
                        .map(|(_, v)| v.repr())
                        .collect();
                    format!("{name}({})", inner.join(", "))
                }
            }
            Value::Ok(v) => format!("Ok({})", v.repr()),
            Value::Broken {
                kind,
                message,
                attempts,
            } => format!("Broken(kind: \"{kind}\", message: \"{message}\", attempts: {attempts})"),
            Value::Response { status, body, .. } => format!("Response(status: {status}, body: \"{}\")", truncate(body, 60)),
            Value::Json(v) => v.to_string(),
            Value::Secret(_) => "[REDACTED]".to_string(),
        }
    }

    pub fn repr(&self) -> String {
        match self {
            Value::Text(s) => format!("\"{s}\""),
            Value::Secret(_) => "[REDACTED]".to_string(),
            other => other.display(),
        }
    }

    pub fn is_truthy(&self) -> bool {
        match self {
            Value::Bool(b) => *b,
            Value::None | Value::Unit => false,
            Value::Int(n) => *n != 0,
            Value::Float(f) => *f != 0.0,
            Value::Text(s) => !s.is_empty(),
            Value::List(v) => !v.is_empty(),
            Value::Map(m) => !m.is_empty(),
            _ => true,
        }
    }

    pub fn equals(&self, other: &Value) -> bool {
        match (self, other) {
            (Value::Int(a), Value::Int(b)) => a == b,
            (Value::Float(a), Value::Float(b)) => a == b,
            (Value::Int(a), Value::Float(b)) => (*a as f64) == *b,
            (Value::Float(a), Value::Int(b)) => *a == (*b as f64),
            (Value::Text(a), Value::Text(b)) => a == b,
            (Value::Secret(a), Value::Secret(b)) => crate::stdlib::crypto_mod::constant_time_eq(a.as_bytes(), b.as_bytes()),
            (Value::Bool(a), Value::Bool(b)) => a == b,
            (Value::None, Value::None) => true,
            (Value::Unit, Value::Unit) => true,
            (Value::List(a), Value::List(b)) => {
                a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| x.equals(y))
            }
            (Value::Map(a), Value::Map(b)) => {
                a.len() == b.len()
                    && a.iter()
                        .all(|(k, v)| b.get(k).map(|bv| v.equals(bv)).unwrap_or(false))
            }
            (
                Value::Variant {
                    name: na,
                    fields: fa,
                    ..
                },
                Value::Variant {
                    name: nb,
                    fields: fb,
                    ..
                },
            ) => {
                na == nb
                    && fa.len() == fb.len()
                    && fa
                        .iter()
                        .zip(fb.iter())
                        .all(|((_, va), (_, vb))| va.equals(vb))
            }
            (
                Value::Record {
                    name: na,
                    fields: fa,
                },
                Value::Record {
                    name: nb,
                    fields: fb,
                },
            ) => {
                na == nb
                    && fa.len() == fb.len()
                    && fa
                        .iter()
                        .all(|(k, v)| fb.get(k).map(|bv| v.equals(bv)).unwrap_or(false))
            }
            (Value::Ok(a), Value::Ok(b)) => a.equals(b),
            _ => false,
        }
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let t: String = s.chars().take(max).collect();
        format!("{t}...")
    }
}

#[derive(Debug, Clone)]
pub enum RuntimeError {
    Error { kind: String, message: String },
    Cancelled,
    FuelExhausted,
    Timeout(u64),
}

impl RuntimeError {
    pub fn err(kind: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Error {
            kind: kind.into(),
            message: message.into(),
        }
    }

    pub fn kind(&self) -> &str {
        match self {
            RuntimeError::Error { kind, .. } => kind,
            RuntimeError::Cancelled => "cancelled",
            RuntimeError::FuelExhausted => "fuel_exhausted",
            RuntimeError::Timeout(_) => "timeout",
        }
    }

    pub fn message(&self) -> String {
        match self {
            RuntimeError::Error { message, .. } => message.clone(),
            RuntimeError::Cancelled => "Cell execution cancelled".to_string(),
            RuntimeError::FuelExhausted => "Cell exceeded execution fuel budget".to_string(),
            RuntimeError::Timeout(ms) => format!("Cell timed out after {ms}ms"),
        }
    }
}

enum Flow {
    None,
    Return(Value),
    Break,
    Continue,
}

#[derive(Clone)]
pub enum OutputSink {
    Stdio,
    Buffer {
        stdout: Arc<Mutex<String>>,
        stderr: Arc<Mutex<String>>,
    },
}

impl OutputSink {
    pub fn buffered() -> (Self, Arc<Mutex<String>>, Arc<Mutex<String>>) {
        let stdout = Arc::new(Mutex::new(String::new()));
        let stderr = Arc::new(Mutex::new(String::new()));
        (
            OutputSink::Buffer {
                stdout: stdout.clone(),
                stderr: stderr.clone(),
            },
            stdout,
            stderr,
        )
    }

    fn println(&self, text: &str) {
        match self {
            OutputSink::Stdio => {
                println!("{text}");
                let _ = std::io::stdout().flush();
            }
            OutputSink::Buffer { stdout, .. } => {
                if let Ok(mut buf) = stdout.lock() {
                    buf.push_str(text);
                    buf.push('\n');
                }
            }
        }
    }

    fn eprintln(&self, text: &str) {
        match self {
            OutputSink::Stdio => {
                eprintln!("{text}");
            }
            OutputSink::Buffer { stderr, .. } => {
                if let Ok(mut buf) = stderr.lock() {
                    buf.push_str(text);
                    buf.push('\n');
                }
            }
        }
    }
}

pub struct RunOutput {
    pub value: Value,
    pub stdout: String,
    pub stderr: String,
}

pub fn run(program: &VirProgram, policy: &CapabilityPolicy) -> Result<Value, RuntimeError> {
    run_with_audit(program, policy, None)
}

pub fn run_with_audit(
    program: &VirProgram,
    policy: &CapabilityPolicy,
    audit_log: Option<AuditLogger>,
) -> Result<Value, RuntimeError> {
    let mut vm = Vm::new(
        Arc::new(program.clone()),
        Arc::new(policy.clone()),
        OutputSink::Stdio,
        None,
        Arc::new(AtomicBool::new(false)),
        None,
        None,
        audit_log,
        SecretVault::new(),
    );
    vm.execute_program()
}

pub fn run_captured(
    program: &VirProgram,
    policy: &CapabilityPolicy,
) -> Result<RunOutput, RuntimeError> {
    run_captured_with_audit(program, policy, None)
}

pub fn run_captured_with_audit(
    program: &VirProgram,
    policy: &CapabilityPolicy,
    audit_log: Option<AuditLogger>,
) -> Result<RunOutput, RuntimeError> {
    let (sink, stdout, stderr) = OutputSink::buffered();
    let mut vm = Vm::new(
        Arc::new(program.clone()),
        Arc::new(policy.clone()),
        sink,
        None,
        Arc::new(AtomicBool::new(false)),
        None,
        None,
        audit_log,
        SecretVault::new(),
    );
    let value = vm.execute_program()?;
    let out = stdout.lock().map(|s| s.clone()).unwrap_or_default();
    let err = stderr.lock().map(|s| s.clone()).unwrap_or_default();
    Ok(RunOutput {
        value,
        stdout: out,
        stderr: err,
    })
}

#[derive(Clone)]
struct VarEntry {
    value: Value,
    mutable: bool,
}

struct Vm {
    program: Arc<VirProgram>,
    records: HashMap<String, VirRecord>,
    variants: HashMap<String, (String, Vec<String>)>,
    functions: HashMap<String, VirFn>,
    policy: Arc<CapabilityPolicy>,
    sink: OutputSink,
    scopes: Vec<HashMap<String, VarEntry>>,
    /// If Some, we are inside a cell and ONLY these caps are allowed (zero ambient authority!).
    cell_caps: Option<BTreeSet<Capability>>,
    /// Active function capability grant stack.
    fn_caps: Vec<BTreeSet<Capability>>,
    cancel: Arc<AtomicBool>,
    fuel_remaining: Option<u64>,
    deadline: Option<Instant>,
    call_depth: usize,
    memory_bytes: usize,
    memory_limit: Option<usize>,
    audit_log: Option<AuditLogger>,
    secrets: SecretVault,
}

impl Vm {
    fn new(
        program: Arc<VirProgram>,
        policy: Arc<CapabilityPolicy>,
        sink: OutputSink,
        cell_caps: Option<BTreeSet<Capability>>,
        cancel: Arc<AtomicBool>,
        fuel_remaining: Option<u64>,
        deadline: Option<Instant>,
        audit_log: Option<AuditLogger>,
        secrets: SecretVault,
    ) -> Self {
        let is_cell = cell_caps.is_some();
        let mut records = HashMap::new();
        for r in &program.records {
            records.insert(r.name.clone(), r.clone());
        }
        let mut variants = HashMap::new();
        for c in &program.choices {
            for v in &c.variants {
                variants.insert(v.name.clone(), (c.name.clone(), v.fields.clone()));
            }
        }
        let mut functions = HashMap::new();
        for f in &program.functions {
            functions.insert(f.name.clone(), f.clone());
        }
        Self {
            program,
            records,
            variants,
            functions,
            policy,
            sink,
            scopes: vec![HashMap::new()],
            cell_caps,
            fn_caps: Vec::new(),
            cancel,
            fuel_remaining,
            deadline,
            call_depth: 0,
            memory_bytes: 0,
            memory_limit: if is_cell { Some(DEFAULT_CELL_MEMORY_LIMIT) } else { None },
            audit_log,
            secrets,
        }
    }

    fn execute_program(&mut self) -> Result<Value, RuntimeError> {
        let top = self.program.top_level.clone();
        let (val, flow) = self.exec_block(&top)?;
        if let Flow::Return(rv) = flow {
            return Ok(rv);
        }
        if self.functions.contains_key("main") {
            return self.call_function("main", &[]);
        }
        Ok(val)
    }

    fn tick(&mut self) -> Result<(), RuntimeError> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(RuntimeError::Cancelled);
        }
        if let Some(dl) = self.deadline {
            if Instant::now() >= dl {
                return Err(RuntimeError::Timeout(0));
            }
        }
        if let Some(ref mut f) = self.fuel_remaining {
            if *f == 0 {
                return Err(RuntimeError::FuelExhausted);
            }
            *f -= 1;
        }
        Ok(())
    }

    fn audit(&self, capability: &str, target: Option<&str>, allowed: bool, reason: Option<&str>) {
        if let Some(ref logger) = self.audit_log {
            logger.record(capability, target, allowed, reason, self.cell_caps.is_some());
        }
    }

    fn check_capability(&self, cap: Capability, url: Option<&str>) -> Result<(), RuntimeError> {
        if !self.policy.permits(cap) {
            let msg = format!("Capability '{}' denied by vard.toml", cap.as_str());
            self.audit(cap.as_str(), url, false, Some(&msg));
            return Err(RuntimeError::err("capability_denied", msg));
        }
        if let Some(allowed) = &self.cell_caps {
            if !allowed.contains(&cap) {
                let msg = format!("Capability '{}' not allowed inside this cell", cap.as_str());
                self.audit(cap.as_str(), url, false, Some(&msg));
                return Err(RuntimeError::err("capability_denied", msg));
            }
        } else if let Some(fc) = self.fn_caps.last() {
            if !fc.contains(&cap) {
                let msg = format!("Capability '{}' not declared in function `needs`", cap.as_str());
                self.audit(cap.as_str(), url, false, Some(&msg));
                return Err(RuntimeError::err("capability_denied", msg));
            }
        }
        if cap == Capability::Net {
            if let Some(u) = url {
                if let Some(host) = extract_url_host(u) {
                    if !self.policy.permits_host(&host) {
                        let msg = format!("Network host '{host}' denied by vard.toml policy");
                        self.audit(cap.as_str(), Some(&host), false, Some(&msg));
                        return Err(RuntimeError::err("host_denied", msg));
                    }
                    self.audit(cap.as_str(), Some(&host), true, None);
                    return Ok(());
                }
            }
        }
        self.audit(cap.as_str(), url, true, None);
        Ok(())
    }

    fn charge_memory(&mut self, bytes: usize) -> Result<(), RuntimeError> {
        if let Some(limit) = self.memory_limit {
            self.memory_bytes = self.memory_bytes.saturating_add(bytes);
            if self.memory_bytes > limit {
                return Err(RuntimeError::err(
                    "memory_limit",
                    format!("Cell exceeded memory budget ({limit} bytes)"),
                ));
            }
        }
        Ok(())
    }

    fn check_path_capability(&self, cap: Capability, path: &str) -> Result<(), RuntimeError> {
        validate_safe_path(path).map_err(|msg| {
            self.audit(cap.as_str(), Some(path), false, Some(&msg));
            RuntimeError::err("security_blocked", msg)
        })?;
        self.check_capability(cap, None)?;
        if !self.policy.permits_path(cap, path) {
            let msg = format!(
                "Path '{path}' denied by scoped '{}' policy in vard.toml",
                cap.as_str()
            );
            self.audit(cap.as_str(), Some(path), false, Some(&msg));
            return Err(RuntimeError::err("path_denied", msg));
        }
        self.audit(cap.as_str(), Some(path), true, None);
        Ok(())
    }

    fn check_env_capability(&self, key: &str) -> Result<(), RuntimeError> {
        reject_null_byte(key, "env var").map_err(|msg| {
            self.audit("env", Some(key), false, Some(&msg));
            RuntimeError::err("security_blocked", msg)
        })?;
        self.check_capability(Capability::Env, Some(key))?;
        if !self.policy.permits_env(key) {
            let msg = format!("Environment variable '{key}' denied by vard.toml policy");
            self.audit("env", Some(key), false, Some(&msg));
            return Err(RuntimeError::err("env_denied", msg));
        }
        Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn snapshot_env(&self) -> HashMap<String, VarEntry> {
        let mut flat = HashMap::new();
        for scope in &self.scopes {
            for (k, v) in scope {
                flat.insert(k.clone(), v.clone());
            }
        }
        flat
    }

    fn get_var(&self, name: &str) -> Option<Value> {
        for scope in self.scopes.iter().rev() {
            if let Some(entry) = scope.get(name) {
                return Some(entry.value.clone());
            }
        }
        None
    }

    fn define_var(&mut self, name: String, value: Value, mutable: bool) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name, VarEntry { value, mutable });
        }
    }

    fn assign_var(&mut self, name: &str, op: AssignOp, value: Value) -> Result<(), RuntimeError> {
        for scope in self.scopes.iter_mut().rev() {
            if let Some(entry) = scope.get_mut(name) {
                if !entry.mutable {
                    return Err(RuntimeError::err(
                        "immutable",
                        format!("Cannot reassign immutable binding '{name}'"),
                    ));
                }
                entry.value = match op {
                    AssignOp::Assign => value,
                    AssignOp::AddAssign => {
                        let next = eval_binary(BinaryOp::Add, entry.value.clone(), value)?;
                        if self.memory_limit.is_some() {
                            let bytes = estimate_value_bytes(&next);
                            self.memory_bytes = self.memory_bytes.saturating_add(bytes);
                            if let Some(limit) = self.memory_limit {
                                if self.memory_bytes > limit {
                                    return Err(RuntimeError::err(
                                        "memory_limit",
                                        format!("Cell exceeded memory budget ({limit} bytes)"),
                                    ));
                                }
                            }
                        }
                        next
                    }
                    AssignOp::SubAssign => eval_binary(BinaryOp::Sub, entry.value.clone(), value)?,
                    AssignOp::MulAssign => eval_binary(BinaryOp::Mul, entry.value.clone(), value)?,
                    AssignOp::DivAssign => eval_binary(BinaryOp::Div, entry.value.clone(), value)?,
                };
                return Ok(());
            }
        }
        if op == AssignOp::Assign {
            self.define_var(name.to_string(), value, false);
            Ok(())
        } else {
            Err(RuntimeError::err(
                "undefined",
                format!("Undefined variable '{name}'"),
            ))
        }
    }

    fn exec_block(&mut self, stmts: &[VirStmt]) -> Result<(Value, Flow), RuntimeError> {
        let mut last = Value::Unit;
        for s in stmts {
            self.tick()?;
            match self.exec_stmt(s)? {
                (v, Flow::None) => last = v,
                (v, flow) => return Ok((v, flow)),
            }
        }
        Ok((last, Flow::None))
    }

    fn exec_stmt(&mut self, stmt: &VirStmt) -> Result<(Value, Flow), RuntimeError> {
        match stmt {
            VirStmt::Let {
                mutable,
                name,
                value,
            } => {
                let v = self.eval_expr(value)?;
                self.define_var(name.clone(), v, *mutable);
                Ok((Value::Unit, Flow::None))
            }
            VirStmt::Assign { target, op, value } => {
                let v = self.eval_expr(value)?;
                match target {
                    VirAssignTarget::Var(name) => {
                        self.assign_var(name, *op, v)?;
                    }
                    VirAssignTarget::Index { object, index } => {
                        let idx = self.eval_expr(index)?;
                        if let VirExpr::Var(name) = object {
                            self.assign_index(name, idx, v)?;
                        }
                    }
                    VirAssignTarget::Member { object, field } => {
                        if let VirExpr::Var(name) = object {
                            self.assign_member(name, field, v)?;
                        }
                    }
                }
                Ok((Value::Unit, Flow::None))
            }
            VirStmt::Return(opt) => {
                let v = match opt {
                    Some(e) => self.eval_expr(e)?,
                    None => Value::Unit,
                };
                Ok((v.clone(), Flow::Return(v)))
            }
            VirStmt::Break => Ok((Value::Unit, Flow::Break)),
            VirStmt::Continue => Ok((Value::Unit, Flow::Continue)),
            VirStmt::If {
                cond,
                then_body,
                elifs,
                else_body,
            } => {
                let c = self.eval_expr(cond)?;
                if c.is_truthy() {
                    return self.exec_block(then_body);
                }
                for (ec, eb) in elifs {
                    if self.eval_expr(ec)?.is_truthy() {
                        return self.exec_block(eb);
                    }
                }
                if let Some(eb) = else_body {
                    return self.exec_block(eb);
                }
                Ok((Value::Unit, Flow::None))
            }
            VirStmt::For { var, iter, body } => {
                let iterable = self.eval_expr(iter)?;
                let items: Vec<Value> = match iterable {
                    Value::List(v) => v,
                    Value::Text(s) => s.chars().map(|c| Value::Text(c.to_string())).collect(),
                    Value::Map(m) => m.keys().map(|k| Value::Text(k.clone())).collect(),
                    other => {
                        return Err(RuntimeError::err(
                            "type_error",
                            format!("Value {} is not iterable", other.repr()),
                        ));
                    }
                };
                for item in items {
                    self.tick()?;
                    self.scopes.push(HashMap::new());
                    self.define_var(var.clone(), item, false);
                    let res = self.exec_block(body);
                    self.scopes.pop();
                    match res? {
                        (_, Flow::None) | (_, Flow::Continue) => continue,
                        (_, Flow::Break) => break,
                        (v, Flow::Return(rv)) => return Ok((v, Flow::Return(rv))),
                    }
                }
                Ok((Value::Unit, Flow::None))
            }
            VirStmt::While { cond, body } => {
                while self.eval_expr(cond)?.is_truthy() {
                    self.tick()?;
                    self.scopes.push(HashMap::new());
                    let res = self.exec_block(body);
                    self.scopes.pop();
                    match res? {
                        (_, Flow::None) | (_, Flow::Continue) => continue,
                        (_, Flow::Break) => break,
                        (v, Flow::Return(rv)) => return Ok((v, Flow::Return(rv))),
                    }
                }
                Ok((Value::Unit, Flow::None))
            }
            VirStmt::Expr(e) => {
                let v = self.eval_expr(e)?;
                Ok((v, Flow::None))
            }
        }
    }

    fn assign_index(&mut self, name: &str, idx: Value, val: Value) -> Result<(), RuntimeError> {
        for scope in self.scopes.iter_mut().rev() {
            if let Some(entry) = scope.get_mut(name) {
                if !entry.mutable {
                    return Err(RuntimeError::err(
                        "immutable",
                        format!("Cannot mutate index of immutable binding '{name}'"),
                    ));
                }
                match (&mut entry.value, idx) {
                    (Value::List(list), Value::Int(i)) => {
                        let i = i as usize;
                        if i >= list.len() {
                            return Err(RuntimeError::err(
                                "index_error",
                                format!("Index {i} out of bounds for list of length {}", list.len()),
                            ));
                        }
                        list[i] = val;
                        return Ok(());
                    }
                    (Value::Map(map), Value::Text(k)) => {
                        map.insert(k, val);
                        return Ok(());
                    }
                    _ => {
                        return Err(RuntimeError::err(
                            "type_error",
                            format!("Cannot index-assign into '{name}'"),
                        ));
                    }
                }
            }
        }
        Err(RuntimeError::err(
            "undefined",
            format!("Undefined variable '{name}'"),
        ))
    }

    fn assign_member(&mut self, name: &str, field: &str, val: Value) -> Result<(), RuntimeError> {
        for scope in self.scopes.iter_mut().rev() {
            if let Some(entry) = scope.get_mut(name) {
                if !entry.mutable {
                    return Err(RuntimeError::err(
                        "immutable",
                        format!("Cannot mutate field on immutable binding '{name}'"),
                    ));
                }
                if let Value::Record { fields, .. } = &mut entry.value {
                    fields.insert(field.to_string(), val);
                    return Ok(());
                }
            }
        }
        Err(RuntimeError::err(
            "type_error",
            format!("Cannot mutate field '{field}' on '{name}'"),
        ))
    }

    fn eval_expr(&mut self, expr: &VirExpr) -> Result<Value, RuntimeError> {
        self.tick()?;
        match expr {
            VirExpr::Int(n) => Ok(Value::Int(*n)),
            VirExpr::Float(f) => Ok(Value::Float(*f)),
            VirExpr::Text(s) => Ok(Value::Text(s.clone())),
            VirExpr::Bool(b) => Ok(Value::Bool(*b)),
            VirExpr::None => Ok(Value::None),
            VirExpr::Interpolated(parts) => {
                let mut out = String::new();
                for p in parts {
                    match p {
                        VirInterpPart::Literal(l) => out.push_str(l),
                        VirInterpPart::Expr(e) => out.push_str(&self.eval_expr(e)?.display()),
                    }
                }
                self.charge_memory(out.len())?; Ok(Value::Text(out))
            }
            VirExpr::Var(name) => {
                if let Some(v) = self.get_var(name) {
                    return Ok(v);
                }
                if let Some((choice, fields)) = self.variants.get(name) {
                    if fields.is_empty() {
                        return Ok(Value::Variant {
                            choice: choice.clone(),
                            name: name.clone(),
                            fields: Vec::new(),
                        });
                    }
                }
                Err(RuntimeError::err(
                    "undefined",
                    format!("Undefined identifier '{name}'"),
                ))
            }
            VirExpr::List(items) => {
                let mut out = Vec::with_capacity(items.len());
                for i in items {
                    out.push(self.eval_expr(i)?);
                }
                self.charge_memory(out.len() * 32)?; Ok(Value::List(out))
            }
            VirExpr::Map(entries) => {
                let mut map = BTreeMap::new();
                for (k, v) in entries {
                    let kv = self.eval_expr(k)?.display();
                    let vv = self.eval_expr(v)?;
                    map.insert(kv, vv);
                }
                Ok(Value::Map(map))
            }
            VirExpr::Unary { op, expr } => {
                let v = self.eval_expr(expr)?;
                match (op, v) {
                    (UnaryOp::Neg, Value::Int(n)) => Ok(Value::Int(-n)),
                    (UnaryOp::Neg, Value::Float(f)) => Ok(Value::Float(-f)),
                    (UnaryOp::Not, other) => Ok(Value::Bool(!other.is_truthy())),
                    _ => Err(RuntimeError::err("type_error", "Invalid unary operand")),
                }
            }
            VirExpr::Binary { op, left, right } => {
                // Short-circuiting `and` / `or` with optional fallback semantics!
                if *op == BinaryOp::Or {
                    let lv = self.eval_expr(left)?;
                    return match lv {
                        Value::None => self.eval_expr(right),
                        Value::Bool(false) => self.eval_expr(right),
                        Value::Bool(true) => Ok(Value::Bool(true)),
                        other => Ok(other),
                    };
                }
                if *op == BinaryOp::And {
                    let lv = self.eval_expr(left)?;
                    if !lv.is_truthy() {
                        return Ok(Value::Bool(false));
                    }
                    return Ok(Value::Bool(self.eval_expr(right)?.is_truthy()));
                }
                let lv = self.eval_expr(left)?;
                let rv = self.eval_expr(right)?;
                let res = eval_binary(*op, lv, rv)?;
                if matches!(op, BinaryOp::Add) && matches!(res, Value::Text(_) | Value::Secret(_) | Value::List(_)) {
                    self.charge_memory(estimate_value_bytes(&res))?;
                }
                Ok(res)
            }
            VirExpr::Member { object, field } => {
                let obj = self.eval_expr(object)?;
                eval_member(obj, field)
            }
            VirExpr::Index { object, index } => {
                let obj = self.eval_expr(object)?;
                let idx = self.eval_expr(index)?;
                match (obj, idx) {
                    (Value::List(list), Value::Int(i)) => {
                        let actual = if i < 0 {
                            (list.len() as i64 + i) as usize
                        } else {
                            i as usize
                        };
                        list.get(actual).cloned().ok_or_else(|| {
                            RuntimeError::err(
                                "index_error",
                                format!("Index {i} out of bounds (len {})", list.len()),
                            )
                        })
                    }
                    (Value::Map(map), key) => {
                        Ok(map.get(&key.display()).cloned().unwrap_or(Value::None))
                    }
                    (Value::Text(s), Value::Int(i)) => s
                        .chars()
                        .nth(i as usize)
                        .map(|c| Value::Text(c.to_string()))
                        .ok_or_else(|| RuntimeError::err("index_error", "String index out of bounds")),
                    _ => Err(RuntimeError::err("type_error", "Invalid index operation")),
                }
            }
            VirExpr::Call { callee, args } => self.eval_call(callee, args),
            VirExpr::When { subject, arms } => {
                let val = self.eval_expr(subject)?;
                for arm in arms {
                    let mut bindings = Vec::new();
                    if match_pattern(&arm.pattern, &val, &mut bindings) {
                        self.scopes.push(HashMap::new());
                        for (k, v) in bindings {
                            self.define_var(k, v, false);
                        }
                        let (res, _flow) = self.exec_block(&arm.body)?;
                        self.scopes.pop();
                        return Ok(res);
                    }
                }
                Err(RuntimeError::err(
                    "match_error",
                    format!("No `when` arm matched value {}", val.repr()),
                ))
            }
            VirExpr::Cell {
                allow,
                timeout_ms,
                retry,
                fuel,
                body,
            } => Ok(self.run_cell(allow, *timeout_ms, *retry, *fuel, body)),
        }
    }

    fn eval_call(
        &mut self,
        callee: &VirExpr,
        args: &[(Option<String>, VirExpr)],
    ) -> Result<Value, RuntimeError> {
        // Module function call: `<mod>.<fn>(...)` or `std.<mod>.<fn>(...)`
        if let VirExpr::Member { object, field } = callee {
            let mod_ns: Option<&str> = match object.as_ref() {
                VirExpr::Var(ns) if self.get_var(ns).is_none() && crate::stdlib::is_stdlib_module(ns) => {
                    Some(ns.as_str())
                }
                VirExpr::Member { object: inner, field: mname } => {
                    if let VirExpr::Var(prefix) = inner.as_ref() {
                        if prefix == "std" && self.get_var("std").is_none() && crate::stdlib::is_stdlib_module(mname) {
                            Some(mname.as_str())
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let Some(ns) = mod_ns {
                let mut eval_args = Vec::with_capacity(args.len());
                for (_, a) in args {
                    eval_args.push(self.eval_expr(a)?);
                }
                return self.call_module(ns, field, &eval_args);
            }

            // Method call
            let obj = self.eval_expr(object)?;
            let mut eval_args = Vec::with_capacity(args.len());
            for (_, a) in args {
                eval_args.push(self.eval_expr(a)?);
            }
            let res = call_method(obj, field, &eval_args)?;
            if matches!(res, Value::Text(_) | Value::Secret(_) | Value::List(_) | Value::Map(_)) {
                self.charge_memory(estimate_value_bytes(&res))?;
            }
            if let Value::Secret(ref raw) = res {
                self.secrets.register(raw);
            }
            return Ok(res);
        }

        // Direct call
        if let VirExpr::Var(name) = callee {
            match name.as_str() {
                "print" => {
                    let mut parts = Vec::new();
                    for (_, a) in args {
                        parts.push(self.eval_expr(a)?.display());
                    }
                    let line = self.secrets.scrub(&parts.join(" "));
                    self.sink.println(&line);
                    return Ok(Value::Unit);
                }
                "len" => {
                    let v = args.first().map(|(_, a)| self.eval_expr(a)).transpose()?.unwrap_or(Value::None);
                    return match v {
                        Value::List(l) => Ok(Value::Int(l.len() as i64)),
                        Value::Map(m) => Ok(Value::Int(m.len() as i64)),
                        Value::Text(s) => Ok(Value::Int(s.chars().count() as i64)),
                        _ => Err(RuntimeError::err("type_error", "`len` expects List, Map, or Text")),
                    };
                }
                "text" => {
                    let v = args.first().map(|(_, a)| self.eval_expr(a)).transpose()?.unwrap_or(Value::None);
                    return Ok(Value::Text(v.display()));
                }
                "int" => {
                    let v = args.first().map(|(_, a)| self.eval_expr(a)).transpose()?.unwrap_or(Value::Int(0));
                    return match v {
                        Value::Int(n) => Ok(Value::Int(n)),
                        Value::Float(f) => Ok(Value::Int(f as i64)),
                        Value::Text(s) => s
                            .trim()
                            .parse::<i64>()
                            .map(Value::Int)
                            .map_err(|_| RuntimeError::err("parse_error", format!("Cannot parse '{s}' as Int"))),
                        Value::Bool(b) => Ok(Value::Int(i64::from(b))),
                        _ => Err(RuntimeError::err("type_error", "Cannot convert value to Int")),
                    };
                }
                "float" => {
                    let v = args.first().map(|(_, a)| self.eval_expr(a)).transpose()?.unwrap_or(Value::Float(0.0));
                    return match v {
                        Value::Float(f) => Ok(Value::Float(f)),
                        Value::Int(n) => Ok(Value::Float(n as f64)),
                        Value::Text(s) => s
                            .trim()
                            .parse::<f64>()
                            .map(Value::Float)
                            .map_err(|_| RuntimeError::err("parse_error", format!("Cannot parse '{s}' as Float"))),
                        _ => Err(RuntimeError::err("type_error", "Cannot convert value to Float")),
                    };
                }
                "range" => {
                    let mut vals = Vec::new();
                    for (_, a) in args {
                        vals.push(self.eval_expr(a)?);
                    }
                    let (start, end) = match vals.as_slice() {
                        [Value::Int(e)] => (0, *e),
                        [Value::Int(s), Value::Int(e)] => (*s, *e),
                        _ => return Err(RuntimeError::err("type_error", "`range` expects 1 or 2 Int arguments")),
                    };
                    let list = (start..end).map(Value::Int).collect();
                    return Ok(Value::List(list));
                }
                "Ok" => {
                    let v = args.first().map(|(_, a)| self.eval_expr(a)).transpose()?.unwrap_or(Value::Unit);
                    return Ok(Value::Ok(Box::new(v)));
                }
                "Broken" => {
                    let v = args.first().map(|(_, a)| self.eval_expr(a)).transpose()?.unwrap_or(Value::None);
                    let msg = match v {
                        Value::Text(s) => s,
                        other => other.display(),
                    };
                    return Ok(Value::Broken {
                        kind: "user_error".to_string(),
                        message: msg,
                        attempts: 1,
                    });
                }
                _ => {}
            }

            // Record constructor
            if let Some(rec) = self.records.get(name).cloned() {
                let mut fields = BTreeMap::new();
                for fname in &rec.fields {
                    if rec.optional_fields.contains(fname) {
                        fields.insert(fname.clone(), Value::None);
                    }
                }
                for (idx, (aname, aexpr)) in args.iter().enumerate() {
                    let val = self.eval_expr(aexpr)?;
                    if let Some(k) = aname {
                        fields.insert(k.clone(), val);
                    } else if let Some(k) = rec.fields.get(idx) {
                        fields.insert(k.clone(), val);
                    }
                }
                return Ok(Value::Record {
                    name: rec.name,
                    fields,
                });
            }

            // Choice variant constructor
            if let Some((choice, field_names)) = self.variants.get(name).cloned() {
                let mut fields = Vec::new();
                for (idx, (aname, aexpr)) in args.iter().enumerate() {
                    let val = self.eval_expr(aexpr)?;
                    let k = aname
                        .clone()
                        .or_else(|| field_names.get(idx).cloned())
                        .unwrap_or_else(|| format!("_{idx}"));
                    fields.push((k, val));
                }
                return Ok(Value::Variant {
                    choice,
                    name: name.clone(),
                    fields,
                });
            }

            // User-defined function
            return self.call_function(name, args);
        }

        Err(RuntimeError::err("type_error", "Expression is not callable"))
    }

    fn call_function(
        &mut self,
        name: &str,
        args: &[(Option<String>, VirExpr)],
    ) -> Result<Value, RuntimeError> {
        let func = self
            .functions
            .get(name)
            .cloned()
            .ok_or_else(|| RuntimeError::err("undefined", format!("Undefined function '{name}'")))?;

        let mut arg_vals: Vec<(Option<String>, Value)> = Vec::with_capacity(args.len());
        for (n, expr) in args {
            arg_vals.push((n.clone(), self.eval_expr(expr)?));
        }

        let mut frame = HashMap::new();
        for (idx, param) in func.params.iter().enumerate() {
            let val = if let Some((_, v)) = arg_vals
                .iter()
                .find(|(n, _)| n.as_deref() == Some(param.name.as_str()))
            {
                v.clone()
            } else if let Some((None, v)) = arg_vals.get(idx) {
                v.clone()
            } else if let Some(def) = &param.default {
                self.eval_expr(def)?
            } else {
                Value::None
            };
            frame.insert(
                param.name.clone(),
                VarEntry {
                    value: val,
                    mutable: false,
                },
            );
        }

        if self.call_depth >= MAX_CALL_DEPTH {
            return Err(RuntimeError::err(
                "stack_overflow",
                format!("Maximum call depth ({MAX_CALL_DEPTH}) exceeded calling '{name}'"),
            ));
        }
        self.call_depth += 1;
        self.scopes.push(frame);
        self.fn_caps.push(func.effect_boundary.clone());
        let res = self.exec_block(&func.body);
        self.fn_caps.pop();
        self.scopes.pop();
        self.call_depth -= 1;

        let (val, flow) = res?;
        match flow {
            Flow::Return(rv) => Ok(rv),
            _ => Ok(val),
        }
    }

    fn call_module(&mut self, ns: &str, field: &str, args: &[Value]) -> Result<Value, RuntimeError> {
        match (ns, field) {
            ("terminal", "print") => {
                let text = args.iter().map(|a| a.display()).collect::<Vec<_>>().join(" ");
                let safe = self.secrets.scrub(&text);
                self.sink.println(&safe);
                Ok(Value::Unit)
            }
            ("terminal", "eprint") => {
                let text = args.iter().map(|a| a.display()).collect::<Vec<_>>().join(" ");
                let safe = self.secrets.scrub(&text);
                self.sink.eprintln(&safe);
                Ok(Value::Unit)
            }
            ("net", "get") => {
                let url = args.first().map(|a| a.display()).unwrap_or_default();
                self.http_request("GET", &url, None)
            }
            ("net", "post") => {
                let url = args.first().map(|a| a.display()).unwrap_or_default();
                let body = args.get(1).map(|a| a.display()).unwrap_or_default();
                self.http_request("POST", &url, Some(&body))
            }
            ("files", "read") => {
                let path = args.first().map(|a| a.display()).unwrap_or_default();
                self.check_path_capability(Capability::FilesRead, &path)?;
                let content = std::fs::read_to_string(&path)
                    .map_err(|e| RuntimeError::err("io_error", format!("Failed to read '{path}': {e}")))?;
                self.charge_memory(content.len())?;
                Ok(Value::Text(content))
            }
            ("files", "exists") => {
                let path = args.first().map(|a| a.display()).unwrap_or_default();
                self.check_path_capability(Capability::FilesRead, &path)?;
                Ok(Value::Bool(std::path::Path::new(&path).exists()))
            }
            ("files", "list") => {
                let path = args.first().map(|a| a.display()).unwrap_or_default();
                self.check_path_capability(Capability::FilesRead, &path)?;
                let entries = std::fs::read_dir(&path)
                    .map_err(|e| RuntimeError::err("io_error", format!("Failed to list '{path}': {e}")))?;
                let mut names = Vec::new();
                for entry in entries.flatten() {
                    if let Some(n) = entry.file_name().to_str() {
                        names.push(Value::Text(n.to_string()));
                    }
                }
                names.sort_by_key(|v| v.display());
                Ok(Value::List(names))
            }
            ("files", "write") => {
                let path = args.first().map(|a| a.display()).unwrap_or_default();
                self.check_path_capability(Capability::FilesWrite, &path)?;
                let content = args.get(1).map(|a| a.display()).unwrap_or_default();
                safe_atomic_write(std::path::Path::new(&path), content.as_bytes())
                    .map(|_| Value::Unit)
                    .map_err(|msg| RuntimeError::err("security_blocked", msg))
            }
            ("files", "append") => {
                let path = args.first().map(|a| a.display()).unwrap_or_default();
                self.check_path_capability(Capability::FilesWrite, &path)?;
                reject_symlink_target(std::path::Path::new(&path))
                    .map_err(|msg| RuntimeError::err("security_blocked", msg))?;
                let content = args.get(1).map(|a| a.display()).unwrap_or_default();
                let mut f = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
                    .map_err(|e| RuntimeError::err("io_error", format!("Failed to open '{path}': {e}")))?;
                f.write_all(content.as_bytes())
                    .map(|_| Value::Unit)
                    .map_err(|e| RuntimeError::err("io_error", format!("Failed to append '{path}': {e}")))
            }
            ("files", "delete") => {
                let path = args.first().map(|a| a.display()).unwrap_or_default();
                self.check_path_capability(Capability::FilesWrite, &path)?;
                reject_symlink_target(std::path::Path::new(&path))
                    .map_err(|msg| RuntimeError::err("security_blocked", msg))?;
                std::fs::remove_file(&path)
                    .map(|_| Value::Unit)
                    .map_err(|e| RuntimeError::err("io_error", format!("Failed to delete '{path}': {e}")))
            }
            ("env", "get") => {
                let key = args.first().map(|a| a.display()).unwrap_or_default();
                self.check_env_capability(&key)?;
                Ok(match std::env::var(&key) {
                    Ok(v) => Value::Text(v),
                    Err(_) => Value::None,
                })
            }
            ("env", "has") => {
                let key = args.first().map(|a| a.display()).unwrap_or_default();
                self.check_env_capability(&key)?;
                Ok(Value::Bool(std::env::var_os(&key).is_some()))
            }
            ("env", "keys") => {
                self.check_capability(Capability::Env, None)?;
                let mut keys: Vec<Value> = std::env::vars()
                    .filter(|(k, _)| self.policy.permits_env(k))
                    .map(|(k, _)| Value::Text(k))
                    .collect();
                keys.sort_by_key(|v| v.display());
                Ok(Value::List(keys))
            }
            ("json", "parse") => {
                let raw = args.first().map(|a| a.display()).unwrap_or_default();
                validate_json_safety(&raw)
                    .map_err(|msg| RuntimeError::err("dos_blocked", msg))?;
                serde_json::from_str(&raw)
                    .map(Value::Json)
                    .map_err(|e| RuntimeError::err("json_error", format!("Invalid JSON: {e}")))
            }
            ("math", "abs") => match args.first() {
                Some(Value::Int(n)) => Ok(Value::Int(n.abs())),
                Some(Value::Float(f)) => Ok(Value::Float(f.abs())),
                _ => Err(RuntimeError::err("type_error", "`math.abs` expects a number")),
            },
            ("math", "floor") => match args.first() {
                Some(Value::Int(n)) => Ok(Value::Int(*n)),
                Some(Value::Float(f)) => Ok(Value::Int(f.floor() as i64)),
                _ => Err(RuntimeError::err("type_error", "`math.floor` expects a number")),
            },
            ("math", "ceil") => match args.first() {
                Some(Value::Int(n)) => Ok(Value::Int(*n)),
                Some(Value::Float(f)) => Ok(Value::Int(f.ceil() as i64)),
                _ => Err(RuntimeError::err("type_error", "`math.ceil` expects a number")),
            },
            ("math", "sqrt") => match args.first() {
                Some(Value::Int(n)) => Ok(Value::Float((*n as f64).sqrt())),
                Some(Value::Float(f)) => Ok(Value::Float(f.sqrt())),
                _ => Err(RuntimeError::err("type_error", "`math.sqrt` expects a number")),
            },
            ("math", "min") => match (args.first(), args.get(1)) {
                (Some(Value::Int(a)), Some(Value::Int(b))) => Ok(Value::Int(*a.min(b))),
                (Some(a), Some(b)) => Ok(Value::Float(to_f64(a)?.min(to_f64(b)?))),
                _ => Err(RuntimeError::err("type_error", "`math.min` expects two numbers")),
            },
            ("math", "max") => match (args.first(), args.get(1)) {
                (Some(Value::Int(a)), Some(Value::Int(b))) => Ok(Value::Int(*a.max(b))),
                (Some(a), Some(b)) => Ok(Value::Float(to_f64(a)?.max(to_f64(b)?))),
                _ => Err(RuntimeError::err("type_error", "`math.max` expects two numbers")),
            },
            ("sys", "panic") => {
                let msg = args
                    .first()
                    .map(|a| a.display())
                    .unwrap_or_else(|| "explicit panic".to_string());
                panic!("{msg}");
            }
            ("sys", "sleep") => {
                #[cfg(target_arch = "wasm32")]
                {
                    let _ = args;
                    return Err(RuntimeError::err(
                        "unsupported_platform",
                        "`sys.sleep` is unavailable on wasm32-unknown-unknown targets",
                    ));
                }
                #[cfg(not(target_arch = "wasm32"))]
                {
                    let ms = match args.first() {
                        Some(Value::Int(n)) if *n >= 0 => *n as u64,
                        _ => 0,
                    };
                    let step = 10u64;
                    let mut elapsed = 0u64;
                    while elapsed < ms {
                        self.tick()?;
                        let chunk = (ms - elapsed).min(step);
                        std::thread::sleep(Duration::from_millis(chunk));
                        elapsed += chunk;
                    }
                    Ok(Value::Unit)
                }
            }
            // Secret module — zero-leak taint-tracked credentials
            ("secret", "wrap") => {
                let raw = match args.first() {
                    Some(Value::Secret(s)) => s.clone(),
                    Some(v) => v.display(),
                    None => String::new(),
                };
                self.secrets.register(&raw);
                Ok(Value::Secret(raw))
            }
            ("secret", "from_env") | ("env", "get_secret") => {
                let key = args.first().map(|a| a.display()).unwrap_or_default();
                self.check_env_capability(&key)?;
                self.audit("secret.from_env", Some(&key), true, None);
                Ok(match std::env::var(&key) {
                    Ok(v) => {
                        self.secrets.register(&v);
                        Value::Secret(v)
                    }
                    Err(_) => Value::None,
                })
            }
            ("secret", "bearer") => {
                let raw = match args.first() {
                    Some(Value::Secret(s)) => s.clone(),
                    Some(v) => v.display(),
                    None => String::new(),
                };
                self.secrets.register(&raw);
                let out = format!("Bearer {raw}");
                self.secrets.register(&out);
                Ok(Value::Secret(out))
            }
            ("secret", "prefix") => {
                let pfx = args.first().map(|a| a.display()).unwrap_or_default();
                let raw = match args.get(1) {
                    Some(Value::Secret(s)) => s.clone(),
                    Some(v) => v.display(),
                    None => String::new(),
                };
                self.secrets.register(&raw);
                let out = format!("{pfx}{raw}");
                self.secrets.register(&out);
                Ok(Value::Secret(out))
            }
            ("secret", "is_secret") => {
                Ok(Value::Bool(matches!(args.first(), Some(Value::Secret(_)))))
            }
            ("secret", "reveal") => {
                self.audit("secret.reveal", None, true, Some("explicit unmask"));
                let raw = match args.first() {
                    Some(Value::Secret(s)) => s.clone(),
                    Some(v) => v.display(),
                    None => String::new(),
                };
                Ok(Value::Text(raw))
            }
            // Structured JSON logger with automatic Secret redaction
            ("log", level @ ("debug" | "info" | "warn" | "error")) => {
                let msg = args.first().map(|a| a.display()).unwrap_or_default();
                let mut obj = serde_json::Map::new();
                obj.insert("ts".to_string(), serde_json::Value::String(crate::stdlib::time_mod::now_iso()));
                obj.insert("level".to_string(), serde_json::Value::String(level.to_uppercase()));
                obj.insert("msg".to_string(), serde_json::Value::String(msg));
                if let Some(fields_val) = args.get(1) {
                    obj.insert("fields".to_string(), crate::stdlib::data_mod::value_to_json(fields_val));
                }
                let line = self.secrets.scrub(&serde_json::Value::Object(obj).to_string());
                if level == "error" || level == "warn" {
                    self.sink.eprintln(&line);
                } else {
                    self.sink.println(&line);
                }
                Ok(Value::Unit)
            }
            // Full HTTP client with custom headers & transparent Secret wire injection
            ("http", "get") | ("net", "get_with") => {
                let url = args.first().map(|a| a.display()).unwrap_or_default();
                let headers = extract_headers(args.get(1));
                self.http_request_with_headers("GET", &url, None, &headers)
            }
            ("http", "post") | ("net", "post_with") => {
                let url = args.first().map(|a| a.display()).unwrap_or_default();
                let body = args.get(1).map(|a| a.display()).unwrap_or_default();
                let headers = extract_headers(args.get(2));
                self.http_request_with_headers("POST", &url, Some(&body), &headers)
            }
            ("http", "put") => {
                let url = args.first().map(|a| a.display()).unwrap_or_default();
                let body = args.get(1).map(|a| a.display()).unwrap_or_default();
                let headers = extract_headers(args.get(2));
                self.http_request_with_headers("PUT", &url, Some(&body), &headers)
            }
            ("http", "delete") => {
                let url = args.first().map(|a| a.display()).unwrap_or_default();
                let headers = extract_headers(args.get(1));
                self.http_request_with_headers("DELETE", &url, None, &headers)
            }
            ("http", "request") | ("net", "request") => {
                let method = args.first().map(|a| a.display().to_uppercase()).unwrap_or_else(|| "GET".into());
                let url = args.get(1).map(|a| a.display()).unwrap_or_default();
                let body = args.get(2).map(|a| a.display());
                let headers = extract_headers(args.get(3));
                self.http_request_with_headers(&method, &url, body.as_deref(), &headers)
            }
            // Extended env helpers
            ("env", "require") => {
                let key = args.first().map(|a| a.display()).unwrap_or_default();
                self.check_env_capability(&key)?;
                std::env::var(&key)
                    .map(Value::Text)
                    .map_err(|_| RuntimeError::err("env_error", format!("Required env var '{key}' is not set")))
            }
            // Extended files / fs helpers (all strictly path-scoped!)
            ("files", "read_lines") | ("fs", "read_lines") => {
                let path = args.first().map(|a| a.display()).unwrap_or_default();
                self.check_path_capability(Capability::FilesRead, &path)?;
                let content = std::fs::read_to_string(&path)
                    .map_err(|e| RuntimeError::err("io_error", format!("Failed to read '{path}': {e}")))?;
                Ok(Value::List(content.lines().map(|l| Value::Text(l.to_string())).collect()))
            }
            ("files", "read_json") | ("fs", "read_json") => {
                let path = args.first().map(|a| a.display()).unwrap_or_default();
                self.check_path_capability(Capability::FilesRead, &path)?;
                let content = std::fs::read_to_string(&path)
                    .map_err(|e| RuntimeError::err("io_error", format!("Failed to read '{path}': {e}")))?;
                self.charge_memory(content.len())?;
                validate_json_safety(&content)
                    .map_err(|msg| RuntimeError::err("dos_blocked", msg))?;
                serde_json::from_str(&content)
                    .map(Value::Json)
                    .map_err(|e| RuntimeError::err("json_error", format!("Invalid JSON in '{path}': {e}")))
            }
            ("files", "write_json") | ("fs", "write_json") => {
                let path = args.first().map(|a| a.display()).unwrap_or_default();
                self.check_path_capability(Capability::FilesWrite, &path)?;
                let val = args.get(1).cloned().unwrap_or(Value::None);
                let j = crate::stdlib::data_mod::value_to_json(&val);
                let content = serde_json::to_string_pretty(&j)
                    .map_err(|e| RuntimeError::err("json_error", e.to_string()))?;
                safe_atomic_write(std::path::Path::new(&path), content.as_bytes())
                    .map(|_| Value::Unit)
                    .map_err(|msg| RuntimeError::err("security_blocked", msg))
            }
            ("files", "is_file") | ("fs", "is_file") => {
                let path = args.first().map(|a| a.display()).unwrap_or_default();
                self.check_path_capability(Capability::FilesRead, &path)?;
                Ok(Value::Bool(std::path::Path::new(&path).is_file()))
            }
            ("files", "is_dir") | ("fs", "is_dir") => {
                let path = args.first().map(|a| a.display()).unwrap_or_default();
                self.check_path_capability(Capability::FilesRead, &path)?;
                Ok(Value::Bool(std::path::Path::new(&path).is_dir()))
            }
            ("files", "size") | ("fs", "size") => {
                let path = args.first().map(|a| a.display()).unwrap_or_default();
                self.check_path_capability(Capability::FilesRead, &path)?;
                let meta = std::fs::metadata(&path)
                    .map_err(|e| RuntimeError::err("io_error", format!("Failed to stat '{path}': {e}")))?;
                Ok(Value::Int(meta.len() as i64))
            }
            ("files", "mkdir") | ("fs", "mkdir") => {
                let path = args.first().map(|a| a.display()).unwrap_or_default();
                self.check_path_capability(Capability::FilesWrite, &path)?;
                std::fs::create_dir_all(&path)
                    .map(|_| Value::Unit)
                    .map_err(|e| RuntimeError::err("io_error", format!("Failed to mkdir '{path}': {e}")))
            }
            ("files", "copy") | ("fs", "copy") => {
                let src = args.first().map(|a| a.display()).unwrap_or_default();
                let dst = args.get(1).map(|a| a.display()).unwrap_or_default();
                self.check_path_capability(Capability::FilesRead, &src)?;
                self.check_path_capability(Capability::FilesWrite, &dst)?;
                reject_symlink_target(std::path::Path::new(&dst))
                    .map_err(|msg| RuntimeError::err("security_blocked", msg))?;
                std::fs::copy(&src, &dst)
                    .map(|_| Value::Unit)
                    .map_err(|e| RuntimeError::err("io_error", format!("Failed to copy '{src}' -> '{dst}': {e}")))
            }
            ("fs", "read") => self.call_module("files", "read", args),
            ("fs", "exists") => self.call_module("files", "exists", args),
            ("fs", "list") => self.call_module("files", "list", args),
            ("fs", "write") => self.call_module("files", "write", args),
            ("fs", "append") => self.call_module("files", "append", args),
            ("fs", "delete") => self.call_module("files", "delete", args),
            _ => {
                if let Some(val) = crate::stdlib::call_pure_stdlib(ns, field, args)? {
                    if let Value::Secret(ref raw) = val {
                        self.secrets.register(raw);
                    }
                    if matches!(val, Value::Text(_) | Value::Secret(_) | Value::List(_) | Value::Map(_) | Value::Json(_)) {
                        self.charge_memory(estimate_value_bytes(&val))?;
                    }
                    return Ok(val);
                }
                Err(RuntimeError::err(
                    "undefined",
                    format!("Unknown function '{ns}.{field}'"),
                ))
            }
        }
    }

    /// Executes a `cell` inside an isolated OS thread with panic containment,
    /// zero shared mutable state, cooperative cancellation, timeout, fuel, and retry policy.
    fn http_request(
        &mut self,
        initial_method: &str,
        initial_url: &str,
        initial_body: Option<&str>,
    ) -> Result<Value, RuntimeError> {
        self.http_request_with_headers(initial_method, initial_url, initial_body, &[])
    }

    fn http_request_with_headers(
        &mut self,
        initial_method: &str,
        initial_url: &str,
        initial_body: Option<&str>,
        initial_headers: &[(String, String, bool)], // (name, raw_wire_value, is_sensitive)
    ) -> Result<Value, RuntimeError> {
        let mut method = validate_http_method(initial_method)
            .map_err(|msg| RuntimeError::err(classify_security_err(&msg), msg))?;
        validate_http_headers(initial_headers)
            .map_err(|msg| RuntimeError::err(classify_security_err(&msg), msg))?;
        if let Some(b) = initial_body {
            if b.len() > MAX_HTTP_REQUEST_BYTES {
                return Err(RuntimeError::err(
                    "dos_blocked",
                    format!("HTTP request body exceeds {MAX_HTTP_REQUEST_BYTES}-byte limit"),
                ));
            }
        }
        let (init_host, init_port) = validate_http_url(initial_url).map_err(|msg| {
            self.audit("net", Some(initial_url), false, Some(&msg));
            RuntimeError::err(classify_security_err(&msg), msg)
        })?;
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (&mut method, init_host, init_port);
            self.check_capability(Capability::Net, Some(initial_url))?;
            return Err(RuntimeError::err(
                "unsupported_platform",
                "Native HTTP client is disabled on wasm32 targets (use host bridge instead)",
            ));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let init_scheme = url_scheme(initial_url);
            let initial_origin = (init_scheme, init_host, init_port);
            let mut current_url = initial_url.to_string();
            let mut body_opt = initial_body.map(|b| b.to_string());
            let mut headers = initial_headers.to_vec();

            for _hop in 0..=MAX_REDIRECTS {
                if _hop > 0 {
                    validate_http_url(&current_url).map_err(|msg| {
                        self.audit("net", Some(&current_url), false, Some(&msg));
                        RuntimeError::err(classify_security_err(&msg), msg)
                    })?;
                }
                self.check_capability(Capability::Net, Some(&current_url))?;
                let timeout = self
                    .deadline
                    .map(|dl| dl.saturating_duration_since(Instant::now()))
                    .unwrap_or(Duration::from_secs(15));
                let agent = ureq::AgentBuilder::new()
                    .redirects(0)
                    .timeout(timeout)
                    .resolver(crate::security::HardenedDnsResolver)
                    .build();

                let mut req = agent.request(&method, &current_url);
                let mut has_ct = false;
                for (k, v, _) in &headers {
                    if k.eq_ignore_ascii_case("content-type") {
                        has_ct = true;
                    }
                    req = req.set(k, v);
                }
                let resp = if matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
                    if !has_ct {
                        req = req.set("Content-Type", "application/json");
                    }
                    req.send_string(body_opt.as_deref().unwrap_or(""))
                } else {
                    req.call()
                };

                let r = match resp {
                    Ok(r) => r,
                    Err(ureq::Error::Status(_, r)) => r,
                    Err(e) => {
                        let msg = e.to_string();
                        let kind = classify_security_err(&msg);
                        let final_kind = if kind == "security_blocked" {
                            "network_error"
                        } else {
                            kind
                        };
                        return Err(RuntimeError::err(final_kind, msg));
                    }
                };

                let status = r.status() as i64;
                if matches!(status, 301 | 302 | 303 | 307 | 308) {
                    if let Some(loc) = r.header("Location") {
                        crate::security::reject_crlf_and_null(loc, "redirect Location")
                            .map_err(|msg| RuntimeError::err("crlf_blocked", msg))?;
                        let next = resolve_redirect_url(&current_url, loc);
                        let (next_host, next_port) = validate_http_url(&next).map_err(|msg| {
                            self.audit("net", Some(&next), false, Some(&msg));
                            RuntimeError::err(classify_security_err(&msg), msg)
                        })?;
                        let next_origin = (url_scheme(&next), next_host, next_port);
                        // Security: strip Authorization, Cookie, and any Secret-tainted header
                        // on cross-origin redirect (scheme, host, OR port change, incl. HTTPS->HTTP downgrade)!
                        if next_origin != initial_origin {
                            headers.retain(|(k, _, sensitive)| {
                                !sensitive
                                    && !k.eq_ignore_ascii_case("authorization")
                                    && !k.eq_ignore_ascii_case("cookie")
                            });
                        }
                        if status == 303 || ((status == 301 || status == 302) && method == "POST") {
                            method = "GET".to_string();
                            body_opt = None;
                        }
                        current_url = next;
                        continue;
                    }
                }

                let body = read_bounded_body(r, MAX_HTTP_BODY_BYTES)?;
                self.charge_memory(body.len())?;
                return Ok(Value::Response {
                    status,
                    body,
                    ok: (200..300).contains(&status),
                });
            }

            Err(RuntimeError::err(
                "network_error",
                format!("Too many HTTP redirects (max {MAX_REDIRECTS})"),
            ))
        }
    }

    #[cfg(target_arch = "wasm32")]
    fn run_cell(
        &self,
        _allow: &BTreeSet<Capability>,
        _timeout_ms: Option<u64>,
        _retry: u32,
        _fuel: Option<u64>,
        _body: &[VirStmt],
    ) -> Value {
        // Fail closed on wasm32-unknown-unknown: OS threads and Instant::now() are unavailable,
        // so returning Broken avoids panicking and never silently drops cell isolation guarantees.
        Value::Broken {
            kind: "unsupported_platform".to_string(),
            message: "Isolated OS-thread cells are unavailable on wasm32-unknown-unknown targets"
                .to_string(),
            attempts: 1,
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn run_cell(
        &self,
        allow: &BTreeSet<Capability>,
        timeout_ms: Option<u64>,
        retry: u32,
        fuel: Option<u64>,
        body: &[VirStmt],
    ) -> Value {
        let max_attempts = retry.saturating_add(1);
        let env_snapshot = self.snapshot_env();
        let mut last_kind = "cell_error".to_string();
        let mut last_msg = "Unknown cell failure".to_string();

        for attempt in 1..=max_attempts {
            let cancel = Arc::new(AtomicBool::new(false));
            let cancel_worker = cancel.clone();
            let program = self.program.clone();
            let policy = self.policy.clone();
            let sink = self.sink.clone();
            let allow_clone = allow.clone();
            let body_clone = body.to_vec();
            let env_clone = env_snapshot.clone();
            let deadline = timeout_ms.map(|ms| Instant::now() + Duration::from_millis(ms));
            let audit_clone = self.audit_log.clone();
            let secrets_clone = self.secrets.clone();

            let (tx, rx) = mpsc::channel();

            ensure_cell_panic_hook();
            let spawned = std::thread::Builder::new()
                .stack_size(8 * 1024 * 1024)
                .spawn(move || {
                IN_VARD_CELL.with(|f| f.set(true));
                let result = catch_unwind(AssertUnwindSafe(|| {
                    let mut worker = Vm::new(
                        program,
                        policy,
                        sink,
                        Some(allow_clone),
                        cancel_worker,
                        fuel,
                        deadline,
                        audit_clone,
                        secrets_clone,
                    );
                    worker.scopes = vec![env_clone];
                    worker.exec_block(&body_clone)
                }));

                IN_VARD_CELL.with(|f| f.set(false));
                let outcome = match result {
                    Ok(Ok((_val, Flow::Return(rv)))) => Ok(rv),
                    Ok(Ok((val, _))) => Ok(val),
                    Ok(Err(e)) => Err(e),
                    Err(payload) => {
                        let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                            (*s).to_string()
                        } else if let Some(s) = payload.downcast_ref::<String>() {
                            s.clone()
                        } else {
                            "Worker thread panicked".to_string()
                        };
                        Err(RuntimeError::err("panic", msg))
                    }
                };
                let _ = tx.send(outcome);
            });
            if spawned.is_err() {
                return Value::Broken {
                    kind: "resource_error".to_string(),
                    message: "Failed to spawn isolated cell thread".to_string(),
                    attempts: attempt,
                };
            }

            let wait_result = match timeout_ms {
                Some(ms) => match rx.recv_timeout(Duration::from_millis(ms)) {
                    Ok(res) => res,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        cancel.store(true, Ordering::Relaxed);
                        Err(RuntimeError::Timeout(ms))
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        Err(RuntimeError::err("panic", "Worker thread aborted unexpectedly"))
                    }
                },
                None => rx.recv().unwrap_or_else(|_| {
                    Err(RuntimeError::err("panic", "Worker thread aborted unexpectedly"))
                }),
            };

            match wait_result {
                Ok(val) => return Value::Ok(Box::new(val)),
                Err(err) => {
                    last_kind = err.kind().to_string();
                    last_msg = err.message();
                    if attempt < max_attempts {
                        continue;
                    }
                }
            }
        }

        Value::Broken {
            kind: last_kind,
            message: self.secrets.scrub(&last_msg),
            attempts: max_attempts,
        }
    }
}

fn to_f64(v: &Value) -> Result<f64, RuntimeError> {
    match v {
        Value::Int(n) => Ok(*n as f64),
        Value::Float(f) => Ok(*f),
        _ => Err(RuntimeError::err("type_error", "Expected numeric value")),
    }
}

fn eval_binary(op: BinaryOp, left: Value, right: Value) -> Result<Value, RuntimeError> {
    match op {
        BinaryOp::Add => match (left, right) {
            (Value::Int(a), Value::Int(b)) => a
                .checked_add(b)
                .map(Value::Int)
                .ok_or_else(|| RuntimeError::err("overflow", "Integer addition overflow")),
            (Value::Float(a), Value::Float(b)) => Ok(Value::Float(a + b)),
            (Value::Int(a), Value::Float(b)) => Ok(Value::Float(a as f64 + b)),
            (Value::Float(a), Value::Int(b)) => Ok(Value::Float(a + b as f64)),
            (Value::Text(a), Value::Text(b)) => Ok(Value::Text(format!("{a}{b}"))),
            (Value::Secret(a), Value::Text(b)) => Ok(Value::Secret(format!("{a}{b}"))),
            (Value::Text(a), Value::Secret(b)) => Ok(Value::Secret(format!("{a}{b}"))),
            (Value::Secret(a), Value::Secret(b)) => Ok(Value::Secret(format!("{a}{b}"))),
            (Value::List(mut a), Value::List(b)) => {
                a.extend(b);
                Ok(Value::List(a))
            }
            (a, b) => Err(RuntimeError::err(
                "type_error",
                format!("Cannot add {} and {}", a.repr(), b.repr()),
            )),
        },
        BinaryOp::Sub => match (left, right) {
            (Value::Int(a), Value::Int(b)) => a
                .checked_sub(b)
                .map(Value::Int)
                .ok_or_else(|| RuntimeError::err("overflow", "Integer subtraction overflow")),
            (a, b) => Ok(Value::Float(to_f64(&a)? - to_f64(&b)?)),
        },
        BinaryOp::Mul => match (left, right) {
            (Value::Int(a), Value::Int(b)) => a
                .checked_mul(b)
                .map(Value::Int)
                .ok_or_else(|| RuntimeError::err("overflow", "Integer multiplication overflow")),
            (a, b) => Ok(Value::Float(to_f64(&a)? * to_f64(&b)?)),
        },
        BinaryOp::Div => match (left, right) {
            (Value::Int(_), Value::Int(0)) => Err(RuntimeError::err("div_by_zero", "Division by zero")),
            (Value::Int(a), Value::Int(b)) => Ok(Value::Int(a / b)),
            (a, b) => {
                let d = to_f64(&b)?;
                if d == 0.0 {
                    return Err(RuntimeError::err("div_by_zero", "Division by zero"));
                }
                Ok(Value::Float(to_f64(&a)? / d))
            }
        },
        BinaryOp::Mod => match (left, right) {
            (Value::Int(_), Value::Int(0)) => Err(RuntimeError::err("div_by_zero", "Modulo by zero")),
            (Value::Int(a), Value::Int(b)) => Ok(Value::Int(a % b)),
            (a, b) => Ok(Value::Float(to_f64(&a)? % to_f64(&b)?)),
        },
        BinaryOp::Eq | BinaryOp::Is => Ok(Value::Bool(left.equals(&right))),
        BinaryOp::Neq => Ok(Value::Bool(!left.equals(&right))),
        BinaryOp::Lt => match (left, right) {
            (Value::Int(a), Value::Int(b)) => Ok(Value::Bool(a < b)),
            (Value::Text(a), Value::Text(b)) => Ok(Value::Bool(a < b)),
            (a, b) => Ok(Value::Bool(to_f64(&a)? < to_f64(&b)?)),
        },
        BinaryOp::Le => match (left, right) {
            (Value::Int(a), Value::Int(b)) => Ok(Value::Bool(a <= b)),
            (Value::Text(a), Value::Text(b)) => Ok(Value::Bool(a <= b)),
            (a, b) => Ok(Value::Bool(to_f64(&a)? <= to_f64(&b)?)),
        },
        BinaryOp::Gt => match (left, right) {
            (Value::Int(a), Value::Int(b)) => Ok(Value::Bool(a > b)),
            (Value::Text(a), Value::Text(b)) => Ok(Value::Bool(a > b)),
            (a, b) => Ok(Value::Bool(to_f64(&a)? > to_f64(&b)?)),
        },
        BinaryOp::Ge => match (left, right) {
            (Value::Int(a), Value::Int(b)) => Ok(Value::Bool(a >= b)),
            (Value::Text(a), Value::Text(b)) => Ok(Value::Bool(a >= b)),
            (a, b) => Ok(Value::Bool(to_f64(&a)? >= to_f64(&b)?)),
        },
        BinaryOp::In => match right {
            Value::List(list) => Ok(Value::Bool(list.iter().any(|item| item.equals(&left)))),
            Value::Map(map) => Ok(Value::Bool(map.contains_key(&left.display()))),
            Value::Text(hay) => Ok(Value::Bool(hay.contains(&left.display()))),
            _ => Err(RuntimeError::err("type_error", "Right-hand side of `in` must be List, Map, or Text")),
        },
        BinaryOp::And | BinaryOp::Or => unreachable!("handled with short-circuit"),
    }
}

fn eval_member(obj: Value, field: &str) -> Result<Value, RuntimeError> {
    match obj {
        Value::Record { name, fields } => fields.get(field).cloned().ok_or_else(|| {
            RuntimeError::err("field_error", format!("Record '{name}' has no field '{field}'"))
        }),
        Value::Broken {
            kind,
            message,
            attempts,
        } => match field {
            "kind" => Ok(Value::Text(kind)),
            "message" => Ok(Value::Text(message)),
            "attempts" => Ok(Value::Int(attempts as i64)),
            _ => Err(RuntimeError::err(
                "field_error",
                format!("CellError has no field '{field}'"),
            )),
        },
        Value::Response { status, body, ok } => match field {
            "status" => Ok(Value::Int(status)),
            "body" | "text" => Ok(Value::Text(body)),
            "ok" => Ok(Value::Bool(ok)),
            "json" => serde_json::from_str(&body)
                .map(Value::Json)
                .map_err(|e| RuntimeError::err("json_error", format!("Response body is not valid JSON: {e}"))),
            _ => Err(RuntimeError::err(
                "field_error",
                format!("Response has no field '{field}'"),
            )),
        },
        Value::Map(map) => Ok(map.get(field).cloned().unwrap_or(Value::None)),
        other => Err(RuntimeError::err(
            "field_error",
            format!("Value {} has no field '{field}'", other.repr()),
        )),
    }
}

fn call_method(obj: Value, method: &str, args: &[Value]) -> Result<Value, RuntimeError> {
    match (obj, method) {
        (Value::Json(v), "get_int") => {
            let key = args.first().map(|a| a.display()).unwrap_or_default();
            v.get(&key)
                .and_then(|x| x.as_i64())
                .map(Value::Int)
                .ok_or_else(|| RuntimeError::err("json_error", format!("JSON key '{key}' is not an Int")))
        }
        (Value::Json(v), "get_float") => {
            let key = args.first().map(|a| a.display()).unwrap_or_default();
            v.get(&key)
                .and_then(|x| x.as_f64())
                .map(Value::Float)
                .ok_or_else(|| RuntimeError::err("json_error", format!("JSON key '{key}' is not a Float")))
        }
        (Value::Json(v), "get_text") => {
            let key = args.first().map(|a| a.display()).unwrap_or_default();
            v.get(&key)
                .and_then(|x| x.as_str())
                .map(|s| Value::Text(s.to_string()))
                .ok_or_else(|| RuntimeError::err("json_error", format!("JSON key '{key}' is not Text")))
        }
        (Value::Json(v), "get_bool") => {
            let key = args.first().map(|a| a.display()).unwrap_or_default();
            v.get(&key)
                .and_then(|x| x.as_bool())
                .map(Value::Bool)
                .ok_or_else(|| RuntimeError::err("json_error", format!("JSON key '{key}' is not a Bool")))
        }
        (Value::Json(v), "has") => {
            let key = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(Value::Bool(v.get(&key).is_some()))
        }
        (Value::Text(s), "len") => Ok(Value::Int(s.chars().count() as i64)),
        (Value::Text(s), "upper") => Ok(Value::Text(s.to_uppercase())),
        (Value::Text(s), "lower") => Ok(Value::Text(s.to_lowercase())),
        (Value::Text(s), "trim") => Ok(Value::Text(s.trim().to_string())),
        (Value::Text(s), "split") => {
            let sep = args.first().map(|a| a.display()).unwrap_or_else(|| " ".to_string());
            Ok(Value::List(s.split(&sep).map(|p| Value::Text(p.to_string())).collect()))
        }
        (Value::Text(s), "contains") => {
            let sub = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(Value::Bool(s.contains(&sub)))
        }
        (Value::Text(s), "starts_with") => {
            let sub = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(Value::Bool(s.starts_with(&sub)))
        }
        (Value::Text(s), "ends_with") => {
            let sub = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(Value::Bool(s.ends_with(&sub)))
        }
        (Value::Text(s), "replace") => {
            let from = args.first().map(|a| a.display()).unwrap_or_default();
            let to = args.get(1).map(|a| a.display()).unwrap_or_default();
            Ok(Value::Text(s.replace(&from, &to)))
        }
        (Value::List(list), "len") => Ok(Value::Int(list.len() as i64)),
        (Value::List(list), "contains") => {
            let target = args.first().cloned().unwrap_or(Value::None);
            Ok(Value::Bool(list.iter().any(|i| i.equals(&target))))
        }
        (Value::List(list), "join") => {
            let sep = args.first().map(|a| a.display()).unwrap_or_default();
            let parts: Vec<String> = list.iter().map(|i| i.display()).collect();
            Ok(Value::Text(parts.join(&sep)))
        }
        (Value::Map(map), "len") => Ok(Value::Int(map.len() as i64)),
        (Value::Map(map), "contains") => {
            let key = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(Value::Bool(map.contains_key(&key)))
        }
        (v, "to_text") => Ok(Value::Text(v.display())),
        (v, "to_int") => match v {
            Value::Int(n) => Ok(Value::Int(n)),
            Value::Float(f) => Ok(Value::Int(f as i64)),
            Value::Text(s) => s
                .trim()
                .parse::<i64>()
                .map(Value::Int)
                .map_err(|_| RuntimeError::err("parse_error", format!("Cannot convert '{s}' to Int"))),
            _ => Err(RuntimeError::err("type_error", "Cannot convert to Int")),
        },
        (v, "to_float") => match v {
            Value::Float(f) => Ok(Value::Float(f)),
            Value::Int(n) => Ok(Value::Float(n as f64)),
            Value::Text(s) => s
                .trim()
                .parse::<f64>()
                .map(Value::Float)
                .map_err(|_| RuntimeError::err("parse_error", format!("Cannot convert '{s}' to Float"))),
            _ => Err(RuntimeError::err("type_error", "Cannot convert to Float")),
        },
        (Value::Json(v), "get_opt_text") => {
            let key = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(v.get(&key).and_then(|x| x.as_str()).map(|s| Value::Text(s.to_string())).unwrap_or(Value::None))
        }
        (Value::Json(v), "get_opt_int") => {
            let key = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(v.get(&key).and_then(|x| x.as_i64()).map(Value::Int).unwrap_or(Value::None))
        }
        (Value::Json(v), "get_opt_float") => {
            let key = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(v.get(&key).and_then(|x| x.as_f64()).map(Value::Float).unwrap_or(Value::None))
        }
        (Value::Json(v), "get_opt_bool") => {
            let key = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(v.get(&key).and_then(|x| x.as_bool()).map(Value::Bool).unwrap_or(Value::None))
        }
        (Value::Json(v), "get_list") => {
            let key = args.first().map(|a| a.display()).unwrap_or_default();
            let items = v
                .get(&key)
                .and_then(|x| x.as_array())
                .map(|arr| arr.iter().map(crate::stdlib::data_mod::json_to_value).collect())
                .unwrap_or_default();
            Ok(Value::List(items))
        }
        (Value::Json(v), "keys") => {
            let mut ks: Vec<Value> = v
                .as_object()
                .map(|m| m.keys().cloned().map(Value::Text).collect())
                .unwrap_or_default();
            ks.sort_by_key(|x| x.display());
            Ok(Value::List(ks))
        }
        (Value::Text(s), "lines") => Ok(Value::List(s.lines().map(|l| Value::Text(l.to_string())).collect())),
        (Value::Text(s), "words") => Ok(Value::List(s.split_whitespace().map(|w| Value::Text(w.to_string())).collect())),
        (Value::Text(s), "chars") => Ok(Value::List(s.chars().map(|c| Value::Text(c.to_string())).collect())),
        (Value::Text(s), "is_empty") => Ok(Value::Bool(s.is_empty())),
        (Value::Text(s), "strip_prefix") => {
            let pfx = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(Value::Text(s.strip_prefix(&pfx).unwrap_or(&s).to_string()))
        }
        (Value::Text(s), "strip_suffix") => {
            let sfx = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(Value::Text(s.strip_suffix(&sfx).unwrap_or(&s).to_string()))
        }
        (Value::Text(s), "repeat") => {
            let n = match args.first() {
                Some(Value::Int(k)) if *k >= 0 && *k <= 10_000 => *k as usize,
                _ => 0,
            };
            let total = s.len().saturating_mul(n);
            if total > 4 * 1024 * 1024 {
                return Err(RuntimeError::err(
                    "dos_blocked",
                    "String repeat output exceeds 4MB safety limit",
                ));
            }
            Ok(Value::Text(s.repeat(n)))
        }
        (Value::Text(s), "index_of") => {
            let sub = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(Value::Int(s.find(&sub).map(|i| i as i64).unwrap_or(-1)))
        }
        (Value::Text(s), "count") => {
            let sub = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(Value::Int(if sub.is_empty() { 0 } else { s.matches(&sub).count() as i64 }))
        }
        (Value::List(list), "is_empty") => Ok(Value::Bool(list.is_empty())),
        (Value::List(list), "first") => Ok(list.first().cloned().unwrap_or(Value::None)),
        (Value::List(list), "last") => Ok(list.last().cloned().unwrap_or(Value::None)),
        (Value::List(mut list), "reverse") => {
            list.reverse();
            Ok(Value::List(list))
        }
        (Value::List(list), "sort") => Ok(Value::List(crate::stdlib::collections_mod::sort_values(&list))),
        (Value::List(list), "unique") => crate::stdlib::collections_mod::call_collections("unique", &[Value::List(list)]),
        (Value::List(list), "sum") => crate::stdlib::collections_mod::call_collections("sum", &[Value::List(list)]),
        (Value::List(list), "slice") => {
            let start = match args.first() {
                Some(Value::Int(n)) if *n >= 0 => (*n as usize).min(list.len()),
                _ => 0,
            };
            let end = match args.get(1) {
                Some(Value::Int(n)) if *n >= 0 => (*n as usize).min(list.len()),
                _ => list.len(),
            };
            if start >= end {
                Ok(Value::List(Vec::new()))
            } else {
                Ok(Value::List(list[start..end].to_vec()))
            }
        }
        (Value::Map(map), "keys") => Ok(Value::List(map.keys().cloned().map(Value::Text).collect())),
        (Value::Map(map), "values") => Ok(Value::List(map.values().cloned().collect())),
        (Value::Map(map), "has") => {
            let key = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(Value::Bool(map.contains_key(&key)))
        }
        (Value::Map(map), "get") => {
            let key = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(map.get(&key).cloned().unwrap_or(args.get(1).cloned().unwrap_or(Value::None)))
        }
        (Value::Map(map), "is_empty") => Ok(Value::Bool(map.is_empty())),
        (Value::Secret(inner), "is_empty") => Ok(Value::Bool(inner.is_empty())),
        (Value::Secret(_), "redacted") => Ok(Value::Text("[REDACTED]".to_string())),
        (other, m) => Err(RuntimeError::err(
            "method_error",
            format!("Value {} has no method '{m}'", other.repr()),
        )),
    }
}

fn extract_headers(arg: Option<&Value>) -> Vec<(String, String, bool)> {
    let Some(Value::Map(map)) = arg else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (k, v) in map {
        match v {
            Value::Secret(raw) => out.push((k.clone(), raw.clone(), true)),
            other => out.push((k.clone(), other.display(), false)),
        }
    }
    out
}

fn match_pattern(
    pattern: &PatternKind,
    val: &Value,
    bindings: &mut Vec<(String, Value)>,
) -> bool {
    match pattern {
        PatternKind::Wildcard => true,
        PatternKind::Ident(name) => {
            bindings.push((name.clone(), val.clone()));
            true
        }
        PatternKind::None => matches!(val, Value::None),
        PatternKind::Bool(b) => matches!(val, Value::Bool(vb) if vb == b),
        PatternKind::Int(n) => matches!(val, Value::Int(vn) if vn == n),
        PatternKind::Float(f) => matches!(val, Value::Float(vf) if vf == f),
        PatternKind::Text(s) => matches!(val, Value::Text(vs) if vs == s),
        PatternKind::Variant {
            name,
            bindings: pbinds,
        } => match val {
            Value::Ok(inner) if name == "Ok" => {
                if let Some(b) = pbinds.first() {
                    bindings.push((b.clone(), *inner.clone()));
                }
                true
            }
            Value::Broken {
                kind,
                message,
                attempts,
            } if name == "Broken" => {
                if let Some(b) = pbinds.first() {
                    bindings.push((
                        b.clone(),
                        Value::Broken {
                            kind: kind.clone(),
                            message: message.clone(),
                            attempts: *attempts,
                        },
                    ));
                }
                true
            }
            Value::Variant {
                name: vname,
                fields,
                ..
            } if vname == name => {
                for (idx, b) in pbinds.iter().enumerate() {
                    let fval = fields
                        .get(idx)
                        .map(|(_, v)| v.clone())
                        .unwrap_or(Value::None);
                    bindings.push((b.clone(), fval));
                }
                true
            }
            _ => false,
        },
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn read_bounded_body(resp: ureq::Response, max_bytes: usize) -> Result<String, RuntimeError> {
    let mut buf = Vec::new();
    let mut limited = resp.into_reader().take((max_bytes as u64) + 1);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| RuntimeError::err("network_error", e.to_string()))?;
    if buf.len() > max_bytes {
        return Err(RuntimeError::err(
            "memory_limit",
            format!("HTTP response exceeded maximum allowed size ({max_bytes} bytes)"),
        ));
    }
    String::from_utf8(buf)
        .map_err(|e| RuntimeError::err("network_error", format!("Invalid UTF-8 response: {e}")))
}

#[cfg(not(target_arch = "wasm32"))]
fn resolve_redirect_url(base: &str, location: &str) -> String {
    if location.starts_with("http://") || location.starts_with("https://") {
        return location.to_string();
    }
    let (scheme, rest) = base.split_once("://").unwrap_or(("http", base));
    if location.starts_with("//") {
        return format!("{scheme}:{location}");
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    if location.starts_with('/') {
        return format!("{scheme}://{authority}{location}");
    }
    let after_auth = &rest[authority.len()..];
    let path_part = after_auth.split(['?', '#']).next().unwrap_or("");
    let dir = path_part.rfind('/').map(|i| &path_part[..=i]).unwrap_or("/");
    format!("{scheme}://{authority}{dir}{location}")
}

fn classify_security_err(msg: &str) -> &'static str {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("control character") || lower.contains("crlf") || lower.contains("null byte") {
        "crlf_blocked"
    } else if lower.contains("ssrf")
        || lower.contains("metadata")
        || lower.contains("obfuscated")
        || lower.contains("rebinding")
        || lower.contains("userinfo")
        || lower.contains("backslash")
        || lower.contains("url schemes")
        || lower.contains("unspecified address")
        || lower.contains("percent-encoding")
        || lower.contains("confusable")
    {
        "ssrf_blocked"
    } else if lower.contains("exceeds") || lower.contains("too many") {
        "dos_blocked"
    } else {
        "security_blocked"
    }
}

fn estimate_value_bytes(v: &Value) -> usize {
    match v {
        Value::Text(s) | Value::Secret(s) => s.len().saturating_add(16),
        Value::List(items) => 24 + items.iter().map(estimate_value_bytes).sum::<usize>(),
        Value::Map(map) => 32 + map.iter().map(|(k, v)| k.len() + estimate_value_bytes(v)).sum::<usize>(),
        Value::Json(j) => j.to_string().len(),
        _ => 16,
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn url_scheme(url: &str) -> String {
    url.split_once("://")
        .map(|(sch, _)| sch.to_ascii_lowercase())
        .unwrap_or_default()
}
