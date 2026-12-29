use crate::ast::{AssignOp, BinaryOp, Capability, PatternKind, UnaryOp};
#[cfg(not(target_arch = "wasm32"))]
use crate::manifest::{extract_url_host, is_restricted_ip, parse_http_url, CapabilityPolicy};
#[cfg(target_arch = "wasm32")]
use crate::manifest::{extract_url_host, CapabilityPolicy};
use crate::vir::*;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Read, Write};
const MAX_CALL_DEPTH: usize = 128;
const MAX_CELL_DEPTH: usize = 8;
#[cfg(not(target_arch = "wasm32"))]
const MAX_ACTIVE_CELL_THREADS: usize = 32;
#[cfg(not(target_arch = "wasm32"))]
const MAX_REDIRECTS: usize = 5;
#[cfg(not(target_arch = "wasm32"))]
const MAX_HTTP_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_FILE_READ_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_CELL_MEMORY_LIMIT: usize = 16 * 1024 * 1024;
const MAX_RANGE_LEN: usize = 1_000_000;

#[cfg(not(target_arch = "wasm32"))]
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::AtomicUsize;

#[cfg(not(target_arch = "wasm32"))]
static ACTIVE_CELL_THREADS: AtomicUsize = AtomicUsize::new(0);

#[cfg(not(target_arch = "wasm32"))]
struct CellThreadGuard;

#[cfg(not(target_arch = "wasm32"))]
impl CellThreadGuard {
    fn try_acquire() -> Option<Self> {
        let mut current = ACTIVE_CELL_THREADS.load(Ordering::Relaxed);
        loop {
            if current >= MAX_ACTIVE_CELL_THREADS {
                return None;
            }
            match ACTIVE_CELL_THREADS.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(Self),
                Err(next) => current = next,
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for CellThreadGuard {
    fn drop(&mut self) {
        ACTIVE_CELL_THREADS.fetch_sub(1, Ordering::AcqRel);
    }
}
#[cfg(not(target_arch = "wasm32"))]
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
#[cfg(not(target_arch = "wasm32"))]
use std::time::{Duration, Instant};

#[cfg(not(target_arch = "wasm32"))]
type Deadline = Instant;
#[cfg(target_arch = "wasm32")]
type Deadline = ();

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
                    .map(|(k, v)| format!("\"{}\": {}", escape_str(k), v.repr()))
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
            } => format!(
                "Broken(kind: \"{}\", message: \"{}\", attempts: {attempts})",
                escape_str(kind),
                escape_str(message)
            ),
            Value::Response { status, body, .. } => format!(
                "Response(status: {status}, body: \"{}\")",
                escape_str(&truncate(body, 60))
            ),
            Value::Json(v) => v.to_string(),
        }
    }

    pub fn repr(&self) -> String {
        match self {
            Value::Text(s) => format!("\"{}\"", escape_str(s)),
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
            (Value::Int(a), Value::Float(b)) => int_eq_float(*a, *b),
            (Value::Float(a), Value::Int(b)) => int_eq_float(*b, *a),
            (Value::Text(a), Value::Text(b)) => a == b,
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

pub struct IsolatedRunResult {
    pub outcome: Result<Value, RuntimeError>,
    pub stdout: String,
    pub stderr: String,
}

pub fn run(program: &VirProgram, policy: &CapabilityPolicy) -> Result<Value, RuntimeError> {
    let mut vm = Vm::new(
        Arc::new(program.clone()),
        Arc::new(policy.clone()),
        OutputSink::Stdio,
        None,
        Arc::new(AtomicBool::new(false)),
        None,
        None,
    );
    vm.execute_program()
}

pub fn run_captured(
    program: &VirProgram,
    policy: &CapabilityPolicy,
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

/// Executes a program in an isolated OS thread with panic containment and
/// buffered stdio capture (used by `vard test` so an uncaught `sys.panic`
/// outside a `cell` fails only that test file instead of aborting the suite).
#[cfg(target_arch = "wasm32")]
pub fn run_captured_isolated(
    program: &VirProgram,
    policy: &CapabilityPolicy,
) -> IsolatedRunResult {
    let (sink, stdout, stderr) = OutputSink::buffered();
    let mut vm = Vm::new(
        Arc::new(program.clone()),
        Arc::new(policy.clone()),
        sink,
        None,
        Arc::new(AtomicBool::new(false)),
        None,
        None,
    );
    let outcome = vm.execute_program();
    let out = stdout.lock().map(|s| s.clone()).unwrap_or_default();
    let err = stderr.lock().map(|s| s.clone()).unwrap_or_default();
    IsolatedRunResult {
        outcome,
        stdout: out,
        stderr: err,
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub fn run_captured_isolated(
    program: &VirProgram,
    policy: &CapabilityPolicy,
) -> IsolatedRunResult {
    let program = Arc::new(program.clone());
    let policy = Arc::new(policy.clone());
    let (sink, stdout, stderr) = OutputSink::buffered();
    let (tx, rx) = mpsc::channel();

    ensure_cell_panic_hook();
    let spawned = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            IN_VARD_CELL.with(|f| f.set(true));
            let result = catch_unwind(AssertUnwindSafe(|| {
                let mut vm = Vm::new(
                    program,
                    policy,
                    sink,
                    None,
                    Arc::new(AtomicBool::new(false)),
                    None,
                    None,
                );
                vm.execute_program()
            }));
            IN_VARD_CELL.with(|f| f.set(false));

            let out = stdout.lock().map(|s| s.clone()).unwrap_or_default();
            let err = stderr.lock().map(|s| s.clone()).unwrap_or_default();
            let outcome = match result {
                Ok(val_res) => val_res,
                Err(payload) => {
                    let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                        (*s).to_string()
                    } else if let Some(s) = payload.downcast_ref::<String>() {
                        s.clone()
                    } else {
                        "Test thread panicked".to_string()
                    };
                    Err(RuntimeError::err("panic", msg))
                }
            };
            let _ = tx.send(IsolatedRunResult {
                outcome,
                stdout: out,
                stderr: err,
            });
        });

    if let Err(e) = spawned {
        return IsolatedRunResult {
            outcome: Err(RuntimeError::err(
                "resource_error",
                format!("Failed to spawn isolated test thread: {e}"),
            )),
            stdout: String::new(),
            stderr: String::new(),
        };
    }

    rx.recv().unwrap_or_else(|_| IsolatedRunResult {
        outcome: Err(RuntimeError::err(
            "panic",
            "Isolated test thread aborted unexpectedly",
        )),
        stdout: String::new(),
        stderr: String::new(),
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
    deadline: Option<Deadline>,
    call_depth: usize,
    cell_depth: usize,
    memory_bytes: usize,
    memory_limit: Option<usize>,
}

impl Vm {
    fn new(
        program: Arc<VirProgram>,
        policy: Arc<CapabilityPolicy>,
        sink: OutputSink,
        cell_caps: Option<BTreeSet<Capability>>,
        cancel: Arc<AtomicBool>,
        fuel_remaining: Option<u64>,
        deadline: Option<Deadline>,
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
            cell_depth: 0,
            memory_bytes: 0,
            memory_limit: if is_cell { Some(DEFAULT_CELL_MEMORY_LIMIT) } else { None },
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
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(dl) = self.deadline {
            if Instant::now() >= dl {
                return Err(RuntimeError::Timeout(0));
            }
        }
        #[cfg(target_arch = "wasm32")]
        let _ = self.deadline;
        if let Some(ref mut f) = self.fuel_remaining {
            if *f == 0 {
                return Err(RuntimeError::FuelExhausted);
            }
            *f -= 1;
        }
        Ok(())
    }

    fn check_capability(&self, cap: Capability, url: Option<&str>) -> Result<(), RuntimeError> {
        if !self.policy.permits(cap) {
            return Err(RuntimeError::err(
                "capability_denied",
                format!("Capability '{}' denied by vard.toml", cap.as_str()),
            ));
        }
        if let Some(allowed) = &self.cell_caps {
            if !allowed.contains(&cap) {
                return Err(RuntimeError::err(
                    "capability_denied",
                    format!("Capability '{}' not allowed inside this cell", cap.as_str()),
                ));
            }
        }
        if let Some(fc) = self.fn_caps.last() {
            if !fc.contains(&cap) {
                return Err(RuntimeError::err(
                    "capability_denied",
                    format!("Capability '{}' not declared in function `needs`", cap.as_str()),
                ));
            }
        }
        if cap == Capability::Net {
            if let Some(u) = url {
                let Some(host) = extract_url_host(u) else {
                    return Err(RuntimeError::err(
                        "host_denied",
                        format!("Invalid or unsupported network URL '{u}'"),
                    ));
                };
                if !self.policy.permits_host(&host) {
                    return Err(RuntimeError::err(
                        "host_denied",
                        format!("Network host '{host}' denied by vard.toml policy"),
                    ));
                }
            } else if self.policy.is_net_host_restricted() {
                return Err(RuntimeError::err(
                    "host_denied",
                    "Missing URL for host-restricted network policy",
                ));
            }
        }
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

    fn check_path_capability(&self, cap: Capability, path: &str) -> Result<std::path::PathBuf, RuntimeError> {
        self.check_capability(cap, None)?;
        self.policy
            .resolve_permitted_path(cap, path)
            .ok_or_else(|| {
                RuntimeError::err(
                    "path_denied",
                    format!(
                        "Path '{path}' denied by scoped '{}' policy in vard.toml",
                        cap.as_str()
                    ),
                )
            })
    }

    fn check_delete_path_capability(&self, cap: Capability, path: &str) -> Result<std::path::PathBuf, RuntimeError> {
        self.check_capability(cap, None)?;
        self.policy
            .resolve_permitted_delete_path(cap, path)
            .ok_or_else(|| {
                RuntimeError::err(
                    "path_denied",
                    format!(
                        "Path '{path}' denied by scoped '{}' policy in vard.toml",
                        cap.as_str()
                    ),
                )
            })
    }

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
                let mut charge_bytes = 0usize;
                entry.value = match op {
                    AssignOp::Assign => value,
                    AssignOp::AddAssign => {
                        let out = eval_binary(BinaryOp::Add, entry.value.clone(), value)?;
                        if matches!(out, Value::Text(_) | Value::List(_)) {
                            charge_bytes = estimate_value_bytes(&out);
                        }
                        out
                    }
                    AssignOp::SubAssign => eval_binary(BinaryOp::Sub, entry.value.clone(), value)?,
                    AssignOp::MulAssign => eval_binary(BinaryOp::Mul, entry.value.clone(), value)?,
                    AssignOp::DivAssign => eval_binary(BinaryOp::Div, entry.value.clone(), value)?,
                };
                if charge_bytes > 0 {
                    self.charge_memory(charge_bytes)?;
                }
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

    fn collect_assign_path(
        &mut self,
        expr: &VirExpr,
        steps: &mut Vec<AssignStep>,
    ) -> Result<String, RuntimeError> {
        match expr {
            VirExpr::Var(name) => Ok(name.clone()),
            VirExpr::Index { object, index } => {
                let idx = self.eval_expr(index)?;
                steps.push(AssignStep::Index(idx));
                self.collect_assign_path(object, steps)
            }
            VirExpr::Member { object, field } => {
                steps.push(AssignStep::Member(field.clone()));
                self.collect_assign_path(object, steps)
            }
            _ => Err(RuntimeError::err(
                "type_error",
                "Invalid assignment target",
            )),
        }
    }

    fn assign_nested_var(
        &mut self,
        name: &str,
        steps: &[AssignStep],
        value: Value,
    ) -> Result<(), RuntimeError> {
        for scope in self.scopes.iter_mut().rev() {
            if let Some(entry) = scope.get_mut(name) {
                if !entry.mutable {
                    return Err(RuntimeError::err(
                        "immutable",
                        format!("Cannot mutate immutable binding '{name}'"),
                    ));
                }
                return apply_nested_assign(&mut entry.value, steps, value);
            }
        }
        Err(RuntimeError::err(
            "undefined",
            format!("Undefined variable '{name}'"),
        ))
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
                        let mut steps = vec![AssignStep::Index(self.eval_expr(index)?)];
                        let root_name = self.collect_assign_path(object, &mut steps)?;
                        steps.reverse();
                        self.assign_nested_var(&root_name, &steps, v)?;
                    }
                    VirAssignTarget::Member { object, field } => {
                        let mut steps = vec![AssignStep::Member(field.clone())];
                        let root_name = self.collect_assign_path(object, &mut steps)?;
                        steps.reverse();
                        self.assign_nested_var(&root_name, &steps, v)?;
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
                    self.scopes.push(HashMap::new());
                    let res = self.exec_block(then_body);
                    self.scopes.pop();
                    return res;
                }
                for (ec, eb) in elifs {
                    if self.eval_expr(ec)?.is_truthy() {
                        self.scopes.push(HashMap::new());
                        let res = self.exec_block(eb);
                        self.scopes.pop();
                        return res;
                    }
                }
                if let Some(eb) = else_body {
                    self.scopes.push(HashMap::new());
                    let res = self.exec_block(eb);
                    self.scopes.pop();
                    return res;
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
                    (UnaryOp::Neg, Value::Int(n)) => n
                        .checked_neg()
                        .map(Value::Int)
                        .ok_or_else(|| RuntimeError::err("overflow", "Integer negation overflow")),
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
                let out = eval_binary(*op, lv, rv)?;
                if matches!(op, BinaryOp::Add) && matches!(out, Value::Text(_) | Value::List(_)) {
                    self.charge_memory(estimate_value_bytes(&out))?;
                }
                Ok(out)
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
                            let idx = (list.len() as i128) + (i as i128);
                            if idx < 0 {
                                return Err(RuntimeError::err(
                                    "index_error",
                                    format!("Index {i} out of bounds (len {})", list.len()),
                                ));
                            }
                            idx as usize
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
                    (Value::Text(s), Value::Int(i)) => {
                        let chars: Vec<char> = s.chars().collect();
                        let actual = if i < 0 {
                            let idx = (chars.len() as i128) + (i as i128);
                            if idx < 0 {
                                return Err(RuntimeError::err("index_error", "String index out of bounds"));
                            }
                            idx as usize
                        } else {
                            i as usize
                        };
                        chars
                            .get(actual)
                            .map(|c| Value::Text(c.to_string()))
                            .ok_or_else(|| RuntimeError::err("index_error", "String index out of bounds"))
                    }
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
        // Module function call
        if let VirExpr::Member { object, field } = callee {
            if let VirExpr::Var(ns) = object.as_ref() {
                if self.get_var(ns).is_none()
                    && matches!(
                        ns.as_str(),
                        "terminal" | "net" | "files" | "env" | "json" | "math" | "sys"
                    )
                {
                    let mut eval_args = Vec::with_capacity(args.len());
                    for (_, a) in args {
                        eval_args.push(self.eval_expr(a)?);
                    }
                    return self.call_module(ns, field, &eval_args);
                }
            }

            // Method call
            let obj = self.eval_expr(object)?;
            let mut eval_args = Vec::with_capacity(args.len());
            for (_, a) in args {
                eval_args.push(self.eval_expr(a)?);
            }
            if matches!(field.as_str(), "replace" | "split" | "join" | "upper" | "lower") {
                if let (Some(limit), Value::Text(s)) = (self.memory_limit, &obj) {
                    if field == "replace" {
                        let from = eval_args.first().map(|a| a.display()).unwrap_or_default();
                        let to = eval_args.get(1).map(|a| a.display()).unwrap_or_default();
                        if !from.is_empty() && to.len() > from.len() {
                            let matches_count = s.matches(&from).count();
                            let projected = s
                                .len()
                                .saturating_add(matches_count.saturating_mul(to.len() - from.len()));
                            if self.memory_bytes.saturating_add(projected) > limit {
                                return Err(RuntimeError::err(
                                    "memory_limit",
                                    format!("Cell exceeded memory budget ({limit} bytes)"),
                                ));
                            }
                        } else if from.is_empty() {
                            let projected = s
                                .len()
                                .saturating_add((s.chars().count() + 1).saturating_mul(to.len()));
                            if self.memory_bytes.saturating_add(projected) > limit {
                                return Err(RuntimeError::err(
                                    "memory_limit",
                                    format!("Cell exceeded memory budget ({limit} bytes)"),
                                ));
                            }
                        }
                    }
                }
                if let (Some(limit), Value::List(list)) = (self.memory_limit, &obj) {
                    if field == "join" {
                        let sep_len = eval_args.first().map(|a| a.display().len()).unwrap_or(0);
                        let items_bytes: usize = list.iter().map(estimate_value_bytes).sum();
                        let projected = items_bytes.saturating_add(list.len().saturating_mul(sep_len));
                        if self.memory_bytes.saturating_add(projected) > limit {
                            return Err(RuntimeError::err(
                                "memory_limit",
                                format!("Cell exceeded memory budget ({limit} bytes)"),
                            ));
                        }
                    }
                }
                let res = call_method(obj, field, &eval_args)?;
                self.charge_memory(estimate_value_bytes(&res))?;
                return Ok(res);
            }
            return call_method(obj, field, &eval_args);
        }

        // Direct call
        if let VirExpr::Var(name) = callee {
            match name.as_str() {
                "print" => {
                    let mut parts = Vec::new();
                    for (_, a) in args {
                        parts.push(self.eval_expr(a)?.display());
                    }
                    self.sink.println(&parts.join(" "));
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
                    let len_i128 = (end as i128).saturating_sub(start as i128).max(0);
                    if len_i128 > MAX_RANGE_LEN as i128 {
                        return Err(RuntimeError::err(
                            "memory_limit",
                            format!("range() length {len_i128} exceeds maximum allowed ({MAX_RANGE_LEN})"),
                        ));
                    }
                    let len = len_i128 as usize;
                    self.charge_memory(len.saturating_mul(std::mem::size_of::<Value>()))?;
                    let mut list = Vec::with_capacity(len);
                    for (idx, i) in (start..end).enumerate() {
                        if idx & 1023 == 0 {
                            self.tick()?;
                        }
                        list.push(Value::Int(i));
                    }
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
                "CellError" => {
                    let mut evaled = Vec::with_capacity(args.len());
                    for (an, ae) in args {
                        evaled.push((an.clone(), self.eval_expr(ae)?));
                    }
                    let find = |field: &str, idx: usize| -> Option<Value> {
                        evaled
                            .iter()
                            .find(|(n, _)| n.as_deref() == Some(field))
                            .or_else(|| evaled.get(idx).filter(|(n, _)| n.is_none()))
                            .map(|(_, v)| v.clone())
                    };
                    let kind = find("kind", 0)
                        .map(|v| v.display())
                        .unwrap_or_else(|| "cell_error".to_string());
                    let message = find("message", 1)
                        .map(|v| v.display())
                        .unwrap_or_default();
                    let attempts = match find("attempts", 2) {
                        Some(Value::Int(n)) if n >= 0 => n as u32,
                        _ => 1,
                    };
                    return Ok(Value::Broken {
                        kind,
                        message,
                        attempts,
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
        let mut seen_named = false;
        for (n, expr) in args {
            if n.is_some() {
                seen_named = true;
            } else if seen_named {
                return Err(RuntimeError::err(
                    "arg_error",
                    format!("Positional argument cannot follow named argument calling '{name}'"),
                ));
            }
            arg_vals.push((n.clone(), self.eval_expr(expr)?));
        }

        if self.call_depth >= MAX_CALL_DEPTH {
            return Err(RuntimeError::err(
                "stack_overflow",
                format!("Maximum call depth ({MAX_CALL_DEPTH}) exceeded calling '{name}'"),
            ));
        }

        // Isolate callee from caller local frames (keep only global scope[0]).
        let saved_locals = if self.scopes.len() > 1 {
            self.scopes.split_off(1)
        } else {
            Vec::new()
        };

        let mut pos_idx = 0usize;
        let mut frame = HashMap::new();
        for param in &func.params {
            let val = if let Some((_, v)) = arg_vals
                .iter()
                .find(|(n, _)| n.as_deref() == Some(param.name.as_str()))
            {
                v.clone()
            } else if let Some((None, v)) = arg_vals.get(pos_idx) {
                pos_idx += 1;
                v.clone()
            } else if let Some(def) = &param.default {
                match self.eval_expr(def) {
                    Ok(v) => v,
                    Err(e) => {
                        self.scopes.extend(saved_locals);
                        return Err(e);
                    }
                }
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

        self.call_depth += 1;
        self.scopes.push(frame);
        self.fn_caps.push(func.effect_boundary.clone());
        let res = self.exec_block(&func.body);
        self.fn_caps.pop();
        self.scopes.pop();
        self.scopes.extend(saved_locals);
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
                self.sink.println(&text);
                Ok(Value::Unit)
            }
            ("terminal", "eprint") => {
                let text = args.iter().map(|a| a.display()).collect::<Vec<_>>().join(" ");
                self.sink.eprintln(&text);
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
            ("net", "request") | ("http", "request") => {
                let method = args
                    .first()
                    .map(|a| a.display().to_ascii_uppercase())
                    .unwrap_or_else(|| "GET".to_string());
                let url = args.get(1).map(|a| a.display()).unwrap_or_default();
                let body = args.get(2).map(|a| a.display());
                self.http_request(&method, &url, body.as_deref())
            }
            ("files", "read") => {
                let path = args.first().map(|a| a.display()).unwrap_or_default();
                let resolved = self.check_path_capability(Capability::FilesRead, &path)?;
                let mut opts = std::fs::OpenOptions::new();
                opts.read(true);
                let f = open_nofollow(&resolved, &mut opts)
                    .map_err(|e| RuntimeError::err("io_error", format!("Failed to read '{path}': {e}")))?;
                let meta = f
                    .metadata()
                    .map_err(|e| RuntimeError::err("io_error", format!("Failed to stat '{path}': {e}")))?;
                if !meta.is_file() {
                    return Err(RuntimeError::err(
                        "io_error",
                        format!("Refusing to read non-regular file '{path}'"),
                    ));
                }
                let mut buf = Vec::new();
                f.take((MAX_FILE_READ_BYTES + 1) as u64)
                    .read_to_end(&mut buf)
                    .map_err(|e| RuntimeError::err("io_error", format!("Failed to read '{path}': {e}")))?;
                if buf.len() > MAX_FILE_READ_BYTES {
                    return Err(RuntimeError::err(
                        "memory_limit",
                        format!("File '{path}' exceeded maximum read size ({MAX_FILE_READ_BYTES} bytes)"),
                    ));
                }
                self.charge_memory(buf.len())?;
                String::from_utf8(buf)
                    .map(Value::Text)
                    .map_err(|e| RuntimeError::err("io_error", format!("File '{path}' is not valid UTF-8: {e}")))
            }
            ("files", "exists") => {
                let path = args.first().map(|a| a.display()).unwrap_or_default();
                let resolved = self.check_path_capability(Capability::FilesRead, &path)?;
                Ok(Value::Bool(resolved.exists()))
            }
            ("files", "list") => {
                let path = args.first().map(|a| a.display()).unwrap_or_default();
                let resolved = self.check_path_capability(Capability::FilesRead, &path)?;
                let entries = std::fs::read_dir(&resolved)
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
                let resolved = self.check_path_capability(Capability::FilesWrite, &path)?;
                let content = args.get(1).map(|a| a.display()).unwrap_or_default();
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create(true).truncate(true);
                let mut f = open_nofollow(&resolved, &mut opts)
                    .map_err(|e| RuntimeError::err("io_error", format!("Failed to write '{path}': {e}")))?;
                f.write_all(content.as_bytes())
                    .map(|_| Value::Unit)
                    .map_err(|e| RuntimeError::err("io_error", format!("Failed to write '{path}': {e}")))
            }
            ("files", "append") => {
                let path = args.first().map(|a| a.display()).unwrap_or_default();
                let resolved = self.check_path_capability(Capability::FilesWrite, &path)?;
                let content = args.get(1).map(|a| a.display()).unwrap_or_default();
                let mut opts = std::fs::OpenOptions::new();
                opts.create(true).append(true);
                let mut f = open_nofollow(&resolved, &mut opts)
                    .map_err(|e| RuntimeError::err("io_error", format!("Failed to open '{path}': {e}")))?;
                f.write_all(content.as_bytes())
                    .map(|_| Value::Unit)
                    .map_err(|e| RuntimeError::err("io_error", format!("Failed to append '{path}': {e}")))
            }
            ("files", "delete") => {
                let path = args.first().map(|a| a.display()).unwrap_or_default();
                let resolved = self.check_delete_path_capability(Capability::FilesWrite, &path)?;
                std::fs::remove_file(&resolved)
                    .map(|_| Value::Unit)
                    .map_err(|e| RuntimeError::err("io_error", format!("Failed to delete '{path}': {e}")))
            }
            ("env", "get") => {
                self.check_capability(Capability::Env, None)?;
                let key = args.first().map(|a| a.display()).unwrap_or_default();
                Ok(match std::env::var(&key) {
                    Ok(v) => Value::Text(v),
                    Err(_) => Value::None,
                })
            }
            ("env", "has") => {
                self.check_capability(Capability::Env, None)?;
                let key = args.first().map(|a| a.display()).unwrap_or_default();
                Ok(Value::Bool(std::env::var_os(&key).is_some()))
            }
            ("env", "keys") => {
                self.check_capability(Capability::Env, None)?;
                let mut keys: Vec<Value> = std::env::vars().map(|(k, _)| Value::Text(k)).collect();
                keys.sort_by_key(|v| v.display());
                Ok(Value::List(keys))
            }
            ("json", "parse") => {
                let raw = args.first().map(|a| a.display()).unwrap_or_default();
                serde_json::from_str(&raw)
                    .map(Value::Json)
                    .map_err(|e| RuntimeError::err("json_error", format!("Invalid JSON: {e}")))
            }
            ("math", "abs") => match args.first() {
                Some(Value::Int(n)) => n
                    .checked_abs()
                    .map(Value::Int)
                    .ok_or_else(|| RuntimeError::err("overflow", "Integer abs overflow")),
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
                #[cfg(not(target_arch = "wasm32"))]
                {
                    panic!("{msg}");
                }
                #[cfg(target_arch = "wasm32")]
                {
                    Err(RuntimeError::err("panic", msg))
                }
            }
            ("sys", "sleep") => {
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
                #[cfg(target_arch = "wasm32")]
                {
                    let _ = args;
                    self.tick()?;
                    Ok(Value::Unit)
                }
            }
            _ => Err(RuntimeError::err(
                "undefined",
                format!("Unknown function '{ns}.{field}'"),
            )),
        }
    }

    /// Executes a `cell` inside an isolated OS thread with panic containment,
    /// zero shared mutable state, cooperative cancellation, timeout, fuel, and retry policy.
    #[cfg(target_arch = "wasm32")]
    fn http_request(
        &mut self,
        _initial_method: &str,
        initial_url: &str,
        _initial_body: Option<&str>,
    ) -> Result<Value, RuntimeError> {
        self.check_capability(Capability::Net, Some(initial_url))?;
        Err(RuntimeError::err(
            "network_unavailable",
            "HTTP network calls are disabled in the browser WASM sandbox. Run locally with `vard run`.",
        ))
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn http_request(
        &mut self,
        initial_method: &str,
        initial_url: &str,
        initial_body: Option<&str>,
    ) -> Result<Value, RuntimeError> {
        let mut current_url = initial_url.to_string();
        let mut method = initial_method.to_string();
        let mut body_opt = initial_body.map(|b| b.to_string());

        for _hop in 0..=MAX_REDIRECTS {
            self.check_capability(Capability::Net, Some(&current_url))?;
            let parsed_url = parse_http_url(&current_url)
                .map_err(|e| RuntimeError::err("host_denied", e))?;
            let host = extract_url_host(&current_url).ok_or_else(|| {
                RuntimeError::err("host_denied", format!("Invalid URL host in '{current_url}'"))
            })?;
            if self.policy.is_net_host_restricted() && !self.policy.allows_explicit_local_host(&host) {
                if let Some(port) = parsed_url.port_or_known_default() {
                    if let Ok(addrs) = std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), port)) {
                        for addr in addrs {
                            if is_restricted_ip(addr.ip()) {
                                return Err(RuntimeError::err(
                                    "host_denied",
                                    format!(
                                        "Network host '{host}' resolved to restricted IP '{}'",
                                        addr.ip()
                                    ),
                                ));
                            }
                        }
                    }
                }
            }
            let timeout = match self.deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return Err(RuntimeError::Timeout(0));
                    }
                    dl.duration_since(now)
                }
                None => Duration::from_secs(15),
            };

            let agent = ureq::AgentBuilder::new()
                .redirects(0)
                .timeout(timeout)
                .build();

            let resp = if method == "POST" {
                agent
                    .post(&current_url)
                    .set("Content-Type", "application/json")
                    .send_string(body_opt.as_deref().unwrap_or(""))
            } else {
                agent.get(&current_url).call()
            };

            let r = match resp {
                Ok(r) => r,
                Err(ureq::Error::Status(_, r)) => r,
                Err(e) => return Err(RuntimeError::err("network_error", e.to_string())),
            };

            let status = r.status() as i64;
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                if let Some(loc) = r.header("Location") {
                    let next = resolve_redirect_url(&current_url, loc)?;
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

    #[cfg(target_arch = "wasm32")]
    fn run_cell(
        &self,
        allow: &BTreeSet<Capability>,
        _timeout_ms: Option<u64>,
        retry: u32,
        fuel: Option<u64>,
        body: &[VirStmt],
    ) -> Value {
        if self.cell_depth >= MAX_CELL_DEPTH {
            return Value::Broken {
                kind: "resource_error".to_string(),
                message: format!("Maximum cell nesting depth ({MAX_CELL_DEPTH}) exceeded"),
                attempts: 1,
            };
        }
        let effective_allow: BTreeSet<Capability> = match &self.cell_caps {
            Some(enclosing) => allow.intersection(enclosing).copied().collect(),
            None => allow.clone(),
        };
        let next_cell_depth = self.cell_depth + 1;
        let max_attempts = retry.saturating_add(1);
        let env_snapshot = self.snapshot_env();
        let mut last_kind = "cell_error".to_string();
        let mut last_msg = "Unknown cell failure".to_string();

        for attempt in 1..=max_attempts {
            let mut worker = Vm::new(
                self.program.clone(),
                self.policy.clone(),
                self.sink.clone(),
                Some(effective_allow.clone()),
                Arc::new(AtomicBool::new(false)),
                fuel,
                None,
            );
            worker.cell_depth = next_cell_depth;
            let env_bytes: usize = env_snapshot
                .iter()
                .map(|(k, v)| k.len() + estimate_value_bytes(&v.value))
                .sum();
            let outcome = match worker.charge_memory(env_bytes) {
                Err(e) => Err(e),
                Ok(()) => {
                    worker.scopes = vec![env_snapshot.clone()];
                    match worker.exec_block(body) {
                        Ok((_val, Flow::Return(rv))) => Ok(rv),
                        Ok((val, _)) => Ok(val),
                        Err(e) => Err(e),
                    }
                }
            };
            match outcome {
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
            message: last_msg,
            attempts: max_attempts,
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
        if self.cell_depth >= MAX_CELL_DEPTH {
            return Value::Broken {
                kind: "resource_error".to_string(),
                message: format!("Maximum cell nesting depth ({MAX_CELL_DEPTH}) exceeded"),
                attempts: 1,
            };
        }
        let effective_allow: BTreeSet<Capability> = match &self.cell_caps {
            Some(enclosing) => allow.intersection(enclosing).copied().collect(),
            None => allow.clone(),
        };
        let next_cell_depth = self.cell_depth + 1;
        let max_attempts = retry.saturating_add(1);
        let env_snapshot = self.snapshot_env();
        let mut last_kind = "cell_error".to_string();
        let mut last_msg = "Unknown cell failure".to_string();

        for attempt in 1..=max_attempts {
            let Some(thread_guard) = CellThreadGuard::try_acquire() else {
                return Value::Broken {
                    kind: "resource_error".to_string(),
                    message: format!(
                        "Maximum concurrent cell threads ({MAX_ACTIVE_CELL_THREADS}) exceeded"
                    ),
                    attempts: attempt,
                };
            };
            let cancel = Arc::new(AtomicBool::new(false));
            let cancel_worker = cancel.clone();
            let program = self.program.clone();
            let policy = self.policy.clone();
            let sink = self.sink.clone();
            let allow_clone = effective_allow.clone();
            let body_clone = body.to_vec();
            let env_clone = env_snapshot.clone();
            let deadline = timeout_ms.map(|ms| Instant::now() + Duration::from_millis(ms));

            let (tx, rx) = mpsc::channel();

            ensure_cell_panic_hook();
            let spawned = std::thread::Builder::new()
                .stack_size(8 * 1024 * 1024)
                .spawn(move || {
                let _thread_guard = thread_guard;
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
                    );
                    worker.cell_depth = next_cell_depth;
                    let env_bytes: usize = env_clone
                        .iter()
                        .map(|(k, v)| k.len() + estimate_value_bytes(&v.value))
                        .sum();
                    if let Err(e) = worker.charge_memory(env_bytes) {
                        return Err(e);
                    }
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

            let mut timed_out_still_running = false;
            let wait_result = match timeout_ms {
                Some(ms) => match rx.recv_timeout(Duration::from_millis(ms)) {
                    Ok(res) => res,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        cancel.store(true, Ordering::Relaxed);
                        // Give cooperative cancellation a brief window to finish; if stuck in I/O,
                        // do not spawn retry replacement threads concurrently.
                        if rx.recv_timeout(Duration::from_millis(50)).is_err() {
                            timed_out_still_running = true;
                        }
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
                    if attempt < max_attempts && !timed_out_still_running {
                        continue;
                    }
                    if timed_out_still_running {
                        return Value::Broken {
                            kind: last_kind,
                            message: last_msg,
                            attempts: attempt,
                        };
                    }
                }
            }
        }

        Value::Broken {
            kind: last_kind,
            message: last_msg,
            attempts: max_attempts,
        }
    }
}

fn escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

/// Exact mathematical equality between an `i64` and an `f64` (no 2^53 rounding collisions).
fn int_eq_float(i: i64, f: f64) -> bool {
    if !f.is_finite() || f.fract() != 0.0 {
        return false;
    }
    // f is an exact integer in binary floating point; compare in i128 range covering i64.
    const MIN_F: f64 = -9223372036854775808.0; // -2^63 exact in f64
    const MAX_EXCL_F: f64 = 9223372036854775808.0; // 2^63 exact in f64
    if f < MIN_F || f >= MAX_EXCL_F {
        return false;
    }
    (f as i64) == i
}

fn open_nofollow(path: &std::path::Path, opts: &mut std::fs::OpenOptions) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "loongarch64",
                target_arch = "s390x",
                target_arch = "mips",
                target_arch = "mips64"
            )
        ))]
        opts.custom_flags(0x20000); // O_NOFOLLOW on x86/riscv/loongarch/s390x/mips Linux/Android
        #[cfg(all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "sparc64"
            )
        ))]
        opts.custom_flags(0x8000); // O_NOFOLLOW on arm/aarch64/ppc/sparc64 Linux/Android
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        ))]
        opts.custom_flags(0x0100); // O_NOFOLLOW on Darwin/BSD
    }
    opts.open(path)
}

fn estimate_value_bytes(v: &Value) -> usize {
    match v {
        Value::Text(s) => std::mem::size_of::<Value>() + s.len(),
        Value::List(items) => {
            std::mem::size_of::<Value>()
                + items.iter().map(estimate_value_bytes).sum::<usize>()
        }
        Value::Map(map) => {
            std::mem::size_of::<Value>()
                + map
                    .iter()
                    .map(|(k, val)| k.len() + estimate_value_bytes(val))
                    .sum::<usize>()
        }
        Value::Record { fields, .. } => {
            std::mem::size_of::<Value>()
                + fields
                    .iter()
                    .map(|(k, val)| k.len() + estimate_value_bytes(val))
                    .sum::<usize>()
        }
        Value::Ok(inner) => std::mem::size_of::<Value>() + estimate_value_bytes(inner),
        Value::Broken { kind, message, .. } => {
            std::mem::size_of::<Value>() + kind.len() + message.len()
        }
        Value::Response { body, .. } => std::mem::size_of::<Value>() + body.len(),
        Value::Json(j) => std::mem::size_of::<Value>() + j.to_string().len(),
        _ => std::mem::size_of::<Value>(),
    }
}

enum AssignStep {
    Index(Value),
    Member(String),
}

fn apply_nested_assign(
    target: &mut Value,
    steps: &[AssignStep],
    value: Value,
) -> Result<(), RuntimeError> {
    let Some((first, rest)) = steps.split_first() else {
        *target = value;
        return Ok(());
    };
    match (target, first) {
        (Value::List(list), AssignStep::Index(Value::Int(i))) => {
            let actual = if *i < 0 {
                let idx = (list.len() as i128) + (*i as i128);
                if idx < 0 {
                    return Err(RuntimeError::err("index_error", "Index out of bounds"));
                }
                idx as usize
            } else {
                *i as usize
            };
            let len = list.len();
            let slot = list.get_mut(actual).ok_or_else(|| {
                RuntimeError::err("index_error", format!("Index {i} out of bounds (len {len})"))
            })?;
            apply_nested_assign(slot, rest, value)
        }
        (Value::Map(map), AssignStep::Index(key)) => {
            let k = key.display();
            if rest.is_empty() {
                map.insert(k, value);
                Ok(())
            } else {
                let slot = map.get_mut(&k).ok_or_else(|| {
                    RuntimeError::err("index_error", format!("Map key '{k}' not found"))
                })?;
                apply_nested_assign(slot, rest, value)
            }
        }
        (Value::Record { fields, .. }, AssignStep::Member(field)) => {
            if rest.is_empty() {
                fields.insert(field.clone(), value);
                Ok(())
            } else {
                let slot = fields.get_mut(field).ok_or_else(|| {
                    RuntimeError::err("field_error", format!("Record has no field '{field}'"))
                })?;
                apply_nested_assign(slot, rest, value)
            }
        }
        (Value::Map(map), AssignStep::Member(field)) => {
            if rest.is_empty() {
                map.insert(field.clone(), value);
                Ok(())
            } else {
                let slot = map.get_mut(field).ok_or_else(|| {
                    RuntimeError::err("field_error", format!("Map has no key '{field}'"))
                })?;
                apply_nested_assign(slot, rest, value)
            }
        }
        _ => Err(RuntimeError::err("type_error", "Invalid nested assignment target")),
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
            (Value::Int(a), Value::Int(b)) => a
                .checked_div(b)
                .map(Value::Int)
                .ok_or_else(|| RuntimeError::err("overflow", "Integer division overflow")),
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
            (Value::Int(a), Value::Int(b)) => a
                .checked_rem(b)
                .map(Value::Int)
                .ok_or_else(|| RuntimeError::err("overflow", "Integer modulo overflow")),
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
        (other, m) => Err(RuntimeError::err(
            "method_error",
            format!("Value {} has no method '{m}'", other.repr()),
        )),
    }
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
fn resolve_redirect_url(base: &str, location: &str) -> Result<String, RuntimeError> {
    if location.contains('\\') || location.chars().any(|c| c.is_control()) {
        return Err(RuntimeError::err(
            "host_denied",
            format!("Invalid redirect URL '{location}'"),
        ));
    }
    let base_url = parse_http_url(base)
        .map_err(|e| RuntimeError::err("host_denied", e))?;
    let joined = base_url
        .join(location)
        .map_err(|e| RuntimeError::err("host_denied", format!("Invalid redirect '{location}': {e}")))?;
    let joined_str = joined.to_string();
    parse_http_url(&joined_str).map_err(|e| RuntimeError::err("host_denied", e))?;
    Ok(joined_str)
}
