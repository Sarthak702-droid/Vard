use crate::ast::*;
use crate::manifest::{CapabilityPolicy, Manifest};
use crate::stdlib;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};

// ============================================================================
// Runtime Capability Audit Logger (`vard run --audit-log audit.jsonl`)
// Inspired by Deno 2.5 DENO_AUDIT_PERMISSIONS — records every capability check
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct RuntimeAuditEvent {
    pub ts_ms: i64,
    pub capability: String,
    pub target: Option<String>,
    pub decision: String, // "allow" | "deny"
    pub reason: Option<String>,
    pub in_cell: bool,
}

#[derive(Clone)]
pub struct AuditLogger {
    file: Arc<Mutex<std::fs::File>>,
}

impl AuditLogger {
    pub fn open(path: &Path) -> Result<Self, String> {
        let f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| format!("Failed to open audit log '{}': {e}", path.display()))?;
        Ok(Self {
            file: Arc::new(Mutex::new(f)),
        })
    }

    pub fn record(
        &self,
        capability: &str,
        target: Option<&str>,
        allowed: bool,
        reason: Option<&str>,
        in_cell: bool,
    ) {
        let ev = RuntimeAuditEvent {
            ts_ms: stdlib::time_mod::now_epoch_ms(),
            capability: capability.to_string(),
            target: target.map(|t| t.to_string()),
            decision: if allowed { "allow" } else { "deny" }.to_string(),
            reason: reason.map(|r| r.to_string()),
            in_cell,
        };
        if let Ok(line) = serde_json::to_string(&ev) {
            if let Ok(mut f) = self.file.lock() {
                let _ = writeln!(f, "{line}");
                let _ = f.flush();
            }
        }
    }
}

// ============================================================================
// Static Security Audit (`vard audit <path> [--json]`)
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    pub file: String,
    pub risk_level: String,
    pub used_capabilities: Vec<String>,
    pub manifest_capabilities: Vec<String>,
    pub manifest_deny: Vec<String>,
    pub over_privileged: Vec<String>,
    pub ssrf_warnings: Vec<String>,
    pub policy_warnings: Vec<String>,
    pub pure_functions: Vec<String>,
    pub effectful_functions: BTreeMap<String, Vec<String>>,
    pub cells: Vec<CellAudit>,
    pub secret_sources: Vec<String>,
    pub secret_reveals: Vec<String>,
    pub stdlib_imports: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CellAudit {
    pub owner: String,
    pub allow: Vec<String>,
    pub timeout_ms: Option<u64>,
    pub retry: u32,
    pub fuel: Option<u64>,
}

pub fn analyze_program(
    file: &str,
    program: &Program,
    policy: &CapabilityPolicy,
    manifest: Option<&Manifest>,
) -> AuditReport {
    let mut direct_caps: BTreeMap<String, BTreeSet<Capability>> = BTreeMap::new();
    let mut callees: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut cells = Vec::new();
    let mut secret_sources = Vec::new();
    let mut secret_reveals = Vec::new();
    let mut ssrf_warnings = Vec::new();
    let mut policy_warnings = Vec::new();
    let mut stdlib_imports = Vec::new();
    let mut top_caps = BTreeSet::new();

    for item in &program.items {
        match item {
            Item::Import { module, .. } => {
                if stdlib::is_stdlib_module(module) {
                    stdlib_imports.push(stdlib::normalize_module_name(module).to_string());
                }
            }
            Item::FnDecl(f) => {
                let mut fcaps = BTreeSet::new();
                for sp in &f.needs {
                    fcaps.insert(sp.cap);
                }
                let mut fcalls = BTreeSet::new();
                for stmt in &f.body {
                    scan_stmt(
                        stmt,
                        &f.name,
                        &mut fcaps,
                        &mut fcalls,
                        &mut cells,
                        &mut secret_sources,
                        &mut secret_reveals,
                        &mut ssrf_warnings,
                    );
                }
                direct_caps.insert(f.name.clone(), fcaps);
                callees.insert(f.name.clone(), fcalls);
            }
            Item::Stmt(stmt) => {
                let mut dummy_calls = BTreeSet::new();
                scan_stmt(
                    stmt,
                    "<top-level>",
                    &mut top_caps,
                    &mut dummy_calls,
                    &mut cells,
                    &mut secret_sources,
                    &mut secret_reveals,
                    &mut ssrf_warnings,
                );
            }
            _ => {}
        }
    }

    // Fixed-point transitive capability propagation across call graph
    let mut transitive = direct_caps.clone();
    loop {
        let mut changed = false;
        let names: Vec<String> = transitive.keys().cloned().collect();
        for name in names {
            if let Some(cs) = callees.get(&name) {
                let mut extra = BTreeSet::new();
                for c in cs {
                    if let Some(sub) = transitive.get(c) {
                        extra.extend(sub.iter().copied());
                    }
                }
                let entry = transitive.entry(name).or_default();
                let before = entry.len();
                entry.extend(extra);
                if entry.len() != before {
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    let mut used_set: BTreeSet<Capability> = top_caps;
    let mut pure_functions = Vec::new();
    let mut effectful_functions = BTreeMap::new();
    for (name, caps) in &transitive {
        if caps.is_empty() {
            pure_functions.push(name.clone());
        } else {
            used_set.extend(caps.iter().copied());
            effectful_functions.insert(
                name.clone(),
                caps.iter().map(|c| c.as_str().to_string()).collect(),
            );
        }
    }
    for cell in &cells {
        for c in &cell.allow {
            if let Some(cap) = Capability::from_dotted(c) {
                used_set.insert(cap);
            }
        }
    }

    let used_capabilities: Vec<String> = used_set.iter().map(|c| c.as_str().to_string()).collect();

    let manifest_capabilities: Vec<String> = manifest
        .and_then(|m| m.capabilities.as_ref())
        .map(|c| c.allow.clone())
        .unwrap_or_default();
    let manifest_deny: Vec<String> = manifest
        .and_then(|m| m.capabilities.as_ref())
        .map(|c| c.deny.clone())
        .unwrap_or_default();

    // Policy hygiene checks (`deny` shadowing, overly broad wildcards, missing SSRF denies)
    let mut has_unscoped_net = false;
    for rule in &manifest_capabilities {
        let r = rule.trim();
        match r {
            "net" | "net:*" => {
                has_unscoped_net = true;
                policy_warnings.push(format!(
                    "Unscoped network rule '{r}' permits all public hosts; scope to 'net:<host>' when possible."
                ));
            }
            "env" | "env:*" => {
                policy_warnings.push(format!(
                    "Unscoped env rule '{r}' exposes all environment variables; scope to 'env:<KEY>' or 'env:<PREFIX>*'."
                ));
            }
            "files.read" => {
                policy_warnings.push(
                    "Unscoped 'files.read' permits reading outside project dirs; scope to 'files.read:<dir>'."
                        .to_string(),
                );
            }
            "files.write" => {
                policy_warnings.push(
                    "Unscoped 'files.write' permits writing outside project dirs; scope to 'files.write:<dir>'."
                        .to_string(),
                );
            }
            _ => {}
        }
        if let Some(host) = r.strip_prefix("net:") {
            let hl = host.trim().to_ascii_lowercase();
            if hl == "169.254.169.254" || hl == "metadata.google.internal" || hl == "100.100.100.200" {
                ssrf_warnings.push(format!(
                    "vard.toml allows cloud metadata host '{host}' (blocked by runtime anti-SSRF firewall)."
                ));
            }
        }
        if manifest_deny.iter().any(|d| d.trim() == r) {
            policy_warnings.push(format!(
                "Rule '{r}' appears in both [capabilities].allow and [capabilities].deny (deny always wins)."
            ));
        }
    }
    if has_unscoped_net && manifest_deny.is_empty() {
        policy_warnings.push(
            "Consider adding explicit [capabilities].deny rules (e.g. 'net:169.254.169.254', 'env:AWS_*') for defense-in-depth."
                .to_string(),
        );
    }

    let mut over_privileged = Vec::new();
    if let Some(allowed) = &policy.allowed_caps {
        for cap in allowed {
            if !used_set.contains(cap) {
                over_privileged.push(cap.as_str().to_string());
            }
        }
    }

    let has_critical_ssrf = ssrf_warnings.iter().any(|w| w.contains("[SSRF]"));
    let risk_level = if has_critical_ssrf {
        "HIGH (SSRF finding)"
    } else if used_set.is_empty() && secret_reveals.is_empty() && ssrf_warnings.is_empty() {
        "LOW (pure / zero-trust)"
    } else if !secret_reveals.is_empty()
        || used_set.contains(&Capability::FilesWrite)
        || (used_set.contains(&Capability::Net) && used_set.contains(&Capability::Env))
    {
        "ELEVATED"
    } else {
        "SCOPED"
    }
    .to_string();

    stdlib_imports.sort();
    stdlib_imports.dedup();
    ssrf_warnings.sort();
    ssrf_warnings.dedup();
    policy_warnings.sort();
    policy_warnings.dedup();

    AuditReport {
        file: file.to_string(),
        risk_level,
        used_capabilities,
        manifest_capabilities,
        manifest_deny,
        over_privileged,
        ssrf_warnings,
        policy_warnings,
        pure_functions,
        effectful_functions,
        cells,
        secret_sources,
        secret_reveals,
        stdlib_imports,
    }
}

fn scan_stmt(
    stmt: &Stmt,
    owner: &str,
    caps: &mut BTreeSet<Capability>,
    calls: &mut BTreeSet<String>,
    cells: &mut Vec<CellAudit>,
    secret_sources: &mut Vec<String>,
    secret_reveals: &mut Vec<String>,
    ssrf_warnings: &mut Vec<String>,
) {
    match &stmt.kind {
        StmtKind::Let { value, .. } => {
            scan_expr(value, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings)
        }
        StmtKind::Assign { target, value, .. } => {
            match target {
                AssignTarget::Index { object, index } => {
                    scan_expr(object, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
                    scan_expr(index, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
                }
                AssignTarget::Member { object, .. } => {
                    scan_expr(object, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
                }
                AssignTarget::Var(_) => {}
            }
            scan_expr(value, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
        }
        StmtKind::Return(Some(e)) | StmtKind::Expr(e) => {
            scan_expr(e, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings)
        }
        StmtKind::If { cond, then_body, elifs, else_body } => {
            scan_expr(cond, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
            for s in then_body {
                scan_stmt(s, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
            }
            for (c, b) in elifs {
                scan_expr(c, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
                for s in b {
                    scan_stmt(s, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
                }
            }
            if let Some(eb) = else_body {
                for s in eb {
                    scan_stmt(s, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
                }
            }
        }
        StmtKind::For { iter, body, .. } => {
            scan_expr(iter, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
            for s in body {
                scan_stmt(s, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
            }
        }
        StmtKind::While { cond, body } => {
            scan_expr(cond, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
            for s in body {
                scan_stmt(s, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
            }
        }
        StmtKind::Return(None) | StmtKind::Break | StmtKind::Continue => {}
    }
}

fn scan_expr(
    expr: &Expr,
    owner: &str,
    caps: &mut BTreeSet<Capability>,
    calls: &mut BTreeSet<String>,
    cells: &mut Vec<CellAudit>,
    secret_sources: &mut Vec<String>,
    secret_reveals: &mut Vec<String>,
    ssrf_warnings: &mut Vec<String>,
) {
    match &expr.kind {
        ExprKind::Call { callee, args } => {
            if let ExprKind::Member { object, field } = &callee.kind {
                if let ExprKind::Ident(ns) = &object.kind {
                    let norm = stdlib::normalize_module_name(ns);
                    match (norm, field.as_str()) {
                        ("net", method) | ("http", method) => {
                            caps.insert(Capability::Net);
                            let url_idx = if method == "request" { 1 } else { 0 };
                            if let Some(arg) = args.get(url_idx) {
                                inspect_url_arg(owner, norm, method, &arg.value, ssrf_warnings);
                            }
                        }
                        ("files", "read")
                        | ("files", "read_lines")
                        | ("files", "read_json")
                        | ("files", "exists")
                        | ("files", "is_file")
                        | ("files", "is_dir")
                        | ("files", "size")
                        | ("files", "list")
                        | ("fs", "read")
                        | ("fs", "read_lines")
                        | ("fs", "read_json")
                        | ("fs", "exists")
                        | ("fs", "is_file")
                        | ("fs", "is_dir")
                        | ("fs", "size")
                        | ("fs", "list") => {
                            caps.insert(Capability::FilesRead);
                        }
                        ("files", "write")
                        | ("files", "write_json")
                        | ("files", "append")
                        | ("files", "delete")
                        | ("files", "mkdir")
                        | ("fs", "write")
                        | ("fs", "write_json")
                        | ("fs", "append")
                        | ("fs", "delete")
                        | ("fs", "mkdir") => {
                            caps.insert(Capability::FilesWrite);
                        }
                        ("files", "copy") | ("fs", "copy") => {
                            caps.insert(Capability::FilesRead);
                            caps.insert(Capability::FilesWrite);
                        }
                        ("env", "get_secret") | ("secret", "from_env") => {
                            caps.insert(Capability::Env);
                            secret_sources.push(format!("{owner}: {norm}.{field}()"));
                        }
                        ("env", _) => {
                            caps.insert(Capability::Env);
                        }
                        ("secret", "reveal") => {
                            secret_reveals.push(format!("{owner}: secret.reveal()"));
                        }
                        ("crypto", "token") => {
                            secret_sources.push(format!("{owner}: crypto.token()"));
                        }
                        _ => {}
                    }
                }
                scan_expr(object, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
            } else if let ExprKind::Ident(fn_name) = &callee.kind {
                calls.insert(fn_name.clone());
            } else {
                scan_expr(callee, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
            }
            for a in args {
                scan_expr(&a.value, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
            }
        }
        ExprKind::Cell { allow, timeout_ms, retry, fuel, body } => {
            cells.push(CellAudit {
                owner: owner.to_string(),
                allow: allow.iter().map(|c| c.cap.as_str().to_string()).collect(),
                timeout_ms: *timeout_ms,
                retry: *retry,
                fuel: *fuel,
            });
            let mut inner_caps = BTreeSet::new();
            for s in body {
                scan_stmt(s, owner, &mut inner_caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
            }
        }
        ExprKind::When { subject, arms } => {
            scan_expr(subject, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
            for arm in arms {
                for s in &arm.body {
                    scan_stmt(s, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
                }
            }
        }
        ExprKind::Interpolated(parts) => {
            for p in parts {
                if let InterpPart::Expr(e) = p {
                    scan_expr(e, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
                }
            }
        }
        ExprKind::List(items) => {
            for it in items {
                scan_expr(it, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
            }
        }
        ExprKind::Map(entries) => {
            for (k, v) in entries {
                scan_expr(k, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
                scan_expr(v, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
            }
        }
        ExprKind::Unary { expr: e, .. } => {
            scan_expr(e, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings)
        }
        ExprKind::Binary { left, right, .. } => {
            scan_expr(left, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
            scan_expr(right, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
        }
        ExprKind::Member { object, .. } => {
            scan_expr(object, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings)
        }
        ExprKind::Index { object, index } => {
            scan_expr(object, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
            scan_expr(index, owner, caps, calls, cells, secret_sources, secret_reveals, ssrf_warnings);
        }
        _ => {}
    }
}

pub fn render_report(r: &AuditReport, json: bool) -> String {
    if json {
        return serde_json::to_string_pretty(r).unwrap_or_default();
    }
    let mut out = String::new();
    let caps_disp = if r.used_capabilities.is_empty() {
        "NONE (pure / zero-trust)".to_string()
    } else {
        r.used_capabilities.join(", ")
    };
    out.push_str("┌────────────────────────────────────────────────────────┐\n");
    out.push_str(&format!("│ VARD SECURITY AUDIT: {:<33} │\n", truncate_label(&r.file, 33)));
    out.push_str("├────────────────────────────────────────────────────────┤\n");
    out.push_str(&format!("│ Capabilities   : {:<37} │\n", truncate_label(&caps_disp, 37)));
    out.push_str(&format!("│ Risk Level     : {:<37} │\n", truncate_label(&r.risk_level, 37)));
    out.push_str(&format!("│ Pure Functions : {:<37} │\n", r.pure_functions.len()));
    out.push_str(&format!("│ Effectful Fns  : {:<37} │\n", r.effectful_functions.len()));
    out.push_str(&format!("│ Isolated Cells : {:<37} │\n", r.cells.len()));
    out.push_str(&format!("│ Secret Sources : {:<37} │\n", r.secret_sources.len()));
    out.push_str(&format!("│ Secret Reveals : {:<37} │\n", r.secret_reveals.len()));
    out.push_str("└────────────────────────────────────────────────────────┘\n");

    if !r.effectful_functions.is_empty() {
        out.push_str("\nEffectful Call Graph:\n");
        for (name, caps) in &r.effectful_functions {
            out.push_str(&format!("  fn {name} -> needs [{}]\n", caps.join(", ")));
        }
    }
    if !r.cells.is_empty() {
        out.push_str("\nFault-Isolation Cells:\n");
        for c in &r.cells {
            let allow = if c.allow.is_empty() { "pure".into() } else { c.allow.join(", ") };
            let to = c.timeout_ms.map(|m| format!("{m}ms")).unwrap_or_else(|| "none".into());
            let fuel = c.fuel.map(|f| f.to_string()).unwrap_or_else(|| "none".into());
            out.push_str(&format!(
                "  in {}: allow=[{allow}], timeout={to}, retry={}, fuel={fuel}\n",
                c.owner, c.retry
            ));
        }
    }
    if !r.secret_reveals.is_empty() {
        out.push_str("\nWARNING — Explicit Secret Reveals:\n");
        for s in &r.secret_reveals {
            out.push_str(&format!("  ! {s}\n"));
        }
    }
    if !r.ssrf_warnings.is_empty() {
        out.push_str("\nWARNING — SSRF & Network Security Findings:\n");
        for w in &r.ssrf_warnings {
            out.push_str(&format!("  ! {w}\n"));
        }
    }
    if !r.policy_warnings.is_empty() {
        out.push_str("\nPolicy & Deny-Rule Hints:\n");
        for w in &r.policy_warnings {
            out.push_str(&format!("  * {w}\n"));
        }
    }
    if !r.manifest_deny.is_empty() {
        out.push_str(&format!(
            "\nActive Deny Rules: {}\n",
            r.manifest_deny.join(", ")
        ));
    }
    if !r.over_privileged.is_empty() {
        out.push_str(&format!(
            "\nLeast-Privilege Hint: vard.toml grants unused capability(s): {}\n",
            r.over_privileged.join(", ")
        ));
    }
    out
}

fn inspect_url_arg(
    owner: &str,
    ns: &str,
    method: &str,
    expr: &Expr,
    ssrf_warnings: &mut Vec<String>,
) {
    match &expr.kind {
        ExprKind::Text(url) => {
            match crate::security::validate_http_url_static(url) {
                Err(reason) => {
                    ssrf_warnings.push(format!(
                        "[SSRF] {owner}: {ns}.{method}(\"{url}\") — {reason}"
                    ));
                }
                Ok((host, _)) => {
                    if url.to_ascii_lowercase().starts_with("http://")
                        && host != "localhost"
                        && host != "127.0.0.1"
                        && host != "::1"
                    {
                        ssrf_warnings.push(format!(
                            "[TRANSPORT] {owner}: {ns}.{method}(\"{url}\") uses plaintext http:// instead of https://"
                        ));
                    }
                }
            }
        }
        ExprKind::Interpolated(_) | ExprKind::Binary { .. } => {
            ssrf_warnings.push(format!(
                "[DYNAMIC_URL] {owner}: {ns}.{method}(<dynamic>) — ensure host allowlist & deny rules are set (runtime HardenedDnsResolver will verify at connect time)"
            ));
        }
        _ => {}
    }
}

fn truncate_label(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let tail: String = s.chars().skip(s.chars().count() - (max - 3)).collect();
        format!("...{tail}")
    }
}
