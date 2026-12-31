use crate::cli::compile_source;
use crate::diagnostics::{Diagnostic, Severity, Span};
use crate::lockfile::Lockfile;
use crate::manifest::{CapabilityPolicy, Manifest};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Component, Path, PathBuf};
use url::{Host, Url};

const MAX_CONTENT_LENGTH: usize = 16 * 1024 * 1024;
const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_OPEN_DOCS: usize = 256;
const MAX_TOTAL_DOC_BYTES: usize = 32 * 1024 * 1024;

struct OpenDoc {
    text: String,
    version: Option<i64>,
    diagnostics: Vec<Diagnostic>,
}

struct DocStore {
    docs: HashMap<String, OpenDoc>,
    total_bytes: usize,
}

impl DocStore {
    fn new() -> Self {
        Self {
            docs: HashMap::new(),
            total_bytes: 0,
        }
    }

    fn insert_or_replace(
        &mut self,
        uri: String,
        text: String,
        version: Option<i64>,
        diagnostics: Vec<Diagnostic>,
    ) -> bool {
        let old_len = self.docs.get(&uri).map(|d| d.text.len()).unwrap_or(0);
        let is_new = !self.docs.contains_key(&uri);
        if is_new && self.docs.len() >= MAX_OPEN_DOCS {
            return false;
        }
        let next_total = self
            .total_bytes
            .saturating_sub(old_len)
            .saturating_add(text.len());
        if next_total > MAX_TOTAL_DOC_BYTES {
            return false;
        }
        self.total_bytes = next_total;
        self.docs.insert(
            uri,
            OpenDoc {
                text,
                version,
                diagnostics,
            },
        );
        true
    }

    fn get(&self, uri: &str) -> Option<&OpenDoc> {
        self.docs.get(uri)
    }

    fn get_mut(&mut self, uri: &str) -> Option<&mut OpenDoc> {
        self.docs.get_mut(uri)
    }

    fn remove(&mut self, uri: &str) -> Option<OpenDoc> {
        let removed = self.docs.remove(uri)?;
        self.total_bytes = self.total_bytes.saturating_sub(removed.text.len());
        Some(removed)
    }
}

enum ReadFrame {
    Eof,
    Message(Value),
    ParseError(&'static str),
    InvalidRequest(&'static str),
    FatalFrameError { code: i32, message: &'static str },
}

fn check_write(res: io::Result<()>) -> bool {
    match res {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => false,
        Err(_) => true,
    }
}

/// Runs a spec-compliant LSP server over stdio (`Content-Length` framing).
/// Supports diagnostics, hover, completion, incremental didChange, didClose, and codeAction quick-fixes.
pub fn run_stdio_server() -> i32 {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    let mut store = DocStore::new();
    let mut workspace_roots: Vec<PathBuf> = Vec::new();
    let mut initialized = false;
    let mut shutdown_requested = false;

    loop {
        let msg = match read_message(&mut reader) {
            ReadFrame::Eof => return 0,
            ReadFrame::Message(v) => v,
            ReadFrame::ParseError(err_msg) => {
                if !check_write(send_error(&mut writer, Value::Null, -32700, err_msg)) {
                    return 0;
                }
                continue;
            }
            ReadFrame::InvalidRequest(err_msg) => {
                if !check_write(send_error(&mut writer, Value::Null, -32600, err_msg)) {
                    return 0;
                }
                continue;
            }
            ReadFrame::FatalFrameError { code, message } => {
                let _ = send_error(&mut writer, Value::Null, code, message);
                return 1;
            }
        };

        let id = msg.get("id").cloned();
        let Some(method_val) = msg.get("method") else {
            // Ignore valid client responses (messages with result or error and no method).
            if msg.get("result").is_some() || msg.get("error").is_some() {
                continue;
            }
            if let Some(req_id) = id {
                if !check_write(send_error(&mut writer, req_id, -32600, "Invalid Request")) {
                    return 0;
                }
            }
            continue;
        };
        let Some(method) = method_val.as_str() else {
            if let Some(req_id) = id {
                if !check_write(send_error(&mut writer, req_id, -32600, "Invalid Request: method must be a string")) {
                    return 0;
                }
            }
            continue;
        };
        let params = msg.get("params").cloned().unwrap_or(Value::Null);

        if method == "exit" {
            return if shutdown_requested { 0 } else { 1 };
        }

        if shutdown_requested {
            if let Some(req_id) = id {
                if !check_write(send_error(&mut writer, req_id, -32600, "Server is shutting down")) {
                    return 0;
                }
            }
            continue;
        }

        if !initialized && method != "initialize" {
            if let Some(req_id) = id {
                if !check_write(send_error(&mut writer, req_id, -32002, "Server not initialized")) {
                    return 0;
                }
            }
            continue;
        }

        match method {
            "initialize" => {
                if initialized {
                    if let Some(req_id) = id {
                        if !check_write(send_error(&mut writer, req_id, -32600, "Server already initialized")) {
                            return 0;
                        }
                    }
                    continue;
                }
                workspace_roots = extract_workspace_roots(&params);
                initialized = true;
                let result = json!({
                    "capabilities": {
                        "textDocumentSync": 2,
                        "hoverProvider": true,
                        "codeActionProvider": true,
                        "completionProvider": {
                            "triggerCharacters": [".", "["]
                        }
                    },
                    "serverInfo": {
                        "name": "vard-lsp",
                        "version": "0.1.0"
                    }
                });
                if let Some(req_id) = id {
                    if !check_write(send_response(&mut writer, req_id, result)) {
                        return 0;
                    }
                }
            }
            "initialized" => {}
            "shutdown" => {
                shutdown_requested = true;
                if let Some(req_id) = id {
                    if !check_write(send_response(&mut writer, req_id, Value::Null)) {
                        return 0;
                    }
                }
            }
            "textDocument/didOpen" => {
                if let Some(td) = params.get("textDocument") {
                    if let (Some(uri), Some(text)) = (
                        td.get("uri").and_then(|v| v.as_str()),
                        td.get("text").and_then(|v| v.as_str()),
                    ) {
                        let version = td.get("version").and_then(|v| v.as_i64());
                        let diagnostics = diagnose_document_in_roots(uri, text, &workspace_roots);
                        if store.insert_or_replace(
                            uri.to_string(),
                            text.to_string(),
                            version,
                            diagnostics.clone(),
                        ) && !check_write(publish_diagnostics_list(
                            &mut writer,
                            uri,
                            text,
                            &diagnostics,
                        )) {
                            return 0;
                        }
                    }
                }
            }
            "textDocument/didChange" => {
                if let Some(td) = params.get("textDocument") {
                    if let Some(uri) = td.get("uri").and_then(|v| v.as_str()) {
                        let new_version = td.get("version").and_then(|v| v.as_i64());
                        if let Some(changes) =
                            params.get("contentChanges").and_then(|arr| arr.as_array())
                        {
                            let Some(existing) = store.get(uri) else {
                                // Ignore didChange for unopened URIs instead of leaking entries.
                                continue;
                            };
                            let old_len = existing.text.len();
                            let mut updated_text = existing.text.clone();
                            let mut overflow = false;
                            for change in changes {
                                if let Some(new_text) = change.get("text").and_then(|v| v.as_str())
                                {
                                    if let Some(range) = change.get("range") {
                                        apply_incremental_change(&mut updated_text, range, new_text);
                                    } else {
                                        updated_text = new_text.to_string();
                                    }
                                    let projected = store
                                        .total_bytes
                                        .saturating_sub(old_len)
                                        .saturating_add(updated_text.len());
                                    if projected > MAX_TOTAL_DOC_BYTES {
                                        overflow = true;
                                        break;
                                    }
                                }
                            }
                            if !overflow {
                                let diagnostics = diagnose_document_in_roots(
                                    uri,
                                    &updated_text,
                                    &workspace_roots,
                                );
                                let next_total = store
                                    .total_bytes
                                    .saturating_sub(old_len)
                                    .saturating_add(updated_text.len());
                                if let Some(entry) = store.get_mut(uri) {
                                    entry.text = updated_text.clone();
                                    if new_version.is_some() {
                                        entry.version = new_version;
                                    }
                                    entry.diagnostics = diagnostics.clone();
                                    store.total_bytes = next_total;
                                }
                                if !check_write(publish_diagnostics_list(
                                    &mut writer,
                                    uri,
                                    &updated_text,
                                    &diagnostics,
                                )) {
                                    return 0;
                                }
                            }
                        }
                    }
                }
            }
            "textDocument/didSave" => {
                if let Some(uri) = params
                    .get("textDocument")
                    .and_then(|td| td.get("uri"))
                    .and_then(|v| v.as_str())
                {
                    if let Some(text) = store.get(uri).map(|d| d.text.clone()) {
                        let diagnostics = diagnose_document_in_roots(uri, &text, &workspace_roots);
                        if let Some(entry) = store.get_mut(uri) {
                            entry.diagnostics = diagnostics.clone();
                        }
                        if !check_write(publish_diagnostics_list(
                            &mut writer,
                            uri,
                            &text,
                            &diagnostics,
                        )) {
                            return 0;
                        }
                    }
                }
            }
            "textDocument/didClose" => {
                if let Some(uri) = params
                    .get("textDocument")
                    .and_then(|td| td.get("uri"))
                    .and_then(|v| v.as_str())
                {
                    store.remove(uri);
                    if !check_write(clear_diagnostics(&mut writer, uri)) {
                        return 0;
                    }
                }
            }
            "textDocument/hover" => {
                let contents = hover_text(&store, &params);
                if let Some(req_id) = id {
                    let res = contents
                        .map(|t| json!({ "contents": { "kind": "markdown", "value": t } }))
                        .unwrap_or(Value::Null);
                    if !check_write(send_response(&mut writer, req_id, res)) {
                        return 0;
                    }
                }
            }
            "textDocument/codeAction" => {
                if let Some(req_id) = id {
                    let actions = code_actions(&store, &params);
                    if !check_write(send_response(&mut writer, req_id, json!(actions))) {
                        return 0;
                    }
                }
            }
            "textDocument/completion" => {
                if let Some(req_id) = id {
                    let items = completion_items();
                    if !check_write(send_response(
                        &mut writer,
                        req_id,
                        json!({ "isIncomplete": false, "items": items }),
                    )) {
                        return 0;
                    }
                }
            }
            _ => {
                if let Some(req_id) = id {
                    if !check_write(send_error(&mut writer, req_id, -32601, "Method not found")) {
                        return 0;
                    }
                }
            }
        }
    }
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn canonicalize_or_normalize(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| normalize_lexical(path))
}

fn extract_workspace_roots(params: &Value) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(folders) = params.get("workspaceFolders").and_then(|v| v.as_array()) {
        for folder in folders {
            if let Some(uri) = folder.get("uri").and_then(|v| v.as_str()) {
                if let Some(p) = file_uri_to_path(uri) {
                    roots.push(canonicalize_or_normalize(&p));
                }
            }
        }
    }
    if roots.is_empty() {
        if let Some(uri) = params.get("rootUri").and_then(|v| v.as_str()) {
            if let Some(p) = file_uri_to_path(uri) {
                roots.push(canonicalize_or_normalize(&p));
            }
        } else if let Some(path) = params.get("rootPath").and_then(|v| v.as_str()) {
            if !path.is_empty() && !path.contains('\0') {
                roots.push(canonicalize_or_normalize(Path::new(path)));
            }
        }
    }
    roots
}

fn file_uri_to_path(uri: &str) -> Option<PathBuf> {
    if uri.contains('\0') {
        return None;
    }
    let bytes = uri.as_bytes();
    for w in bytes.windows(3) {
        if w[0] == b'%' && w[1] == b'0' && w[2] == b'0' {
            return None;
        }
    }
    let mut parsed = Url::parse(uri).ok()?;
    if parsed.scheme() != "file" {
        return None;
    }
    match parsed.host() {
        None => {}
        Some(Host::Domain(host)) if host.is_empty() || host.eq_ignore_ascii_case("localhost") => {}
        Some(_) => return None,
    }
    parsed.set_query(None);
    parsed.set_fragment(None);
    #[cfg(not(target_arch = "wasm32"))]
    let path = parsed.to_file_path().ok()?;
    #[cfg(target_arch = "wasm32")]
    let path = PathBuf::from(parsed.path());
    if path.to_str().is_some_and(|s| s.contains('\0')) {
        return None;
    }
    Some(path)
}

fn deny_all_policy() -> CapabilityPolicy {
    CapabilityPolicy::from_allow_list(&[]).expect("empty allow list is always valid")
}

fn find_manifest_path(start: &Path, workspace_roots: &[PathBuf]) -> Option<PathBuf> {
    let raw_dir = if start.is_file() {
        start.parent()?.to_path_buf()
    } else if start.is_dir() {
        start.to_path_buf()
    } else {
        start.parent()?.to_path_buf()
    };
    let mut dir = canonicalize_or_normalize(&raw_dir);
    if !workspace_roots.is_empty() && !workspace_roots.iter().any(|r| dir.starts_with(r)) {
        return None;
    }
    loop {
        let candidate = dir.join("vard.toml");
        if candidate.is_file() {
            return Some(candidate);
        }
        if !dir.pop() {
            return None;
        }
        if !workspace_roots.is_empty() && !workspace_roots.iter().any(|r| dir.starts_with(r)) {
            return None;
        }
    }
}

#[cfg(test)]
fn diagnose_document(uri: &str, text: &str) -> Vec<Diagnostic> {
    diagnose_document_in_roots(uri, text, &[])
}

fn diagnose_document_in_roots(
    uri: &str,
    text: &str,
    workspace_roots: &[PathBuf],
) -> Vec<Diagnostic> {
    let mut extra_diags: Vec<Diagnostic> = Vec::new();
    let mut manifest_opt: Option<(PathBuf, Manifest)> = None;

    let policy = if let Some(path) = file_uri_to_path(uri) {
        if let Some(manifest_path) = find_manifest_path(&path, workspace_roots) {
            match Manifest::load(&manifest_path) {
                Ok(manifest) => {
                    let lock_path = manifest_path.with_file_name("vard.lock");
                    if lock_path.is_file() {
                        match Lockfile::load(&lock_path) {
                            Ok(lock) => {
                                let manifest_dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
                                for drift in lock.verify_against_at(&manifest, manifest_dir) {
                                    extra_diags.push(Diagnostic::error(
                                        "E0501",
                                        "Lockfile integrity/capability drift",
                                        uri,
                                        Span::new(0, 0),
                                        drift,
                                        "Run `vard add` or update `vard.lock` to match `vard.toml`.",
                                    ));
                                }
                            }
                            Err(e) => {
                                extra_diags.push(Diagnostic::error(
                                    "E0501",
                                    "Invalid vard.lock",
                                    uri,
                                    Span::new(0, 0),
                                    e,
                                    "Repair or regenerate `vard.lock`.",
                                ));
                            }
                        }
                    }
                    let pol = match manifest.policy_at(manifest_path.parent()) {
                        Ok(p) => p,
                        Err(e) => {
                            extra_diags.push(Diagnostic::error(
                                "E0402",
                                "Invalid capability policy in vard.toml",
                                uri,
                                Span::new(0, 0),
                                e,
                                "Fix `[capabilities]` in `vard.toml`; failing closed (deny all).",
                            ));
                            deny_all_policy()
                        }
                    };
                    manifest_opt = Some((manifest_path, manifest));
                    pol
                }
                Err(e) => {
                    extra_diags.push(Diagnostic::error(
                        "E0402",
                        "Failed to load vard.toml (failing closed)",
                        uri,
                        Span::new(0, 0),
                        e,
                        "Fix syntax errors in `vard.toml`; all capabilities are denied until valid.",
                    ));
                    deny_all_policy()
                }
            }
        } else {
            deny_all_policy()
        }
    } else {
        deny_all_policy()
    };

    let mut unit = compile_source(text, uri, &policy);
    if let Some((manifest_path, manifest)) = &manifest_opt {
        for item in &unit.program.items {
            if let crate::ast::Item::Import { module, span } = item {
                if !module.contains('/') && !module.contains('\\') && !module.ends_with(".vd") {
                    match manifest.dependency_policy_at(module, manifest_path.parent()) {
                        Ok(None) => {
                            unit.diagnostics.push(Diagnostic::error(
                                "E0402",
                                format!("Undeclared dependency import '{module}'"),
                                uri,
                                *span,
                                format!("Module '{module}' is not declared under [dependencies] in vard.toml."),
                                format!("Add `{module} = {{ version = \"0.1.0\", allow = [] }}` via `vard add {module}`."),
                            ));
                        }
                        Err(e) => {
                            unit.diagnostics.push(Diagnostic::error(
                                "E0402",
                                format!("Invalid dependency policy for '{module}'"),
                                uri,
                                *span,
                                e,
                                "Fix the dependency's `allow` list in vard.toml.",
                            ));
                        }
                        Ok(Some(_)) => {}
                    }
                }
            }
        }
    }

    extra_diags.extend(unit.diagnostics);
    extra_diags
}

/// Converts a byte offset into 0-based LSP `(line, utf16_character)` coordinates.
/// Handles `\r\n`, `\n`, and standalone `\r` line endings.
fn byte_offset_to_lsp_pos(text: &str, byte_offset: usize) -> (usize, usize) {
    let target = byte_offset.min(text.len());
    let mut line = 0usize;
    let mut utf16_col = 0usize;
    let mut iter = text.char_indices().peekable();
    while let Some((idx, ch)) = iter.next() {
        if idx >= target {
            break;
        }
        if ch == '\r' {
            if let Some(&(next_idx, '\n')) = iter.peek() {
                if next_idx < target {
                    iter.next();
                } else {
                    break;
                }
            }
            line += 1;
            utf16_col = 0;
        } else if ch == '\n' {
            line += 1;
            utf16_col = 0;
        } else {
            utf16_col += ch.len_utf16();
        }
    }
    (line, utf16_col)
}

/// Converts 0-based LSP `(line, utf16_character)` coordinates into a valid UTF-8 byte offset.
/// Handles `\r\n`, `\n`, and standalone `\r` line endings, and clamps mid-surrogate offsets
/// to the START of the astral character.
fn line_col_utf16_to_byte(text: &str, line: usize, utf16_character: usize) -> usize {
    let mut cur_line = 0usize;
    let mut cur_col = 0usize;
    let mut iter = text.char_indices().peekable();
    while let Some((idx, ch)) = iter.next() {
        if cur_line == line && cur_col >= utf16_character {
            return idx;
        }
        if ch == '\r' {
            if cur_line == line {
                return idx;
            }
            if matches!(iter.peek(), Some(&(_, '\n'))) {
                iter.next();
            }
            cur_line += 1;
            cur_col = 0;
        } else if ch == '\n' {
            if cur_line == line {
                return idx;
            }
            cur_line += 1;
            cur_col = 0;
        } else {
            let next_col = cur_col + ch.len_utf16();
            if cur_line == line && utf16_character < next_col {
                return idx;
            }
            cur_col = next_col;
        }
    }
    text.len()
}

/// Returns the 0-based line slice handling `\r\n`, `\n`, and standalone `\r`.
fn nth_line(text: &str, target_line: usize) -> Option<&str> {
    let bytes = text.as_bytes();
    let mut line = 0usize;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            if line == target_line {
                return Some(&text[start..i]);
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
            start = i;
            line += 1;
        } else if bytes[i] == b'\n' {
            if line == target_line {
                return Some(&text[start..i]);
            }
            i += 1;
            start = i;
            line += 1;
        } else {
            i += 1;
        }
    }
    if line == target_line && start <= text.len() {
        if start == text.len() && target_line > 0 {
            return None;
        }
        Some(&text[start..])
    } else {
        None
    }
}

fn apply_incremental_change(doc: &mut String, range: &Value, new_text: &str) {
    let sl = range.pointer("/start/line").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
    let sc = range
        .pointer("/start/character")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let el = range.pointer("/end/line").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
    let ec = range
        .pointer("/end/character")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let start = line_col_utf16_to_byte(doc, sl, sc);
    let end = line_col_utf16_to_byte(doc, el, ec).max(start).min(doc.len());
    doc.replace_range(start..end, new_text);
}

fn parse_range(range: &Value) -> Option<((usize, usize), (usize, usize))> {
    let sl = range.pointer("/start/line")?.as_u64()? as usize;
    let sc = range.pointer("/start/character")?.as_u64()? as usize;
    let el = range.pointer("/end/line")?.as_u64()? as usize;
    let ec = range.pointer("/end/character")?.as_u64()? as usize;
    Some(((sl, sc), (el, ec)))
}

fn ranges_overlap(
    a: ((usize, usize), (usize, usize)),
    b: ((usize, usize), (usize, usize)),
) -> bool {
    a.0 <= b.1 && b.0 <= a.1
}

fn code_actions(store: &DocStore, params: &Value) -> Vec<Value> {
    let Some(uri) = params
        .get("textDocument")
        .and_then(|td| td.get("uri"))
        .and_then(|v| v.as_str())
    else {
        return Vec::new();
    };
    let Some(doc) = store.get(uri) else {
        return Vec::new();
    };
    let req_range = params.get("range").and_then(parse_range);
    let ctx_codes: Option<Vec<String>> = params
        .pointer("/context/diagnostics")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|d| d.get("code").and_then(|c| c.as_str()).map(ToString::to_string))
                .collect()
        });

    let mut actions = Vec::new();
    for d in &doc.diagnostics {
        if let Some(ref codes) = ctx_codes {
            if !codes.is_empty() && !codes.iter().any(|c| c == &d.code) {
                continue;
            }
        }
        if let Some(r) = req_range {
            let d_start = byte_offset_to_lsp_pos(&doc.text, d.span.start);
            let d_end = byte_offset_to_lsp_pos(&doc.text, d.span.end);
            if !ranges_overlap((d_start, d_end), r) {
                continue;
            }
        }
        if let Some(fix) = &d.fix {
            let (sl, sc) = byte_offset_to_lsp_pos(&doc.text, fix.start);
            let (el, ec) = byte_offset_to_lsp_pos(&doc.text, fix.end);
            actions.push(json!({
                "title": format!("Vard fix ({}): {}", d.code, fix.description),
                "kind": "quickfix",
                "edit": {
                    "changes": {
                        uri: [{
                            "range": {
                                "start": { "line": sl, "character": sc },
                                "end": { "line": el, "character": ec }
                            },
                            "newText": fix.replacement
                        }]
                    }
                }
            }));
        }
    }
    actions
}

fn read_header_line<R: BufRead>(reader: &mut R) -> Result<Option<String>, (i32, &'static str)> {
    let mut buf = Vec::new();
    loop {
        let available = match reader.fill_buf() {
            Ok(b) => b,
            Err(_) => return Err((-32600, "Failed to read LSP header line")),
        };
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err((-32600, "Truncated LSP header line"));
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len() + take > MAX_HEADER_LINE_BYTES {
                reader.consume(take);
                return Err((-32600, "LSP header line exceeds maximum allowed length"));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        } else {
            let len = available.len();
            if buf.len() + len > MAX_HEADER_LINE_BYTES {
                reader.consume(len);
                return Err((-32600, "LSP header line exceeds maximum allowed length"));
            }
            buf.extend_from_slice(available);
            reader.consume(len);
        }
    }
    let s = String::from_utf8(buf).map_err(|_| (-32700, "LSP header line is not valid UTF-8"))?;
    Ok(Some(s))
}

fn read_message<R: BufRead>(reader: &mut R) -> ReadFrame {
    let mut content_length: Option<usize> = None;
    let mut header_count = 0usize;
    loop {
        let line = match read_header_line(reader) {
            Ok(Some(l)) => l,
            Ok(None) => {
                if header_count == 0 {
                    return ReadFrame::Eof;
                }
                return ReadFrame::FatalFrameError {
                    code: -32600,
                    message: "Unexpected EOF in LSP headers",
                };
            }
            Err((code, message)) => {
                return ReadFrame::FatalFrameError { code, message };
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADERS {
            return ReadFrame::FatalFrameError {
                code: -32600,
                message: "Too many LSP headers",
            };
        }
        let Some((name, val)) = trimmed.split_once(':') else {
            return ReadFrame::FatalFrameError {
                code: -32600,
                message: "Malformed LSP header",
            };
        };
        if name.trim().eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return ReadFrame::FatalFrameError {
                    code: -32600,
                    message: "Duplicate Content-Length header",
                };
            }
            let val_trimmed = val.trim();
            if val_trimmed.is_empty() || !val_trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return ReadFrame::FatalFrameError {
                    code: -32600,
                    message: "Invalid Content-Length header value",
                };
            }
            let Ok(parsed) = val_trimmed.parse::<usize>() else {
                return ReadFrame::FatalFrameError {
                    code: -32600,
                    message: "Content-Length overflows usize",
                };
            };
            content_length = Some(parsed);
        }
    }
    let Some(len) = content_length else {
        return ReadFrame::FatalFrameError {
            code: -32600,
            message: "Missing Content-Length header",
        };
    };
    if len > MAX_CONTENT_LENGTH {
        return ReadFrame::FatalFrameError {
            code: -32600,
            message: "Content-Length exceeds maximum allowed size",
        };
    }
    let mut buf = vec![0u8; len];
    if reader.read_exact(&mut buf).is_err() {
        return ReadFrame::FatalFrameError {
            code: -32700,
            message: "Failed to read LSP message body",
        };
    }
    match serde_json::from_slice::<Value>(&buf) {
        Ok(val) if val.is_object() => ReadFrame::Message(val),
        Ok(_) => ReadFrame::InvalidRequest("LSP JSON-RPC payload must be an object"),
        Err(_) => ReadFrame::ParseError("Invalid JSON in LSP message body"),
    }
}

fn write_message<W: Write>(writer: &mut W, payload: &Value) -> io::Result<()> {
    let body = serde_json::to_vec(payload)?;
    write!(writer, "Content-Length: {}\r\n\r\n", body.len())?;
    writer.write_all(&body)?;
    writer.flush()
}

fn send_response<W: Write>(writer: &mut W, id: Value, result: Value) -> io::Result<()> {
    write_message(
        writer,
        &json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": result
        }),
    )
}

fn send_error<W: Write>(writer: &mut W, id: Value, code: i32, message: &str) -> io::Result<()> {
    write_message(
        writer,
        &json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": code,
                "message": message
            }
        }),
    )
}

fn clear_diagnostics<W: Write>(writer: &mut W, uri: &str) -> io::Result<()> {
    write_message(
        writer,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": uri,
                "diagnostics": []
            }
        }),
    )
}

fn publish_diagnostics_list<W: Write>(
    writer: &mut W,
    uri: &str,
    text: &str,
    diagnostics: &[Diagnostic],
) -> io::Result<()> {
    let diags: Vec<Value> = diagnostics
        .iter()
        .map(|d| {
            let (sl, sc) = byte_offset_to_lsp_pos(text, d.span.start);
            let (el, ec) = byte_offset_to_lsp_pos(text, d.span.end);
            json!({
                "range": {
                    "start": { "line": sl, "character": sc },
                    "end": { "line": el, "character": ec }
                },
                "severity": if d.severity == Severity::Error { 1 } else { 2 },
                "code": d.code,
                "source": "vard",
                "message": format!("{}\n{}\nhelp: {}", d.message, d.context, d.remediation)
            })
        })
        .collect();

    write_message(
        writer,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": uri,
                "diagnostics": diags
            }
        }),
    )
}

fn hover_doc_for_name(name: &str) -> Option<&'static str> {
    let doc = match name {
        "cell" => "**`cell`** — Isolated fault-domain execution with zero shared mutable state, explicit `allow [...]`, `timeout`, `retry`, and `fuel`.",
        "needs" => "**`needs`** — Declares compile-time system capabilities required by a function (`net`, `files.read`, `files.write`, `env`).",
        "allow" => "**`allow`** — Grants an explicit, non-ambient subset of capabilities to a `cell`.",
        "when" => "**`when`** — Exhaustive pattern matching over `choice`, `Result` (`Ok`/`Broken`), `Bool`, and optional values.",
        "import" => "**`import`** — Imports a declared dependency bounded by `vard.toml` `[dependencies.<pkg>.allow]`.",
        "net" => "**`net`** capability — Outbound network access (`net.get`, `net.post`). Host-scopable in `vard.toml` as `net:<host>`.",
        "files.read" => "**`files.read`** capability — Read-only filesystem inspection. Dir-scopable in `vard.toml` as `files.read:<dir>`.",
        "files.write" => "**`files.write`** capability — Mutating filesystem operations. Dir-scopable in `vard.toml` as `files.write:<dir>`.",
        "env" => "**`env`** capability — Process environment variable access (`env.get`, `env.has`, `env.keys`).",
        "record" => "**`record`** — Immutable product data type with named fields.",
        "choice" => "**`choice`** — Tagged algebraic union type matched exhaustively via `when`.",
        _ => return None,
    };
    Some(doc)
}

fn hover_text(store: &DocStore, params: &Value) -> Option<String> {
    let uri = params.get("textDocument")?.get("uri")?.as_str()?;
    let pos = params.get("position")?;
    let line_idx = pos.get("line")?.as_u64()? as usize;
    let utf16_col = pos.get("character")?.as_u64()? as usize;
    let doc = store.get(uri)?;
    let line = nth_line(&doc.text, line_idx)?;
    let word = word_at_utf16_col(line, utf16_col)?;
    if let Some(d) = hover_doc_for_name(&word) {
        return Some(d.to_string());
    }
    // Check qualified capability names like `files.read` / `files.write` when hovering member.
    let chars: Vec<char> = line.chars().collect();
    let idx = char_index_at_utf16_col(&chars, utf16_col)?;
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    let mut start = idx;
    while start > 0 && is_word(chars[start - 1]) {
        start -= 1;
    }
    let mut end = idx;
    while end < chars.len() && is_word(chars[end]) {
        end += 1;
    }
    if start > 1 && chars[start - 1] == '.' && is_word(chars[start - 2]) {
        let mut pstart = start - 1;
        while pstart > 0 && is_word(chars[pstart - 1]) {
            pstart -= 1;
        }
        let qualified: String = chars[pstart..end].iter().collect();
        if let Some(d) = hover_doc_for_name(&qualified) {
            return Some(d.to_string());
        }
    }
    None
}

fn char_index_at_utf16_col(chars: &[char], utf16_col: usize) -> Option<usize> {
    let mut acc = 0usize;
    for (i, ch) in chars.iter().enumerate() {
        let next = acc + ch.len_utf16();
        if utf16_col < next {
            return Some(i);
        }
        acc = next;
    }
    None
}

fn word_at_utf16_col(line: &str, utf16_col: usize) -> Option<String> {
    let chars: Vec<char> = line.chars().collect();
    let idx = char_index_at_utf16_col(&chars, utf16_col)?;
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    if !is_word(chars[idx]) {
        return None;
    }
    let mut start = idx;
    while start > 0 && is_word(chars[start - 1]) {
        start -= 1;
    }
    let mut end = idx;
    while end < chars.len() && is_word(chars[end]) {
        end += 1;
    }
    Some(chars[start..end].iter().collect())
}

fn completion_items() -> Vec<Value> {
    let entries = [
        ("cell", 14, "Isolated fault-domain block: `cell allow [...], timeout 2s, retry 1:`"),
        ("needs", 14, "Declare required function capabilities"),
        ("allow", 14, "Explicit capability grant list for a cell"),
        ("import", 14, "Import a capability-bounded dependency"),
        ("when", 14, "Exhaustive pattern match"),
        ("record", 14, "Define an immutable record type"),
        ("choice", 14, "Define an algebraic choice type"),
        ("fn", 14, "Define a function"),
        ("var", 14, "Declare a mutable variable"),
        ("net.get", 3, "HTTP GET (needs net)"),
        ("net.post", 3, "HTTP POST (needs net)"),
        ("files.read", 3, "Read UTF-8 file (needs files.read)"),
        ("files.exists", 3, "Check path existence (needs files.read)"),
        ("files.write", 3, "Write UTF-8 file (needs files.write)"),
        ("env.get", 3, "Read environment variable (needs env)"),
        ("terminal.print", 3, "Write line to standard output"),
        ("json.parse", 3, "Parse JSON text into a Json value"),
        ("sys.panic", 3, "Trigger a contained panic inside a cell"),
        ("Ok", 20, "Cell success result variant"),
        ("Broken", 20, "Cell fault/error result variant"),
    ];
    entries
        .iter()
        .map(|(label, kind, detail)| {
            json!({
                "label": label,
                "kind": kind,
                "detail": detail
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn utf16_positions_handle_emoji_crlf_and_standalone_cr() {
        let text = "a 😀 b\r\ncell\r\n";
        // 'a' (1) + ' ' (1) + '😀' (2 UTF-16) + ' ' (1) = 5; byte offset of 'b' is 7
        assert_eq!(byte_offset_to_lsp_pos(text, 7), (0, 5));
        assert_eq!(line_col_utf16_to_byte(text, 0, 5), 7);
        // Mid-surrogate offset clamps to START of '😀' (byte offset 2)
        assert_eq!(line_col_utf16_to_byte(text, 0, 3), 2);
        assert_eq!(byte_offset_to_lsp_pos(text, 10), (1, 0));
        assert_eq!(line_col_utf16_to_byte(text, 1, 0), 10);
        // Standalone '\r' line endings
        assert_eq!(byte_offset_to_lsp_pos("ab\rcd", 3), (1, 0));
        assert_eq!(line_col_utf16_to_byte("ab\rcd", 1, 0), 3);
        assert_eq!(nth_line("ab\rcd", 1), Some("cd"));
        // Hover over word after emoji
        assert_eq!(word_at_utf16_col("x = \"😀\" cell", 10), Some("cell".to_string()));
        // Past EOL returns None
        assert_eq!(word_at_utf16_col("cell", 4), None);
        assert_eq!(word_at_utf16_col("cell", 99), None);
        // Dotted names are split at '.'
        assert_eq!(word_at_utf16_col("net.get(x)", 1), Some("net".to_string()));
        assert_eq!(word_at_utf16_col("env.get(x)", 0), Some("env".to_string()));
    }

    #[test]
    fn read_message_validates_headers_and_case_insensitivity() {
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"shutdown"}"#;
        let wire = format!("content-length: {}\r\n\r\n{body}", body.len());
        let mut cursor = Cursor::new(wire.into_bytes());
        match read_message(&mut cursor) {
            ReadFrame::Message(msg) => assert_eq!(msg["method"], "shutdown"),
            _ => panic!("expected message"),
        }

        // Signed Content-Length rejected
        let wire_signed = format!("Content-Length: +{}\r\n\r\n{body}", body.len());
        let mut cursor_signed = Cursor::new(wire_signed.into_bytes());
        assert!(matches!(
            read_message(&mut cursor_signed),
            ReadFrame::FatalFrameError { code: -32600, .. }
        ));

        // Duplicate Content-Length rejected
        let wire_dup = format!(
            "Content-Length: {}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len(),
            body.len()
        );
        let mut cursor_dup = Cursor::new(wire_dup.into_bytes());
        assert!(matches!(
            read_message(&mut cursor_dup),
            ReadFrame::FatalFrameError { code: -32600, .. }
        ));

        // Invalid JSON body yields -32700 ParseError
        let bad_body = "{not json";
        let wire_bad = format!("Content-Length: {}\r\n\r\n{bad_body}", bad_body.len());
        let mut cursor_bad = Cursor::new(wire_bad.into_bytes());
        assert!(matches!(
            read_message(&mut cursor_bad),
            ReadFrame::ParseError(_)
        ));
    }

    #[test]
    fn file_uri_validation_rejects_remote_hosts_and_nul() {
        assert!(file_uri_to_path("file://evil.com/etc/passwd").is_none());
        assert!(file_uri_to_path("file:///tmp/bad%00.vd").is_none());
        assert!(file_uri_to_path("untitled:Untitled-1").is_none());
        #[cfg(windows)]
        {
            assert!(file_uri_to_path("file:///C:/tmp/ok.vd?a=1#b").is_some());
            assert!(file_uri_to_path("file://localhost/C:/tmp/ok.vd").is_some());
        }
        #[cfg(not(windows))]
        {
            assert!(file_uri_to_path("file:///tmp/ok.vd?a=1#b").is_some());
            assert!(file_uri_to_path("file://localhost/tmp/ok.vd").is_some());
        }
    }

    #[test]
    fn diagnose_document_enforces_manifest_and_lockfile_fail_closed() {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("vard_lsp_test_{}_{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("vard.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nvard_version = \"0.1.0\"\nentry = \"main.vd\"\n\n[capabilities]\nallow = []\n",
        )
        .unwrap();
        let main_path = dir.join("main.vd");
        let uri = Url::from_file_path(&main_path).unwrap().to_string();
        let src = "fn main() needs net:\n    net.get(\"https://example.com\")\n";
        let diags = diagnose_document(&uri, src);
        assert!(diags.iter().any(|d| d.code == "E0402"), "expected E0402, got {diags:?}");

        // Untitled buffer fails closed (deny all)
        let untitled_diags = diagnose_document("untitled:Untitled-1", src);
        assert!(
            untitled_diags.iter().any(|d| d.code == "E0402"),
            "expected fail-closed E0402 for untitled buffer, got {untitled_diags:?}"
        );

        // Missing manifest fails closed (deny all)
        let standalone_uri = Url::from_file_path(std::env::temp_dir().join("no_manifest_here.vd"))
            .unwrap()
            .to_string();
        let standalone_diags = diagnose_document(&standalone_uri, src);
        assert!(
            standalone_diags.iter().any(|d| d.code == "E0402"),
            "expected fail-closed E0402 without manifest, got {standalone_diags:?}"
        );

        // Malformed vard.toml fails closed
        std::fs::write(dir.join("vard.toml"), "not valid toml [[[").unwrap();
        let bad_diags = diagnose_document(&uri, src);
        assert!(bad_diags.iter().any(|d| d.code == "E0402"), "expected fail-closed E0402, got {bad_diags:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
