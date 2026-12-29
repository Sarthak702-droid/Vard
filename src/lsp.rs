use crate::cli::compile_source;
use crate::diagnostics::{byte_offset_to_line_col, Severity};
use crate::manifest::CapabilityPolicy;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Write};

/// Runs a spec-compliant LSP server over stdio (`Content-Length` framing).
/// Supports diagnostics, hover, completion, incremental didChange, and codeAction quick-fixes.
pub fn run_stdio_server() -> i32 {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    let mut docs: HashMap<String, String> = HashMap::new();
    let mut shutdown_requested = false;

    loop {
        let Some(msg) = read_message(&mut reader) else {
            break;
        };
        let id = msg.get("id").cloned();
        let method = msg
            .get("method")
            .and_then(|m| m.as_str())
            .unwrap_or("")
            .to_string();
        let params = msg.get("params").cloned().unwrap_or(Value::Null);

        match method.as_str() {
            "initialize" => {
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
                    let _ = send_response(&mut writer, req_id, result);
                }
            }
            "initialized" => {}
            "shutdown" => {
                shutdown_requested = true;
                if let Some(req_id) = id {
                    let _ = send_response(&mut writer, req_id, Value::Null);
                }
            }
            "exit" => {
                return if shutdown_requested { 0 } else { 1 };
            }
            "textDocument/didOpen" => {
                if let Some(td) = params.get("textDocument") {
                    if let (Some(uri), Some(text)) = (
                        td.get("uri").and_then(|v| v.as_str()),
                        td.get("text").and_then(|v| v.as_str()),
                    ) {
                        docs.insert(uri.to_string(), text.to_string());
                        let _ = publish_diagnostics(&mut writer, uri, text);
                    }
                }
            }
            "textDocument/didChange" => {
                if let Some(uri) = params
                    .get("textDocument")
                    .and_then(|td| td.get("uri"))
                    .and_then(|v| v.as_str())
                {
                    if let Some(changes) = params.get("contentChanges").and_then(|arr| arr.as_array())
                    {
                        let entry = docs.entry(uri.to_string()).or_default();
                        for change in changes {
                            if let Some(new_text) = change.get("text").and_then(|v| v.as_str()) {
                                if let Some(range) = change.get("range") {
                                    apply_incremental_change(entry, range, new_text);
                                } else {
                                    *entry = new_text.to_string();
                                }
                            }
                        }
                        let updated = entry.clone();
                        let _ = publish_diagnostics(&mut writer, uri, &updated);
                    }
                }
            }
            "textDocument/didSave" => {
                if let Some(uri) = params
                    .get("textDocument")
                    .and_then(|td| td.get("uri"))
                    .and_then(|v| v.as_str())
                {
                    if let Some(text) = docs.get(uri) {
                        let _ = publish_diagnostics(&mut writer, uri, text);
                    }
                }
            }
            "textDocument/hover" => {
                let contents = hover_text(&docs, &params);
                if let Some(req_id) = id {
                    let res = contents
                        .map(|t| json!({ "contents": { "kind": "markdown", "value": t } }))
                        .unwrap_or(Value::Null);
                    let _ = send_response(&mut writer, req_id, res);
                }
            }
            "textDocument/codeAction" => {
                if let Some(req_id) = id {
                    let actions = code_actions(&docs, &params);
                    let _ = send_response(&mut writer, req_id, json!(actions));
                }
            }
            "textDocument/completion" => {
                if let Some(req_id) = id {
                    let items = completion_items();
                    let _ = send_response(
                        &mut writer,
                        req_id,
                        json!({ "isIncomplete": false, "items": items }),
                    );
                }
            }
            _ => {
                if let Some(req_id) = id {
                    let _ = send_response(&mut writer, req_id, Value::Null);
                }
            }
        }
    }
    0
}

fn line_col_to_byte(text: &str, line: usize, character: usize) -> usize {
    let mut cur_line = 0usize;
    let mut cur_col = 0usize;
    for (idx, ch) in text.char_indices() {
        if cur_line == line && cur_col == character {
            return idx;
        }
        if ch == '\n' {
            if cur_line == line {
                return idx;
            }
            cur_line += 1;
            cur_col = 0;
        } else {
            cur_col += 1;
        }
    }
    text.len()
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
    let start = line_col_to_byte(doc, sl, sc);
    let end = line_col_to_byte(doc, el, ec).max(start).min(doc.len());
    doc.replace_range(start..end, new_text);
}

fn code_actions(docs: &HashMap<String, String>, params: &Value) -> Vec<Value> {
    let Some(uri) = params
        .get("textDocument")
        .and_then(|td| td.get("uri"))
        .and_then(|v| v.as_str())
    else {
        return Vec::new();
    };
    let Some(text) = docs.get(uri) else {
        return Vec::new();
    };
    let unit = compile_source(text, uri, &CapabilityPolicy::unrestricted());
    let mut actions = Vec::new();
    for d in &unit.diagnostics {
        if let Some(fix) = &d.fix {
            let (sl, sc) = byte_offset_to_line_col(text, fix.start);
            let (el, ec) = byte_offset_to_line_col(text, fix.end);
            actions.push(json!({
                "title": format!("Vard fix ({}): {}", d.code, fix.description),
                "kind": "quickfix",
                "edit": {
                    "changes": {
                        uri: [{
                            "range": {
                                "start": { "line": sl.saturating_sub(1), "character": sc.saturating_sub(1) },
                                "end": { "line": el.saturating_sub(1), "character": ec.saturating_sub(1) }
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

fn read_message<R: BufRead>(reader: &mut R) -> Option<Value> {
    let mut content_length: Option<usize> = None;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).ok()?;
        if n == 0 {
            return None;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some(rest) = trimmed.strip_prefix("Content-Length:") {
            content_length = rest.trim().parse::<usize>().ok();
        }
    }
    let len = content_length?;
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).ok()?;
    serde_json::from_slice(&buf).ok()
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

fn publish_diagnostics<W: Write>(writer: &mut W, uri: &str, text: &str) -> io::Result<()> {
    let unit = compile_source(text, uri, &CapabilityPolicy::unrestricted());
    let diags: Vec<Value> = unit
        .diagnostics
        .iter()
        .map(|d| {
            let (sl, sc) = byte_offset_to_line_col(text, d.span.start);
            let (el, ec) = byte_offset_to_line_col(text, d.span.end);
            json!({
                "range": {
                    "start": { "line": sl.saturating_sub(1), "character": sc.saturating_sub(1) },
                    "end": { "line": el.saturating_sub(1), "character": ec.saturating_sub(1) }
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

fn hover_text(docs: &HashMap<String, String>, params: &Value) -> Option<String> {
    let uri = params.get("textDocument")?.get("uri")?.as_str()?;
    let pos = params.get("position")?;
    let line_idx = pos.get("line")?.as_u64()? as usize;
    let col_idx = pos.get("character")?.as_u64()? as usize;
    let text = docs.get(uri)?;
    let line = text.lines().nth(line_idx)?;
    let word = word_at_col(line, col_idx);
    let doc = match word.as_str() {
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
    Some(doc.to_string())
}

fn word_at_col(line: &str, col: usize) -> String {
    let chars: Vec<char> = line.chars().collect();
    if chars.is_empty() {
        return String::new();
    }
    let idx = col.min(chars.len().saturating_sub(1));
    let is_word = |c: char| c.is_alphanumeric() || c == '_' || c == '.';
    let mut start = idx;
    while start > 0 && is_word(chars[start - 1]) {
        start -= 1;
    }
    let mut end = idx;
    while end < chars.len() && is_word(chars[end]) {
        end += 1;
    }
    chars[start..end].iter().collect()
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
