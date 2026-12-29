use crate::cli::compile_source;
use crate::diagnostics::{Diagnostic, Severity, Span};
use crate::lockfile::Lockfile;
use crate::manifest::{CapabilityPolicy, Manifest};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

const MAX_CONTENT_LENGTH: usize = 16 * 1024 * 1024;

/// Runs a spec-compliant LSP server over stdio (`Content-Length` framing).
/// Supports diagnostics, hover, completion, incremental didChange, didClose, and codeAction quick-fixes.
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
            "textDocument/didClose" => {
                if let Some(uri) = params
                    .get("textDocument")
                    .and_then(|td| td.get("uri"))
                    .and_then(|v| v.as_str())
                {
                    docs.remove(uri);
                    let _ = clear_diagnostics(&mut writer, uri);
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

fn file_uri_to_path(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    let path_str = if let Some(after_local) = rest.strip_prefix("localhost/") {
        format!("/{after_local}")
    } else {
        rest.to_string()
    };
    let decoded = percent_decode(&path_str)?;
    // Handle Windows drive letter form `/C:/foo`
    #[cfg(windows)]
    let decoded = {
        let bytes = decoded.as_bytes();
        if bytes.len() >= 3 && bytes[0] == b'/' && bytes[1].is_ascii_alphabetic() && bytes[2] == b':' {
            decoded[1..].to_string()
        } else {
            decoded
        }
    };
    Some(PathBuf::from(decoded))
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn deny_all_policy() -> CapabilityPolicy {
    CapabilityPolicy::from_allow_list(&[]).expect("empty allow list is always valid")
}

fn find_manifest_path(start: &Path) -> Option<PathBuf> {
    let mut dir = if start.is_file() {
        start.parent()?.to_path_buf()
    } else if start.is_dir() {
        start.to_path_buf()
    } else {
        start.parent()?.to_path_buf()
    };
    loop {
        let candidate = dir.join("vard.toml");
        if candidate.is_file() {
            return Some(candidate);
        }
        if !dir.pop() {
            return None;
        }
    }
}

fn diagnose_document(uri: &str, text: &str) -> Vec<Diagnostic> {
    let mut extra_diags: Vec<Diagnostic> = Vec::new();
    let mut manifest_opt: Option<Manifest> = None;

    let policy = if let Some(path) = file_uri_to_path(uri) {
        if let Some(manifest_path) = find_manifest_path(&path) {
            match Manifest::load(&manifest_path) {
                Ok(manifest) => {
                    let lock_path = manifest_path.with_file_name("vard.lock");
                    if lock_path.is_file() {
                        match Lockfile::load(&lock_path) {
                            Ok(lock) => {
                                for drift in lock.verify_against(&manifest) {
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
                    manifest_opt = Some(manifest);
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
            CapabilityPolicy::unrestricted()
        }
    } else {
        CapabilityPolicy::unrestricted()
    };

    let mut unit = compile_source(text, uri, &policy);
    if let Some(manifest) = &manifest_opt {
        for item in &unit.program.items {
            if let crate::ast::Item::Import { module, span } = item {
                if !module.contains('/') && !module.ends_with(".vd") {
                    match manifest.dependency_policy(module) {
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
fn byte_offset_to_lsp_pos(text: &str, byte_offset: usize) -> (usize, usize) {
    let target = byte_offset.min(text.len());
    let mut line = 0usize;
    let mut utf16_col = 0usize;
    for (idx, ch) in text.char_indices() {
        if idx >= target {
            break;
        }
        if ch == '\n' {
            line += 1;
            utf16_col = 0;
        } else if ch != '\r' {
            utf16_col += ch.len_utf16();
        }
    }
    (line, utf16_col)
}

/// Converts 0-based LSP `(line, utf16_character)` coordinates into a valid UTF-8 byte offset.
fn line_col_utf16_to_byte(text: &str, line: usize, utf16_character: usize) -> usize {
    let mut cur_line = 0usize;
    let mut cur_col = 0usize;
    for (idx, ch) in text.char_indices() {
        if cur_line == line && cur_col >= utf16_character {
            return idx;
        }
        if ch == '\n' {
            if cur_line == line {
                return idx;
            }
            cur_line += 1;
            cur_col = 0;
        } else if ch == '\r' {
            if cur_line == line && cur_col >= utf16_character {
                return idx;
            }
        } else {
            cur_col += ch.len_utf16();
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
    let start = line_col_utf16_to_byte(doc, sl, sc);
    let end = line_col_utf16_to_byte(doc, el, ec).max(start).min(doc.len());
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
    let diagnostics = diagnose_document(uri, text);
    let mut actions = Vec::new();
    for d in &diagnostics {
        if let Some(fix) = &d.fix {
            let (sl, sc) = byte_offset_to_lsp_pos(text, fix.start);
            let (el, ec) = byte_offset_to_lsp_pos(text, fix.end);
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
        if let Some((name, val)) = trimmed.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = val.trim().parse::<usize>().ok();
            }
        }
    }
    let len = content_length?;
    if len > MAX_CONTENT_LENGTH {
        return None;
    }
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

fn publish_diagnostics<W: Write>(writer: &mut W, uri: &str, text: &str) -> io::Result<()> {
    let diagnostics = diagnose_document(uri, text);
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

fn hover_text(docs: &HashMap<String, String>, params: &Value) -> Option<String> {
    let uri = params.get("textDocument")?.get("uri")?.as_str()?;
    let pos = params.get("position")?;
    let line_idx = pos.get("line")?.as_u64()? as usize;
    let utf16_col = pos.get("character")?.as_u64()? as usize;
    let text = docs.get(uri)?;
    let line = text.lines().nth(line_idx)?.trim_end_matches('\r');
    let word = word_at_utf16_col(line, utf16_col);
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

fn word_at_utf16_col(line: &str, utf16_col: usize) -> String {
    let chars: Vec<char> = line.chars().collect();
    if chars.is_empty() {
        return String::new();
    }
    let mut acc = 0usize;
    let mut idx = chars.len().saturating_sub(1);
    for (i, ch) in chars.iter().enumerate() {
        let next = acc + ch.len_utf16();
        if utf16_col < next {
            idx = i;
            break;
        }
        acc = next;
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn utf16_positions_handle_emoji_and_crlf() {
        let text = "a 😀 b\r\ncell\r\n";
        // 'a' (1) + ' ' (1) + '😀' (2 UTF-16) + ' ' (1) = 5; byte offset of 'b' is 7
        assert_eq!(byte_offset_to_lsp_pos(text, 7), (0, 5));
        assert_eq!(line_col_utf16_to_byte(text, 0, 5), 7);
        assert_eq!(byte_offset_to_lsp_pos(text, 10), (1, 0));
        assert_eq!(line_col_utf16_to_byte(text, 1, 0), 10);
        // Hover over word after emoji
        assert_eq!(word_at_utf16_col("x = \"😀\" cell", 10), "cell");
    }

    #[test]
    fn read_message_accepts_case_insensitive_header() {
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"shutdown"}"#;
        let wire = format!("content-length: {}\r\n\r\n{body}", body.len());
        let mut cursor = Cursor::new(wire.into_bytes());
        let msg = read_message(&mut cursor).expect("expected message");
        assert_eq!(msg["method"], "shutdown");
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
        let uri = format!("file://{}", main_path.display());
        let src = "fn main() needs net:\n    net.get(\"https://example.com\")\n";
        let diags = diagnose_document(&uri, src);
        assert!(diags.iter().any(|d| d.code == "E0402"), "expected E0402, got {diags:?}");

        // Malformed vard.toml fails closed
        std::fs::write(dir.join("vard.toml"), "not valid toml [[[").unwrap();
        let bad_diags = diagnose_document(&uri, src);
        assert!(bad_diags.iter().any(|d| d.code == "E0402"), "expected fail-closed E0402, got {bad_diags:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
