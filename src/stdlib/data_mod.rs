use crate::runtime::{RuntimeError, Value};
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

// ============================================================================
// Value <-> JSON conversion (with automatic Secret redaction!)
// ============================================================================

pub fn value_to_json(v: &Value) -> serde_json::Value {
    match v {
        Value::Int(n) => serde_json::Value::from(*n),
        Value::Float(f) => serde_json::Number::from_f64(*f)
            .map(serde_json::Value::Number)
            .unwrap_or(serde_json::Value::Null),
        Value::Text(s) => serde_json::Value::String(s.clone()),
        Value::Bool(b) => serde_json::Value::Bool(*b),
        Value::Unit | Value::None => serde_json::Value::Null,
        // Zero-leak guarantee: Secrets ALWAYS serialize as [REDACTED].
        Value::Secret(_) => serde_json::Value::String("[REDACTED]".to_string()),
        Value::List(items) => {
            serde_json::Value::Array(items.iter().map(value_to_json).collect())
        }
        Value::Map(map) => {
            let mut obj = serde_json::Map::new();
            for (k, val) in map {
                obj.insert(k.clone(), value_to_json(val));
            }
            serde_json::Value::Object(obj)
        }
        Value::Record { name, fields } => {
            let mut obj = serde_json::Map::new();
            obj.insert("_type".to_string(), serde_json::Value::String(name.clone()));
            for (k, val) in fields {
                obj.insert(k.clone(), value_to_json(val));
            }
            serde_json::Value::Object(obj)
        }
        Value::Variant { name, fields, .. } => {
            if fields.is_empty() {
                serde_json::Value::String(name.clone())
            } else {
                let mut obj = serde_json::Map::new();
                obj.insert("variant".to_string(), serde_json::Value::String(name.clone()));
                for (k, val) in fields {
                    obj.insert(k.clone(), value_to_json(val));
                }
                serde_json::Value::Object(obj)
            }
        }
        Value::Ok(inner) => {
            let mut obj = serde_json::Map::new();
            obj.insert("ok".to_string(), value_to_json(inner));
            serde_json::Value::Object(obj)
        }
        Value::Broken { kind, message, attempts } => {
            let mut obj = serde_json::Map::new();
            obj.insert("kind".to_string(), serde_json::Value::String(kind.clone()));
            obj.insert("message".to_string(), serde_json::Value::String(message.clone()));
            obj.insert("attempts".to_string(), serde_json::Value::from(*attempts));
            serde_json::Value::Object(obj)
        }
        Value::Response { status, body, ok } => {
            let mut obj = serde_json::Map::new();
            obj.insert("status".to_string(), serde_json::Value::from(*status));
            obj.insert("ok".to_string(), serde_json::Value::Bool(*ok));
            obj.insert("body".to_string(), serde_json::Value::String(body.clone()));
            serde_json::Value::Object(obj)
        }
        Value::Json(j) => j.clone(),
    }
}

pub fn json_to_value(j: &serde_json::Value) -> Value {
    match j {
        serde_json::Value::Null => Value::None,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::Int(i)
            } else {
                Value::Float(n.as_f64().unwrap_or(0.0))
            }
        }
        serde_json::Value::String(s) => Value::Text(s.clone()),
        serde_json::Value::Array(arr) => Value::List(arr.iter().map(json_to_value).collect()),
        serde_json::Value::Object(obj) => {
            let mut map = BTreeMap::new();
            for (k, v) in obj {
                map.insert(k.clone(), json_to_value(v));
            }
            Value::Map(map)
        }
    }
}

pub fn toml_to_value(t: &toml::Value) -> Value {
    match t {
        toml::Value::String(s) => Value::Text(s.clone()),
        toml::Value::Integer(i) => Value::Int(*i),
        toml::Value::Float(f) => Value::Float(*f),
        toml::Value::Boolean(b) => Value::Bool(*b),
        toml::Value::Datetime(dt) => Value::Text(dt.to_string()),
        toml::Value::Array(arr) => Value::List(arr.iter().map(toml_to_value).collect()),
        toml::Value::Table(tbl) => {
            let mut map = BTreeMap::new();
            for (k, v) in tbl {
                map.insert(k.clone(), toml_to_value(v));
            }
            Value::Map(map)
        }
    }
}

pub fn call_json(field: &str, args: &[Value]) -> Result<Value, RuntimeError> {
    match field {
        "parse" => {
            let raw = args.first().map(|a| a.display()).unwrap_or_default();
            crate::security::validate_json_safety(&raw)
                .map_err(|e| RuntimeError::err("dos_blocked", e))?;
            serde_json::from_str(&raw)
                .map(Value::Json)
                .map_err(|e| RuntimeError::err("json_error", format!("Invalid JSON: {e}")))
        }
        "stringify" => {
            let val = args.first().cloned().unwrap_or(Value::None);
            let j = value_to_json(&val);
            serde_json::to_string(&j)
                .map(Value::Text)
                .map_err(|e| RuntimeError::err("json_error", e.to_string()))
        }
        "pretty" => {
            let val = args.first().cloned().unwrap_or(Value::None);
            let j = value_to_json(&val);
            serde_json::to_string_pretty(&j)
                .map(Value::Text)
                .map_err(|e| RuntimeError::err("json_error", e.to_string()))
        }
        "valid" => {
            let raw = args.first().map(|a| a.display()).unwrap_or_default();
            if crate::security::validate_json_safety(&raw).is_err() {
                return Ok(Value::Bool(false));
            }
            Ok(Value::Bool(serde_json::from_str::<serde_json::Value>(&raw).is_ok()))
        }
        "get_path" => {
            let root = match args.first() {
                Some(Value::Json(j)) => j.clone(),
                Some(Value::Text(s)) => {
                    crate::security::validate_json_safety(s)
                        .map_err(|e| RuntimeError::err("dos_blocked", e))?;
                    serde_json::from_str(s)
                        .map_err(|e| RuntimeError::err("json_error", format!("Invalid JSON: {e}")))?
                }
                Some(other) => value_to_json(other),
                None => return Ok(Value::None),
            };
            let path = args.get(1).map(|a| a.display()).unwrap_or_default();
            let mut cur = &root;
            for seg in path.split('.') {
                if seg.is_empty() {
                    continue;
                }
                match cur {
                    serde_json::Value::Object(obj) => match obj.get(seg) {
                        Some(next) => cur = next,
                        None => return Ok(Value::None),
                    },
                    serde_json::Value::Array(arr) => {
                        let Ok(idx) = seg.parse::<usize>() else {
                            return Ok(Value::None);
                        };
                        match arr.get(idx) {
                            Some(next) => cur = next,
                            None => return Ok(Value::None),
                        }
                    }
                    _ => return Ok(Value::None),
                }
            }
            Ok(json_to_value(cur))
        }
        "keys" => {
            let obj = match args.first() {
                Some(Value::Json(serde_json::Value::Object(m))) => m,
                _ => return Ok(Value::List(Vec::new())),
            };
            let mut ks: Vec<Value> = obj.keys().cloned().map(Value::Text).collect();
            ks.sort_by_key(|v| v.display());
            Ok(Value::List(ks))
        }
        "to_value" => {
            let val = args.first().cloned().unwrap_or(Value::None);
            match val {
                Value::Json(j) => Ok(json_to_value(&j)),
                other => Ok(other),
            }
        }
        _ => Err(RuntimeError::err("undefined", format!("Unknown function 'json.{field}'"))),
    }
}

pub fn call_toml(field: &str, args: &[Value]) -> Result<Value, RuntimeError> {
    match field {
        "parse" => {
            let raw = args.first().map(|a| a.display()).unwrap_or_default();
            crate::security::validate_toml_safety(&raw)
                .map_err(|e| RuntimeError::err("dos_blocked", e))?;
            let parsed: toml::Value = toml::from_str(&raw)
                .map_err(|e| RuntimeError::err("toml_error", format!("Invalid TOML: {e}")))?;
            Ok(toml_to_value(&parsed))
        }
        "stringify" => {
            let val = args.first().cloned().unwrap_or(Value::None);
            let j = value_to_json(&val);
            toml::to_string_pretty(&j)
                .map(Value::Text)
                .map_err(|e| RuntimeError::err("toml_error", format!("Failed to encode TOML: {e}")))
        }
        "valid" => {
            let raw = args.first().map(|a| a.display()).unwrap_or_default();
            if crate::security::validate_toml_safety(&raw).is_err() {
                return Ok(Value::Bool(false));
            }
            Ok(Value::Bool(toml::from_str::<toml::Value>(&raw).is_ok()))
        }
        _ => Err(RuntimeError::err("undefined", format!("Unknown function 'toml.{field}'"))),
    }
}

// ============================================================================
// Pure-Rust RFC 4180 CSV Parser & Serializer
// ============================================================================

pub fn parse_csv(input: &str, delim: char) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(ch);
            }
        } else if ch == '"' && field.is_empty() {
            in_quotes = true;
        } else if ch == delim {
            row.push(std::mem::take(&mut field));
        } else if ch == '\n' {
            row.push(std::mem::take(&mut field));
            if !(row.len() == 1 && row[0].is_empty() && chars.peek().is_none()) {
                rows.push(std::mem::take(&mut row));
            } else {
                row.clear();
            }
        } else if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            row.push(std::mem::take(&mut field));
            rows.push(std::mem::take(&mut row));
        } else {
            field.push(ch);
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

fn csv_escape(field: &str, delim: char) -> String {
    if field.contains(delim) || field.contains('"') || field.contains('\n') || field.contains('\r') {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

pub fn call_csv(field: &str, args: &[Value]) -> Result<Value, RuntimeError> {
    match field {
        "parse" => {
            let input = args.first().map(|a| a.display()).unwrap_or_default();
            let delim = args
                .get(1)
                .and_then(|a| a.display().chars().next())
                .unwrap_or(',');
            let rows = parse_csv(&input, delim);
            Ok(Value::List(
                rows.into_iter()
                    .map(|r| Value::List(r.into_iter().map(Value::Text).collect()))
                    .collect(),
            ))
        }
        "parse_maps" => {
            let input = args.first().map(|a| a.display()).unwrap_or_default();
            let delim = args
                .get(1)
                .and_then(|a| a.display().chars().next())
                .unwrap_or(',');
            let rows = parse_csv(&input, delim);
            if rows.is_empty() {
                return Ok(Value::List(Vec::new()));
            }
            let headers = &rows[0];
            let mut out = Vec::new();
            for row in rows.iter().skip(1) {
                if row.len() == 1 && row[0].is_empty() {
                    continue;
                }
                let mut map = BTreeMap::new();
                for (i, h) in headers.iter().enumerate() {
                    let val = row.get(i).cloned().unwrap_or_default();
                    map.insert(h.clone(), Value::Text(val));
                }
                out.push(Value::Map(map));
            }
            Ok(Value::List(out))
        }
        "stringify" => {
            let rows = match args.first() {
                Some(Value::List(r)) => r,
                _ => return Err(RuntimeError::err("type_error", "`csv.stringify` expects a List of Lists")),
            };
            let delim = args
                .get(1)
                .and_then(|a| a.display().chars().next())
                .unwrap_or(',');
            let mut lines = Vec::new();
            for row in rows {
                if let Value::List(cols) = row {
                    let line = cols
                        .iter()
                        .map(|c| csv_escape(&c.display(), delim))
                        .collect::<Vec<_>>()
                        .join(&delim.to_string());
                    lines.push(line);
                }
            }
            Ok(Value::Text(lines.join("\n")))
        }
        "stringify_maps" => {
            let rows = match args.first() {
                Some(Value::List(r)) => r,
                _ => return Err(RuntimeError::err("type_error", "`csv.stringify_maps` expects a List of Maps")),
            };
            if rows.is_empty() {
                return Ok(Value::Text(String::new()));
            }
            let mut header_set = Vec::new();
            for row in rows {
                if let Value::Map(m) = row {
                    for k in m.keys() {
                        if !header_set.contains(k) {
                            header_set.push(k.clone());
                        }
                    }
                }
            }
            let mut lines = Vec::new();
            lines.push(
                header_set
                    .iter()
                    .map(|h| csv_escape(h, ','))
                    .collect::<Vec<_>>()
                    .join(","),
            );
            for row in rows {
                if let Value::Map(m) = row {
                    let line = header_set
                        .iter()
                        .map(|h| csv_escape(&m.get(h).map(|v| v.display()).unwrap_or_default(), ','))
                        .collect::<Vec<_>>()
                        .join(",");
                    lines.push(line);
                }
            }
            Ok(Value::Text(lines.join("\n")))
        }
        _ => Err(RuntimeError::err("undefined", format!("Unknown function 'csv.{field}'"))),
    }
}

// ============================================================================
// Pure-Rust URL Parsing & Encoding
// ============================================================================

pub fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn url_decode(s: &str) -> Result<String, String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                    .map_err(|_| "Invalid percent encoding".to_string())?;
                let val = u8::from_str_radix(hex, 16)
                    .map_err(|_| format!("Invalid percent escape '%{hex}'"))?;
                out.push(val);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|e| format!("Invalid UTF-8 in URL: {e}"))
}

fn parse_url_parts(raw: &str) -> BTreeMap<String, Value> {
    let mut map = BTreeMap::new();
    let (scheme, rest) = if let Some((sc, r)) = raw.split_once("://") {
        (sc.to_lowercase(), r)
    } else {
        (String::new(), raw)
    };
    let (without_frag, fragment) = match rest.split_once('#') {
        Some((a, b)) => (a, b),
        None => (rest, ""),
    };
    let (without_query, query_str) = match without_frag.split_once('?') {
        Some((a, b)) => (a, b),
        None => (without_frag, ""),
    };
    let (authority, path) = match without_query.find('/') {
        Some(idx) => (&without_query[..idx], &without_query[idx..]),
        None => (without_query, "/"),
    };
    let host_port = authority.rsplit_once('@').map(|(_, hp)| hp).unwrap_or(authority);
    let (host, port) = if let Some(after_bracket) = host_port.strip_prefix('[') {
        match after_bracket.split_once(']') {
            Some((h, p)) => (h.to_string(), p.strip_prefix(':').unwrap_or("").to_string()),
            None => (host_port.to_string(), String::new()),
        }
    } else if let Some((h, p)) = host_port.rsplit_once(':') {
        (h.to_string(), p.to_string())
    } else {
        (host_port.to_string(), String::new())
    };

    let mut query_map = BTreeMap::new();
    for pair in query_str.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let dk = url_decode(k).unwrap_or_else(|_| k.to_string());
        let dv = url_decode(v).unwrap_or_else(|_| v.to_string());
        query_map.insert(dk, Value::Text(dv));
    }

    map.insert("scheme".to_string(), Value::Text(scheme));
    map.insert("host".to_string(), Value::Text(host));
    map.insert("port".to_string(), Value::Text(port));
    map.insert("path".to_string(), Value::Text(path.to_string()));
    map.insert("query_string".to_string(), Value::Text(query_str.to_string()));
    map.insert("query".to_string(), Value::Map(query_map));
    map.insert("fragment".to_string(), Value::Text(fragment.to_string()));
    map
}

pub fn call_url(field: &str, args: &[Value]) -> Result<Value, RuntimeError> {
    match field {
        "parse" => {
            let raw = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(Value::Map(parse_url_parts(&raw)))
        }
        "encode" => {
            let raw = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(Value::Text(url_encode(&raw)))
        }
        "decode" => {
            let raw = args.first().map(|a| a.display()).unwrap_or_default();
            let decoded = url_decode(&raw).map_err(|e| RuntimeError::err("url_error", e))?;
            crate::security::reject_null_byte(&decoded, "decoded URL")
                .map_err(|e| RuntimeError::err("url_error", e))?;
            Ok(Value::Text(decoded))
        }
        "host" => {
            let raw = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(parse_url_parts(&raw).remove("host").unwrap_or(Value::Text(String::new())))
        }
        "path" => {
            let raw = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(parse_url_parts(&raw).remove("path").unwrap_or(Value::Text("/".to_string())))
        }
        "scheme" => {
            let raw = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(parse_url_parts(&raw).remove("scheme").unwrap_or(Value::Text(String::new())))
        }
        "query" => {
            let raw = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(parse_url_parts(&raw).remove("query").unwrap_or(Value::Map(BTreeMap::new())))
        }
        "build_query" => {
            let map = match args.first() {
                Some(Value::Map(m)) => m,
                _ => return Err(RuntimeError::err("type_error", "`url.build_query` expects a Map")),
            };
            let pairs: Vec<String> = map
                .iter()
                .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(&v.display())))
                .collect();
            Ok(Value::Text(pairs.join("&")))
        }
        _ => Err(RuntimeError::err("undefined", format!("Unknown function 'url.{field}'"))),
    }
}

// ============================================================================
// Pure-Rust Cross-Platform Path Utilities (zero I/O capability needed)
// ============================================================================

fn normalize_path_str(raw: &str) -> String {
    let p = Path::new(raw);
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    let s = out.to_string_lossy().to_string();
    if s.is_empty() { ".".to_string() } else { s }
}

pub fn call_path(field: &str, args: &[Value]) -> Result<Value, RuntimeError> {
    match field {
        "join" => {
            let mut pb = PathBuf::new();
            for a in args {
                if let Value::List(items) = a {
                    for item in items {
                        pb.push(item.display());
                    }
                } else {
                    pb.push(a.display());
                }
            }
            Ok(Value::Text(pb.to_string_lossy().to_string()))
        }
        "dir" => {
            let raw = args.first().map(|a| a.display()).unwrap_or_default();
            let dir = Path::new(&raw)
                .parent()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            Ok(Value::Text(if dir.is_empty() { ".".to_string() } else { dir }))
        }
        "base" => {
            let raw = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(Value::Text(
                Path::new(&raw)
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default(),
            ))
        }
        "ext" => {
            let raw = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(Value::Text(
                Path::new(&raw)
                    .extension()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default(),
            ))
        }
        "stem" => {
            let raw = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(Value::Text(
                Path::new(&raw)
                    .file_stem()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default(),
            ))
        }
        "normalize" => {
            let raw = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(Value::Text(normalize_path_str(&raw)))
        }
        "is_abs" => {
            let raw = args.first().map(|a| a.display()).unwrap_or_default();
            Ok(Value::Bool(Path::new(&raw).is_absolute()))
        }
        "split" => {
            let raw = args.first().map(|a| a.display()).unwrap_or_default();
            let parts: Vec<Value> = Path::new(&raw)
                .components()
                .map(|c| Value::Text(c.as_os_str().to_string_lossy().to_string()))
                .collect();
            Ok(Value::List(parts))
        }
        _ => Err(RuntimeError::err("undefined", format!("Unknown function 'path.{field}'"))),
    }
}
