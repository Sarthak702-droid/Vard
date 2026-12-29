//! Browser WebAssembly bridge for the Vard playground.
//!
//! Exposes a zero-dependency pure-Rust C ABI (`vard_alloc`, `vard_dealloc`,
//! `vard_free_result`, `vard_check_json`, `vard_run_json`) matching
//! `playground/worker.js`, so `playground/vard.wasm` runs the real parser,
//! type/capability checker, and interpreter directly in the browser without
//! needing `wasm-bindgen` or a C toolchain.

use crate::ast::Capability;
use crate::checker::check_with_policy;
use crate::diagnostics::Diagnostic;
use crate::manifest::CapabilityPolicy;
use crate::parser::parse;
use crate::runtime::run_captured_isolated;
use crate::vir::lower;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

const PLAYGROUND_FILE: &str = "main.vd";

#[derive(Debug, Serialize)]
struct CheckPayload {
    mode: &'static str,
    ok: bool,
    capabilities: Vec<String>,
    diagnostics: Vec<serde_json::Value>,
}

#[derive(Debug, Serialize)]
struct RunPayload {
    mode: &'static str,
    ok: bool,
    capabilities: Vec<String>,
    diagnostics: Vec<serde_json::Value>,
    stdout: String,
    stderr: String,
    value: Option<String>,
    error: Option<String>,
}

fn collect_capabilities(fn_caps: &BTreeMap<String, BTreeSet<Capability>>) -> Vec<String> {
    let mut all = BTreeSet::new();
    for caps in fn_caps.values() {
        for cap in caps {
            all.insert(cap.as_str().to_string());
        }
    }
    all.into_iter().collect()
}

fn serialize_diagnostics(diags: &[Diagnostic], source: &str) -> Vec<serde_json::Value> {
    diags
        .iter()
        .filter_map(|d| serde_json::from_str::<serde_json::Value>(&d.to_json_line(source)).ok())
        .collect()
}

/// Parses and type/capability-checks Vard source code, returning JSON matching
/// the `playground/worker.js` contract.
pub fn check_source_json(source: &str) -> String {
    let (program, mut diagnostics) = parse(source, PLAYGROUND_FILE);
    let check_res = check_with_policy(
        &program,
        PLAYGROUND_FILE,
        source,
        &CapabilityPolicy::unrestricted(),
    );
    diagnostics.extend(check_res.diagnostics);
    let ok = !diagnostics.iter().any(|d| d.is_error());
    let payload = CheckPayload {
        mode: "wasm",
        ok,
        capabilities: collect_capabilities(&check_res.fn_caps),
        diagnostics: serialize_diagnostics(&diagnostics, source),
    };
    serde_json::to_string(&payload).unwrap_or_else(|_| {
        "{\"mode\":\"wasm\",\"ok\":false,\"capabilities\":[],\"diagnostics\":[]}".to_string()
    })
}

/// Parses, checks, lowers to VIR, and runs Vard source code inside the
/// interpreter, returning captured stdout, stderr, return value, and errors as JSON.
pub fn run_source_json(source: &str) -> String {
    let (program, mut diagnostics) = parse(source, PLAYGROUND_FILE);
    let check_res = check_with_policy(
        &program,
        PLAYGROUND_FILE,
        source,
        &CapabilityPolicy::unrestricted(),
    );
    diagnostics.extend(check_res.diagnostics);
    let capabilities = collect_capabilities(&check_res.fn_caps);
    let serialized_diags = serialize_diagnostics(&diagnostics, source);
    let has_errors = diagnostics.iter().any(|d| d.is_error());
    if has_errors {
        let payload = RunPayload {
            mode: "wasm",
            ok: false,
            capabilities,
            diagnostics: serialized_diags,
            stdout: String::new(),
            stderr: String::new(),
            value: None,
            error: Some("Type or capability check failed.".to_string()),
        };
        return serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
    }

    let vir_program = lower(&program);
    let isolated = run_captured_isolated(&vir_program, &CapabilityPolicy::unrestricted());
    let payload = match isolated.outcome {
        Ok(val) => RunPayload {
            mode: "wasm",
            ok: true,
            capabilities,
            diagnostics: serialized_diags,
            stdout: isolated.stdout,
            stderr: isolated.stderr,
            value: Some(val.display()),
            error: None,
        },
        Err(err) => RunPayload {
            mode: "wasm",
            ok: false,
            capabilities,
            diagnostics: serialized_diags,
            stdout: isolated.stdout,
            stderr: isolated.stderr,
            value: None,
            error: Some(format!("{}: {}", err.kind(), err.message())),
        },
    };
    serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string())
}

#[cfg(target_arch = "wasm32")]
mod abi {
    use super::{check_source_json, run_source_json};
    use std::alloc::{alloc, dealloc, Layout};
    use std::ptr::NonNull;

    fn pack_result(json: &str) -> *mut u8 {
        let bytes = json.as_bytes();
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        let payload_len = len as usize;
        let total = 4 + payload_len;
        let mut buf = Vec::with_capacity(total);
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(&bytes[..payload_len]);
        let boxed = buf.into_boxed_slice();
        Box::into_raw(boxed) as *mut u8
    }

    unsafe fn read_utf8<'a>(ptr: *const u8, len: usize) -> Result<&'a str, &'static str> {
        if len == 0 {
            return Ok("");
        }
        if ptr.is_null() {
            return Err("null input pointer");
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        std::str::from_utf8(slice).map_err(|_| "input is not valid UTF-8")
    }

    /// Allocates `len` bytes inside WASM linear memory for host-to-guest input.
    #[no_mangle]
    pub extern "C" fn vard_alloc(len: usize) -> *mut u8 {
        if len == 0 {
            return NonNull::<u8>::dangling().as_ptr();
        }
        let Ok(layout) = Layout::from_size_align(len, 1) else {
            return std::ptr::null_mut();
        };
        unsafe { alloc(layout) }
    }

    /// Releases a buffer previously allocated with `vard_alloc`.
    ///
    /// # Safety
    /// `ptr` and `len` must match a prior `vard_alloc(len)` call.
    #[no_mangle]
    pub unsafe extern "C" fn vard_dealloc(ptr: *mut u8, len: usize) {
        if len == 0 || ptr.is_null() {
            return;
        }
        if let Ok(layout) = Layout::from_size_align(len, 1) {
            dealloc(ptr, layout);
        }
    }

    /// Frees a length-prefixed buffer returned by `vard_check_json` or `vard_run_json`.
    ///
    /// # Safety
    /// `ptr` must be a live pointer returned by `vard_check_json` or `vard_run_json`.
    #[no_mangle]
    pub unsafe extern "C" fn vard_free_result(ptr: *mut u8) {
        if ptr.is_null() {
            return;
        }
        let header = std::slice::from_raw_parts(ptr, 4);
        let len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let total = 4 + len;
        let _ = Vec::from_raw_parts(ptr, total, total);
    }

    /// Checks Vard source UTF-8 bytes and returns a pointer to `[u32 LE len][UTF-8 JSON]`.
    ///
    /// # Safety
    /// `ptr` must point to `len` readable bytes when `len > 0`.
    #[no_mangle]
    pub unsafe extern "C" fn vard_check_json(ptr: *const u8, len: usize) -> *mut u8 {
        match read_utf8(ptr, len) {
            Ok(source) => pack_result(&check_source_json(source)),
            Err(msg) => pack_result(&format!(
                "{{\"mode\":\"wasm\",\"ok\":false,\"capabilities\":[],\"diagnostics\":[{{\"status\":\"error\",\"code\":\"E0001\",\"message\":\"{msg}\",\"location\":{{\"file\":\"main.vd\",\"line\":1,\"col\":1}},\"context\":\"Invalid WASM input buffer\",\"remediation\":\"Pass valid UTF-8 source text.\"}}]}}"
            )),
        }
    }

    /// Checks and executes Vard source UTF-8 bytes, returning `[u32 LE len][UTF-8 JSON]`.
    ///
    /// # Safety
    /// `ptr` must point to `len` readable bytes when `len > 0`.
    #[no_mangle]
    pub unsafe extern "C" fn vard_run_json(ptr: *const u8, len: usize) -> *mut u8 {
        match read_utf8(ptr, len) {
            Ok(source) => pack_result(&run_source_json(source)),
            Err(msg) => pack_result(&format!(
                "{{\"mode\":\"wasm\",\"ok\":false,\"capabilities\":[],\"diagnostics\":[],\"stdout\":\"\",\"stderr\":\"\",\"value\":null,\"error\":\"{msg}\"}}"
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_source_json_reports_capabilities_and_errors() {
        let ok_src = "fn greet(name: Text) -> Text:\n    \"hi {name}\"\n";
        let ok_json: serde_json::Value = serde_json::from_str(&check_source_json(ok_src)).unwrap();
        assert_eq!(ok_json["mode"], "wasm");
        assert_eq!(ok_json["ok"], true);
        assert_eq!(ok_json["diagnostics"].as_array().unwrap().len(), 0);

        let bad_src = "fn fetch() -> Text:\n    net.get(\"https://example.com\").body\n";
        let bad_json: serde_json::Value =
            serde_json::from_str(&check_source_json(bad_src)).unwrap();
        assert_eq!(bad_json["ok"], false);
        assert_eq!(bad_json["diagnostics"][0]["code"], "E0401");
    }

    #[test]
    fn run_source_json_captures_stdout_and_cell_recovery() {
        let src = "\
fn main():
    task = cell allow [], timeout 1s, retry 1:
        sys.panic(\"boom\")
    when task:
        Ok(_):
            terminal.print(\"unexpected\")
        Broken(err):
            terminal.print(\"kind={err.kind} attempts={err.attempts}\")
";
        let res: serde_json::Value = serde_json::from_str(&run_source_json(src)).unwrap();
        assert_eq!(res["ok"], true);
        assert_eq!(res["stdout"].as_str().unwrap().trim(), "kind=panic attempts=2");
    }
}
