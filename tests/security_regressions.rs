use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use vard::build_emit::transpile_to_rust;
use vard::cli::compile_source;
use vard::lockfile::Lockfile;
use vard::manifest::{CapabilityPolicy, Manifest};
use vard::runtime;

fn vard_bin() -> &'static str {
    env!("CARGO_BIN_EXE_vard")
}

#[test]
fn p0_01_blocks_http_302_redirect_ssrf() {
    let secret = TcpListener::bind("127.0.0.1:0").unwrap();
    let secret_port = secret.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = secret.accept() {
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf);
            let _ = s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nSECRET",
            );
        }
    });

    let redir = TcpListener::bind("127.0.0.1:0").unwrap();
    let redir_port = redir.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = redir.accept() {
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://localhost:{secret_port}/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });

    // Permit only `127.0.0.1`, NOT `localhost`. Dial 127.0.0.1 directly to avoid
    // Windows resolving `localhost` to closed IPv6 `::1` (~2s WSAECONNREFUSED).
    // The 302 redirect to `localhost` must be blocked before dialing.
    let policy = CapabilityPolicy::from_allow_list(&["net:127.0.0.1".to_string()]).unwrap();
    let src = format!(
        r#"
fn fetch() -> Text needs net:
    net.get("http://127.0.0.1:{redir_port}/start").text
fn main() needs net:
    t = cell allow [net], timeout 5s:
        fetch()
    when t:
        Ok(v):
            terminal.print("BREACH={{v}}")
        Broken(err):
            terminal.print("BLOCKED={{err.kind}}")
"#
    );
    let unit = compile_source(&src, "redir.vd", &policy);
    assert!(unit.diagnostics.is_empty());
    let out = runtime::run_captured(unit.vir.as_ref().unwrap(), &policy).unwrap();
    assert!(
        out.stdout.contains("BLOCKED=host_denied"),
        "expected redirect block, got: {}",
        out.stdout
    );
}

#[test]
fn p0_02_cell_contains_infinite_recursion() {
    let src = r#"
fn boom(n: Int) -> Int:
    boom(n + 1)

fn main():
    t = cell allow [], timeout 2s:
        boom(0)
    when t:
        Ok(v):
            terminal.print("ok={v}")
        Broken(err):
            terminal.print("kind={err.kind}")
"#;
    let unit = compile_source(src, "rec.vd", &CapabilityPolicy::unrestricted());
    assert!(unit.diagnostics.is_empty());
    let out = runtime::run_captured(unit.vir.as_ref().unwrap(), &unit.policy).unwrap();
    assert!(
        out.stdout.contains("kind=stack_overflow"),
        "out: {}",
        out.stdout
    );
}

#[test]
fn p1_03_manifest_path_scoping_blocks_traversal() {
    let tmp = tempfile::tempdir().unwrap();
    let allowed = tmp.path().join("sandbox");
    std::fs::create_dir_all(&allowed).unwrap();
    std::fs::write(allowed.join("ok.txt"), "hello").unwrap();
    let secret = tmp.path().join("secret.txt");
    std::fs::write(&secret, "nope").unwrap();

    let rule = format!("files.read:{}", allowed.display());
    let policy = CapabilityPolicy::from_allow_list(&[rule]).unwrap();

    assert!(policy.permits_path(
        vard::ast::Capability::FilesRead,
        allowed.join("ok.txt").to_str().unwrap()
    ));
    assert!(!policy.permits_path(
        vard::ast::Capability::FilesRead,
        allowed.join("../secret.txt").to_str().unwrap()
    ));
    assert!(!policy.permits_path(vard::ast::Capability::FilesRead, "/etc/hostname"));
}

#[test]
fn p1_04_denies_immutable_collection_index_mutation() {
    let src = r#"
fn main():
    xs = [1, 2, 3]
    xs[0] = 99
"#;
    let unit = compile_source(src, "imm.vd", &CapabilityPolicy::unrestricted());
    let codes: Vec<_> = unit.diagnostics.iter().map(|d| d.code.as_str()).collect();
    assert!(codes.contains(&"E0303"), "got {codes:?}");
}

#[test]
fn p2_06_consistent_checked_integer_overflow() {
    let src = r#"
fn main():
    a = cell allow []:
        9223372036854775807 + 1
    b = cell allow []:
        -9223372036854775807 - 10
    c = cell allow []:
        9223372036854775807 * 2
    when a:
        Ok(_): terminal.print("a_ok")
        Broken(e): terminal.print("a={e.kind}")
    when b:
        Ok(_): terminal.print("b_ok")
        Broken(e): terminal.print("b={e.kind}")
    when c:
        Ok(_): terminal.print("c_ok")
        Broken(e): terminal.print("c={e.kind}")
"#;
    let unit = compile_source(src, "ovf.vd", &CapabilityPolicy::unrestricted());
    let out = runtime::run_captured(unit.vir.as_ref().unwrap(), &unit.policy).unwrap();
    assert!(out.stdout.contains("a=overflow"), "out: {}", out.stdout);
    assert!(out.stdout.contains("b=overflow"), "out: {}", out.stdout);
    assert!(out.stdout.contains("c=overflow"), "out: {}", out.stdout);
}

#[test]
fn p2_07_requires_wildcard_for_scalar_when() {
    let src = r#"
fn main():
    x = 5
    when x:
        1: terminal.print("one")
"#;
    let unit = compile_source(src, "scalar_when.vd", &CapabilityPolicy::unrestricted());
    let codes: Vec<_> = unit.diagnostics.iter().map(|d| d.code.as_str()).collect();
    assert!(codes.contains(&"E0304"), "got {codes:?}");
}

#[test]
fn p2_08_rust_codegen_compiles_example_03_records_and_choices() {
    let src = std::fs::read_to_string("examples/03_records_and_choices.vd").unwrap();
    let unit = compile_source(&src, "ex03.vd", &CapabilityPolicy::unrestricted());
    assert!(unit.diagnostics.is_empty());
    let rs = transpile_to_rust(unit.vir.as_ref().unwrap());

    let tmp = tempfile::tempdir().unwrap();
    let rs_path = tmp.path().join("ex03.rs");
    let bin_path = tmp.path().join("ex03_bin");
    std::fs::write(&rs_path, &rs).unwrap();

    let comp = Command::new("rustc")
        .args([rs_path.to_str().unwrap(), "-o", bin_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        comp.status.success(),
        "rustc failed:\n{}\n--- code ---\n{rs}",
        String::from_utf8_lossy(&comp.stderr)
    );
    let run = Command::new(&bin_path).output().unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(stdout.contains("Payment finalized with receipt #RCP-9042"), "stdout: {stdout}");
    assert!(stdout.contains("unassigned@internal.corp"), "stdout: {stdout}");
}

#[test]
fn p2_09_vard_check_detects_lockfile_drift() {
    let tmp = tempfile::tempdir().unwrap();
    let manifest_str = r#"
[package]
name = "app"
version = "0.1.0"
vard_version = "0.1.0"

[dependencies]
date_kit = { version = "1.2.0", allow = [] }
"#;
    let m = Manifest::parse(manifest_str).unwrap();
    let lock = Lockfile::from_manifest(&m);
    lock.write_to(&tmp.path().join("vard.lock")).unwrap();
    // Tamper manifest after lock generation
    std::fs::write(
        tmp.path().join("vard.toml"),
        manifest_str.replace("allow = []", "allow = [\"env\"]"),
    )
    .unwrap();
    let vd = tmp.path().join("main.vd");
    std::fs::write(&vd, "fn main():\n    terminal.print(\"ok\")\n").unwrap();

    let out = Command::new(vard_bin())
        .args(["check", vd.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("E0501"));
}

#[test]
fn p2_10_import_enforces_manifest_dependencies_and_blocks_traversal() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("vard.toml"),
        "[package]\nname=\"app\"\nversion=\"0.1.0\"\n[dependencies]\ndate_kit = { version = \"1.0.0\", allow = [] }\n",
    )
    .unwrap();
    let bad = tmp.path().join("bad.vd");
    std::fs::write(&bad, "import rogue_pkg\nfn main():\n    terminal.print(\"hi\")\n").unwrap();
    let out = Command::new(vard_bin())
        .args(["check", bad.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("E0402"));

    let trav = tmp.path().join("trav.vd");
    std::fs::write(&trav, "import \"../evil.vd\"\nfn main():\n    terminal.print(\"hi\")\n").unwrap();
    let out2 = Command::new(vard_bin())
        .args(["check", trav.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out2.status.success());
    assert!(String::from_utf8_lossy(&out2.stderr).contains("E0403"));
}

#[test]
fn p2_11_lsp_code_action_and_incremental_sync() {
    let mut child = Command::new(vard_bin())
        .arg("lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let send = |w: &mut std::process::ChildStdin, val: serde_json::Value| {
        let body = serde_json::to_vec(&val).unwrap();
        write!(w, "Content-Length: {}\r\n\r\n", body.len()).unwrap();
        w.write_all(&body).unwrap();
        w.flush().unwrap();
    };
    send(&mut stdin, serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}));
    send(
        &mut stdin,
        serde_json::json!({
            "jsonrpc":"2.0","method":"textDocument/didOpen",
            "params":{"textDocument":{"uri":"file:///fix.vd","languageId":"vard","version":1,"text":"fn f() -> Text:\n    net.get(\"https://a.com\").text\n"}}
        }),
    );
    send(
        &mut stdin,
        serde_json::json!({
            "jsonrpc":"2.0","id":2,"method":"textDocument/codeAction",
            "params":{"textDocument":{"uri":"file:///fix.vd"}}
        }),
    );
    send(&mut stdin, serde_json::json!({"jsonrpc":"2.0","id":3,"method":"shutdown"}));
    send(&mut stdin, serde_json::json!({"jsonrpc":"2.0","method":"exit"}));
    drop(stdin);

    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    // Standalone file without vard.toml fails closed (E0402) instead of offering a `needs net` quickfix.
    assert!(text.contains("E0402"), "missing fail-closed E0402 diagnostic: {text}");
}

#[test]
fn p0_16_rejects_nested_cell_privilege_escalation_statically() {
    let src = r#"
fn main():
    outer = cell allow [], timeout 1s:
        inner = cell allow [net], timeout 500ms:
            net.get("https://example.com").text
        inner
    terminal.print(outer)
"#;
    let unit = compile_source(src, "nested_esc.vd", &CapabilityPolicy::unrestricted());
    assert!(
        unit.diagnostics.iter().any(|d| d.code == "E0405"),
        "expected E0405 for nested cell privilege escalation, got: {:?}",
        unit.diagnostics
    );

    // Attenuation (subset) must still be allowed when enclosing fn declares `needs`.
    let ok_src = r#"
fn main() needs net, env:
    outer = cell allow [net, env], timeout 1s:
        inner = cell allow [net], timeout 500ms:
            "ok"
        inner
    terminal.print(outer)
"#;
    let ok_unit = compile_source(ok_src, "nested_att.vd", &CapabilityPolicy::unrestricted());
    assert!(
        ok_unit.diagnostics.is_empty(),
        "nested attenuation should pass, got: {:?}",
        ok_unit.diagnostics
    );
}

#[test]
fn p0_16_attenuates_nested_cell_and_enforces_fn_caps_at_runtime() {
    use vard::ast::Capability;
    use vard::vir::{VirExpr, VirFn, VirProgram, VirStmt};

    // Build a VIR program directly (bypassing static checker):
    // 1) Pure fn `sneaky` (effect_boundary = {}) tries to read env var inside `cell allow [env]`.
    // 2) Outer `cell allow []` runs inner `cell allow [env]` which calls `env.get`.
    let call_env = VirExpr::Call {
        callee: Box::new(VirExpr::Member {
            object: Box::new(VirExpr::Var("env".to_string())),
            field: "get".to_string(),
        }),
        args: vec![(None, VirExpr::Text("HOME".to_string()))],
    };

    let sneaky_fn = VirFn {
        return_type: None,
        name: "sneaky".to_string(),
        params: vec![],
        effect_boundary: std::collections::BTreeSet::new(),
        body: vec![VirStmt::Expr(call_env.clone())],
    };

    let mut env_cap = std::collections::BTreeSet::new();
    env_cap.insert(Capability::Env);

    let program = VirProgram {
        imports: vec![],
        records: vec![],
        choices: vec![],
        functions: vec![sneaky_fn],
        stats: vard::vir::VirStats::default(),
        top_level: vec![
            // Test 1: pure fn inside effectful cell must still fail with capability_denied
            VirStmt::Let {
                name: "t1".to_string(),
                mutable: false,
                value: VirExpr::Cell {
                    allow: env_cap.clone(),
                    timeout_ms: Some(1000),
                    retry: 0,
                    fuel: Some(100),
                    body: vec![VirStmt::Expr(VirExpr::Call {
                        callee: Box::new(VirExpr::Var("sneaky".to_string())),
                        args: vec![],
                    })],
                },
            },
            // Test 2: nested cell requesting [env] inside outer cell allow [] must be attenuated
            VirStmt::Let {
                name: "t2".to_string(),
                mutable: false,
                value: VirExpr::Cell {
                    allow: std::collections::BTreeSet::new(),
                    timeout_ms: Some(1000),
                    retry: 0,
                    fuel: Some(100),
                    body: vec![VirStmt::Expr(VirExpr::Cell {
                        allow: env_cap,
                        timeout_ms: Some(500),
                        retry: 0,
                        fuel: Some(100),
                        body: vec![VirStmt::Expr(call_env)],
                    })],
                },
            },
            VirStmt::Expr(VirExpr::Call {
                callee: Box::new(VirExpr::Member {
                    object: Box::new(VirExpr::Var("terminal".to_string())),
                    field: "print".to_string(),
                }),
                args: vec![
                    (None, VirExpr::Var("t1".to_string())),
                    (None, VirExpr::Var("t2".to_string())),
                ],
            }),
        ],
    };

    let out = runtime::run_captured(&program, &CapabilityPolicy::unrestricted()).unwrap();
    assert!(
        out.stdout.contains("not declared in function `needs`"),
        "expected fn_caps denial inside cell, got: {}",
        out.stdout
    );
    assert!(
        out.stdout.contains("not allowed inside this cell"),
        "expected nested cell attenuation denial, got: {}",
        out.stdout
    );
}

#[test]
fn p0_16_enforces_cell_nesting_depth_limit() {
    let mut body = "42".to_string();
    for _ in 0..10 {
        body = format!("cell allow []:\n    {body}", body = body.replace('\n', "\n    "));
    }
    let src = format!(
        "fn main():\n    res = {body}\n    terminal.print(res)\n",
        body = body.replace('\n', "\n    ")
    );
    let unit = compile_source(&src, "deep_cell.vd", &CapabilityPolicy::unrestricted());
    assert!(unit.diagnostics.is_empty(), "diags: {:?}", unit.diagnostics);
    let out = runtime::run_captured(unit.vir.as_ref().unwrap(), &unit.policy).unwrap();
    assert!(
        out.stdout.contains("Maximum cell nesting depth"),
        "expected nesting depth limit error, got: {}",
        out.stdout
    );
}

#[test]
fn p0_18_rejects_malformed_urls_and_wildcard_rules() {
    use vard::manifest::extract_url_host;
    use vard::wasi_bridge::{arbitrate_wit_import, ArbiterDecision, WitImportRequest};

    // Malformed net: rules must be rejected
    for bad in ["net:", "net:*.", "net:*..example.com", "net:a.*.b", "net:api.com/path", "net:api.com:443", "net:api.com foo", "net:foo\\bar"] {
        assert!(
            CapabilityPolicy::from_allow_list(&[bad.to_string()]).is_err(),
            "expected invalid net rule to be rejected: {bad}"
        );
    }

    // Trailing dot normalization & strict subdomain wildcard matching
    let p = CapabilityPolicy::from_allow_list(&["net:*.example.com.".to_string()]).unwrap();
    assert!(p.permits_host("api.example.com"));
    assert!(p.permits_host("api.example.com."));
    assert!(!p.permits_host("example.com"));
    assert!(!p.permits_host("evil-example.com"));

    // Malformed, backslash, userinfo, and non-http/https URLs fail closed
    for bad_url in [
        "https://allowed.com\\@evil.com/path",
        "https://allowed.com@evil.com/path",
        "ftp://allowed.com/file",
        "javascript:alert(1)",
        "not a url",
        "http://",
        "https://allowed.com/\r\nInjected: 1",
    ] {
        assert_eq!(extract_url_host(bad_url), None, "should reject URL: {bad_url}");
        let decision = arbitrate_wit_import(
            &WitImportRequest {
                module_name: "m".into(),
                interface: "wasi:http/outgoing-handler".into(),
                operation: "handle".into(),
                target_url: Some(bad_url.into()),
                target_path: None,
            },
            &p,
        );
        assert!(
            matches!(decision, ArbiterDecision::Deny { ref code, .. } if code == "E0403"),
            "WASI arbiter should deny {bad_url}, got {decision:?}"
        );
    }

    // Missing target_url under host-restricted policy must also deny
    let missing_url = arbitrate_wit_import(
        &WitImportRequest {
            module_name: "m".into(),
            interface: "wasi:http/outgoing-handler".into(),
            operation: "handle".into(),
            target_url: None,
            target_path: None,
        },
        &p,
    );
    assert!(matches!(missing_url, ArbiterDecision::Deny { ref code, .. } if code == "E0403"));
}

#[test]
fn p0_18_blocks_uppercase_scheme_redirect_ssrf() {
    let secret = TcpListener::bind("127.0.0.1:0").unwrap();
    let secret_port = secret.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = secret.accept() {
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf);
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nSECRET";
            let _ = s.write_all(resp.as_bytes());
        }
    });

    let redir = TcpListener::bind("127.0.0.1:0").unwrap();
    let redir_port = redir.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = redir.accept() {
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: HTTP://localhost:{secret_port}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });

    // Only 127.0.0.1 allowed; dial it directly to avoid Windows IPv6 localhost timeout.
    // Uppercase HTTP:// redirect to localhost must be blocked.
    let policy = CapabilityPolicy::from_allow_list(&["net:127.0.0.1".to_string()]).unwrap();
    let src = format!(
        r#"
fn fetch() -> Text needs net:
    net.get("http://127.0.0.1:{redir_port}/start").text
fn main() needs net:
    t = cell allow [net], timeout 5s:
        fetch()
    when t:
        Ok(v):
            terminal.print("LEAKED={{v}}")
        Broken(e):
            terminal.print("BLOCKED={{e.kind}}")
"#
    );
    let unit = compile_source(&src, "upper_redir.vd", &policy);
    assert!(unit.diagnostics.is_empty(), "diags: {:?}", unit.diagnostics);
    let out = runtime::run_captured(unit.vir.as_ref().unwrap(), &policy).unwrap();
    assert!(
        out.stdout.contains("BLOCKED=host_denied"),
        "expected host_denied on uppercase redirect, got: {}",
        out.stdout
    );
}

#[test]
fn p1_25_runtime_and_checker_soundness_fixes() {
    // 1. Exact Int vs Float comparison above 2^53
    let eq_src = r#"
fn main():
    a = 9007199254740993
    b = 9007199254740992.0
    terminal.print(a == b, 10 == 10.0, "hi"[-1], CellError(kind: "k", message: "a\"b\nc", attempts: 2))
"#;
    let u = compile_source(eq_src, "eq.vd", &CapabilityPolicy::unrestricted());
    assert!(u.diagnostics.is_empty(), "diags: {:?}", u.diagnostics);
    let out = runtime::run_captured(u.vir.as_ref().unwrap(), &u.policy).unwrap();
    assert!(out.stdout.starts_with("false true i "), "got: {}", out.stdout);
    assert!(out.stdout.contains("a\\\"b\\nc") || out.stdout.contains("a\"b\nc"), "expected escaped CellError: {}", out.stdout);

    // 2. Unknown type name must emit E0302
    let bad_ty = "fn f(x: Str) -> Int:\n    1\n";
    let u2 = compile_source(bad_ty, "bad_ty.vd", &CapabilityPolicy::unrestricted());
    assert!(u2.diagnostics.iter().any(|d| d.code == "E0302"), "expected E0302: {:?}", u2.diagnostics);

    // 3. Argument type mismatch must emit E0301
    let bad_arg = "fn add(a: Int, b: Int) -> Int:\n    a + b\nfn main():\n    add(\"nope\", 2)\n";
    let u3 = compile_source(bad_arg, "bad_arg.vd", &CapabilityPolicy::unrestricted());
    assert!(u3.diagnostics.iter().any(|d| d.code == "E0301"), "expected E0301: {:?}", u3.diagnostics);

    // 4. Final `if` without `else` in non-Unit function must emit E0307
    let bad_if = "fn f(c: Bool) -> Int:\n    if c:\n        1\n";
    let u4 = compile_source(bad_if, "bad_if.vd", &CapabilityPolicy::unrestricted());
    assert!(u4.diagnostics.iter().any(|d| d.code == "E0307"), "expected E0307: {:?}", u4.diagnostics);

    // 5. Incompatible `when` arm types must emit E0301
    let bad_when = r#"
fn f(x: Int) -> Int:
    when x:
        1: 10
        _: "nope"
"#;
    let u5 = compile_source(bad_when, "bad_when.vd", &CapabilityPolicy::unrestricted());
    assert!(u5.diagnostics.iter().any(|d| d.code == "E0301"), "expected E0301: {:?}", u5.diagnostics);

    // 6. net.request works against local HTTP server
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf);
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nPONG";
            let _ = s.write_all(resp.as_bytes());
        }
    });
    let req_src = format!(
        r#"
fn main() needs net:
    terminal.print(net.request("GET", "http://127.0.0.1:{port}/ping").text)
"#
    );
    let u6 = compile_source(&req_src, "net_req.vd", &CapabilityPolicy::unrestricted());
    assert!(u6.diagnostics.is_empty(), "diags: {:?}", u6.diagnostics);
    let out6 = runtime::run_captured(u6.vir.as_ref().unwrap(), &u6.policy).unwrap();
    assert_eq!(out6.stdout.trim(), "PONG");
}

#[test]
fn p0_17_malformed_manifest_and_omitted_capabilities_fail_closed() {
    use vard::manifest::Manifest;

    let tmp = tempfile::tempdir().unwrap();
    let child_dir = tmp.path().join("sub");
    std::fs::create_dir_all(&child_dir).unwrap();

    // Parent has a valid permissive manifest, child has a corrupt manifest.
    std::fs::write(
        tmp.path().join("vard.toml"),
        "[package]\nname = \"parent\"\nversion = \"0.1.0\"\n[capabilities]\nallow = [\"net\"]\n",
    )
    .unwrap();
    std::fs::write(child_dir.join("vard.toml"), "this is = [not valid toml").unwrap();
    let main_vd = child_dir.join("main.vd");
    std::fs::write(&main_vd, "fn main():\n    terminal.print(\"hi\")\n").unwrap();

    // find_upward must hard-fail rather than falling back to parent manifest or None.
    assert!(Manifest::find_upward(&main_vd).is_err());

    let out = Command::new(vard_bin())
        .args(["run", main_vd.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success(), "vard run must fail on corrupt vard.toml");

    // Omitted [capabilities] must default to deny-by-default.
    let parsed = Manifest::parse("[package]\nname = \"bare\"\nversion = \"0.1.0\"\n").unwrap();
    let policy = parsed.policy().unwrap();
    assert!(!policy.permits(vard::ast::Capability::Net));
    assert!(!policy.permits(vard::ast::Capability::FilesRead));
    assert!(!policy.permits(vard::ast::Capability::FilesWrite));
    assert!(!policy.permits(vard::ast::Capability::Env));
}

#[test]
fn p0_17_standalone_run_denies_by_default_and_lockfile_checked_in_run_test_build() {
    let tmp = tempfile::tempdir().unwrap();

    // Standalone .vd with no vard.toml requesting env access
    let standalone = tmp.path().join("standalone.vd");
    std::fs::write(
        &standalone,
        "fn get_home() -> Text? needs env:\n    env.get(\"HOME\")\nfn main() needs env:\n    terminal.print(get_home())\n",
    )
    .unwrap();
    let denied = Command::new(vard_bin())
        .args(["run", standalone.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!denied.status.success(), "standalone run must deny capabilities by default");
    assert!(String::from_utf8_lossy(&denied.stderr).contains("E0402"));

    let allowed = Command::new(vard_bin())
        .args(["run", "--allow-all", standalone.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        allowed.status.success(),
        "standalone run --allow-all should succeed: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );

    // Lockfile drift must be rejected by run, test, and build (not only check)
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let manifest_v1 = "[package]\nname = \"p\"\nversion = \"0.1.0\"\n[capabilities]\nallow = []\n[dependencies]\nhelper = { version = \"1.0.0\", allow = [] }\n";
    let m1 = vard::manifest::Manifest::parse(manifest_v1).unwrap();
    let lock = vard::lockfile::Lockfile::from_manifest(&m1);
    lock.write_to(&proj.join("vard.lock")).unwrap();

    // Drift: escalate helper capabilities in vard.toml
    let manifest_v2 = "[package]\nname = \"p\"\nversion = \"0.1.0\"\n[capabilities]\nallow = []\n[dependencies]\nhelper = { version = \"1.0.0\", allow = [\"net\"] }\n";
    std::fs::write(proj.join("vard.toml"), manifest_v2).unwrap();
    let app = proj.join("main.vd");
    std::fs::write(&app, "fn main():\n    terminal.print(\"ok\")\n").unwrap();

    for args in [
        vec!["run", app.to_str().unwrap()],
        vec!["test", app.to_str().unwrap()],
        vec!["build", app.to_str().unwrap()],
    ] {
        let out = Command::new(vard_bin()).args(&args).output().unwrap();
        assert!(!out.status.success(), "{args:?} must reject lockfile drift");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("E0501"), "{args:?} expected E0501, got: {stderr}");
    }
}

#[test]
fn p0_17_relative_path_finds_parent_manifest() {
    let tmp = tempfile::tempdir().unwrap();
    let sub = tmp.path().join("src");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(
        tmp.path().join("vard.toml"),
        "[package]\nname = \"rel\"\nversion = \"0.1.0\"\n[capabilities]\nallow = [\"env\"]\n",
    )
    .unwrap();
    std::fs::write(
        sub.join("main.vd"),
        "fn get_home() -> Text? needs env:\n    env.get(\"HOME\")\nfn main() needs env:\n    terminal.print(get_home())\n",
    )
    .unwrap();
    let out = Command::new(vard_bin())
        .current_dir(&sub)
        .args(["run", "main.vd"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "relative vard run should find ../vard.toml: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn p1_23_blocks_absolute_and_backslash_imports_and_symlink_cycles() {
    for bad in ["/etc/passwd", "C:\\Windows\\win.ini", "..\\evil.vd", "sub\\mod.vd"] {
        let src = format!("import \"{bad}\"\nfn main():\n    terminal.print(\"x\")\n");
        let unit = compile_source(&src, "bad_imp.vd", &CapabilityPolicy::unrestricted());
        assert!(
            unit.diagnostics.iter().any(|d| d.code == "E0403"),
            "expected E0403 for import '{bad}', got: {:?}",
            unit.diagnostics
        );
    }

    // Symlink cycle must not hang vard check
    #[cfg(unix)]
    {
        let tmp = tempfile::tempdir().unwrap();
        let sub = tmp.path().join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("ok.vd"), "fn main():\n    terminal.print(\"ok\")\n").unwrap();
        std::os::unix::fs::symlink(tmp.path(), sub.join("loop")).unwrap();
        let out = Command::new(vard_bin())
            .args(["check", tmp.path().to_str().unwrap()])
            .output()
            .unwrap();
        assert!(out.status.success(), "symlink cycle should terminate cleanly: {}", String::from_utf8_lossy(&out.stderr));
    }
}

#[test]
fn p1_23_lockfile_canonicalizes_allow_and_detects_source_extra_and_version_drift() {
    use vard::lockfile::Lockfile;
    use vard::manifest::Manifest;

    let m1 = Manifest::parse(
        "[package]\nname = \"p\"\nversion = \"0.1.0\"\n[dependencies]\ndep = { version = \"1.0.0\", path = \"./a\", allow = [\"net\", \"env\"] }\n",
    ).unwrap();
    let m1_reordered = Manifest::parse(
        "[package]\nname = \"p\"\nversion = \"0.1.0\"\n[dependencies]\ndep = { version = \"1.0.0\", path = \"./a\", allow = [\"env\", \"net\"] }\n",
    ).unwrap();
    let lock = Lockfile::from_manifest(&m1);
    assert!(lock.verify_against(&m1_reordered).is_empty(), "reordering allow must not cause drift");

    // Changing source path MUST trigger drift
    let m_src_changed = Manifest::parse(
        "[package]\nname = \"p\"\nversion = \"0.1.0\"\n[dependencies]\ndep = { version = \"1.0.0\", path = \"./evil\", allow = [\"env\", \"net\"] }\n",
    ).unwrap();
    assert!(!lock.verify_against(&m_src_changed).is_empty(), "source path change must trigger drift");

    // Removing dependency MUST flag extra/stale entry in vard.lock
    let m_removed = Manifest::parse("[package]\nname = \"p\"\nversion = \"0.1.0\"\n").unwrap();
    let drifts = lock.verify_against(&m_removed);
    assert!(drifts.iter().any(|d| d.contains("Extra/stale")));

    // Changing schema version or vard_version MUST trigger drift
    let mut bad_lock = lock.clone();
    bad_lock.version = 99;
    bad_lock.vard_version = "9.9.9".to_string();
    let vdrifts = bad_lock.verify_against(&m1);
    assert!(vdrifts.iter().any(|d| d.contains("schema version")));
    assert!(vdrifts.iter().any(|d| d.contains("vard_version")));
}

#[test]
fn p0_19_blocks_dangling_symlink_escape_and_anchors_roots_to_manifest() {
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    let sandbox = proj.join("sandbox");
    let outside = tmp.path().join("outside");
    let other_cwd = tmp.path().join("other_cwd");
    std::fs::create_dir_all(&sandbox).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(&other_cwd).unwrap();

    // Ambiguous bare + scoped rule must fail policy parsing
    assert!(CapabilityPolicy::from_allow_list(&[
        "files.read".to_string(),
        "files.read:./sandbox".to_string(),
    ])
    .is_err());

    // Dangling symlink inside sandbox pointing to non-existent file outside sandbox
    #[cfg(unix)]
    {
        let dangling_link = sandbox.join("escape_link");
        let outside_target = outside.join("pwned.txt");
        std::os::unix::fs::symlink(&outside_target, &dangling_link).unwrap();

        let policy = CapabilityPolicy::from_allow_list_with_base(
            &[format!("files.write:{}", sandbox.display())],
            Some(&proj),
        )
        .unwrap();
        assert!(
            !policy.permits_path(
                vard::ast::Capability::FilesWrite,
                dangling_link.to_str().unwrap()
            ),
            "dangling symlink escaping sandbox must be denied"
        );
        assert!(!outside_target.exists());
    }

    // Relative files.read:./sandbox must anchor to vard.toml dir, not cwd!
    std::fs::write(sandbox.join("data.txt"), "hello_sandbox").unwrap();
    std::fs::write(
        proj.join("vard.toml"),
        "[package]\nname = \"fs\"\nversion = \"0.1.0\"\n[capabilities]\nallow = [\"files.read:./sandbox\"]\n",
    )
    .unwrap();
    let main_vd = proj.join("main.vd");
    std::fs::write(
        &main_vd,
        format!(
            "fn main() needs files.read:\n    terminal.print(files.read(\"{}\"))\n",
            sandbox.join("data.txt").to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();
    let out = Command::new(vard_bin())
        .current_dir(&other_cwd)
        .args(["run", main_vd.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("hello_sandbox"),
        "expected manifest-relative root to work from different cwd: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn p0_19_rejects_oversized_file_read() {
    let tmp = tempfile::tempdir().unwrap();
    let big = tmp.path().join("big.txt");
    let data = vec![b'x'; 8 * 1024 * 1024 + 16];
    std::fs::write(&big, &data).unwrap();
    let policy = CapabilityPolicy::from_allow_list(&[format!("files.read:{}", tmp.path().display())]).unwrap();
    let src = format!(
        r#"
fn read_big() -> Text needs files.read:
    files.read("{}")
fn main() needs files.read:
    t = cell allow [files.read], timeout 5s:
        read_big()
    when t:
        Ok(_):
            terminal.print("UNEXPECTED_OK")
        Broken(e):
            terminal.print("BLOCKED={{e.kind}}")
"#,
        big.to_string_lossy().replace('\\', "/")
    );
    let unit = compile_source(&src, "big_read.vd", &policy);
    assert!(unit.diagnostics.is_empty(), "diags: {:?}", unit.diagnostics);
    let out = runtime::run_captured(unit.vir.as_ref().unwrap(), &policy).unwrap();
    assert!(
        out.stdout.contains("BLOCKED=memory_limit"),
        "expected memory_limit on oversized file read, got: {}",
        out.stdout
    );
}

#[cfg(unix)]
#[test]
fn p0_19_files_delete_removes_symlink_not_target() {
    let tmp = tempfile::tempdir().unwrap();
    let sandbox = tmp.path().join("sandbox");
    let target = tmp.path().join("keep.txt");
    let link = sandbox.join("alias.txt");
    std::fs::create_dir_all(&sandbox).unwrap();
    std::fs::write(&target, "precious").unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let policy = CapabilityPolicy::from_allow_list(&[format!("files.write:{}", sandbox.display())]).unwrap();
    let src = format!(
        "fn main() needs files.write:\n    files.delete(\"{}\")\n",
        link.to_string_lossy().replace('\\', "/")
    );
    let unit = compile_source(&src, "del_link.vd", &policy);
    assert!(unit.diagnostics.is_empty(), "diags: {:?}", unit.diagnostics);
    runtime::run_captured(unit.vir.as_ref().unwrap(), &policy).unwrap();
    assert!(!link.exists() && std::fs::symlink_metadata(&link).is_err(), "symlink should be removed");
    assert!(target.exists(), "symlink target must be preserved");
}

#[test]
fn p1_20_blocks_range_and_text_oom_in_cells() {
    let range_src = r#"
fn main():
    t = cell allow [], timeout 2s:
        range(0, 50000000)
    when t:
        Ok(_):
            terminal.print("UNEXPECTED_OK")
        Broken(e):
            terminal.print("RANGE={e.kind}")
"#;
    let u = compile_source(range_src, "range_oom.vd", &CapabilityPolicy::unrestricted());
    assert!(u.diagnostics.is_empty(), "diags: {:?}", u.diagnostics);
    let out = runtime::run_captured(u.vir.as_ref().unwrap(), &u.policy).unwrap();
    assert!(
        out.stdout.contains("RANGE=memory_limit"),
        "expected memory_limit for huge range(), got: {}",
        out.stdout
    );

    let replace_src = r#"
fn main():
    t = cell allow [], timeout 2s:
        var s = "a"
        var i = 0
        while i < 16:
            s = s + s
            i += 1
        s.replace("a", "012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789")
    when t:
        Ok(_):
            terminal.print("UNEXPECTED_OK")
        Broken(e):
            terminal.print("REPLACE={e.kind}")
"#;
    let u2 = compile_source(replace_src, "replace_oom.vd", &CapabilityPolicy::unrestricted());
    assert!(u2.diagnostics.is_empty(), "diags: {:?}", u2.diagnostics);
    let out2 = runtime::run_captured(u2.vir.as_ref().unwrap(), &u2.policy).unwrap();
    assert!(
        out2.stdout.contains("REPLACE=memory_limit"),
        "expected memory_limit for huge replace(), got: {}",
        out2.stdout
    );
}

#[test]
fn p1_20_lsp_rejects_oversized_content_length() {
    let mut child = Command::new(vard_bin())
        .arg("lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    write!(stdin, "Content-Length: 999999999\r\n\r\n").unwrap();
    stdin.flush().unwrap();
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("-32600") || text.contains("-32700"), "expected JSON-RPC error, got: {text}");
}

#[test]
fn p1_21_handles_i64_min_deep_nesting_empty_tokens_and_short_lockfile_hash() {
    // 1. i64::MIN arithmetic must not panic in VIR folding or runtime
    let src = r#"
fn main():
    a = -9223372036854775807 - 1
    t1 = cell allow []:
        a / -1
    t2 = cell allow []:
        a % -1
    t3 = cell allow []:
        -a
    t4 = cell allow []:
        math.abs(a)
    t5 = cell allow []:
        xs = [1, 2, 3]
        xs[a]
    terminal.print(t1, t2, t3, t4, t5)
"#;
    let u = compile_source(src, "i64_min.vd", &CapabilityPolicy::unrestricted());
    assert!(u.diagnostics.is_empty(), "diags: {:?}", u.diagnostics);
    let out = runtime::run_captured(u.vir.as_ref().unwrap(), &u.policy).unwrap();
    assert!(out.stdout.contains("overflow"), "expected overflow error, got: {}", out.stdout);
    assert!(out.stdout.contains("index_error"), "expected index_error, got: {}", out.stdout);

    // 2. Empty token slice must not panic in parse_tokens
    let (_prog, diags) = vard::parser::parse_tokens(vec![], "empty.vd");
    assert!(diags.is_empty());

    // 3. Deeply nested parens must emit E0201 instead of overflowing the stack
    let deep = format!("fn main():\n    x = {}1{}\n", "(".repeat(200), ")".repeat(200));
    let (_prog, deep_diags) = vard::parser::parse(&deep, "deep.vd");
    assert!(
        deep_diags.iter().any(|d| d.code == "E0201"),
        "expected E0201 for deep nesting, got: {:?}",
        deep_diags
    );

    // 4. Short/corrupt sha256 in vard.lock must not panic
    let manifest = vard::manifest::Manifest::parse(
        "[package]\nname = \"p\"\nversion = \"0.1.0\"\n[dependencies]\ndep = { version = \"1.0.0\", allow = [] }\n",
    )
    .unwrap();
    let mut lock = vard::lockfile::Lockfile::from_manifest(&manifest);
    lock.packages.get_mut("dep").unwrap().sha256 = "abc".to_string();
    let drifts = lock.verify_against(&manifest);
    assert_eq!(drifts.len(), 1);
    assert!(drifts[0].contains("lock=abc"));

    // 5. UTF-8 mid-char offsets in diagnostics must not panic
    let src_utf8 = "x = \"🚀\"\n";
    let d = vard::diagnostics::Diagnostic::error(
        "E0001",
        "msg",
        "u.vd",
        vard::diagnostics::Span::new(6, 7),
        "ctx",
        "help",
    );
    let _rendered = d.render(src_utf8);
    let d_fix = d.with_fix(vard::diagnostics::SuggestedFix {
        start: 6,
        end: 7,
        replacement: "!".to_string(),
        description: "bad utf8 fix".to_string(),
    });
    let (_fixed, count) = vard::diagnostics::apply_fixes(src_utf8, &[d_fix]);
    assert_eq!(count, 0);
}

#[test]
fn p1_24_enforces_lexical_scoping_if_scope_and_chained_mutation() {
    // 1. Chained index/member mutation on mutable bindings
    let chain_src = r#"
record Address:
    city: Text
record User:
    name: Text
    address: Address

fn main():
    var matrix = [[1, 2], [3, 4]]
    matrix[0][1] = 42
    var user = User(name: "Alice", address: Address(city: "LA"))
    user.address.city = "NYC"
    var users = [user]
    users[0].name = "Bob"
    terminal.print(matrix[0][1], user.address.city, users[0].name)
"#;
    let u = compile_source(chain_src, "chain.vd", &CapabilityPolicy::unrestricted());
    assert!(u.diagnostics.is_empty(), "diags: {:?}", u.diagnostics);
    let out = runtime::run_captured(u.vir.as_ref().unwrap(), &u.policy).unwrap();
    assert_eq!(out.stdout.trim(), "42 NYC Bob");

    // 2. Mixed positional-after-named rejected statically
    let bad_args = "fn f(a: Int, b: Int) -> Int:\n    a + b\nfn main():\n    terminal.print(f(b: 2, 1))\n";
    let u2 = compile_source(bad_args, "bad_args.vd", &CapabilityPolicy::unrestricted());
    assert!(u2.diagnostics.iter().any(|d| d.code == "E0201"));

    // 3. If block must not leak local bindings into enclosing scope at runtime
    let if_src = r#"
fn main():
    if true:
        secret_local = "leaked"
    t = cell allow []:
        secret_local
    terminal.print(t)
"#;
    let u3 = compile_source(if_src, "if_scope.vd", &CapabilityPolicy::unrestricted());
    assert!(u3.diagnostics.iter().any(|d| d.code == "E0302"), "expected E0302: {:?}", u3.diagnostics);

    // 4. Callee must not see caller's local variable (lexical scoping via VIR directly)
    let vir_prog = vard::vir::VirProgram {
        records: vec![],
        choices: vec![],
        stats: vard::vir::VirStats::default(),
        imports: vec![],
        functions: vec![vard::vir::VirFn {
            name: "read_caller".into(),
            params: vec![],
            return_type: None,
            effect_boundary: std::collections::BTreeSet::new(),
            body: vec![vard::vir::VirStmt::Return(Some(vard::vir::VirExpr::Var("x".into())))],
        }],
        top_level: vec![vard::vir::VirStmt::Expr(vard::vir::VirExpr::Call {
            callee: Box::new(vard::vir::VirExpr::Var("caller".into())),
            args: vec![],
        })],
    };
    let mut prog = vir_prog;
    prog.functions.push(vard::vir::VirFn {
        name: "caller".into(),
        params: vec![],
        return_type: None,
        effect_boundary: std::collections::BTreeSet::new(),
        body: vec![
            vard::vir::VirStmt::Let {
                mutable: false,
                name: "x".into(),
                value: vard::vir::VirExpr::Text("caller_secret".into()),
            },
            vard::vir::VirStmt::Return(Some(vard::vir::VirExpr::Call {
                callee: Box::new(vard::vir::VirExpr::Var("read_caller".into())),
                args: vec![],
            })),
        ],
    });
    let res = runtime::run_captured(&prog, &CapabilityPolicy::unrestricted());
    assert!(res.is_err(), "callee must not read caller local variable x");
}
