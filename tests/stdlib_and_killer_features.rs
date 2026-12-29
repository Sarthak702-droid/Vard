use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::time::Instant;
use vard::cli::compile_source;
use vard::manifest::CapabilityPolicy;
use vard::runtime;
use vard::stdlib::crypto_mod;
use vard::stdlib::text_regex_mod;

fn vard_bin() -> &'static str {
    env!("CARGO_BIN_EXE_vard")
}

#[test]
fn crypto_nist_sha256_and_hmac_vectors() {
    // Official FIPS 180-4 vectors
    assert_eq!(
        crypto_mod::hex_encode(&crypto_mod::sha256_bytes(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        crypto_mod::hex_encode(&crypto_mod::sha256_bytes(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    // RFC 4231 Test Case 2 (HMAC-SHA-256)
    assert_eq!(
        crypto_mod::hex_encode(&crypto_mod::hmac_sha256(
            b"Jefe",
            b"what do ya want for nothing?"
        )),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    assert!(crypto_mod::constant_time_eq(b"vard", b"vard"));
    assert!(!crypto_mod::constant_time_eq(b"vard", b"varx"));
    assert!(!crypto_mod::constant_time_eq(b"vard", b"vard!"));
}

#[test]
fn regex_is_redos_proof_linear_time() {
    let evil_input = format!("{}!", "a".repeat(45));
    let start = Instant::now();
    let matched = text_regex_mod::regex_is_match("^(a+)+$", &evil_input).unwrap();
    let elapsed = start.elapsed();
    assert!(!matched);
    assert!(
        elapsed.as_millis() < 500,
        "Thompson NFA took too long ({elapsed:?}), possible backtracking!"
    );
}

#[test]
fn secret_zero_leak_redaction_and_taint_propagation() {
    let src = r#"
import std.secret
import std.log
import std.json
import std.crypto
import std.assert

fn main():
    raw = secret.wrap("sk_live_TOP_SECRET_VALUE")
    hdr = secret.bearer(raw)
    tainted_a = "Bearer " + raw
    tainted_b = raw + "-suffix"

    terminal.print("direct={raw}")
    terminal.print("hdr={hdr}")
    terminal.print("ta={tainted_a}")
    terminal.print("tb={tainted_b}")
    js = json.stringify({"key": raw, "ok": true})
    terminal.print("json={js}")
    log.info("sending request", {"auth": hdr})

    assert.ok(secret.is_secret(raw))
    assert.ok(secret.is_secret(tainted_a))
    assert.ok(secret.is_secret(tainted_b))
    assert.eq(raw.redacted(), "[REDACTED]")

    # HMAC still operates on true secret value under the hood
    sig = crypto.hmac_sha256(raw, "msg")
    assert.eq(sig.len(), 64)
    terminal.print("sig_ok={sig.len()}")
"#;
    let unit = compile_source(src, "secret_test.vd", &CapabilityPolicy::unrestricted());
    assert!(unit.diagnostics.is_empty(), "diags: {:?}", unit.diagnostics);
    let out = runtime::run_captured(unit.vir.as_ref().unwrap(), &unit.policy).unwrap();
    assert!(!out.stdout.contains("sk_live_TOP_SECRET_VALUE"), "SECRET LEAKED: {}", out.stdout);
    assert!(!out.stderr.contains("sk_live_TOP_SECRET_VALUE"), "SECRET LEAKED TO STDERR: {}", out.stderr);
    assert!(out.stdout.contains("direct=[REDACTED]"), "stdout: {}", out.stdout);
    assert!(out.stdout.contains("ta=[REDACTED]"), "stdout: {}", out.stdout);
    assert!(out.stdout.contains("tb=[REDACTED]"), "stdout: {}", out.stdout);
    assert!(out.stdout.contains("\"key\":\"[REDACTED]\""), "stdout: {}", out.stdout);
    assert!(out.stdout.contains("sig_ok=64"), "stdout: {}", out.stdout);
}

#[test]
fn http_injects_secret_header_on_origin_and_strips_on_cross_origin_redirect() {
    // 1. Direct request: verify Secret header reaches allowed origin intact
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let handle1 = std::thread::spawn(move || {
        let (mut s, _) = origin.accept().unwrap();
        let mut buf = [0u8; 2048];
        let n = s.read(&mut buf).unwrap();
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
        req
    });

    // 2. Cross-origin redirect: localhost target must NOT receive Authorization / Secret header
    let redir_target = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_port = redir_target.local_addr().unwrap().port();
    let handle2 = std::thread::spawn(move || {
        let (mut s, _) = redir_target.accept().unwrap();
        let mut buf = [0u8; 2048];
        let n = s.read(&mut buf).unwrap();
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nDONE");
        req
    });

    let redir_src = TcpListener::bind("127.0.0.1:0").unwrap();
    let redir_port = redir_src.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = redir_src.accept() {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://localhost:{target_port}/leak\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });

    let policy = CapabilityPolicy::from_allow_list(&[
        "net:127.0.0.1".to_string(),
        "net:localhost".to_string(),
    ])
    .unwrap();

    let src = format!(
        r#"
import std.http
import std.secret

fn call_api() -> Text needs net:
    tok = secret.wrap("WIRE_TOKEN_42")
    hdrs = {{"Authorization": secret.bearer(tok), "X-Custom": "hello"}}
    r1 = http.get("http://127.0.0.1:{origin_port}/direct", hdrs)
    r2 = http.get("http://127.0.0.1:{redir_port}/bounce", hdrs)
    "{{r1.text}}:{{r2.text}}"

fn main() needs net:
    terminal.print(call_api())
"#
    );

    let unit = compile_source(&src, "http_secret.vd", &policy);
    assert!(unit.diagnostics.is_empty(), "diags: {:?}", unit.diagnostics);
    let out = runtime::run_captured(unit.vir.as_ref().unwrap(), &policy).unwrap();
    assert!(out.stdout.contains("OK:DONE"), "stdout: {}", out.stdout);

    let direct_req = handle1.join().unwrap();
    assert!(
        direct_req.to_lowercase().contains("authorization: bearer wire_token_42"),
        "expected secret injected on origin: {direct_req}"
    );
    let redirect_req = handle2.join().unwrap();
    assert!(
        !redirect_req.to_lowercase().contains("wire_token_42"),
        "secret MUST be stripped on cross-origin redirect: {redirect_req}"
    );
    assert!(
        redirect_req.to_lowercase().contains("x-custom: hello"),
        "non-sensitive header should remain: {redirect_req}"
    );
}

#[test]
fn stdlib_all_pure_modules_end_to_end() {
    let src = r##"
import std.csv
import std.toml
import std.url
import std.path
import std.regex
import std.text
import std.collections
import std.time
import std.base64
import std.uuid
import std.math
import std.rand
import std.json
import std.assert

fn main():
    # CSV with quoted commas and escaped quotes
    rows = csv.parse("name,note\n\"Ada, L.\",\"said \"\"hi\"\"\"")
    assert.eq(rows[1][0], "Ada, L.")
    assert.eq(rows[1][1], "said \"hi\"")
    maps = csv.parse_maps("k,v\na,1\nb,2")
    assert.eq(maps.len(), 2)
    assert.eq(maps[0]["k"], "a")

    # TOML
    cfg = toml.parse("title = \"vard\"\nport = 8080\n")
    assert.eq(cfg["title"], "vard")
    assert.eq(cfg["port"], 8080)
    assert.ok(toml.valid("a = 1"))
    assert.is_false(toml.valid("= bad"))

    # URL & Path
    u = url.parse("https://api.example.com:8443/v1/items?q=hello%20world&p=2#top")
    assert.eq(u["scheme"], "https")
    assert.eq(u["host"], "api.example.com")
    assert.eq(u["path"], "/v1/items")
    assert.eq(url.decode("hello%20world"), "hello world")
    assert.eq(path.ext("/tmp/app/main.vd"), "vd")
    assert.eq(path.stem("/tmp/app/main.vd"), "main")
    assert.eq(path.normalize("a/b/../c/./d"), "a/c/d")

    # Regex
    assert.ok(regex.is_match("^v\\d+\\.\\d+$", "v1.23"))
    assert.eq(regex.replace("\\d+", "a1b22c", "#"), "a#b#c")
    assert.eq(regex.split(",\\s*", "x, y,  z").len(), 3)

    # Text
    assert.eq(text.title("hello vard world"), "Hello Vard World")
    assert.eq(text.slug("Zero-Trust Lang! 2026"), "zero-trust-lang-2026")
    assert.eq(text.pad_left("7", 3, "0"), "007")
    assert.eq(text.template("Hi \{\{name\}\}", {"name": "Vard"}), "Hi Vard")

    # Collections & Math
    assert.eq(collections.unique([1, 2, 1, 3, 2]), [1, 2, 3])
    assert.eq(collections.sort([3, 1, 2]), [1, 2, 3])
    assert.eq(collections.flatten([[1, 2], [3]]), [1, 2, 3])
    assert.eq(collections.chunk([1, 2, 3, 4, 5], 2).len(), 3)
    assert.eq(collections.sum([10, 20, 30]), 60)
    assert.approx(collections.avg([10, 20, 30]), 20.0)
    assert.approx(collections.median([1, 2, 3, 100]), 2.5)
    assert.eq(collections.counter(["x", "y", "x"])["x"], 2)
    assert.eq(math.gcd(48, 18), 6)
    assert.eq(math.lcm(4, 6), 12)
    assert.eq(math.clamp(15, 0, 10), 10)
    assert.approx(math.std_dev([2, 4, 4, 4, 5, 5, 7, 9]), 2.0)

    # Base64, UUID, Time, JSON path, Rand
    assert.eq(base64.decode(base64.encode("vard-lang")), "vard-lang")
    assert.ok(uuid.is_valid(uuid.v4()))
    assert.eq(time.format_iso(0), "1970-01-01T00:00:00Z")
    assert.eq(time.parse_iso("2024-02-29T12:00:00Z"), 1709208000)
    assert.eq(json.get_path("\{\"a\":\{\"b\":[10,20]\}\}", "a.b.1"), 20)
    r = rand.int(1, 5)
    assert.ok(r >= 1 and r <= 5)

    # Rich methods
    assert.eq([3, 1, 2].sort().first(), 1)
    assert.eq([3, 1, 2].sort().last(), 3)
    assert.eq("  hi:there  ".trim().strip_prefix("hi:"), "there")
    terminal.print("STDLIB_ALL_OK")
"##;
    let unit = compile_source(src, "stdlib_all.vd", &CapabilityPolicy::unrestricted());
    assert!(unit.diagnostics.is_empty(), "diags: {:?}", unit.diagnostics);
    let out = runtime::run_captured(unit.vir.as_ref().unwrap(), &unit.policy).unwrap();
    assert!(out.stdout.contains("STDLIB_ALL_OK"), "stdout: {}", out.stdout);
}

#[test]
fn local_module_import_diamond_and_cycle_detection() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("base.vd"),
        "fn base_val() -> Int:\n    42\n",
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("left.vd"),
        "import \"./base.vd\"\nfn left_val() -> Int:\n    base_val() + 1\n",
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("right.vd"),
        "import \"./base.vd\"\nfn right_val() -> Int:\n    base_val() + 2\n",
    )
    .unwrap();
    let main_vd = tmp.path().join("main.vd");
    std::fs::write(
        &main_vd,
        "import \"./left.vd\"\nimport \"./right.vd\"\nfn main():\n    terminal.print(\"SUM={left_val() + right_val()}\")\n",
    )
    .unwrap();
    let out = Command::new(vard_bin())
        .args(["run", main_vd.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("SUM=87"));

    // Circular import must fail with E0404
    let cyc_a = tmp.path().join("a.vd");
    let cyc_b = tmp.path().join("b.vd");
    std::fs::write(&cyc_a, "import \"./b.vd\"\nfn fa() -> Int:\n    1\n").unwrap();
    std::fs::write(&cyc_b, "import \"./a.vd\"\nfn fb() -> Int:\n    2\n").unwrap();
    let cyc_out = Command::new(vard_bin())
        .args(["check", cyc_a.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!cyc_out.status.success());
    assert!(
        String::from_utf8_lossy(&cyc_out.stderr).contains("E0404"),
        "expected E0404, got: {}",
        String::from_utf8_lossy(&cyc_out.stderr)
    );
}

#[test]
fn cli_audit_stdlib_and_runtime_audit_log() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("vard.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n[capabilities]\nallow = [\"env\", \"net\"]\n",
    )
    .unwrap();
    let app = tmp.path().join("app.vd");
    std::fs::write(
        &app,
        r#"
import std.secret

fn read_token() -> Text needs env:
    s = secret.from_env("VARD_TEST_KEY") or secret.wrap("fallback")
    secret.reveal(s)

fn main() needs env:
    terminal.print(read_token())
"#,
    )
    .unwrap();

    // vard audit --json flags unused `net` capability + secret source + secret reveal
    let audit = Command::new(vard_bin())
        .args(["audit", "--json", app.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(audit.status.success(), "stderr: {}", String::from_utf8_lossy(&audit.stderr));
    let report: serde_json::Value = serde_json::from_slice(&audit.stdout).unwrap();
    assert_eq!(report["risk_level"], "ELEVATED");
    assert!(report["over_privileged"].as_array().unwrap().iter().any(|v| v == "net"));
    assert_eq!(report["secret_sources"].as_array().unwrap().len(), 1);
    assert_eq!(report["secret_reveals"].as_array().unwrap().len(), 1);

    // vard run --audit-log emits JSONL capability events
    let log_path = tmp.path().join("audit.jsonl");
    let run = Command::new(vard_bin())
        .env("VARD_TEST_KEY", "abc123")
        .args(["run", "--audit-log", log_path.to_str().unwrap(), app.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(run.status.success(), "stderr: {}", String::from_utf8_lossy(&run.stderr));
    let log_text = std::fs::read_to_string(&log_path).unwrap();
    let lines: Vec<serde_json::Value> = log_text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(lines.iter().any(|e| e["capability"] == "env" && e["decision"] == "allow"));
    assert!(lines.iter().any(|e| e["capability"] == "secret.from_env"));
    assert!(lines.iter().any(|e| e["capability"] == "secret.reveal"));

    // vard stdlib & vard stdlib crypto --json
    let stdlib_out = Command::new(vard_bin()).args(["stdlib"]).output().unwrap();
    assert!(stdlib_out.status.success());
    let stdlib_txt = String::from_utf8_lossy(&stdlib_out.stdout);
    assert!(stdlib_txt.contains("crypto") && stdlib_txt.contains("regex") && stdlib_txt.contains("secret"));

    let crypto_doc = Command::new(vard_bin())
        .args(["stdlib", "crypto", "--json"])
        .output()
        .unwrap();
    assert!(crypto_doc.status.success());
    let doc_json: serde_json::Value = serde_json::from_slice(&crypto_doc.stdout).unwrap();
    assert_eq!(doc_json["name"], "crypto");
}

#[test]
fn showcase_examples_11_and_12_run_cleanly() {
    for ex in [
        "examples/11_stdlib_and_secrets.vd",
        "examples/12_modules_and_tests.vd",
    ] {
        let out = Command::new(vard_bin()).args(["run", ex]).output().unwrap();
        assert!(
            out.status.success(),
            "{ex} failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if ex.contains("11_") {
            assert!(!String::from_utf8_lossy(&out.stdout).contains("SUPER_SECRET"));
        }
    }
}
