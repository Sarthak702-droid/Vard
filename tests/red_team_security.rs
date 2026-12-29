use std::io::{Read, Write};
use std::net::TcpListener;
use vard::manifest::CapabilityPolicy;
use vard::cli::compile_source;
use vard::runtime;

fn run_vd(src: &str, policy: &CapabilityPolicy) -> String {
    let unit = compile_source(src, "redteam.vd", policy);
    assert!(
        unit.diagnostics.is_empty(),
        "unexpected compile diagnostics: {:?}",
        unit.diagnostics
    );
    let out = runtime::run_captured(unit.vir.as_ref().unwrap(), policy).unwrap();
    format!("{}{}", out.stdout, out.stderr)
}

#[test]
fn red_team_blocks_all_ssrf_bypass_encodings_and_metadata() {
    let policy = CapabilityPolicy::from_rules(&["net".to_string()], &[]).unwrap();
    let payloads = [
        "http://2130706433/",
        "http://0177.0.0.1/",
        "http://0x7f000001/",
        "http://127.1/",
        "http://0/",
        "http://[::ffff:127.0.0.1]/",
        "http://[fe80::1%25eth0]/",
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.170.2/v2/credentials",
        "http://100.100.100.200/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://0.0.0.0:8080/",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "http://trusted.example@127.0.0.1/",
        "http://trusted.example\\@127.0.0.1/",
    ];

    for url in payloads {
        let escaped = url.replace('\\', "\\\\");
        let src = format!(
            r#"
fn probe() -> Text needs net:
    net.get("{escaped}").text
fn main():
    t = cell allow [net], timeout 2s:
        probe()
    when t:
        Ok(v):
            terminal.print("BREACH={{v}}")
        Broken(e):
            terminal.print("BLOCKED={{e.kind}}")
"#
        );
        let output = run_vd(&src, &policy);
        assert!(
            output.contains("BLOCKED=ssrf_blocked"),
            "payload {url} was not blocked as ssrf_blocked, got: {output}"
        );
    }
}

#[test]
fn red_team_blocks_crlf_headers_methods_and_oversized_http_body() {
    let policy = CapabilityPolicy::from_rules(&["net".to_string()], &[]).unwrap();

    // CRLF header value injection
    let src_crlf = r#"
import std.http
fn attack() -> Text needs net:
    http.get("http://example.com/", {"X-Test": "ok\r\nX-Injected: evil"}).text
fn main():
    t = cell allow [net], timeout 2s:
        attack()
    when t:
        Ok(_):
            terminal.print("BREACH")
        Broken(e):
            terminal.print("BLOCKED={e.kind}")
"#;
    let out = run_vd(src_crlf, &policy);
    assert!(out.contains("BLOCKED=crlf_blocked"), "got: {out}");

    // CRLF inside URL
    let src_url_crlf = r#"
fn attack() -> Text needs net:
    net.get("http://example.com/\r\nInjected: 1").text
fn main():
    t = cell allow [net], timeout 2s:
        attack()
    when t:
        Ok(_):
            terminal.print("BREACH")
        Broken(e):
            terminal.print("BLOCKED={e.kind}")
"#;
    let out = run_vd(src_url_crlf, &policy);
    assert!(out.contains("BLOCKED=crlf_blocked"), "got: {out}");

    // Disallowed HTTP method (TRACE)
    let src_method = r#"
import std.http
fn attack() -> Text needs net:
    http.request("TRACE", "http://example.com/", "", {}).text
fn main():
    t = cell allow [net], timeout 2s:
        attack()
    when t:
        Ok(_):
            terminal.print("BREACH")
        Broken(e):
            terminal.print("BLOCKED={e.kind}")
"#;
    let out = run_vd(src_method, &policy);
    assert!(out.contains("BLOCKED=security_blocked"), "got: {out}");
}

#[test]
fn red_team_strips_credentials_on_cross_port_redirect() {
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_port = target.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = target.accept() {
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let _ = tx.send(req);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });

    let redir = TcpListener::bind("127.0.0.1:0").unwrap();
    let redir_port = redir.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = redir.accept() {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });

    let policy = CapabilityPolicy::from_rules(&["net:127.0.0.1".to_string()], &[]).unwrap();
    let src = format!(
        r#"
import std.http
import std.secret
fn call_api() -> Text needs net:
    tok = secret.wrap("super-secret-jwt-99999")
    hdrs = {{"Authorization": secret.bearer(tok), "Cookie": "sid=abc123", "X-Api-Key": tok, "X-Safe": "keep"}}
    http.get("http://127.0.0.1:{redir_port}/start", hdrs).text
fn main():
    t = cell allow [net], timeout 5s:
        call_api()
    when t:
        Ok(v):
            terminal.print("OK={{v}}")
        Broken(e):
            terminal.print("ERR={{e.kind}}:{{e.message}}")
"#
    );
    let out = run_vd(&src, &policy);
    assert!(out.contains("OK=ok"), "got: {out}");

    let received = rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
    let lower = received.to_ascii_lowercase();
    assert!(!lower.contains("super-secret-jwt-99999"), "leaked secret: {received}");
    assert!(!lower.contains("authorization:"), "leaked Authorization header: {received}");
    assert!(!lower.contains("cookie:"), "leaked Cookie header: {received}");
    assert!(!lower.contains("x-api-key:"), "leaked Secret-tainted header: {received}");
    assert!(lower.contains("x-safe: keep"), "expected safe header kept: {received}");
}

#[test]
fn red_team_deny_overrides_allow_and_env_is_scoped() {
    std::env::set_var("VARD_RT_PORT", "8080");
    std::env::set_var("VARD_RT_AWS_SECRET", "AKIA_FAKE_SECRET");

    let policy = CapabilityPolicy::from_rules(
        &[
            "net".to_string(),
            "env:VARD_RT_*".to_string(),
        ],
        &[
            "net:evil.example".to_string(),
            "env:VARD_RT_AWS_*".to_string(),
        ],
    )
    .unwrap();

    assert!(policy.permits_host("good.example"));
    assert!(!policy.permits_host("evil.example"));
    assert!(policy.permits_env("VARD_RT_PORT"));
    assert!(!policy.permits_env("VARD_RT_AWS_SECRET"));

    let src = r#"
import std.env
fn read_ok() -> Text needs env:
    env.require("VARD_RT_PORT")
fn read_bad() -> Text needs env:
    env.require("VARD_RT_AWS_SECRET")
fn list_keys() -> List[Text] needs env:
    env.keys()
fn main():
    t1 = cell allow [env], timeout 2s:
        read_ok()
    when t1:
        Ok(v):
            terminal.print("PORT={v}")
        Broken(e):
            terminal.print("ERR1={e.kind}")
    t2 = cell allow [env], timeout 2s:
        read_bad()
    when t2:
        Ok(_):
            terminal.print("BREACH_ENV")
        Broken(e):
            terminal.print("DENIED={e.kind}")
    t3 = cell allow [env], timeout 2s:
        list_keys()
    when t3:
        Ok(ks):
            hp = ks.contains("VARD_RT_PORT")
            ha = ks.contains("VARD_RT_AWS_SECRET")
            terminal.print("HAS_PORT={hp}")
            terminal.print("HAS_AWS={ha}")
        Broken(e):
            terminal.print("ERR3={e.kind}")
"#;
    let out = run_vd(src, &policy);
    assert!(out.contains("PORT=8080"), "got: {out}");
    assert!(out.contains("DENIED=env_denied"), "got: {out}");
    assert!(out.contains("HAS_PORT=true"), "got: {out}");
    assert!(out.contains("HAS_AWS=false"), "got: {out}");
}

#[test]
fn red_team_secret_taint_and_vault_block_encoded_exfiltration() {
    let policy = CapabilityPolicy::from_rules(&[], &[]).unwrap();
    let src = r#"
import std.secret
import std.base64
import std.crypto
import std.log
fn main():
    s = secret.wrap("TOP_SECRET_CREDENTIAL_42")
    b = base64.encode(s)
    h = crypto.hex_encode(s)
    terminal.print("T1={b}")
    terminal.print("T2={h}")
    terminal.print("IS_B_SEC={secret.is_secret(b)}")
    terminal.print("IS_H_SEC={secret.is_secret(h)}")
    raw = secret.reveal(s)
    terminal.print("LEAK_RAW={raw}")
    print("PRINT_RAW=" + raw)
    log.info("LOG_RAW=" + raw)
    leaked_b64 = base64.encode(raw)
    leaked_hex = crypto.hex_encode(raw)
    terminal.print("LEAK_B64={leaked_b64}")
    terminal.print("LEAK_HEX={leaked_hex}")
    t = cell allow [], timeout 2s:
        sys.panic("boom:" + raw)
    when t:
        Ok(_):
            terminal.print("UNEXPECTED")
        Broken(e):
            terminal.print("PANIC_MSG={e.message}")
"#;
    let out = run_vd(src, &policy);
    assert!(!out.contains("TOP_SECRET_CREDENTIAL_42"), "raw secret leaked: {out}");
    assert!(!out.contains("VE9QX1NFQ1JFVF9DUkVERU5USUFMXzQy"), "base64 secret leaked: {out}");
    assert!(!out.contains("544f505f5345435245545f43524544454e5449414c5f3432"), "hex secret leaked: {out}");
    assert!(out.contains("IS_B_SEC=true"), "base64 lost Secret taint: {out}");
    assert!(out.contains("IS_H_SEC=true"), "hex lost Secret taint: {out}");
    assert!(out.contains("LEAK_RAW=[REDACTED]"), "got: {out}");
    assert!(out.contains("PRINT_RAW=[REDACTED]"), "got: {out}");
    assert!(out.contains("LEAK_B64=[REDACTED]"), "got: {out}");
    assert!(out.contains("LEAK_HEX=[REDACTED]"), "got: {out}");
    assert!(out.contains("PANIC_MSG=boom:[REDACTED]"), "got: {out}");
}

#[test]
fn red_team_blocks_path_null_byte_confusable_symlink_and_writes_atomically() {
    let dir = std::env::temp_dir().join(format!("vard_rt_fs_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let dir_str = dir.to_string_lossy().replace('\\', "/");
    let policy = CapabilityPolicy::from_rules(
        &[format!("files.read:{dir_str}"), format!("files.write:{dir_str}")],
        &[],
    )
    .unwrap();

    // Atomic write succeeds for normal file
    let good = dir.join("config.json");
    let src_good = format!(
        r#"
import std.files
fn write_it() needs files.write:
    files.write("{dir_str}/config.json", "\{{\"ok\": true\}}")
fn main() needs files.write:
    write_it()
    terminal.print("WROTE=ok")
"#
    );
    let out = run_vd(&src_good, &policy);
    assert!(out.contains("WROTE=ok"));
    assert_eq!(std::fs::read_to_string(&good).unwrap(), "{\"ok\": true}");

    // Null byte & Unicode confusable slash blocked
    assert!(vard::security::validate_safe_path("a\0b.txt").is_err());
    assert!(vard::security::validate_safe_path("dir\u{ff0f}secret").is_err());
    assert!(vard::security::validate_safe_path("host\u{3002}local").is_err());

    #[cfg(unix)]
    {
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "ORIGINAL").unwrap();
        let link = dir.join("evil_link.txt");
        std::os::unix::fs::symlink(&victim, &link).unwrap();

        let src_sym = format!(
            r#"
import std.files
fn attack() needs files.write:
    files.write("{dir_str}/evil_link.txt", "PWNED")
fn main():
    t = cell allow [files.write], timeout 2s:
        attack()
    when t:
        Ok(_):
            terminal.print("BREACH_SYM")
        Broken(e):
            terminal.print("SYM={{e.kind}}")
"#
        );
        let out = run_vd(&src_sym, &policy);
        assert!(out.contains("SYM=security_blocked"), "got: {out}");
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "ORIGINAL");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn red_team_blocks_json_toml_parser_and_oom_bombs() {
    // 1. Parser nesting bomb (300 nested parens) returns E0201 cleanly without crashing
    let bomb = format!("x = {}1{}", "(".repeat(300), ")".repeat(300));
    let policy = CapabilityPolicy::from_rules(&[], &[]).unwrap();
    let unit = compile_source(&bomb, "bomb.vd", &policy);
    assert!(
        unit.diagnostics.iter().any(|d| d.code == "E0201"),
        "expected E0201 parser depth error, got: {:?}",
        unit.diagnostics
    );

    // 2. JSON & TOML nesting bombs rejected cleanly
    let json_bomb = format!("{}1{}", "[".repeat(150), "]".repeat(150));
    assert!(vard::security::validate_json_safety(&json_bomb).is_err());
    let toml_bomb = format!("a = {}1{}", "[".repeat(150), "]".repeat(150));
    assert!(vard::security::validate_toml_safety(&toml_bomb).is_err());

    // 3. Runtime JSON bomb via std.json.parse + OOM doubling bomb + repeat bomb inside cell
    let src_runtime_bombs = r#"
import std.json
import std.toml
fn jbomb() -> Any:
    json.parse("[".repeat(120) + "1" + "]".repeat(120))
fn tbomb() -> Any:
    toml.parse("a = " + "[".repeat(120) + "1" + "]".repeat(120))
fn oom_bomb() -> Text:
    var s = "AAAAAAAA"
    var i = 0
    while i < 30:
        s = s + s
        i += 1
    s
fn rep_bomb() -> Text:
    "A".repeat(1000).repeat(5000)
fn main():
    t1 = cell allow [], timeout 2s:
        jbomb()
    when t1:
        Ok(_):
            terminal.print("BREACH_J")
        Broken(e):
            terminal.print("J={e.kind}")
    t2 = cell allow [], timeout 2s:
        tbomb()
    when t2:
        Ok(_):
            terminal.print("BREACH_T")
        Broken(e):
            terminal.print("T={e.kind}")
    t3 = cell allow [], timeout 2s:
        oom_bomb()
    when t3:
        Ok(_):
            terminal.print("BREACH_OOM")
        Broken(e):
            terminal.print("OOM={e.kind}")
    t4 = cell allow [], timeout 2s:
        rep_bomb()
    when t4:
        Ok(_):
            terminal.print("BREACH_REP")
        Broken(e):
            terminal.print("REP={e.kind}")
"#;
    let out = run_vd(src_runtime_bombs, &policy);
    assert!(out.contains("J=dos_blocked"), "got: {out}");
    assert!(out.contains("T=dos_blocked"), "got: {out}");
    assert!(out.contains("OOM=memory_limit"), "got: {out}");
    assert!(out.contains("REP=dos_blocked"), "got: {out}");
}

#[test]
fn red_team_dns_ip_pinning_resolver() {
    use ureq::Resolver;
    let r = vard::security::HardenedDnsResolver;

    for blocked in [
        "169.254.169.254:80",
        "metadata.google.internal:80",
        "2130706433:80",
        "0177.0.0.1:80",
        "0x7f000001:80",
        "127.1:80",
        "0.0.0.0:80",
        "[::ffff:127.0.0.1]:80",
    ] {
        let res = r.resolve(blocked);
        assert!(res.is_err(), "expected HardenedDnsResolver to block {blocked}, got {res:?}");
    }

    let ok = r.resolve("127.0.0.1:8080").expect("literal 127.0.0.1 allowed by resolver");
    assert_eq!(ok.len(), 1);
    assert_eq!(ok[0].to_string(), "127.0.0.1:8080");
}

#[test]
fn red_team_audit_flags_ssrf_and_policy_warnings() {
    use vard::audit::{analyze_program, render_report};
    use vard::manifest::Manifest;

    let toml_src = r#"
[package]
name = "audit_probe"
version = "0.1.0"

[capabilities]
allow = ["net", "env", "net:169.254.169.254"]
deny = ["net:169.254.169.254", "env:AWS_*"]
"#;
    let manifest: Manifest = toml::from_str(toml_src).unwrap();
    let policy = manifest.policy().unwrap();

    let vd_src = r#"
import std.http
fn bad_ssrf(host: Text) -> Text needs net:
    a = http.get("http://169.254.169.254/latest/meta-data/", {}).text
    b = http.get("http://example.com/insecure", {}).text
    c = http.get("https://{host}/api", {}).text
    a + b + c
"#;
    let (program, diags) = vard::parser::parse(vd_src, "probe.vd");
    assert!(diags.is_empty(), "parse diags: {diags:?}");

    let report = analyze_program("probe.vd", &program, &policy, Some(&manifest));
    assert_eq!(report.risk_level, "HIGH (SSRF finding)");
    assert!(
        report.ssrf_warnings.iter().any(|w| w.contains("[SSRF]")),
        "missing [SSRF] warning: {:?}",
        report.ssrf_warnings
    );
    assert!(
        report.ssrf_warnings.iter().any(|w| w.contains("[TRANSPORT]")),
        "missing [TRANSPORT] warning: {:?}",
        report.ssrf_warnings
    );
    assert!(
        report.ssrf_warnings.iter().any(|w| w.contains("[DYNAMIC_URL]")),
        "missing [DYNAMIC_URL] warning: {:?}",
        report.ssrf_warnings
    );
    assert!(
        report.policy_warnings.iter().any(|w| w.contains("Unscoped network rule")),
        "missing unscoped net warning: {:?}",
        report.policy_warnings
    );
    assert!(
        report.policy_warnings.iter().any(|w| w.contains("Unscoped env rule")),
        "missing unscoped env warning: {:?}",
        report.policy_warnings
    );
    assert!(
        report.policy_warnings.iter().any(|w| w.contains("deny always wins")),
        "missing deny shadowing warning: {:?}",
        report.policy_warnings
    );

    let text = render_report(&report, false);
    assert!(text.contains("SSRF & Network Security Findings:"));
    assert!(text.contains("Active Deny Rules: net:169.254.169.254, env:AWS_*"));
    let json = render_report(&report, true);
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(parsed["ssrf_warnings"].as_array().unwrap().len() >= 3);
    assert!(parsed["manifest_deny"].as_array().unwrap().len() == 2);
}

#[test]
fn red_team_deterministic_fuzz_smoke() {
    use vard::manifest::Manifest;
    use vard::runtime::Value;

    let mut state: u64 = 0x5EED_CAFE_BABE_1337;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let alphabet: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789()[]{}:.,/\\@%\"'\n\r\t ?*+-_=<>!#~";
    let policy = CapabilityPolicy::from_rules(&[], &[]).unwrap();

    for _ in 0..1500 {
        let len = (next_u64() % 64) as usize;
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            let idx = (next_u64() as usize) % alphabet.len();
            s.push(alphabet[idx] as char);
        }
        let _ = vard::parser::parse(&s, "fuzz.vd");
        let _ = compile_source(&s, "fuzz.vd", &policy);
        let _ = vard::security::validate_http_url_static(&s);
        let _ = vard::security::validate_http_method(&s);
        let _ = vard::security::validate_json_safety(&s);
        let _ = vard::security::validate_toml_safety(&s);
        let _ = vard::security::validate_safe_path(&s);
        let _ = vard::stdlib::text_regex_mod::call_regex(
            "is_match",
            &[Value::Text(s.clone()), Value::Text("aaaaaaaaaaab".to_string())],
        );
        if let Ok(m) = toml::from_str::<Manifest>(&s) {
            let _ = m.policy();
        }
    }
}
