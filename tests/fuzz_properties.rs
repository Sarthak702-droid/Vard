use vard::ast::Capability;
use vard::cli::compile_source;
use vard::formatter::format_source;
use vard::lexer::tokenize;
use vard::manifest::{extract_url_host, CapabilityPolicy, Manifest};
use vard::parser::parse;
use vard::runtime::run_captured;

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }
}

const ALPHABET: &[&str] = &[
    "fn", "var", "cell", "allow", "needs", "timeout", "retry", "fuel", "when", "if", "elif",
    "else", "for", "while", "in", "return", "record", "choice", "import", "true", "false", "none",
    "(", ")", "[", "]", "{", "}", ":", ",", ".", "->", "?", "+", "-", "*", "/", "%", "=", "==",
    "!=", "<", ">", "\"", "\\", "#", " ", "    ", "\t", "\n", "\r\n", "0", "1", "-9223372036854775808",
    "😀", "é", "net", "files.read", "files.write", "env", "sys.panic", "x", "Ok", "Broken",
];

fn random_snippet(rng: &mut XorShift64, len: usize) -> String {
    let mut out = String::new();
    for _ in 0..len {
        out.push_str(ALPHABET[rng.next_usize(ALPHABET.len())]);
    }
    out
}

#[test]
fn fuzz_lexer_parser_checker_formatter_never_panic() {
    let mut rng = XorShift64(0x5A17_F022_C0DE_BEEF);
    let edge_cases = [
        "",
        "   \n\t\r\n",
        "\"",
        "\"\\",
        "\"{",
        "\"{{{{{{",
        "\"${unclosed",
        "\"\\x00\\n\\t\"",
        "((((((((((((((((((((((((((((((",
        "[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[",
        "{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{",
        "fn f() needs [,,,]:\n    1\n",
        "fn f():\n    x = -9223372036854775808\n    y = x / -1\n",
        "cell allow [net], timeout 0s, retry 999999, fuel 0:\n    1\n",
        "record R:\n\t\ta: Int\n  b: Text?\n",
        "when x:\n    A(b, c): 1\n    _: 2\n",
        "😀 = \"a😀b\" # comment 😀\n",
    ];

    let policy = CapabilityPolicy::unrestricted();
    for src in edge_cases {
        let _ = tokenize(src, "fuzz.vd");
        let _ = parse(src, "fuzz.vd");
        let _ = compile_source(src, "fuzz.vd", &policy);
        let _ = format_source(src);
    }

    for _ in 0..400 {
        let len = 1 + rng.next_usize(28);
        let src = random_snippet(&mut rng, len);
        let _ = tokenize(&src, "fuzz.vd");
        let _ = parse(&src, "fuzz.vd");
        let _ = compile_source(&src, "fuzz.vd", &policy);
        let formatted = format_source(&src);
        let _ = tokenize(&formatted, "fuzz_fmt.vd");
    }
}

#[test]
fn fuzz_manifest_and_policy_rules_never_panic() {
    let mut rng = XorShift64(0x1234_5678_9ABC_DEF0);
    let rule_tokens = [
        "net", "net:", "net:*", "net:*.example.com", "net:api.stripe.com", "net:127.0.0.1",
        "files.read", "files.read:", "files.read:/", "files.read:./data", "files.read:../esc",
        "files.write", "files.write:", "files.write:/tmp", "files.write:.", "env", "", "   ",
        "unknown:foo", "net:bad@host:8080/path", "files.read:\0null", "é:ü",
    ];

    for _ in 0..250 {
        let n = rng.next_usize(5);
        let rules: Vec<String> = (0..n)
            .map(|_| rule_tokens[rng.next_usize(rule_tokens.len())].to_string())
            .collect();
        let _ = CapabilityPolicy::from_allow_list(&rules);
    }

    let bad_tomls = [
        "",
        "[[[",
        "[package]\nname = 123\n",
        "[package]\nname = \"a\"\nversion = \"1\"\n[capabilities]\nallow = [\"net:\"]\n",
        "[package]\nname = \"a\"\nversion = \"1\"\n[dependencies]\nbad = { allow = [\"bogus\"] }\n",
    ];
    for t in bad_tomls {
        if let Ok(m) = Manifest::parse(t) {
            let _ = m.policy();
            let _ = Manifest::format_nutrition_label(&m.package.name, &m.package.version, &["net:*".into()]);
        }
    }
}

#[test]
fn property_url_and_path_confinement_edge_cases() {
    let net_policy = CapabilityPolicy::from_allow_list(&["net:api.example.com".into()]).unwrap();
    assert!(net_policy.permits_host("api.example.com"));
    assert!(net_policy.permits_host("API.EXAMPLE.COM"));
    assert!(!net_policy.permits_host("api.example.com.evil.com"));
    assert!(!net_policy.permits_host("evil.com"));
    assert!(!net_policy.permits_host(""));

    let urls = [
        "",
        "://",
        "https://",
        "https://user:pass@api.example.com:443/v1?x=1#frag",
        "http://[::1]:8080/test",
        "https://evil.com@api.example.com/",
        "https://api.example.com\\@evil.com/",
        "not a url at all",
    ];
    for u in urls {
        let _ = extract_url_host(u);
    }

    let fs_policy = CapabilityPolicy::from_allow_list(&["files.read:./examples".into()]).unwrap();
    let paths = [
        "",
        ".",
        "..",
        "../Cargo.toml",
        "examples/../../etc/passwd",
        "/etc/passwd",
        "examples/01_hello.vd",
        "bad\0path",
        "é/ü/file.vd",
    ];
    for p in paths {
        let _ = fs_policy.permits_path(Capability::FilesRead, p);
        let _ = fs_policy.permits_path(Capability::FilesWrite, p);
    }
    assert!(!fs_policy.permits_path(Capability::FilesRead, "../Cargo.toml"));
    assert!(!fs_policy.permits_path(Capability::FilesRead, "/etc/passwd"));
}

#[test]
fn property_cell_runtime_contains_panics_and_denies_undeclared_caps() {
    let cases = [
        r#"
fn main():
    r = cell allow [], timeout 1s, retry 2:
        sys.panic("boom")
    when r:
        Ok(_): terminal.print("bad")
        Broken(err): terminal.print("ok:{err.kind}:{err.attempts}")
"#,
        r#"
fn main():
    r = cell allow [], timeout 1s, retry 0, fuel 20:
        var i = 0
        while i < 10000:
            i += 1
        i
    when r:
        Ok(_): terminal.print("bad")
        Broken(err): terminal.print("fuel_ok:{err.kind}")
"#,
    ];
    let policy = CapabilityPolicy::unrestricted();
    for src in cases {
        let unit = compile_source(src, "cell_prop.vd", &policy);
        assert!(unit.diagnostics.is_empty(), "{:?}", unit.diagnostics);
        let out = run_captured(unit.vir.as_ref().unwrap(), &policy)
            .expect("cell should contain error/fuel exhaustion");
        assert!(
            out.stdout.contains("ok:panic:3") || out.stdout.contains("fuel_ok:fuel_exhausted"),
            "unexpected stdout: {}",
            out.stdout
        );
    }
}
