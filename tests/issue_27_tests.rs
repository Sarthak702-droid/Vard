use vard::checker::check;
use vard::manifest::Manifest;
use vard::parser::parse;

fn apply_fix(src: &str, start: usize, end: usize, replacement: &str) -> String {
    let mut out = String::with_capacity(src.len() + replacement.len());
    out.push_str(&src[..start]);
    out.push_str(replacement);
    out.push_str(&src[end..]);
    out
}

#[test]
fn rejects_duplicate_cell_clauses_and_zero_timeout() {
    let cases = [
        "fn main():\n    x = cell allow [net], allow [env]:\n        1\n",
        "fn main():\n    x = cell timeout 1s, timeout 2s:\n        1\n",
        "fn main():\n    x = cell retry 1, retry 2:\n        1\n",
        "fn main():\n    x = cell fuel 100, fuel 200:\n        1\n",
        "fn main():\n    x = cell timeout 0s:\n        1\n",
        "fn main():\n    x = cell timeout 0:\n        1\n",
    ];
    for src in cases {
        let (_, pdiags) = parse(src, "test.vd");
        assert!(
            pdiags.iter().any(|d| d.code == "E0205"),
            "expected E0205 for:\n{src}\ngot: {pdiags:?}"
        );
    }
}

#[test]
fn autofix_handles_empty_trailing_and_plain_needs_lists() {
    let cases = [
        (
            "fn f() needs []:\n    files.read(\"a\")\n",
            "fn f() needs [files.read]:\n    files.read(\"a\")\n",
        ),
        (
            "fn f() needs [net,]:\n    files.read(\"a\")\n",
            "fn f() needs [net, files.read]:\n    files.read(\"a\")\n",
        ),
        (
            "fn f() needs [net]:\n    files.read(\"a\")\n",
            "fn f() needs [net, files.read]:\n    files.read(\"a\")\n",
        ),
        (
            "fn f() needs net:\n    files.read(\"a\")\n",
            "fn f() needs net, files.read:\n    files.read(\"a\")\n",
        ),
        (
            "fn f():\n    files.read(\"a\")\n",
            "fn f() needs files.read:\n    files.read(\"a\")\n",
        ),
    ];

    for (src, expected) in cases {
        let (prog, pdiags) = parse(src, "test.vd");
        assert!(pdiags.is_empty(), "parse failed for {src}: {pdiags:?}");
        let res = check(&prog, "test.vd", src);
        let diag = res
            .diagnostics
            .iter()
            .find(|d| d.code == "E0401")
            .unwrap_or_else(|| panic!("expected E0401 for {src}, got {:?}", res.diagnostics));
        let fix = diag.fix.as_ref().expect("expected suggested fix");
        let fixed = apply_fix(src, fix.start, fix.end, &fix.replacement);
        assert_eq!(fixed, expected, "unexpected fix for {src}");

        // Re-parse and re-check fixed output cleanly
        let (fprog, fpd) = parse(&fixed, "test.vd");
        assert!(fpd.is_empty(), "fixed code failed to parse: {fixed}\n{fpd:?}");
        let fres = check(&fprog, "test.vd", &fixed);
        assert!(
            !fres.diagnostics.iter().any(|d| d.code == "E0401"),
            "fixed code still has E0401: {fixed}\n{:?}",
            fres.diagnostics
        );
    }
}

#[test]
fn nutrition_label_classifies_wildcards_and_aligns_unicode() {
    assert!(Manifest::is_elevated_capability_rule("net:*"));
    assert!(Manifest::is_elevated_capability_rule("net:*.example.com"));
    assert!(Manifest::is_elevated_capability_rule("files.write:/"));
    assert!(Manifest::is_elevated_capability_rule("files.write:/*"));
    assert!(Manifest::is_elevated_capability_rule("files.read:/"));
    assert!(Manifest::is_elevated_capability_rule("files.write:."));
    assert!(!Manifest::is_elevated_capability_rule("net:api.stripe.com"));
    assert!(!Manifest::is_elevated_capability_rule("files.write:./out"));
    assert!(!Manifest::is_elevated_capability_rule("files.read:./data"));

    let label = Manifest::format_nutrition_label(
        "päck_名",
        "1.0.0",
        &["net:*".to_string(), "files.read:./data/ééééééééé".to_string()],
    );
    assert!(label.contains("ELEVATED"), "expected ELEVATED in:\n{label}");
    let widths: Vec<usize> = label.lines().map(|l| l.chars().count()).collect();
    assert!(
        widths.iter().all(|&w| w == widths[0]),
        "expected uniform box line widths, got {widths:?} for:\n{label}"
    );
}
