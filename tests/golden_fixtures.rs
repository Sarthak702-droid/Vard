use std::path::Path;
use vard::cli::compile_source;
use vard::manifest::CapabilityPolicy;
use vard::runtime;

#[test]
fn golden_fixtures_match_expected_output() {
    let dir = Path::new("tests/fixtures");
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .expect("tests/fixtures should exist")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("vd"))
        .collect();
    entries.sort();
    assert!(!entries.is_empty(), "No golden fixture .vd files found");

    for vd_path in entries {
        let expected_path = vd_path.with_extension("expected");
        let src = std::fs::read_to_string(&vd_path).unwrap();
        let expected = std::fs::read_to_string(&expected_path)
            .unwrap_or_else(|_| panic!("Missing expected output file: {}", expected_path.display()));

        let unit = compile_source(
            &src,
            vd_path.to_str().unwrap(),
            &CapabilityPolicy::unrestricted(),
        );
        assert!(
            unit.diagnostics.iter().all(|d| !d.is_error()),
            "Fixture {} failed check: {:?}",
            vd_path.display(),
            unit.diagnostics
        );
        let out = runtime::run_captured(unit.vir.as_ref().unwrap(), &unit.policy)
            .unwrap_or_else(|e| panic!("Fixture {} runtime error: {e:?}", vd_path.display()));

        assert_eq!(
            out.stdout.replace("\r\n", "\n"),
            expected.replace("\r\n", "\n"),
            "Mismatch for golden fixture {}",
            vd_path.display()
        );
    }
}
