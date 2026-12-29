use std::process::Command;

fn vard_bin() -> &'static str {
    env!("CARGO_BIN_EXE_vard")
}

#[test]
fn cli_new_check_run_test_build_workflow() {
    let tmp = tempfile::tempdir().unwrap();
    let proj_dir = tmp.path().join("demo_app");

    // vard new
    let out = Command::new(vard_bin())
        .args(["new", proj_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success(), "new failed: {}", String::from_utf8_lossy(&out.stderr));
    assert!(proj_dir.join("vard.toml").exists());
    assert!(proj_dir.join("main.vd").exists());

    // vard check
    let out = Command::new(vard_bin())
        .args(["check", proj_dir.join("main.vd").to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success(), "check failed: {}", String::from_utf8_lossy(&out.stderr));

    // vard run
    let out = Command::new(vard_bin())
        .args(["run", proj_dir.join("main.vd").to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success(), "run failed: {}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("Hi demo_app"));

    // vard test
    let out = Command::new(vard_bin())
        .args(["test", proj_dir.join("tests").to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success(), "test failed: {}", String::from_utf8_lossy(&out.stderr));

    // vard add --yes
    let out = Command::new(vard_bin())
        .current_dir(&proj_dir)
        .args(["add", "date_kit", "--version", "1.2.0", "--yes"])
        .output()
        .unwrap();
    assert!(out.status.success(), "add failed: {}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("SECURITY NUTRITION LABEL"));
    let toml_text = std::fs::read_to_string(proj_dir.join("vard.toml")).unwrap();
    assert!(toml_text.contains("date_kit"));

    // vard build (VIR bundle)
    let vir_out = tmp.path().join("demo.vir.json");
    let out = Command::new(vard_bin())
        .args([
            "build",
            proj_dir.join("main.vd").to_str().unwrap(),
            "--out",
            vir_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "build failed: {}", String::from_utf8_lossy(&out.stderr));
    assert!(vir_out.exists());
}

#[test]
fn cli_check_json_and_fix() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("vard.toml"),
        "[package]\nname = \"fix_demo\"\nversion = \"0.1.0\"\n[capabilities]\nallow = [\"files.read\"]\n",
    )
    .unwrap();
    let bad_file = tmp.path().join("needs_fix.vd");
    std::fs::write(
        &bad_file,
        "fn read_cfg() -> Text:\n    files.read(\"config.toml\")\n",
    )
    .unwrap();

    // check --json emits structured JSON line
    let out = Command::new(vard_bin())
        .args(["check", "--json", bad_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(parsed["code"], "E0401");

    // vard fix applies remediation
    let out = Command::new(vard_bin())
        .args(["fix", bad_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success(), "fix failed: {}", String::from_utf8_lossy(&out.stderr));

    // Re-check now passes!
    let out = Command::new(vard_bin())
        .args(["check", bad_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success(), "re-check failed: {}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn cli_fmt_normalizes_tabs_and_trailing_whitespace() {
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join("messy.vd");
    std::fs::write(&f, "fn add(a: Int,b: Int) -> Int:   \n\treturn a + b   \n\n\n").unwrap();

    let check = Command::new(vard_bin())
        .args(["fmt", "--check", f.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!check.status.success());

    let fmt = Command::new(vard_bin())
        .args(["fmt", f.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(fmt.status.success());

    let formatted = std::fs::read_to_string(&f).unwrap();
    assert_eq!(formatted, "fn add(a: Int, b: Int) -> Int:\n    return a + b\n");
}
