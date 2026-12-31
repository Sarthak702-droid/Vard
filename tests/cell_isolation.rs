use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Instant;
use vard::cli::compile_source;
use vard::manifest::CapabilityPolicy;
use vard::runtime;

fn run_vd(src: &str) -> String {
    let unit = compile_source(src, "isolation.vd", &CapabilityPolicy::unrestricted());
    assert!(
        unit.diagnostics.iter().all(|d| !d.is_error()),
        "Compile errors: {:?}",
        unit.diagnostics
    );
    let out = runtime::run_captured(unit.vir.as_ref().unwrap(), &unit.policy)
        .expect("runtime should succeed because cells isolate faults");
    out.stdout
}

#[test]
fn cell_contains_deliberate_panic_and_retries() {
    let src = r#"
fn main():
    bad = cell allow [], timeout 1s, retry 2:
        sys.panic("boom inside worker")

    when bad:
        Ok(v):
            terminal.print("unexpected: {v}")
        Broken(err):
            terminal.print("kind={err.kind} attempts={err.attempts} msg={err.message}")

    good = cell allow []:
        21 * 2

    when good:
        Ok(v):
            terminal.print("host_alive={v}")
        Broken(err):
            terminal.print("bad={err.message}")
"#;
    let out = run_vd(src);
    assert!(out.contains("kind=panic attempts=3 msg=boom inside worker"), "out: {out}");
    assert!(out.contains("host_alive=42"), "out: {out}");
}

#[test]
fn cell_terminates_infinite_loop_on_timeout() {
    let src = r#"
fn main():
    loop_task = cell allow [], timeout 80ms, retry 0:
        while true:
            x = 1 + 1

    when loop_task:
        Ok(_):
            terminal.print("should not complete")
        Broken(err):
            terminal.print("kind={err.kind}")
"#;
    let start = Instant::now();
    let out = run_vd(src);
    let elapsed = start.elapsed();

    assert!(out.contains("kind=timeout"), "out: {out}");
    assert!(elapsed.as_millis() < 1500, "timeout took too long: {elapsed:?}");
}

#[test]
fn cell_enforces_fuel_limit() {
    let src = r#"
fn main():
    task = cell allow [], fuel 40:
        var i = 0
        while i < 1000:
            i += 1
        i

    when task:
        Ok(v):
            terminal.print("unexpected {v}")
        Broken(err):
            terminal.print("kind={err.kind}")
"#;
    let out = run_vd(src);
    assert!(out.contains("kind=fuel_exhausted"), "out: {out}");
}

#[test]
fn cell_handles_division_by_zero_without_crashing_host() {
    let src = r#"
fn div(a: Int, b: Int) -> Int:
    a / b

fn main():
    res = cell allow []:
        div(10, 0)

    when res:
        Ok(v):
            terminal.print("val={v}")
        Broken(err):
            terminal.print("safe_div_error={err.kind}")
"#;
    let out = run_vd(src);
    assert!(out.contains("safe_div_error=div_by_zero"), "out: {out}");
}

#[test]
fn cell_performs_real_http_json_fetch_against_local_mock() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let body = r#"{"stargazers_count": 1337, "rate": 1.09}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let src = format!(
        r#"
record RepoInfo:
    name: Text
    stars: Int

fn query_stars(slug: Text) -> Int needs net:
    res = net.get("http://127.0.0.1:{port}/repos/{{slug}}")
    res.json.get_int("stargazers_count")

fn main() needs net:
    target = "vard-lang/vard"
    job = cell allow [net], timeout 2s, retry 0:
        query_stars(target)

    when job:
        Ok(count):
            repo = RepoInfo(name: target, stars: count)
            terminal.print("Repository {{repo.name}} holds {{repo.stars}} stars.")
        Broken(err):
            terminal.print("Failed: {{err.message}}")
"#
    );

    let out = run_vd(&src);
    assert_eq!(out.trim(), "Repository vard-lang/vard holds 1337 stars.");
}
