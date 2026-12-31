#!/usr/bin/env python3
"""Reusable Layer 5 AI Ergonomics Benchmark runner for Vard v0.1.

Scores a directory of `.vd`/`.toml` solution files against `vard check --json`,
`vard run`, and explicit expected outputs defined in `tasks.json`.
Each `.vd` task runs in an isolated temporary directory with a least-privilege
`vard.toml` (matching Vard's fail-closed deny-by-default policy).
HTTP tasks with `mock_http` metadata are executed against a local loopback
mock server using a temporary rewritten copy so solution files stay untouched.
"""
import argparse
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import tomllib
from pathlib import Path


def load_task_specs(tasks_path: Path) -> dict[str, dict]:
    if not tasks_path.is_file():
        return {}
    data = json.loads(tasks_path.read_text(encoding="utf-8"))
    return {t["id"]: t for t in data.get("tasks", [])}


def start_mock_server(expected_path: str, payload: dict):
    body = json.dumps(payload).encode("utf-8")

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == expected_path:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def verify_output(stdout: str, spec: dict) -> tuple[bool, str]:
    if "expected_stdout" in spec:
        want = spec["expected_stdout"]
        if stdout != want:
            return False, f"stdout mismatch: expected {want!r}, got {stdout!r}"
    if "expected_stdout_regex" in spec:
        pat = spec["expected_stdout_regex"]
        if re.search(pat, stdout) is None:
            return False, f"stdout {stdout!r} did not match /{pat}/"
    return True, ""


def write_task_manifest(tmp_dir: Path, allow: list[str]) -> None:
    allow_toml = ", ".join(json.dumps(item) for item in allow)
    manifest = (
        '[package]\n'
        'name = "bench_task"\n'
        'version = "0.1.0"\n'
        'vard_version = "0.1.0"\n\n'
        '[capabilities]\n'
        f'allow = [{allow_toml}]\n'
    )
    (tmp_dir / "vard.toml").write_text(manifest, encoding="utf-8")


def run_vd_task(path: Path, bin_path: str, spec: dict) -> dict:
    resolved_bin = str(Path(bin_path).resolve()) if not Path(bin_path).is_absolute() else bin_path
    allow = list(spec.get("manifest_allow", []))
    repo_root = Path(__file__).resolve().parents[2]
    check_ok = False
    run_ok = False
    output_ok = False
    out = ""
    err = ""

    with tempfile.TemporaryDirectory(prefix=f"vard-bench-{path.stem}-") as tmp:
        tmp_dir = Path(tmp)
        write_task_manifest(tmp_dir, allow)
        for rel in spec.get("stage_files", []):
            src_asset = repo_root / rel
            if src_asset.is_file():
                dst = tmp_dir / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_asset, dst)

        staged = tmp_dir / path.name
        shutil.copy2(path, staged)

        chk = subprocess.run(
            [resolved_bin, "check", "--json", str(staged)],
            capture_output=True,
            text=True,
            cwd=tmp_dir,
        )
        check_ok = chk.returncode == 0

        if check_ok:
            mock = spec.get("mock_http")
            if mock:
                server, port = start_mock_server(mock["path"], mock["json"])
                try:
                    # Scope mock run strictly to loopback IP
                    mock_allow = [
                        "net:127.0.0.1" if item == "net" else item for item in allow
                    ]
                    write_task_manifest(tmp_dir, mock_allow)
                    src = path.read_text(encoding="utf-8").replace(
                        mock["replace_host"], f"http://127.0.0.1:{port}"
                    )
                    staged_run = tmp_dir / f"run_{path.name}"
                    staged_run.write_text(src, encoding="utf-8")
                    try:
                        run = subprocess.run(
                            [resolved_bin, "run", str(staged_run)],
                            capture_output=True,
                            text=True,
                            timeout=5,
                            cwd=tmp_dir,
                        )
                        run_ok = run.returncode == 0
                        out = run.stdout.strip()
                        err = run.stderr.strip()
                    except subprocess.TimeoutExpired:
                        run_ok = False
                        out = ""
                        err = "timed out after 5s"
                finally:
                    server.shutdown()
                    server.server_close()
            else:
                env = os.environ.copy()
                env.pop("API_URL", None)
                try:
                    run = subprocess.run(
                        [resolved_bin, "run", str(staged)],
                        capture_output=True,
                        text=True,
                        timeout=5,
                        env=env,
                        cwd=tmp_dir,
                    )
                    run_ok = run.returncode == 0
                    out = run.stdout.strip()
                    err = run.stderr.strip()
                except subprocess.TimeoutExpired:
                    run_ok = False
                    out = ""
                    err = "timed out after 5s"

            if run_ok:
                output_ok, mismatch = verify_output(out, spec)
                if not output_ok:
                    err = mismatch
        else:
            err = chk.stderr.strip() or chk.stdout.strip()

    passed = check_ok and run_ok and output_ok
    result = {
        "task": path.name,
        "check_pass": check_ok,
        "run_pass": run_ok,
        "output_pass": output_ok,
        "stdout": out,
    }
    if err and not passed:
        result["error"] = err
    return result


def run_toml_task(path: Path, spec: dict) -> dict:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        ok = "package" in data and "dependencies" in data
        err = ""
        if ok and "expected_dependencies" in spec:
            deps = data["dependencies"]
            for pkg, expected_allow in spec["expected_dependencies"].items():
                if pkg not in deps:
                    ok = False
                    err = f"missing dependency '{pkg}'"
                    break
                actual = deps[pkg].get("allow", []) if isinstance(deps[pkg], dict) else []
                if actual != expected_allow:
                    ok = False
                    err = f"dependency '{pkg}' allow mismatch: expected {expected_allow!r}, got {actual!r}"
                    break
        out = "TOML validated" if ok else err
    except Exception as exc:
        ok = False
        out = str(exc)
    return {
        "task": path.name,
        "check_pass": ok,
        "run_pass": ok,
        "output_pass": ok,
        "stdout": out,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--solutions", default="benchmarks/ai_tasks/solutions")
    ap.add_argument("--tasks", default="benchmarks/ai_tasks/tasks.json")
    ap.add_argument("--bin", default="target/debug/vard")
    ap.add_argument("--out", default="benchmarks/ai_tasks/results.json")
    args = ap.parse_args()

    sol_dir = Path(args.solutions)
    if not sol_dir.is_dir():
        print(f"Solutions directory not found: {sol_dir}", file=sys.stderr)
        return 1

    specs = load_task_specs(Path(args.tasks))
    results = []
    for path in sorted(sol_dir.iterdir()):
        spec = specs.get(path.stem, {})
        if path.suffix == ".vd":
            results.append(run_vd_task(path, args.bin, spec))
        elif path.suffix == ".toml":
            results.append(run_toml_task(path, spec))

    if not results:
        print(f"No .vd or .toml solution files found in: {sol_dir}", file=sys.stderr)
        return 1

    passed = sum(
        1 for r in results if r["check_pass"] and r["run_pass"] and r["output_pass"]
    )
    report = {"passed": passed, "total": len(results), "results": results}
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Layer 5 AI Benchmark: {passed}/{len(results)} passed -> {args.out}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
