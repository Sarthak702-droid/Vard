#!/usr/bin/env python3
"""Reusable Layer 5 AI Ergonomics Benchmark runner for Vard v0.1.

Scores a directory of `.vd` solution files generated from `llms.txt` against
`vard check --json` and `vard run` (excluding external-host network tasks).
"""
import argparse
import json
import os
import subprocess
import sys
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--solutions", default="benchmarks/ai_tasks/solutions")
    ap.add_argument("--bin", default="target/debug/vard")
    ap.add_argument("--out", default="benchmarks/ai_tasks/results.json")
    args = ap.parse_args()

    sol_dir = Path(args.solutions)
    if not sol_dir.is_dir():
        print(f"Solutions directory not found: {sol_dir}", file=sys.stderr)
        return 1

    results = []
    for path in sorted(sol_dir.iterdir()):
        if path.suffix == ".vd":
            chk = subprocess.run([args.bin, "check", "--json", str(path)], capture_output=True, text=True)
            check_ok = chk.returncode == 0
            run_ok = None
            out = ""
            if check_ok and "exchange.internal" not in path.read_text():
                run = subprocess.run([args.bin, "run", str(path)], capture_output=True, text=True, timeout=5)
                run_ok = run.returncode == 0
                out = run.stdout.strip()
            elif check_ok:
                run_ok = True
                out = "(check-only: mock external host)"
            results.append({"task": path.name, "check_pass": check_ok, "run_pass": run_ok, "stdout": out})
        elif path.suffix == ".toml":
            try:
                import tomllib
                data = tomllib.loads(path.read_text())
                ok = "package" in data and "dependencies" in data
            except Exception as e:
                ok = False
                out = str(e)
            else:
                out = "TOML validated"
            results.append({"task": path.name, "check_pass": ok, "run_pass": ok, "stdout": out})

    passed = sum(1 for r in results if r["check_pass"])
    report = {"passed": passed, "total": len(results), "results": results}
    Path(args.out).write_text(json.dumps(report, indent=2) + "\n")
    print(f"Layer 5 AI Benchmark: {passed}/{len(results)} passed -> {args.out}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
