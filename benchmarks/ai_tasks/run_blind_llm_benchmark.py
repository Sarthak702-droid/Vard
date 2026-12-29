#!/usr/bin/env python3
"""Blind external LLM benchmark runner for Vard v0.1.

Evaluates external LLMs given ONLY `llms.txt` and `benchmarks/ai_tasks/tasks.json`
(with zero access to the repository, existing solutions, or compiler source code).

Measures:
  1. First-pass `vard check --json` compile rate
  2. First-pass full pass rate (check + run + exact output)
  3. Recovery rate when feeding `vard check --json` diagnostics back to the model
     (up to `--max-retries` repair rounds)

Supported backends:
  - `opencode:<provider/model>` (`opencode run --archived -m <model>` in isolated temp dir)
  - `ollama:<model>` (local Ollama HTTP API at http://127.0.0.1:11434)
  - `claude:<model-or-default>` (`claude -p --tools "" --no-session-persistence`)
  - `codex:<model-or-default>` (`codex exec --skip-git-repo-check --sandbox read-only`)
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_benchmark as base_bench  # noqa: E402


TASK_OUTPUT_HINTS = {
    "01_pure_fee_calc": "Print exactly: `fee=<value>` (expected output: `fee=6.25`).",
    "02_default_greeting": "In `main()`, print `greet(\"Vard\")` then `greet(\"Vard\", formal: true)` (or equivalent two lines: `Hi Vard` and `Welcome, Vard.`).",
    "03_record_optional_fallback": "In `main()`, create a `User` with `email: none` and print `user.email or \"unassigned@internal.corp\"`.",
    "04_choice_exhaustive_match": "In `main()`, print the matched results for `Pending`, `Paid(receipt_id: \"100\")`, and `Failed(reason: \"declined\")` -> exact lines: `pending`, `paid #100`, `failed: declined`.",
    "05_net_capability_cell": "Request `https://api.exchange.internal/v1/EUR` using `net.get`, parse `.json.get_float(\"rate\")`, and in `main()` print `rate={rate}`.",
    "06_env_lookup_fallback": "In `main()`, look up `API_URL` via `env.get(\"API_URL\")` falling back to `http://localhost:8080`, and print `api={url}`.",
    "07_files_read_guard": "In `main()`, call `load_config(\"llms.txt\")` inside `cell allow [files.read]:` and print `len={content.len()}`.",
    "08_panic_recovery_cell": "In `main()`, print `kind={err.kind} attempts={err.attempts}` in the `Broken(err):` arm.",
    "09_loop_sum_mutable": "Use `[10, 20, 30, 40]` so the sum is 100 and print `sum={total}`.",
    "10_manifest_host_scope": "Output ONLY valid TOML with `[package]` (`name`, `version`, `vard_version`) and `[dependencies]` entries for `date_kit` and `stripe_sdk`.",
}


def strip_thinking_and_fences(text: str) -> str:
    """Extracts code from a model response without altering code semantics."""
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()
    matches = re.findall(r"```(?:[a-zA-Z0-9_-]*)\s*\n(.*?)```", text, flags=re.DOTALL)
    if matches:
        return matches[-1].rstrip() + "\n"
    return text.strip() + "\n"


def build_initial_prompt(llms_txt: str, task: dict) -> str:
    tid = task["id"]
    ext = ".toml" if tid.endswith("toml") or "manifest" in tid else ".vd"
    hint = TASK_OUTPUT_HINTS.get(tid, "")
    return (
        "You are taking a blind coding test in a brand-new programming language called Vard v0.1.\n"
        "You ONLY have the following language reference (`llms.txt`). Do NOT use any external tools or files.\n\n"
        "=== BEGIN llms.txt ===\n"
        f"{llms_txt.strip()}\n"
        "=== END llms.txt ===\n\n"
        f"TASK ({tid}, target file: `{tid}{ext}`):\n"
        f"{task['prompt']}\n"
        f"{hint}\n\n"
        f"Return ONLY the complete `{ext}` source file inside a single fenced code block (no explanation before or after)."
    )


def build_retry_prompt(prev_code: str, error_text: str, ext: str) -> str:
    return (
        "Your previous Vard solution failed validation/execution.\n\n"
        f"Previous `{ext}` file:\n```{ext.lstrip('.')}\n{prev_code.strip()}\n```\n\n"
        "Exact compiler diagnostic JSON / runtime output:\n"
        f"```\n{error_text.strip()[:3000]}\n```\n\n"
        f"Fix the error using ONLY the Vard v0.1 rules from `llms.txt`. "
        f"Return ONLY the corrected complete `{ext}` file inside a single fenced code block."
    )


def call_ollama(model: str, prompt: str, timeout_s: int) -> str:
    payload = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "stream": False,
        "think": False,
        "options": {"temperature": 0.0, "num_predict": 1024},
    }
    req = urllib.request.Request(
        "http://127.0.0.1:11434/api/chat",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data.get("message", {}).get("content", "")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Ollama HTTP {exc.code}: {body[:200]}") from exc


def call_claude(model: str, prompt: str, timeout_s: int) -> str:
    cmd = ["claude", "-p", "--tools", "", "--no-session-persistence"]
    if model and model != "default":
        cmd.extend(["--model", model])
    with tempfile.TemporaryDirectory(prefix="vard-blind-claude-") as tmp:
        proc = subprocess.run(
            cmd,
            input=prompt,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            cwd=tmp,
        )
    if proc.returncode != 0:
        raise RuntimeError(f"claude exit {proc.returncode}: {(proc.stderr or proc.stdout).strip()[:300]}")
    return proc.stdout


def call_codex(model: str, prompt: str, timeout_s: int) -> str:
    with tempfile.TemporaryDirectory(prefix="vard-blind-codex-") as tmp:
        out_file = Path(tmp) / "last_msg.txt"
        cmd = [
            "codex",
            "exec",
            "--skip-git-repo-check",
            "--sandbox",
            "read-only",
            "--color",
            "never",
            "-C",
            tmp,
            "-o",
            str(out_file),
        ]
        if model and model != "default":
            cmd.extend(["-m", model])
        cmd.append("-")
        proc = subprocess.run(
            cmd,
            input=prompt,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            cwd=tmp,
        )
        if out_file.is_file() and out_file.read_text(encoding="utf-8").strip():
            return out_file.read_text(encoding="utf-8")
        if proc.returncode != 0:
            raise RuntimeError(f"codex exit {proc.returncode}: {(proc.stderr or proc.stdout).strip()[:300]}")
        return proc.stdout


def call_opencode(model: str, prompt: str, timeout_s: int) -> str:
    # Run in an isolated empty temp directory with stdin=/dev/null so the model is truly blind.
    with tempfile.TemporaryDirectory(prefix="vard-blind-opencode-") as tmp:
        cmd = [
            "opencode",
            "run",
            "--archived",
            "-m",
            model,
            prompt,
        ]
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            cwd=tmp,
        )
    if proc.returncode != 0:
        raise RuntimeError(f"opencode exit {proc.returncode}: {(proc.stderr or proc.stdout).strip()[:300]}")
    # Strip the leading opencode header line like "> build · model-name"
    lines = proc.stdout.splitlines()
    if lines and lines[0].lstrip().startswith("> "):
        lines = lines[1:]
    return "\n".join(lines).strip()


def call_model(spec: str, prompt: str, timeout_s: int) -> str:
    provider, _, model = spec.partition(":")
    model = model or "default"
    if provider == "ollama":
        return call_ollama(model, prompt, timeout_s)
    if provider == "opencode":
        return call_opencode(model, prompt, timeout_s)
    if provider == "claude":
        return call_claude(model, prompt, timeout_s)
    if provider == "codex":
        return call_codex(model, prompt, timeout_s)
    raise ValueError(f"Unsupported provider '{provider}' in '{spec}'")


def evaluate_code(code: str, task: dict, bin_path: str) -> dict:
    tid = task["id"]
    ext = ".toml" if "manifest" in tid else ".vd"
    with tempfile.TemporaryDirectory(prefix=f"vard-eval-{tid}-") as tmp:
        fpath = Path(tmp) / f"{tid}{ext}"
        fpath.write_text(code, encoding="utf-8")
        if ext == ".toml":
            return base_bench.run_toml_task(fpath, task)
        # Ensure relative paths like "llms.txt" resolve by copying llms.txt into cwd?
        # run_vd_task runs in current working directory (repo root), so "llms.txt" exists.
        return base_bench.run_vd_task(fpath, bin_path, task)


def extract_error_codes(error_text: str) -> list[str]:
    return sorted(set(re.findall(r"\bE0[1-5][0-9]{2}\b", error_text or "")))


def run_for_model(
    model_spec: str,
    llms_txt: str,
    tasks: list[dict],
    bin_path: str,
    max_retries: int,
    timeout_s: int,
) -> dict:
    print(f"\n=== Evaluating {model_spec} (blind, max_retries={max_retries}) ===", flush=True)
    task_results = []
    first_pass_check = 0
    first_pass_full = 0
    final_pass_full = 0
    recovered_count = 0
    total_latency_s = 0.0

    for task in tasks:
        tid = task["id"]
        ext = ".toml" if "manifest" in tid else ".vd"
        t0 = time.monotonic()
        prompt = build_initial_prompt(llms_txt, task)
        attempts = []
        passed = False
        first_check_ok = False
        first_full_ok = False
        prev_code = ""
        error_text = ""

        for attempt_idx in range(1, max_retries + 2):
            try:
                raw = call_model(model_spec, prompt, timeout_s)
                code = strip_thinking_and_fences(raw)
                res = evaluate_code(code, task, bin_path)
                ok = bool(res["check_pass"] and res["run_pass"] and res["output_pass"])
                err = res.get("error", "")
                if not res["check_pass"] and not err and ext == ".toml":
                    err = res.get("stdout", "TOML validation failed")
                attempts.append(
                    {
                        "attempt": attempt_idx,
                        "check_pass": res["check_pass"],
                        "run_pass": res["run_pass"],
                        "output_pass": res["output_pass"],
                        "stdout": res.get("stdout", ""),
                        "error_codes": extract_error_codes(err),
                        "error": err[:600] if err else "",
                    }
                )
                if attempt_idx == 1:
                    first_check_ok = bool(res["check_pass"])
                    first_full_ok = ok
                if ok:
                    passed = True
                    break
                prev_code = code
                error_text = err or f"stdout mismatch: {res.get('stdout', '')!r}"
                prompt = build_retry_prompt(prev_code, error_text, ext)
            except Exception as exc:
                attempts.append(
                    {
                        "attempt": attempt_idx,
                        "check_pass": False,
                        "run_pass": False,
                        "output_pass": False,
                        "stdout": "",
                        "error_codes": [],
                        "error": f"harness_error: {exc}",
                    }
                )
                break

        elapsed = round(time.monotonic() - t0, 2)
        total_latency_s += elapsed
        if first_check_ok:
            first_pass_check += 1
        if first_full_ok:
            first_pass_full += 1
        if passed:
            final_pass_full += 1
            if not first_full_ok:
                recovered_count += 1

        status = "PASS(1)" if first_full_ok else ("RECOVERED" if passed else "FAIL")
        codes = attempts[0]["error_codes"] if attempts else []
        print(
            f"  [{status:9s}] {tid} (attempts={len(attempts)}, {elapsed:.1f}s{', codes=' + ','.join(codes) if codes else ''})",
            flush=True,
        )
        task_results.append(
            {
                "task": tid,
                "first_pass_check": first_check_ok,
                "first_pass_full": first_full_ok,
                "final_pass": passed,
                "recovered": bool(passed and not first_full_ok),
                "attempts_used": len(attempts),
                "latency_s": elapsed,
                "attempts": attempts,
            }
        )

    total = len(tasks)
    return {
        "model": model_spec,
        "total_tasks": total,
        "first_pass_check_passed": first_pass_check,
        "first_pass_check_rate": round(first_pass_check / total, 3) if total else 0.0,
        "first_pass_full_passed": first_pass_full,
        "first_pass_full_rate": round(first_pass_full / total, 3) if total else 0.0,
        "recovered_via_diagnostics": recovered_count,
        "final_passed": final_pass_full,
        "final_pass_rate": round(final_pass_full / total, 3) if total else 0.0,
        "total_latency_s": round(total_latency_s, 2),
        "tasks": task_results,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--models",
        nargs="+",
        required=True,
        help="Model specs, e.g. ollama:qwen3:4b claude:default codex:default",
    )
    ap.add_argument("--llms", default="llms.txt")
    ap.add_argument("--tasks", default="benchmarks/ai_tasks/tasks.json")
    ap.add_argument("--bin", default="target/debug/vard")
    ap.add_argument("--max-retries", type=int, default=2)
    ap.add_argument("--timeout", type=int, default=90)
    ap.add_argument("--out", default="benchmarks/ai_tasks/external_llm_results.json")
    args = ap.parse_args()

    llms_txt = (ROOT / args.llms).read_text(encoding="utf-8")
    tasks_data = json.loads((ROOT / args.tasks).read_text(encoding="utf-8"))
    tasks = tasks_data.get("tasks", [])
    bin_path = str((ROOT / args.bin).resolve()) if not Path(args.bin).is_absolute() else args.bin

    model_reports = []
    for spec in args.models:
        model_reports.append(
            run_for_model(spec, llms_txt, tasks, bin_path, args.max_retries, args.timeout)
        )

    out_payload = {
        "benchmark": "vard-v0.1-blind-external-llm",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "reference": args.llms,
        "max_retries": args.max_retries,
        "models": model_reports,
    }
    out_path = ROOT / args.out
    out_path.write_text(json.dumps(out_payload, indent=2) + "\n", encoding="utf-8")
    print(f"\nSaved blind external LLM benchmark report -> {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
