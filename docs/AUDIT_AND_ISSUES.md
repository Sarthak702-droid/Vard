# Vard v0.1 — Security Audit, Bug Report, Gap Analysis & Prioritized Issues

Date: 2026-12-29  
Scope: Entire Vard workspace (`src/`, `examples/`, `tests/`, `wit/`, `editor/`, `playground/`, `packaging/`, `install.sh`, `benchmarks/`)

---

## 1. Test Execution Summary

| Layer | Suite | Result |
| :--- | :--- | :--- |
| Layer 1 | `tests/snapshots_test.rs` (`insta`) | **3/3 PASS** |
| Layer 2 | `tests/capability_negative.rs` | **9/9 PASS** |
| Layer 3 | `tests/cell_isolation.rs` | **5/5 PASS** |
| Layer 4 | `tests/golden_fixtures.rs` | **1/1 PASS** |
| CLI | `tests/cli_workflow.rs` | **3/3 PASS** |
| Phase 2/3 & Probes | `tests/audit_and_phase2_3.rs` | **7/7 PASS** |
| Live HTTPS | `examples/09_github_stars_mini_app.vd` | **TLS/JSON verified** (upstream `vard-lang/vard` returned 404; Cell caught missing key cleanly) |
| Layer 5 | `benchmarks/ai_tasks/` (10 tasks via `llms.txt`) | **10/10 PASS** (authored in-session from `llms.txt`; blind external LLM eval tracked as P3) |
| Total Automated | `cargo test` | **28/28 PASS, 0 warnings** |

---

## 2. Bugs & Security Findings (Live-Reproduced)

### P0 — Critical

1. **HTTP 302 Redirect SSRF Bypass of `net:<host>` Policy** (`src/runtime.rs`)
   - **Evidence:** With `vard.toml` setting `[capabilities] allow = ["net:localhost"]`, calling `net.get("http://localhost:<port>/start")` followed a `302 Found` redirect to `http://127.0.0.1:<secret_port>/secret` and returned `RESULT=EXFILTRATED_SECRET`.
   - **Root Cause:** `ureq::AgentBuilder` automatically follows redirects without re-checking `CapabilityPolicy::permits_host()` on each redirect `Location` URL.
   - **Fix:** Disable automatic redirects (`redirects(0)`) and manually loop up to a small max-hop count, re-validating every redirect target host against `policy.permits_host()` before issuing the follow-up request.

2. **Infinite Recursion Inside a `cell` Aborts Host Process (`SIGABRT`)** (`src/runtime.rs`)
   - **Evidence:** `fn boom(n: Int) -> Int: boom(n + 1)` inside `cell allow [], timeout 1s:` exited with `rc=-6` (`fatal runtime error: stack overflow, aborting`), killing the host runtime.
   - **Root Cause:** `Vm::call_function` has no `max_call_depth` check, and Rust `catch_unwind` cannot catch OS stack overflow aborts.
   - **Fix:** Enforce a configurable call-depth cap (e.g. `MAX_CALL_DEPTH = 256`) inside `Vm::call_function`, returning `RuntimeError::err("stack_overflow", ...)` cleanly so the Cell evaluates to `Broken(...)`.

### P1 — High

3. **No Filesystem Path Scoping / Traversal Guard (`files.read`, `files.write`)** (`src/manifest.rs`, `src/runtime.rs`)
   - **Evidence:** `files.read("/etc/hostname")` returned `READ_OK_LEN=7` with no directory confinement mechanism.
   - **Fix:** Support scoped directory rules like `files.read:./data` and `files.write:./out` in `CapabilityPolicy`, canonicalize target paths, and reject `..` escapes / symlinks outside allowed roots.

4. **Immutable List/Map Index Mutation Bypasses Immutability** (`src/checker.rs`, `src/runtime.rs`)
   - **Evidence:** `xs = [1, 2, 3]; xs[0] = 99` succeeded and printed `99` even though `xs` was declared immutable.
   - **Root Cause:** `Vm::assign_index` does not check `entry.mutable`, and `Checker::check_stmt` skips mutability verification for `AssignTarget::Index`.
   - **Fix:** Reject index mutation on immutable bindings in both `checker.rs` (`E0303`) and `runtime.rs`.

5. **Unbounded HTTP Response Reads & Missing Per-Cell Memory Cap** (`src/runtime.rs`)
   - **Evidence:** `ureq`'s `into_string()` reads unbounded response bodies; Cells enforce `fuel` and `timeout` but no byte/allocation cap.
   - **Fix:** Cap HTTP body reads (e.g. `Read::take(MAX_BODY_BYTES)`) and add a configurable per-cell response/collection memory budget.

### P2 — Medium

6. **Inconsistent Integer Overflow Semantics (`+` errors, `-`/`*` silently wrap)** (`src/runtime.rs`)
   - **Evidence:** `9223372036854775807 + 1` → `add_err=overflow`, while `9223372036854775807 * 2` → `mul_ok=-2`.
   - **Fix:** Use `checked_sub` and `checked_mul` consistently to match `checked_add`.

7. **Non-Exhaustive `when` Not Enforced on `Int` / `Text` / `Float`** (`src/checker.rs`)
   - **Evidence:** `when 5: 1: terminal.print("one")` passed `vard check` (exit 0) with no `_:` wildcard and fails only at runtime.
   - **Fix:** Require a wildcard `_:` or identifier catch-all arm when matching open scalar types.

8. **Rust Codegen Fails `rustc` on Complex Choices/Records/Default Args** (`src/build_emit.rs`)
   - **Evidence:** `vard build --target rust examples/03_records_and_choices.vd` fails `rustc` with `E0531` / `E0425` (missing `use PaymentStatus::*;`, typed signatures, and record named-argument lowering). Simple numeric functions compile & run cleanly.
   - **Fix:** Emit `use <Choice>::*;`, named-field record construction, and proper inferred Rust parameter/return types.

9. **`vard check` Does Not Automatically Verify `vard.lock` Drift** (`src/cli.rs`)
   - **Root Cause:** `Lockfile::verify_against()` exists in `src/lockfile.rs` and passes unit tests, but `cmd_check` never invokes it when `vard.lock` is present.
   - **Fix:** Run `Lockfile::verify_against()` in `cmd_check` and emit `E0501` / warning on checksum or capability drift.

10. **No Module `import` System for Enforcing Per-Dependency `[dependencies]` Scopes** (`src/parser.rs`, `src/checker.rs`, `src/manifest.rs`)
    - **Fix:** Add `import` declarations and map imported module identities to their `[dependencies.<pkg>.allow]` policy bounds.

11. **VS Code Extension Does Not Connect Directly to `vard lsp` (and LSP Lacks `codeAction` / Incremental Sync)** (`editor/vscode/extension.js`, `src/lsp.rs`)
    - **Fix:** Wire `vscode-languageclient` to spawn `vard lsp`, add `textDocument/codeAction` backed by `SuggestedFix` (`vard fix`), and support incremental `didChange`.

12. **`examples/09_github_stars_mini_app.vd` Targets Non-Existent Repo (`vard-lang/vard` → 404)**
    - **Fix:** Check `res.ok` before `.json.get_int(...)` and point the live example at `Sarthak702-droid/Vard` (or add a fallback message for HTTP errors).

### P3 — Low

13. **Real Browser WASM Interpreter Build, Release Checksums & Cross-Platform CI Verification**
    - `wasm32-unknown-unknown` target is not installed locally; `playground/index.html` currently uses a static JS capability checker preview.
    - `packaging/winget/vard.yaml` has placeholder `REPLACE_WITH_RELEASE_SHA256`.
    - Linux tested; macOS/Windows CI matrix needs a live GitHub Actions run.

14. **Blind External LLM Execution of Layer 5 AI Benchmark**
    - `benchmarks/ai_tasks/results.json` verified 10/10 in-session; run 2–3 external LLMs given only `llms.txt` to measure real first-pass compile rate and `vard check --json` self-recovery rate.

---

## 3. Priority Issues Summary

| # | Priority | Category | Title |
| :- | :---: | :---: | :--- |
| 1 | **P0** | security | Fix HTTP 302 redirect SSRF bypass of `net:<host>` capability policy |
| 2 | **P0** | bug | Prevent infinite recursion inside a `cell` from aborting the host (`SIGABRT`) |
| 3 | **P1** | security | Add filesystem path scoping (`files.read:<dir>`, `files.write:<dir>`) and traversal protection |
| 4 | **P1** | bug | Enforce immutability on list/map index assignment (`xs[0] = ...`) |
| 5 | **P1** | security | Bound HTTP response body reads and enforce per-cell memory limits |
| 6 | **P2** | bug | Use checked arithmetic consistently for `-` and `*` (match `+` overflow error) |
| 7 | **P2** | bug | Require wildcard `_:` arm for `when` matches on open scalar types (`Int`, `Text`, `Float`) |
| 8 | **P2** | enhancement | Complete Rust transpiler for records, choices, named args, and typed signatures |
| 9 | **P2** | enhancement | Wire `vard.lock` drift verification into `vard check` |
| 10 | **P2** | enhancement | Implement module `import` syntax and enforce per-dependency `vard.toml` scopes |
| 11 | **P2** | enhancement | Connect VS Code extension to `vard lsp` and add `codeAction` quick-fixes |
| 12 | **P2** | bug | Handle non-2xx HTTP status in `examples/09_github_stars_mini_app.vd` and use valid repo slug |
| 13 | **P3** | enhancement | Ship real `wasm32` browser playground build, release SHA-256 checksums, and cross-OS CI |
| 14 | **P3** | enhancement | Run blind external LLM benchmark against `llms.txt` and `benchmarks/ai_tasks/` |
