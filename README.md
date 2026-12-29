<p align="center">
  <img src="assets/vard-logo.png" alt="Vard Logo" width="200" />
</p>

<h1 align="center">Vard (<code>.vd</code>)</h1>

<p align="center">
  <strong>Zero-trust, fault-isolated programming that feels like wearing glasses.</strong>
</p>

<p align="center">
  <a href="https://github.com/Sarthak702-droid/Vard/actions/workflows/ci.yml"><img src="https://github.com/Sarthak702-droid/Vard/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/version-0.1.0-FF5A1F?style=flat" alt="Version 0.1.0" />
  <img src="https://img.shields.io/badge/rust-edition%202021-0E1014?style=flat&logo=rust&logoColor=F4F5F7" alt="Rust Edition 2021" />
  <img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-10B981?style=flat" alt="License MIT OR Apache-2.0" />
  <img src="https://img.shields.io/badge/benchmark%20checks-10%2F10-10B981?style=flat" alt="AI Benchmark Check 10/10" />
</p>

<p align="center">
  <a href="#why-vard">Why Vard</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#language-tour">Language Tour</a> ·
  <a href="#security-manifest">Security Manifest</a> ·
  <a href="#cli-reference">CLI</a> ·
  <a href="#tooling--ecosystem">Tooling</a> ·
  <a href="#testing--verification">Testing</a>
</p>

---

**Vard** is a statically typed, indentation-based programming language built in Rust that brings **compile-time capability security** and **isolated fault domains** directly into the language syntax — delivered as a single fast binary.

Any gated side effect (`net`, `files.read`, `files.write`, `env`) must be declared explicitly in code (`needs` / `allow [...]`), and when a valid `vard.toml` defines a `[capabilities]` section, it must also be permitted there. *(Note: if `vard.toml` is missing, invalid, or omits `[capabilities]`, the manifest policy currently defaults to unrestricted — always include a valid `[capabilities]` section for strict deny-by-default enforcement, and audit any nested `vard.toml` files because discovery stops at the nearest `vard.toml` rather than inheriting/intersecting the root policy — if that nearest file is malformed, discovery stops immediately (without falling back to a root manifest) and uses unrestricted policy.)* Risky work and untrusted plugins run inside lightweight **Cells** with zero shared mutable state, panic containment, cooperative timeouts, fuel budgets, and automatic retries.

## Why Vard?

Modern ecosystems suffer from two systemic problems:

1. **Ambient Authority & Supply-Chain Attacks** — In most languages, every imported package silently inherits full access to environment variables, the filesystem, and outbound sockets. In Vard, no function can touch a capability unless it is explicitly declared with `needs` / `allow [...]` — and when a valid `vard.toml` defines `[capabilities]`, approved by the manifest policy as well. The `module_loader` library implements dependency graph loading and strict capability **attenuation** *(library API — not yet wired into `vard check` / `vard run`)*.
2. **Cascading Crashes** — An uncaught panic in a plugin, parser, or worker can bring down an entire process. Vard isolates risky execution inside **Cells** that contain panics, enforce timeouts and fuel budgets, retry on failure (re-running the block **without** rolling back completed side effects, and a timed-out attempt does not wait for an in-flight host call to stop before returning `Broken` or starting a retry — do not treat a timeout as proof that effects have stopped, and use idempotent operations or idempotency keys for effectful calls), and return a typed `Result[T, CellError]` (`Ok` or `Broken`).

| Capability / Property | Typical Scripting Languages | Vard (`.vd`) |
| :--- | :--- | :--- |
| Ambient authority | Full process access by default | Explicit `needs`; deny-by-default with `[capabilities]` in `vard.toml` |
| Dependency scoping | All-or-nothing trust | Manifest `allow = [...]` declarations; `module_loader` attenuation library *(CLI integration pending)* |
| Host / path scoping | Runtime library boilerplate | Declarative `net:api.stripe.com`, `files.read:./data` *(relative file scopes resolve against the process working directory; use absolute paths for cwd-independent rules and OS-level confinement when untrusted actors can modify scoped paths, as path validation and open are not atomic)* |
| Null safety | `null` / `None` runtime errors | No `null`; `T?` optionals + `or` fallback + exhaustive `when` |
| Fault isolation | Shared-memory exceptions | Isolated **Cells** (`timeout`, `retry`, `fuel`, panic recovery) |
| AI agent ergonomics | Unstructured prose errors | JSON-lines diagnostics (`--json`), auto-fix (`vard fix`), `llms.txt` |

## Core Capabilities

Vard v0.1 enforces **four explicit core capabilities** at both compile time and runtime:

| Capability | Operations | Scoped Manifest Form |
| :--- | :--- | :--- |
| `net` | `net.get(url)`, `net.post(url, body)` | `net:api.stripe.com` |
| `files.read` | `files.read(path)`, `files.exists(path)`, `files.list(path)` | `files.read:./data` |
| `files.write` | `files.write(path, content)`, `files.append(path, content)`, `files.delete(path)` | `files.write:./out` |
| `env` | `env.get(key)`, `env.has(key)`, `env.keys()` | `env` |

Pure helpers (`len`, `text`, `int`, `float`, `range`, `json.parse`, `math.*`) require **zero capabilities**. Output helpers (`terminal.print`, `print`) also require no capability, though they do write to stdout/shared output.

## Architecture

Vard compiles and executes `.vd` programs through a clean 5-stage pipeline backed by a manifest arbiter, plus library modules for dependency attenuation (`src/module_loader.rs`) and WASI 0.2/0.3 WIT mediation (`src/wasi_bridge.rs`).

```mermaid
flowchart TD
    SRC["Source (.vd) + vard.toml"] --> S1["Stage 1: Lexer (src/lexer.rs) — INDENT/DEDENT, string interpolation, durations, spans"]
    SRC -.-> MOD["Module Loader (src/module_loader.rs) — Library API; CLI integration pending"]
    S1 --> S2["Stage 2: Parser (src/parser.rs) — Recursive-descent + Pratt parser → immutable AST"]
    S2 --> S3["Stage 3: Checker (src/checker.rs) — Bidirectional types, exhaustive when, capability graph & policy"]
    S3 --> S4["Stage 4: VIR (src/vir.rs) — Constant folding, dead-code pruning, effect-boundary metadata"]
    S4 --> S5["Stage 5: Runtime (src/runtime.rs) — Tree-walk VIR interpreter, isolated Cell threads & arbiter"]
    S4 -.-> EMIT["Emit / Preview (src/build_emit.rs) — VIR JSON bundle or Rust preview transpilation"]
    SRC -.-> WASI["WASI Bridge (src/wasi_bridge.rs & wit/vard.wit) — Library API; host must invoke arbitrate_wit_import"]
```

## Quick Start

### Install

**From Source via Cargo** (works today before the first tagged release):

```bash
cargo install --git https://github.com/Sarthak702-droid/Vard.git --locked
```

**Prebuilt Binary Installers (SHA-256 verified)** — published automatically by `.github/workflows/release.yml` on `v*` tags:

```bash
# macOS & Linux (static musl on Linux x86_64/arm64; native Apple Silicon & Intel on macOS)
curl -fsSL https://raw.githubusercontent.com/Sarthak702-droid/Vard/main/install.sh | sh

# Pin version / skip PATH edits / uninstall
curl -fsSL https://raw.githubusercontent.com/Sarthak702-droid/Vard/main/install.sh | sh -s -- --version v0.1.0
curl -fsSL https://raw.githubusercontent.com/Sarthak702-droid/Vard/main/install.sh | sh -s -- --no-modify-path
curl -fsSL https://raw.githubusercontent.com/Sarthak702-droid/Vard/main/install.sh | sh -s -- --uninstall
```

```powershell
# Windows (PowerShell)
irm https://raw.githubusercontent.com/Sarthak702-droid/Vard/main/install.ps1 | iex

# Uninstall on Windows
$env:VARD_UNINSTALL = "1"; irm https://raw.githubusercontent.com/Sarthak702-droid/Vard/main/install.ps1 | iex
```

**Build from Local Clone** (requires Rust stable toolchain):

```bash
git clone https://github.com/Sarthak702-droid/Vard.git
cd Vard
sh install.sh --from-source
vard --version
```

**Package Managers & Editor:**

- **Homebrew / Winget / Scoop:** templates under [`packaging/`](packaging/) (`vard.rb`, `VardLang.Vard.yaml`, and `vard.json` are rendered with real SHA-256 checksums on every tagged release; see [`packaging/README.md`](packaging/README.md)).
- **cargo-binstall:** configured via `[package.metadata.binstall]` in `Cargo.toml`.
- **VS Code extension:** [`editor/vscode/`](editor/vscode/) (syntax highlighting, LSP diagnostics/hover/completions/quick fixes, formatting, snippets, and security audit commands; `.vsix` attached to each release).

### Your First Vard Project

```bash
# Scaffold a new project with vard.toml and main.vd
vard new my_gateway
cd my_gateway

# Statically check types, capabilities, and (when valid) manifest rules
vard check main.vd

# Run the program
vard run main.vd
```

## Language Tour

### Pure Functions, Records, Choices & Option Fallbacks

Vard uses **4-space indentation** (no braces or semicolons), is **immutable by default** (`var` opts into mutation), has **no `null`**, and uses algebraic `choice` types with exhaustive `when` matching:

```vd
record User:
    id: Int
    username: Text
    email: Text?

choice PaymentStatus:
    Pending
    Paid(receipt_id: Text)
    Failed(reason: Text)

fn calculate_fee(base_amount: Float, rate: Float) -> Float:
    base_amount * rate

fn contact_address(user: User) -> Text:
    user.email or "unassigned@internal.corp"

fn process_payment(status: PaymentStatus) -> Text:
    when status:
        Pending: "Transaction awaiting authorization"
        Paid(receipt_id): "Payment finalized with receipt #{receipt_id}"
        Failed(reason): "Transaction rejected: {reason}"
```

### Compile-Time Capabilities & Fault-Isolated Cells

Effectful functions declare their requirements with `needs`. Calling them inside a `cell` isolates failures with explicit capability bounds, timeouts, retries, and fuel limits.

> **Manifest requirement:** A project created with `vard new` starts with `allow = []`. Before running the example below inside a project with `vard.toml`, add `"net:api.github.com"` to `[capabilities].allow`.

```vd
record RepoInfo:
    name: Text
    stars: Int

fn query_stars(slug: Text) -> Int needs net:
    res = net.get("https://api.github.com/repos/{slug}")
    if not res.ok:
        sys.panic("HTTP {res.status} querying GitHub API")
    res.json.get_int("stargazers_count")

fn main():
    target = "Sarthak702-droid/Vard"
    job = cell allow [net], timeout 3s, retry 1:
        query_stars(target)

    when job:
        Ok(count):
            repo = RepoInfo(name: target, stars: count)
            terminal.print("Repository {repo.name} holds {repo.stars} stars.")
        Broken(err):
            terminal.print("Failed to query metrics for {target}: {err.message}")
```

### Zero-Trust AI Agent Sandbox

Run tool logic with **zero system capabilities** and **cooperative** timeout/fuel limits *(note: timeouts set a cancellation flag and fuel is checked by the interpreter loop, so long-running host calls like `json.parse` are neither preempted mid-call nor memory-bounded by the Cell — validate/bound input size and use OS/process-level limits for untrusted input)*:

```vd
fn run_untrusted_agent_tool(payload: Text) -> Text:
    sandbox = cell allow [], timeout 200ms, retry 0, fuel 50000:
        parsed = json.parse(payload)
        action = parsed.get_text("action")
        "Executed pure tool action: {action}"

    when sandbox:
        Ok(msg): msg
        Broken(err): "AGENT BLOCKED: {err.message}"
```

## Security Manifest

Every Vard project declares its security posture in `vard.toml` — a readable **Security Nutrition Label** enforced statically and at runtime, paired with `vard.lock` (`src/lockfile.rs`) for dependency metadata and capability drift detection. The lockfile digest hashes each dependency's `name@version|allow=...` (not dependency source contents or the project's root `[capabilities].allow`, which requires separate review), and `vard check` compares the stored `sha256` to the manifest-derived digest rather than validating other displayed `vard.lock` fields. Drift is checked by `vard check` (not `vard run`), is skipped when `vard.lock` is absent, and for directory checks only inspects the lockfile resolved from the requested path — so ensure `vard.lock` is present and run `vard check .` inside each project directory before execution:

```toml
[package]
name = "payment_gateway"
version = "0.1.0"
vard_version = "0.1.0"

[capabilities]
allow = ["net:api.stripe.com"]

[dependencies]
date_kit = { version = "1.2.0", allow = [] }
stripe_sdk = { version = "3.4.1", allow = ["net:api.stripe.com"] }
```

Add bounded dependencies while previewing the proposed `--allow` grant as a nutrition label *(note: `vard add` formats the flags you pass rather than inspecting the dependency itself, and regenerates `vard.lock` from the current manifest — run `vard check .` beforehand and review any drift before updating the lockfile)*:

```bash
vard add stripe_sdk --version 3.4.1 --allow net:api.stripe.com
```

## CLI Reference

| Command | Description |
| :--- | :--- |
| `vard new <name>` | Scaffold a new project with `vard.toml` and `main.vd` |
| `vard run <file>` | Parse, verify types & capabilities, lower to VIR, and execute |
| `vard check <path>` | Static verification of types, capabilities, and valid manifests (`--json`, `--emit-tokens`, `--emit-ast`, `--emit-vir`; note: discovery stops at the nearest `vard.toml` and discards a malformed manifest rather than falling back to a parent manifest, leaving policy unrestricted — so validate both TOML syntax and required manifest schema fields such as `[package]` and `[capabilities]` independently before relying on it) |
| `vard fix <file>` | Apply machine-applicable remediation fixes such as missing `needs` clauses (`--dry-run`) |
| `vard fmt <path>` | Format `.vd` source files to canonical 4-space style (`--check` exits non-zero if unformatted) |
| `vard test [path]` | Execute `.vd` test files via `run_captured` (defaults to `./tests`; note that a `cell` returning `Broken` counts as passed unless the file produces a runtime error, and an uncaught `sys.panic` outside a `cell` aborts the remaining test run rather than failing just one file) |
| `vard add <pkg>` | Display the proposed `--allow` grant as a nutrition label and add a bounded dependency to `vard.toml` (`--version`, `--allow`, `--path`, `--yes`) |
| `vard build <file>` | Emit a verified VIR JSON bundle (`--target vir`, default) or Rust preview transpilation (`--target rust`) |
| `vard lsp` | Start the Vard Language Server Protocol endpoint |
| `vard upgrade` | Check for Vard toolchain updates |

> **Note on `--target rust`:** The Rust backend is a **preview transpiler**. When input code uses capability boundaries or cell guarantees that generated Rust does not yet enforce at runtime, `src/build_emit.rs` surfaces explicit warnings.

## Diagnostics & AI-Native Ergonomics

With `vard check --json <path>`, Vard emits deterministic JSON-lines diagnostics for compile, type, and capability checks (note: capability drift emits an `E0501` JSON line on stdout, while load/policy errors — such as an invalid `vard.lock` or unknown capability rule — are written to stderr as plain text):

```json
{"status":"error","code":"E0401","message":"...","location":{"file":"main.vd","line":14,"col":12},"context":"...","remediation":"..."}
```

| Code Range | Stage / Category |
| :--- | :--- |
| `E0101`–`E0105` | Lexer (indentation, unterminated string, invalid char/interpolation/number) |
| `E0201`–`E0205` | Parser (unexpected token, missing block indent, invalid pattern/declaration/cell) |
| `E0301`–`E0308` | Types & semantics (mismatch, undefined symbol, immutable reassign, non-exhaustive `when`, arity, unknown field, return mismatch, duplicate decl) |
| `E0401` | Undeclared capability access (auto-fixable with `vard fix`) |
| `E0402` | Capability denied by `vard.toml` |
| `E0403` | Network host denied by `net:<host>`, denied scoped file path, or suspicious import path |
| `E0405` | Capability not granted to enclosing `cell allow [...]` |
| `E0501` | Lockfile (`vard.lock`) capability drift detected by `vard check` |

- **Single-file AI reference:** Feed [`llms.txt`](llms.txt) directly into an LLM context window for accurate Vard v0.1 code generation.
- **Formal grammar:** [`grammar.ebnf`](grammar.ebnf) documents the complete syntax specification.
- **AI Ergonomics Benchmark:** [`benchmarks/ai_tasks/`](benchmarks/ai_tasks/) verifies 10 representative tasks — currently **10/10 `check_pass`** in [`benchmarks/ai_tasks/results.json`](benchmarks/ai_tasks/results.json) *(measures static runner checks; for example, the TOML task checks for expected sections rather than host-scope enforcement)*.

## Examples

From the repository root, run any example with `vard run examples/<file>.vd` (or check all at once with `vard check examples/`):

| File | What It Demonstrates |
| :--- | :--- |
| [`examples/01_hello.vd`](examples/01_hello.vd) | Minimal entry point and `terminal.print` |
| [`examples/02_variables_and_functions.vd`](examples/02_variables_and_functions.vd) | Immutability, `var`, collections, default args, interpolation |
| [`examples/03_records_and_choices.vd`](examples/03_records_and_choices.vd) | Records, algebraic `choice` types, exhaustive `when` matching |
| [`examples/04_option_fallbacks.vd`](examples/04_option_fallbacks.vd) | Absence of `null`, `T?` optionals, and `or` fallbacks |
| [`examples/05_capabilities_pure_vs_effectful.vd`](examples/05_capabilities_pure_vs_effectful.vd) | Pure functions vs. `needs net` effect boundaries |
| [`examples/06_cells_and_recovery.vd`](examples/06_cells_and_recovery.vd) | Isolated `cell` panic containment, retries, and `Broken(err)` |
| [`examples/07_files_and_env.vd`](examples/07_files_and_env.vd) | Scoped `files.read` and `env` capability checks |
| [`examples/08_collections_and_loops.vd`](examples/08_collections_and_loops.vd) | Lists, loops, and string/collection helpers |
| [`examples/09_github_stars_mini_app.vd`](examples/09_github_stars_mini_app.vd) | Complete 20-line mini-app querying the GitHub API in a `cell` |
| [`examples/10_agent_plugin_sandbox.vd`](examples/10_agent_plugin_sandbox.vd) | Zero-capability AI agent sandbox with cooperative `fuel` & `timeout` caps |

## Tooling & Ecosystem

- **VS Code Extension & LSP ([`editor/vscode/`](editor/vscode/), [`src/lsp.rs`](src/lsp.rs)):**
  Provides TextMate syntax highlighting ([`editor/vard.tmLanguage.json`](editor/vard.tmLanguage.json)), language configuration, workspace-trust gating on `vard.serverPath`, and LSP support for `didOpen`, `didChange`, `didSave`, `didClose`, `hover`, `codeAction`, `completion`, and `publishDiagnostics`.
- **Browser Playground ([`playground/`](playground/)):**
  Runs checks inside a dedicated **Web Worker** (`playground/worker.js`) with a strict Content Security Policy, timeout & stop button, and comment/string-safe capability pills. The `./playground/build_wasm.sh` script compiles the `wasm32-unknown-unknown` library target (it does not currently produce `playground/vard.wasm` with the exports expected by the worker, so the playground uses its built-in static analyzer fallback).
- **WASI 0.2/0.3 Component Contract ([`wit/vard.wit`](wit/vard.wit), [`src/wasi_bridge.rs`](src/wasi_bridge.rs)):**
  Defines `pure-plugin` and `vard-app` WIT worlds plus the `arbitrate_wit_import` library function for deny-by-default evaluation of `net`, `files-read`, `files-write`, and `env` imports *(not called automatically by the tree-walk runtime; host embedders must invoke it and enforce its decision)*.

## Testing & Verification

Vard ships a multi-layer verification suite. GitHub Actions runs **Layers 1–4** and `vard check examples/` across **Ubuntu, macOS, and Windows** ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)); Layer 5 is run locally:

```bash
# Run Layers 1–4 (snapshots, negative security, cell isolation, golden fixtures, CLI, regressions)
cargo test --workspace --locked

# Verify all examples pass static type & capability checking
cargo run -- check examples/

# Run Layer 5 AI ergonomics benchmark (requires Python 3.11+ for `tomllib`)
python3 benchmarks/ai_tasks/run_benchmark.py
```

| Test Suite | Coverage |
| :--- | :--- |
| [`tests/snapshots_test.rs`](tests/snapshots_test.rs) | `insta` snapshots for lexer tokens and AST structures |
| [`tests/capability_negative.rs`](tests/capability_negative.rs) | Compile-time rejection of unauthorized capabilities |
| [`tests/cell_isolation.rs`](tests/cell_isolation.rs) | Panic containment, timeouts, fuel budgets, retry isolation |
| [`tests/golden_fixtures.rs`](tests/golden_fixtures.rs) | End-to-end golden `.vd` program outputs |
| [`tests/cli_workflow.rs`](tests/cli_workflow.rs) | `new`, `check`, `fix`, `fmt`, `run`, `build`, `add` workflows |
| [`tests/security_regressions.rs`](tests/security_regressions.rs) | Security regression tests (SSRF, policy boundaries, escalation) |
| [`tests/audit_and_phase2_3.rs`](tests/audit_and_phase2_3.rs) | Audit fixes, module attenuation, lockfile & WASI bridge tests |
| [`tests/issue_27_tests.rs`](tests/issue_27_tests.rs) | Parser, checker, scaffold, and manifest edge cases |

## Repository Structure

| Path | Description |
| :--- | :--- |
| `src/` | Rust compiler pipeline (lexer, parser, checker, VIR, runtime), module loader, manifest & lockfile, formatter, LSP, CLI, WASI bridge |
| `examples/` | 10 runnable `.vd` programs demonstrating core language and sandboxing patterns |
| `tests/` | Layers 1–4 test suites, snapshots, and golden fixtures |
| `benchmarks/ai_tasks/` | Layer 5 AI ergonomics benchmark tasks, solutions, runner, and results |
| `wit/` | WASI 0.2/0.3 Component Model WIT interface contract (`vard.wit`) |
| `playground/` | CSP-hardened browser playground with Web Worker isolation and WASM build script |
| `editor/` | TextMate grammar and VS Code extension integrating `vard lsp` |
| `packaging/` | Homebrew formula and Winget manifest templates |
| `assets/` & `docs/` | Logo assets (`vard-logo.png`, `vard-logo.svg`), [`docs/brand.md`](docs/brand.md), and [`docs/AUDIT_AND_ISSUES.md`](docs/AUDIT_AND_ISSUES.md) |
| `llms.txt` & `grammar.ebnf` | Prompt-optimized v0.1 language reference and formal EBNF grammar |

## Brand Identity

See [`docs/brand.md`](docs/brand.md) for logo usage and typography guidelines.

| Role | Hex | Usage |
| :--- | :--- | :--- |
| Deep Obsidian Charcoal | `#0E1014` | Primary dark surface & logo ground |
| Titanium | `#F4F5F7` | Primary text & emblem body |
| Cool Silver | `#9AA3B0` | Secondary facet, metadata, borders |
| Vermilion Capability Gate | `#FF5A1F` | Signature accent, `allow` / `needs` highlights |
| Emerald | `#10B981` | Approvals, passing checks, `Ok(...)` |
| Signal Crimson | `#EF4444` | Security violations & denied effects |
| Warm Amber | `#F59E0B` | `Broken(...)` recovery, timeouts, retries |

## Contributing

1. Fork the repository and create a feature branch from `main`.
2. Make your changes and run `cargo test --workspace --locked` and `cargo run -- check examples/`.
3. Check formatting on code you touch with `cargo fmt --all -- --check` and `cargo run -- fmt --check examples/` *(both are currently advisory `continue-on-error: true` checks in CI — avoid reformatting unrelated files)*.
4. Open a pull request describing the change and any security or capability implications.

See [`docs/AUDIT_AND_ISSUES.md`](docs/AUDIT_AND_ISSUES.md) for tracked architecture and hardening items.

## License

Dual-licensed under either **MIT** or **Apache-2.0**, at your option. See [`Cargo.toml`](Cargo.toml).
