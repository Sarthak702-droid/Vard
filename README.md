<p align="center">
  <img src="assets/vard-logo.png" alt="Vard Logo" width="240" />
</p>

<h1 align="center">Vard (<code>.vd</code>)</h1>

<p align="center">
  <strong>Zero-trust, fault-isolated programming that feels like wearing glasses.</strong>
</p>

<p align="center">
  Compile-time capability security · Zero-leak <code>Secret</code> taint tracking · Isolated Cell fault domains · Batteries-included pure-Rust stdlib · Single Rust binary
</p>

---

## Why Vard?

Modern application ecosystems face three systemic flaws:

1. **Ambient Authority & Supply-Chain Attacks:** Every imported package inherits full access to `.env`, the filesystem, and outbound sockets. In Vard, no function or dependency can touch `net`, `files.read`, `files.write`, or `env` unless explicitly declared in both code (`needs` / `allow [...]`) and `vard.toml`.
2. **Accidental Credential Leaks:** Even with permissions, a single `print(header)` or log line leaks API keys forever. Vard ships a built-in taint-tracked **`Secret`** type that auto-redacts to `[REDACTED]` in stdout, interpolation, logs, and JSON — while transparently injecting raw credentials only on the outbound HTTP wire and stripping them on cross-origin redirects.
3. **Cascading Crashes:** An uncaught panic in a plugin or worker can take down an entire server. Vard isolates risky work into lightweight **Cells** — isolated worker threads with zero shared mutable state, panic containment, cooperative timeouts, fuel budgets, and automatic retries.

## Killer Features

- **Zero-Leak `Secret` Taint Tracking (`std.secret`):** `secret.from_env("API_KEY")`, `secret.bearer(tok)`, automatic `[REDACTED]` everywhere, taint propagation across `+`, and safe wire-only injection in `http.*` (stripped on cross-origin redirects).
- **20-Module Batteries-Included Standard Library (`vard stdlib`):** Pure-Rust, zero-extra-dependency modules inspired by Python & Deno: `crypto` (FIPS 180-4 SHA-256, HMAC-SHA256, CSPRNG tokens), `base64`, `regex` (**ReDoS-proof linear-time Thompson NFA**), `csv`, `json`, `toml`, `url`, `path`, `text`, `collections`, `time`, `math`, `rand`, `uuid`, `log`, `assert`, `secret`, `http`, `files`/`fs`, `env`.
- **Real Module System (`import`):** Import stdlib modules (`import std.crypto`) and local `.vd` modules (`import "./helpers.vd"`) with diamond deduplication, circular import detection (`E0404`), and path-traversal blocking (`E0403`).
- **Static Security Audit (`vard audit`):** Computes a Security Nutrition Label, transitive capability call graph, isolated Cell map, secret sources/reveals, and least-privilege over-privilege warnings.
- **Runtime Permission Audit Log (`--audit-log`):** `vard run --audit-log audit.jsonl app.vd` logs every runtime capability access & decision as structured JSONL (Deno-style compliance observability).

## 5-Stage Compiler Pipeline

```text
Source (.vd) + Local Imports (src/modules.rs)
   │
   ▼
Stage 1: Lexer       (src/lexer.rs)     — INDENT/DEDENT, string interpolation, durations, spans
   │
   ▼
Stage 2: Parser      (src/parser.rs)    — Recursive-descent + Pratt parser → immutable AST
   │
   ▼
Stage 3: Checker     (src/checker.rs)   — Bidirectional types, Secret, exhaustive `when`, capability graph, vard.toml policy
   │
   ▼
Stage 4: VIR         (src/vir.rs)       — Constant folding, dead-code pruning, effect-boundary metadata
   │
   ▼
Stage 5: Runtime     (src/runtime.rs)   — Tree-walk VIR interpreter + stdlib + isolated Cell threads & AuditLogger
```

## Quick Start

```bash
# Build & install locally
cargo build --release

# Browse the built-in standard library (or inspect a module)
cargo run -- stdlib
cargo run -- stdlib crypto

# Audit capabilities, secret flows & least-privilege drift
cargo run -- audit examples/11_stdlib_and_secrets.vd

# Run the stdlib & zero-leak secret showcase
cargo run -- run examples/11_stdlib_and_secrets.vd
cargo run -- run examples/12_modules_and_tests.vd

# Record every runtime capability decision to JSONL
cargo run -- run --audit-log audit.jsonl examples/07_files_and_env.vd

# Verify types & capabilities (or emit JSON-lines for AI agents)
cargo run -- check examples/
cargo run -- check --json examples/05_capabilities_pure_vs_effectful.vd

# Auto-apply remediation fixes & format
cargo run -- fix path/to/file.vd
cargo run -- fmt examples/

# Run the complete test suite
cargo test
```

## Language Snapshot

```vd
import std.secret
import std.http
import std.log

fn fetch_profile() -> Text needs [net, env]:
    api_key = secret.from_env("API_KEY") or secret.wrap("dev-key")
    auth = secret.bearer(api_key)
    log.info("querying profile", {"auth": auth})   # auto-redacted as [REDACTED]
    res = http.get("https://api.example.com/me", {"Authorization": auth})
    res.text
```

## Security Nutrition Labels (`vard.toml`)

```toml
[package]
name = "payment_gateway"
version = "0.1.0"
vard_version = "0.1.0"

[capabilities]
allow = ["net:api.stripe.com", "env:STRIPE_*", "files.read:./data"]
deny = ["env:AWS_*", "net:169.254.169.254"]  # always overrides `allow`

[dependencies]
date_kit = { version = "1.2.0", allow = [] }
stripe_sdk = { version = "3.4.1", allow = ["net:api.stripe.com"] }
```


## Hardened Runtime Firewall (`src/security.rs`)

Vard enforces defense-in-depth by default so real-world exploit classes fail closed:
- **Zero memory corruption / no C `longjmp()` UAF:** Pure safe Rust VM with isolated `cell` worker threads.
- **Anti-SSRF & DNS rebinding firewall:** Only `http://`/`https://` allowed; blocks decimal/octal/hex/shortened IPs (`2130706433`, `0177.0.0.1`, `0x7f000001`, `127.1`), IPv4-mapped IPv6, zone IDs, cloud metadata (`169.254.169.254`, `metadata.google.internal`), userinfo `@`, backslash `\`, CRLF header/URL injection, disallowed HTTP methods, and private DNS resolutions. Uses **`HardenedDnsResolver`** (`ureq::Resolver`) for connect-time DNS IP-pinning (closing TOCTOU rebinding windows).
- **Strict cross-origin redirect stripping:** Strips `Authorization`, `Cookie`, and `Secret`-tainted headers on **scheme, host, or port** change (including HTTPS→HTTP downgrades).
- **Dynamic `SecretVault` egress scrubber:** Preserves `Secret` taint across `base64`/`hex` transforms and scrubs raw, Base64, Base64-URL, Hex, and URL-encoded forms from `print`, `terminal.*`, `log.*`, and `cell` `Broken` error messages.
- **Explicit `deny` + scoped `env:<KEY>` rules:** `[capabilities] deny` always overrides `allow`; `env.keys()` filters out disallowed keys.
- **Atomic writes & symlink/confusable guards:** `files.write`/`write_json` use temp-file + `sync_all()` + atomic rename; blocks symlink targets, null bytes (`\0`), and Unicode confusable path separators.
- **Anti-bomb limits:** Parser nesting depth (128), JSON/TOML depth (64) & size (4 MB), string `.repeat()` byte cap (4 MB), HTTP request/response caps, and `cell` memory accounting on string/list growth.

- **Static SSRF & policy auditing:** `vard audit <file> [--json]` flags metadata/obfuscated/non-http URLs (`[SSRF]`), plaintext `http://` (`[TRANSPORT]`), dynamic URLs (`[DYNAMIC_URL]`), unscoped `net`/`env`/`files.*` rules, and `deny`-shadowed `allow` rules.
- **Fuzzing harness:** `fuzz/` provides 5 `cargo-fuzz` targets (`fuzz_parser`, `fuzz_json_toml`, `fuzz_url_ssrf`, `fuzz_regex`, `fuzz_manifest`) alongside the deterministic in-tree `red_team_deterministic_fuzz_smoke` test.

## Brand Identity & Color System

See [`docs/brand.md`](docs/brand.md) for the full logo usage & color tokens:
- **Raster Logo:** [`assets/vard-logo.png`](assets/vard-logo.png)
- **Vector SVG:** [`assets/vard-logo.svg`](assets/vard-logo.svg)
- **Palette:** `#0E1014` Deep Obsidian Charcoal · `#F4F5F7` Titanium · `#9AA3B0` Cool Silver · `#FF5A1F` Vermilion Capability Gate · `#10B981` Emerald · `#EF4444` Signal Crimson · `#F59E0B` Warm Amber

## Repository Map

| Path | Description |
| :--- | :--- |
| `src/` | Rust compiler pipeline, VIR optimizer, Cell runtime, manifest arbiter, formatter, CLI |
| `src/stdlib/` | 20-module pure-Rust standard library (crypto, regex, csv, toml, url, path, text, collections, time, math, rand, uuid) |
| `src/modules.rs` | Local `.vd` module loader with diamond dedup, cycle detection (`E0404`), and traversal guards |
| `src/audit.rs` | Static security nutrition label analyzer (`vard audit`) & runtime JSONL `AuditLogger` |
| `examples/` | 12 idiomatic `.vd` programs covering core features, stdlib, secrets, modules & AI sandboxing |
| `tests/` | Verification suites (`insta` snapshots, negative security, cell isolation, golden fixtures, CLI, stdlib & killer features) |
| `benchmarks/ai_tasks/` | Layer 5 AI ergonomics benchmark tasks targeting `llms.txt` |
| `llms.txt` | Prompt-optimized single-file Vard v0.1 language reference |
| `grammar.ebnf` | Formal EBNF grammar specification |
| `editor/vard.tmLanguage.json` | TextMate syntax highlighting grammar |
| `assets/` | Extracted & cleaned Vard logo PNG and vector SVG |
| `docs/brand.md` | Brand identity, logo & color palette |
