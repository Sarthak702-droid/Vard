<p align="center">
  <img src="assets/vard-logo.png" alt="Vard Logo" width="240" />
</p>

<h1 align="center">Vard (<code>.vd</code>)</h1>

<p align="center">
  <strong>Zero-trust, fault-isolated programming that feels like wearing glasses.</strong>
</p>

<p align="center">
  Compile-time capability security · Isolated Cell fault domains · Indentation-based ergonomics · Single Rust binary
</p>

---

## Why Vard?

Modern application ecosystems face two systemic flaws:

1. **Ambient Authority & Supply-Chain Attacks:** Every imported package inherits full access to `.env`, the filesystem, and outbound sockets. In Vard, no function or dependency can touch `net`, `files.read`, `files.write`, or `env` unless explicitly declared in both code (`needs` / `allow [...]`) and `vard.toml`.
2. **Cascading Crashes:** An uncaught panic in a plugin or worker can take down an entire server. Vard isolates risky work into lightweight **Cells** — isolated worker threads with zero shared mutable state, panic containment, cooperative timeouts, fuel budgets, and automatic retries.

## 5-Stage Compiler Pipeline

```text
Source (.vd)
   │
   ▼
Stage 1: Lexer       (src/lexer.rs)     — INDENT/DEDENT, string interpolation, durations, spans
   │
   ▼
Stage 2: Parser      (src/parser.rs)    — Recursive-descent + Pratt parser → immutable AST
   │
   ▼
Stage 3: Checker     (src/checker.rs)   — Bidirectional types, exhaustive `when`, capability graph, vard.toml policy
   │
   ▼
Stage 4: VIR         (src/vir.rs)       — Constant folding, dead-code pruning, effect-boundary metadata
   │
   ▼
Stage 5: Runtime     (src/runtime.rs)   — Tree-walk VIR interpreter + isolated Cell threads & arbiter
```

## Quick Start

```bash
# Build & install locally
cargo build --release

# Scaffold a new project
cargo run -- new my_gateway

# Verify types & capabilities (or emit JSON-lines for AI agents)
cargo run -- check examples/
cargo run -- check --json examples/05_capabilities_pure_vs_effectful.vd

# Auto-apply remediation fixes (e.g. missing `needs` clauses)
cargo run -- fix path/to/file.vd

# Format .vd source files to 4-space Vard style
cargo run -- fmt examples/

# Run a program
cargo run -- run examples/03_records_and_choices.vd
cargo run -- run examples/06_cells_and_recovery.vd

# Run the complete 5-layer test suite (snapshots, negative security, cell isolation, golden fixtures, CLI)
INSTA_UPDATE=always cargo test --test snapshots_test  # first time if snapshots aren't accepted
cargo test
```

## Language Snapshot

```vd
record RepoInfo:
    name: Text
    stars: Int

fn query_stars(slug: Text) -> Int needs net:
    res = net.get("https://api.github.com/repos/{slug}")
    res.json.get_int("stargazers_count")

fn main():
    target = "vard-lang/vard"
    job = cell allow [net], timeout 3s, retry 1:
        query_stars(target)

    when job:
        Ok(count):
            repo = RepoInfo(name: target, stars: count)
            terminal.print("Repository {repo.name} holds {repo.stars} stars.")
        Broken(err):
            terminal.print("Failed to query metrics for {target}: {err.message}")
```

## Security Nutrition Labels (`vard.toml`)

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

## Brand Identity & Color System

See [`docs/brand.md`](docs/brand.md) for the full logo usage & color tokens:
- **Raster Logo:** [`assets/vard-logo.png`](assets/vard-logo.png)
- **Vector SVG:** [`assets/vard-logo.svg`](assets/vard-logo.svg)
- **Palette:** `#0E1014` Deep Obsidian Charcoal · `#F4F5F7` Titanium · `#9AA3B0` Cool Silver · `#FF5A1F` Vermilion Capability Gate · `#10B981` Emerald · `#EF4444` Signal Crimson · `#F59E0B` Warm Amber

## Repository Map

| Path | Description |
| :--- | :--- |
| `src/` | Rust compiler pipeline, VIR optimizer, Cell runtime, manifest arbiter, formatter, CLI |
| `examples/` | 10 idiomatic `.vd` programs covering core features & AI sandboxing |
| `tests/` | Layers 1–4 verification (`insta` snapshots, negative security, cell isolation, golden fixtures, CLI) |
| `benchmarks/ai_tasks/` | Layer 5 AI ergonomics benchmark tasks targeting `llms.txt` |
| `llms.txt` | Prompt-optimized single-file Vard v0.1 language reference |
| `grammar.ebnf` | Formal EBNF grammar specification |
| `editor/vard.tmLanguage.json` | TextMate syntax highlighting grammar |
| `assets/` | Extracted & cleaned Vard logo PNG and vector SVG |
| `docs/brand.md` | Brand identity, logo & color palette |
