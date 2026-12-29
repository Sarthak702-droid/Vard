# Vard for Visual Studio Code

Language support for **Vard (`.vd`)** — the zero-trust, fault-isolated programming language with compile-time capabilities, taint-tracked `Secret`s, and isolated `cell` fault domains.

## Features

- **Syntax Highlighting** — keywords, capability gates (`needs`, `allow`, `cell`, `timeout`, `retry`, `fuel`), scoped capabilities (`net:api.stripe.com`, `files.read`, `files.write`, `env`), `Secret` & stdlib modules, durations, string interpolation, and operators.
- **LSP Diagnostics & Quick Fixes** — real-time type, capability, and policy diagnostics via `vard lsp`, with one-click quick fixes.
- **Hover & Completions** — documentation on capability keywords/types and dot/bracket-triggered completions.
- **Document Formatting** — formats `.vd` files with `vard fmt` (4-space Vard style).
- **Security Audit & Commands** — run `Vard: Audit Security Nutrition Label`, `Vard: Run Current File`, `Vard: Check Current File`, `Vard: Apply Quick Fixes`, `Vard: Run Tests`, and `Vard: New Project` directly from the editor title bar, context menu, or Command Palette.
- **Snippets** — `main`, `fn`, `fnn`, `cell`, `when`, `whenr`, `record`, `choice`, `imp`, `secenv`, `httpget`, `ife`, `for`.
- **Smart CLI Discovery** — automatically finds `vard` on `PATH`, `~/.vard/bin/vard`, or `~/.cargo/bin/vard` (and prompts with install instructions if missing).

## Prerequisites

Install the `vard` CLI:

```sh
# macOS & Linux (prebuilt binary, SHA-256 verified)
curl -fsSL https://raw.githubusercontent.com/Sarthak702-droid/Vard/main/install.sh | sh

# Windows PowerShell (prebuilt binary, SHA-256 verified)
irm https://raw.githubusercontent.com/Sarthak702-droid/Vard/main/install.ps1 | iex

# Or build from source with Cargo
cargo install --git https://github.com/Sarthak702-droid/Vard.git --locked
```

## Settings

| Setting | Default | Description |
| :--- | :--- | :--- |
| `vard.serverPath` | `"vard"` | Path to the `vard` CLI binary (auto-checks `~/.vard/bin` and `~/.cargo/bin`). |
| `vard.enableLsp` | `true` | Enable or disable the `vard lsp` language server client. |
| `vard.allowAll` | `false` | Unsafe opt-in: pass `--allow-all` for standalone `.vd` files without `vard.toml`. |
| `vard.auditLogPath` | `""` | Optional `--audit-log <path>` passed to `vard run`. |
| `vard.trace.server` | `"off"` | Trace JSON-RPC traffic in the **Vard** output channel. |

## Local Development & Packaging

```sh
# Package a .vsix locally
cd editor/vscode
npx --yes @vscode/vsce package

# Install locally
code --install-extension vard-lang-0.1.0.vsix
```
