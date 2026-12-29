# Changelog

## 0.1.0

- Complete self-contained TextMate grammar (`syntaxes/vard.tmLanguage.json`) with stdlib modules, `Secret`, `import`, scoped capabilities, durations, and interpolation.
- Hardened stdio LSP client with byte-accurate `Content-Length` framing, `initialized` handshake, full document lifecycle (`didOpen`/`didChange`/`didSave`/`didClose`), completion provider, hover, quick fixes, timeout handling, and auto-restart on config changes.
- Automatic `vard` binary discovery across `PATH`, `~/.vard/bin`, and `~/.cargo/bin` with friendly missing-CLI prompts.
- Document formatting provider backed by `vard fmt`.
- Editor commands and title-bar buttons: Run, Check, Audit Security Nutrition Label, Apply Quick Fixes, Format, Run Tests, New Project, Restart Language Server, and Show Output.
- Idiomatic Vard snippets (`snippets/vard.json`), indentation/folding config, and 256×256 extension icon.
