# Packaging & Releases

Vard ships prebuilt binaries, editor packages, and package manager manifests automatically via [`.github/workflows/release.yml`](../.github/workflows/release.yml).

## Release Artifacts

Pushing a tag matching `v*` (for example `v0.1.0`, matching `version` in `Cargo.toml`) builds and publishes:

- `vard-x86_64-unknown-linux-gnu.tar.gz`
- `vard-x86_64-unknown-linux-musl.tar.gz` (static, default used by `install.sh` on Linux x86_64)
- `vard-aarch64-unknown-linux-musl.tar.gz` (static, default used by `install.sh` on Linux arm64)
- `vard-aarch64-apple-darwin.tar.gz`
- `vard-x86_64-apple-darwin.tar.gz`
- `vard-x86_64-pc-windows-msvc.zip`
- `vard-lang-<version>.vsix` (VS Code extension package)
- `SHA256SUMS` (verified by both `install.sh` and `install.ps1`)
- `vard.rb` (Homebrew formula with prebuilt binary URLs + SHA-256)
- `VardLang.Vard.yaml` (Winget 1.6.0 singleton manifest with SHA-256)
- `vard.json` (Scoop bucket manifest with SHA-256)

## Cutting a Release

1. Update `version` in `Cargo.toml` (and `editor/vscode/package.json` if shipping editor updates).
2. Commit and push to `main`.
3. Create and push the matching tag:
   ```sh
   git tag -a v0.1.0 -m "Vard v0.1.0"
   git push origin v0.1.0
   ```
4. Wait for the `Release` workflow to finish. It validates that the tag matches `Cargo.toml`, smoke-tests the native binaries, computes `SHA256SUMS`, renders the manifests with [`render_manifests.py`](render_manifests.py), and publishes the GitHub Release.
5. Optional: run the `Release` workflow manually via **Actions → Release → Run workflow** to dry-run all builds and inspect the generated manifests without creating a tag or publishing a release.

## Publishing to Package Managers

- **Homebrew tap** (`Sarthak702-droid/homebrew-vard`): copy `vard.rb` from the GitHub Release into `Formula/vard.rb`.
- **Scoop bucket** (`Sarthak702-droid/scoop-vard`): copy `vard.json` from the GitHub Release into `bucket/vard.json`.
- **Winget** (`microsoft/winget-pkgs`): submit `VardLang.Vard.yaml` from the GitHub Release (or run `wingetcreate submit`).

## Local Manifest Generation Check

```sh
python3 packaging/render_manifests.py \
  --version 0.1.0 \
  --checksums path/to/SHA256SUMS \
  --out-dir /tmp/vard-manifests
```
