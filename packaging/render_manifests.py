#!/usr/bin/env python3
"""Render Homebrew, Winget, and Scoop manifests from a release's SHA256SUMS."""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

DESCRIPTION = "Zero-trust, fault-isolated programming language with compile-time capabilities"
LICENSE_SPDX = "MIT OR Apache-2.0"

HOMEBREW_TARGETS = {
    "darwin_arm64": "vard-aarch64-apple-darwin.tar.gz",
    "darwin_amd64": "vard-x86_64-apple-darwin.tar.gz",
    "linux_arm64": "vard-aarch64-unknown-linux-musl.tar.gz",
    "linux_amd64": "vard-x86_64-unknown-linux-musl.tar.gz",
}
WINDOWS_ARCHIVE = "vard-x86_64-pc-windows-msvc.zip"


def parse_checksums(path: pathlib.Path) -> dict[str, str]:
    sums: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        digest = parts[0].lower()
        name = parts[1].lstrip("*")
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError(f"Invalid SHA-256 digest for {name}: {digest}")
        sums[name] = digest
    return sums


def require_sum(sums: dict[str, str], archive: str) -> str:
    if archive not in sums:
        raise KeyError(f"Missing checksum entry for '{archive}' in SHA256SUMS")
    return sums[archive]


def render_homebrew(version: str, repo: str, sums: dict[str, str]) -> str:
    tag = f"v{version}"
    base = f"https://github.com/{repo}/releases/download/{tag}"
    return f'''class Vard < Formula
  desc "{DESCRIPTION}"
  homepage "https://github.com/{repo}"
  version "{version}"
  license any_of: ["MIT", "Apache-2.0"]
  head "https://github.com/{repo}.git", branch: "main"

  on_macos do
    if Hardware::CPU.arm?
      url "{base}/{HOMEBREW_TARGETS["darwin_arm64"]}"
      sha256 "{require_sum(sums, HOMEBREW_TARGETS["darwin_arm64"])}"
    else
      url "{base}/{HOMEBREW_TARGETS["darwin_amd64"]}"
      sha256 "{require_sum(sums, HOMEBREW_TARGETS["darwin_amd64"])}"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "{base}/{HOMEBREW_TARGETS["linux_arm64"]}"
      sha256 "{require_sum(sums, HOMEBREW_TARGETS["linux_arm64"])}"
    else
      url "{base}/{HOMEBREW_TARGETS["linux_amd64"]}"
      sha256 "{require_sum(sums, HOMEBREW_TARGETS["linux_amd64"])}"
    end
  end

  def install
    bin.install "vard"
  end

  test do
    (testpath/"hello.vd").write <<~EOS
      fn main():
          terminal.print("hello vard")
    EOS
    assert_match "hello vard", shell_output("#{{bin}}/vard run #{{testpath}}/hello.vd")
  end
end
'''


def render_winget(version: str, repo: str, sums: dict[str, str]) -> str:
    tag = f"v{version}"
    url = f"https://github.com/{repo}/releases/download/{tag}/{WINDOWS_ARCHIVE}"
    sha = require_sum(sums, WINDOWS_ARCHIVE).upper()
    return f'''PackageIdentifier: VardLang.Vard
PackageVersion: {version}
PackageLocale: en-US
Publisher: Vard Language Contributors
PackageName: Vard
PackageUrl: https://github.com/{repo}
License: {LICENSE_SPDX}
ShortDescription: {DESCRIPTION}.
Moniker: vard
Installers:
  - Architecture: x64
    InstallerType: zip
    NestedInstallerType: portable
    NestedInstallerFiles:
      - RelativeFilePath: vard.exe
        PortableCommandAlias: vard
    InstallerUrl: {url}
    InstallerSha256: {sha}
ManifestType: singleton
ManifestVersion: 1.6.0
'''


def render_scoop(version: str, repo: str, sums: dict[str, str]) -> str:
    tag = f"v{version}"
    url = f"https://github.com/{repo}/releases/download/{tag}/{WINDOWS_ARCHIVE}"
    sha = require_sum(sums, WINDOWS_ARCHIVE)
    manifest = {
        "version": version,
        "description": DESCRIPTION,
        "homepage": f"https://github.com/{repo}",
        "license": LICENSE_SPDX,
        "architecture": {
            "64bit": {
                "url": url,
                "hash": sha,
            }
        },
        "bin": "vard.exe",
        "checkver": {
            "github": f"https://github.com/{repo}",
        },
        "autoupdate": {
            "architecture": {
                "64bit": {
                    "url": f"https://github.com/{repo}/releases/download/v$version/{WINDOWS_ARCHIVE}"
                }
            }
        },
    }
    return json.dumps(manifest, indent=2) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="Release version (with or without leading 'v')")
    parser.add_argument("--repo", default="Sarthak702-droid/Vard", help="GitHub owner/repo slug")
    parser.add_argument("--checksums", required=True, type=pathlib.Path, help="Path to SHA256SUMS")
    parser.add_argument("--out-dir", required=True, type=pathlib.Path, help="Output directory")
    args = parser.parse_args()

    if not re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+", args.repo):
        print(f"error: invalid GitHub repository slug '{args.repo}'", file=sys.stderr)
        return 1

    version = args.version.removeprefix("v")
    if not re.fullmatch(r"\d+\.\d+\.\d+([+-][0-9A-Za-z.-]+)?", version):
        print(f"error: invalid semantic version '{args.version}'", file=sys.stderr)
        return 1

    sums = parse_checksums(args.checksums)
    args.out_dir.mkdir(parents=True, exist_ok=True)

    (args.out_dir / "vard.rb").write_text(render_homebrew(version, args.repo, sums), encoding="utf-8")
    (args.out_dir / "VardLang.Vard.yaml").write_text(render_winget(version, args.repo, sums), encoding="utf-8")
    (args.out_dir / "vard.json").write_text(render_scoop(version, args.repo, sums), encoding="utf-8")
    print(f"Rendered vard.rb, VardLang.Vard.yaml, and vard.json for v{version} -> {args.out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
