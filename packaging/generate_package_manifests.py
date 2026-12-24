#!/usr/bin/env python3
"""Generate Homebrew formula and winget manifests from a gdk-cli manifest.json.

Usage:
    python3 packaging/generate_package_manifests.py \
        --manifest manifest.json \
        --out-dir dist/packaging \
        --repo gdkre/cli

    python3 packaging/generate_package_manifests.py --self-test
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path


def render_homebrew_formula(version: str, repo: str, artifacts: dict) -> str:
    """Render Formula/gdk.rb for `brew install gdkre/tap/gdk`."""
    def art(tid: str) -> tuple[str, str]:
        entry = artifacts.get(tid, {})
        url = entry.get(
            "url",
            f"https://github.com/{repo}/releases/download/v{version}/gdk-cli-{version}-{tid}.tar.gz",
        )
        sha = entry.get("sha256", "0" * 64)
        return url, sha

    mac_arm_url, mac_arm_sha = art("macos-arm64")
    mac_x64_url, mac_x64_sha = art("macos-x64")
    lin_arm_url, lin_arm_sha = art("linux-arm64")
    lin_x64_url, lin_x64_sha = art("linux-x64")

    return f'''class Gdk < Formula
  desc "Standalone, agent-forward CLI and toolchain manager for GDK"
  homepage "https://gdk.re"
  version "{version}"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    if Hardware::CPU.arm?
      url "{mac_arm_url}"
      sha256 "{mac_arm_sha}"
    else
      url "{mac_x64_url}"
      sha256 "{mac_x64_sha}"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "{lin_arm_url}"
      sha256 "{lin_arm_sha}"
    else
      url "{lin_x64_url}"
      sha256 "{lin_x64_sha}"
    end
  end

  def install
    bin.install "gdk"
    generate_completions_from_executable(bin/"gdk", "completions")
  end

  test do
    assert_match "gdk-cli", shell_output("#{{bin}}/gdk --version")
    output = shell_output("#{{bin}}/gdk commands --json")
    assert_match "\\"ok\\":true", output
  end
end
'''


def render_winget_version_yaml(version: str) -> str:
    return f"""# Created by gdk-cli release automation
# yaml-language-server: $schema=https://aka.ms/winget-manifest.version.1.9.0.schema.json

PackageIdentifier: GDK.CLI
PackageVersion: {version}
DefaultLocale: en-US
ManifestType: version
ManifestVersion: 1.9.0
"""


def render_winget_locale_yaml(version: str, repo: str) -> str:
    return f"""# Created by gdk-cli release automation
# yaml-language-server: $schema=https://aka.ms/winget-manifest.defaultLocale.1.9.0.schema.json

PackageIdentifier: GDK.CLI
PackageVersion: {version}
PackageLocale: en-US
Publisher: GDK
PublisherUrl: https://gdk.re
PublisherSupportUrl: https://github.com/{repo}/issues
PackageName: GDK CLI
PackageUrl: https://github.com/{repo}
License: MIT OR Apache-2.0
LicenseUrl: https://github.com/{repo}/blob/main/LICENSE-MIT
ShortDescription: Standalone, agent-forward CLI and toolchain manager for GDK.
Description: >-
  Manage gdk-engine, gdk-desktop, and GDK plugins, bootstrap MCP/agent skills,
  and run structured JSON reverse-engineering workflows from the command line.
Moniker: gdk
Tags:
  - reverse-engineering
  - disassembler
  - decompiler
  - cli
  - toolchain
  - mcp
Documentations:
  - DocumentLabel: GDK CLI Documentation
    DocumentUrl: https://docs.gdk.re/cli/
ReleaseNotesUrl: https://github.com/{repo}/releases/tag/v{version}
ManifestType: defaultLocale
ManifestVersion: 1.9.0
"""


def render_winget_installer_yaml(version: str, repo: str, artifacts: dict) -> str:
    installers: list[str] = []
    for tid, arch in (("win-x64", "x64"), ("win-arm64", "arm64")):
        entry = artifacts.get(tid)
        if not entry:
            continue
        url = entry.get(
            "url",
            f"https://github.com/{repo}/releases/download/v{version}/gdk-cli-{version}-{tid}.zip",
        )
        sha = entry.get("sha256", "").upper()
        installers.append(
            f"""  - Architecture: {arch}
    InstallerUrl: {url}
    InstallerSha256: {sha}"""
        )

    if not installers:
        installers.append(
            f"""  - Architecture: x64
    InstallerUrl: https://github.com/{repo}/releases/download/v{version}/gdk-cli-{version}-win-x64.zip
    InstallerSha256: {"0" * 64}"""
        )

    installer_block = "\n".join(installers)
    return f"""# Created by gdk-cli release automation
# yaml-language-server: $schema=https://aka.ms/winget-manifest.installer.1.9.0.schema.json

PackageIdentifier: GDK.CLI
PackageVersion: {version}
InstallerType: zip
NestedInstallerType: portable
NestedInstallerFiles:
  - RelativeFilePath: gdk.exe
    PortableCommandAlias: gdk
UpgradeBehavior: install
Commands:
  - gdk
Installers:
{installer_block}
ManifestType: installer
ManifestVersion: 1.9.0
"""


def generate(manifest: dict, out_dir: Path, repo: str) -> None:
    version = str(manifest.get("version") or manifest.get("latest") or "").lstrip("v")
    if not version:
        raise ValueError("manifest.json is missing version / latest")

    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, dict):
        releases = manifest.get("releases") or []
        artifacts = releases[0].get("artifacts", {}) if releases else {}

    brew_dir = out_dir / "homebrew"
    winget_dir = out_dir / "winget" / "manifests" / "g" / "GDK" / "CLI" / version
    brew_dir.mkdir(parents=True, exist_ok=True)
    winget_dir.mkdir(parents=True, exist_ok=True)

    (brew_dir / "gdk.rb").write_text(
        render_homebrew_formula(version, repo, artifacts), encoding="utf-8"
    )
    (winget_dir / "GDK.CLI.yaml").write_text(
        render_winget_version_yaml(version), encoding="utf-8"
    )
    (winget_dir / "GDK.CLI.locale.en-US.yaml").write_text(
        render_winget_locale_yaml(version, repo), encoding="utf-8"
    )
    (winget_dir / "GDK.CLI.installer.yaml").write_text(
        render_winget_installer_yaml(version, repo, artifacts), encoding="utf-8"
    )


def self_test() -> None:
    sample = {
        "schema_version": 1,
        "latest": "0.1.0",
        "version": "0.1.0",
        "artifacts": {
            "win-x64": {
                "filename": "gdk-cli-0.1.0-win-x64.zip",
                "url": "https://github.com/gdkre/cli/releases/download/v0.1.0/gdk-cli-0.1.0-win-x64.zip",
                "sha256": "a" * 64,
                "size": 1234,
            },
            "win-arm64": {
                "filename": "gdk-cli-0.1.0-win-arm64.zip",
                "url": "https://github.com/gdkre/cli/releases/download/v0.1.0/gdk-cli-0.1.0-win-arm64.zip",
                "sha256": "b" * 64,
                "size": 1234,
            },
            "macos-arm64": {
                "filename": "gdk-cli-0.1.0-macos-arm64.tar.gz",
                "url": "https://github.com/gdkre/cli/releases/download/v0.1.0/gdk-cli-0.1.0-macos-arm64.tar.gz",
                "sha256": "c" * 64,
                "size": 1234,
            },
            "macos-x64": {
                "filename": "gdk-cli-0.1.0-macos-x64.tar.gz",
                "url": "https://github.com/gdkre/cli/releases/download/v0.1.0/gdk-cli-0.1.0-macos-x64.tar.gz",
                "sha256": "d" * 64,
                "size": 1234,
            },
            "linux-x64": {
                "filename": "gdk-cli-0.1.0-linux-x64.tar.gz",
                "url": "https://github.com/gdkre/cli/releases/download/v0.1.0/gdk-cli-0.1.0-linux-x64.tar.gz",
                "sha256": "e" * 64,
                "size": 1234,
            },
            "linux-arm64": {
                "filename": "gdk-cli-0.1.0-linux-arm64.tar.gz",
                "url": "https://github.com/gdkre/cli/releases/download/v0.1.0/gdk-cli-0.1.0-linux-arm64.tar.gz",
                "sha256": "f" * 64,
                "size": 1234,
            },
        },
    }
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        generate(sample, out, "gdkre/cli")
        brew = (out / "homebrew" / "gdk.rb").read_text(encoding="utf-8")
        assert 'class Gdk < Formula' in brew
        assert 'version "0.1.0"' in brew
        assert 'sha256 "' + ("c" * 64) + '"' in brew
        assert 'generate_completions_from_executable(bin/"gdk", "completions")' in brew

        winget_dir = out / "winget" / "manifests" / "g" / "GDK" / "CLI" / "0.1.0"
        installer = (winget_dir / "GDK.CLI.installer.yaml").read_text(encoding="utf-8")
        assert "PackageIdentifier: GDK.CLI" in installer
        assert ("A" * 64) in installer
        assert ("B" * 64) in installer
    print("generate_package_manifests.py self-test OK")


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate Homebrew and winget manifests for gdk-cli.")
    parser.add_argument("--manifest", type=Path, help="Path to release manifest.json")
    parser.add_argument("--out-dir", type=Path, help="Output directory for generated manifests")
    parser.add_argument("--repo", default="gdkre/cli", help="GitHub owner/repo slug")
    parser.add_argument("--self-test", action="store_true", help="Run built-in generator verification")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return 0

    if not args.manifest or not args.out_dir:
        parser.error("--manifest and --out-dir are required unless --self-test is passed")

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    generate(manifest, args.out_dir, args.repo)
    return 0


if __name__ == "__main__":
    sys.exit(main())
