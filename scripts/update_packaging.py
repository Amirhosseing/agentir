#!/usr/bin/env python3
"""Update AgentIR Homebrew, Scoop and winget manifests from release checksums.

Usage:
  python3 scripts/update_packaging.py --version 0.6.1 --checksums dist/checksums.txt
  python3 scripts/update_packaging.py --version 0.6.1 --checksums dist/checksums.txt --repo .
  python3 scripts/update_packaging.py --version 0.6.1 --checksums dist/checksums.txt --check
"""

import argparse
import json
import re
import sys
from pathlib import Path

REPO = "Amirhosseing/agentir"
FORMULA_REL = Path("Formula") / "agentir.rb"
BUCKET_REL = Path("bucket") / "agentir.json"
WINGET_REL = Path("packaging") / "winget" / "Amirhosseing.AgentIR.yaml"
ARCHIVE_PLATFORMS = (
    "darwin_amd64",
    "darwin_arm64",
    "linux_amd64",
    "linux_arm64",
)
WINDOWS_ASSET = "agentir_{v}_windows_amd64.zip"


def parse_checksums(path: Path) -> dict:
    sums = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        parts = raw.strip().split()
        if len(parts) < 2:
            continue
        digest = parts[0].lower()
        name = parts[-1].lstrip("*")
        if re.fullmatch(r"[0-9a-f]{64}", digest):
            sums[name] = digest
    return sums


def render_formula(text: str, version: str, sums: dict) -> str:
    out = text
    out = re.sub(r'(?m)^(\s*version\s+)"[^"]+"', rf'\g<1>"{version}"', out)
    out = re.sub(r"(releases/download/)v[^/]+/", rf"\g<1>v{version}/", out)
    out = re.sub(
        r"agentir_[0-9A-Za-z.+-]+_(darwin|linux)_(amd64|arm64)\.tar\.gz",
        rf"agentir_{version}_\1_\2.tar.gz",
        out,
    )
    out = re.sub(r'"agentir [0-9A-Za-z.+-]+"', f'"agentir {version}"', out)
    lines = out.splitlines()
    for i, line in enumerate(lines):
        m = re.search(r'releases/download/v[^/]+/(agentir_[^"]+\.tar\.gz)"', line)
        if m and i + 1 < len(lines) and "sha256" in lines[i + 1]:
            asset = m.group(1)
            if asset not in sums:
                raise SystemExit(f"missing checksum for {asset}")
            lines[i + 1] = re.sub(
                r'sha256 "[0-9a-f]{64}"', f'sha256 "{sums[asset]}"', lines[i + 1]
            )
    return "\n".join(lines) + "\n"


def render_bucket(text: str, version: str, sums: dict) -> str:
    data = json.loads(text)
    asset = WINDOWS_ASSET.format(v=version)
    if asset not in sums:
        raise SystemExit(f"missing checksum for {asset}")
    entry = data.get("architecture", {}).get("64bit")
    if not isinstance(entry, dict):
        raise SystemExit("bucket manifest is missing architecture.64bit")
    data["version"] = version
    data["extract_dir"] = f"agentir_{version}_windows_amd64"
    entry["url"] = f"https://github.com/{REPO}/releases/download/v{version}/{asset}"
    entry["hash"] = sums[asset]
    autoupdate = data.get("autoupdate")
    if isinstance(autoupdate, dict):
        au_arch = autoupdate.get("architecture")
        if isinstance(au_arch, dict) and isinstance(au_arch.get("64bit"), dict):
            au_arch["64bit"]["url"] = (
                f"https://github.com/{REPO}/releases/download/v$version/agentir_$version_windows_amd64.zip"
            )
        autoupdate["extract_dir"] = "agentir_$version_windows_amd64"
        if isinstance(autoupdate.get("hash"), dict):
            autoupdate["hash"]["url"] = "$baseurl/checksums.txt"
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def render_winget(text: str, version: str, sums: dict) -> str:
    out = []
    pending = ""
    for line in text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("PackageVersion:"):
            line = f"PackageVersion: {version}"
        elif stripped.startswith("InstallerUrl:") and "releases/download/v" in line:
            line = re.sub(r"releases/download/v[^/]+/", f"releases/download/v{version}/", line)
            line = re.sub(
                r"agentir_[0-9A-Za-z.+-]+_windows_amd64\.zip",
                f"agentir_{version}_windows_amd64.zip",
                line,
            )
            pending = line.strip().split("/")[-1]
        elif stripped.startswith("InstallerSha256:") and pending:
            asset = pending
            if asset not in sums:
                raise SystemExit(f"missing checksum for {asset}")
            indent = line[: len(line) - len(stripped)]
            line = f"{indent}InstallerSha256: {sums[asset]}"
            pending = ""
        elif re.match(r"^\s*(?:-\s*)?RelativeFilePath:", line):
            line = re.sub(
                r"agentir_[^/\s]+_windows_amd64/agentir\.exe",
                f"agentir_{version}_windows_amd64/agentir.exe",
                line,
            )
        out.append(line)
    return "\n".join(out) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description="Update AgentIR package manifests from checksums.txt")
    ap.add_argument("--version", required=True, help="release version without leading v")
    ap.add_argument("--checksums", required=True, type=Path, help="path to release checksums.txt")
    ap.add_argument("--repo", type=Path, default=None, help="repository root (default: parent of scripts/)")
    ap.add_argument("--check", action="store_true", help="verify manifests are up to date without writing")
    args = ap.parse_args()

    root = args.repo.resolve() if args.repo else Path(__file__).resolve().parent.parent
    version = args.version.strip()
    if version.startswith("v"):
        version = version[1:]
    if not re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z.+-]*", version):
        print(f"invalid version: {args.version!r}", file=sys.stderr)
        return 2
    if not args.checksums.is_file():
        print(f"checksums file not found: {args.checksums}", file=sys.stderr)
        return 2
    sums = parse_checksums(args.checksums)
    required = [f"agentir_{version}_{platform}.tar.gz" for platform in ARCHIVE_PLATFORMS]
    required.append(WINDOWS_ASSET.format(v=version))
    missing = [asset for asset in required if asset not in sums]
    if missing:
        print("checksums.txt is missing: " + ", ".join(missing), file=sys.stderr)
        return 2

    targets = (
        (root / FORMULA_REL, render_formula),
        (root / BUCKET_REL, render_bucket),
        (root / WINGET_REL, render_winget),
    )
    for path, renderer in targets:
        if not path.is_file():
            print(f"manifest not found: {path}", file=sys.stderr)
            return 2
        current = path.read_text(encoding="utf-8")
        updated = renderer(current, version, sums)
        rel = path.relative_to(root)
        if current == updated:
            print(f"{rel} already up to date for v{version}")
        elif args.check:
            print(f"{rel} is out of date for v{version}", file=sys.stderr)
            return 1
        else:
            path.write_text(updated, encoding="utf-8", newline="\n")
            print(f"updated {rel} for v{version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
