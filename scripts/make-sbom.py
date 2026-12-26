#!/usr/bin/env python3
"""Generate CycloneDX 1.5 JSON SBOMs for release archives and rewrite checksums.txt.

Usage:
    python3 scripts/make-sbom.py --dist DIR --tool NAME --version SEMVER [--timestamp RFC3339]

For each ``dist/*.tar.gz`` and ``dist/*.zip`` archive, every regular file member is
hashed (SHA-256 + size) and written to ``dist/<archive basename>.cdx.json``.  The
script then rewrites ``dist/checksums.txt`` to cover the archives and their SBOMs.
Standard library only (Python 3).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
import tarfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Generate CycloneDX 1.5 SBOMs for release archives")
    p.add_argument("--dist", required=True, help="directory containing release archives")
    p.add_argument("--tool", required=True, help="tool display name (e.g. AgentIR)")
    p.add_argument("--version", required=True, help="release version (semver, without leading v)")
    p.add_argument("--timestamp", default="", help="RFC3339 timestamp (default: SOURCE_DATE_EPOCH or now UTC)")
    return p.parse_args(argv)


def resolve_timestamp(explicit: str) -> str:
    if explicit.strip():
        return explicit.strip()
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if epoch:
        try:
            dt = datetime.fromtimestamp(int(epoch), tz=timezone.utc)
        except ValueError as exc:
            raise SystemExit(f"invalid SOURCE_DATE_EPOCH {epoch!r}: {exc}") from exc
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def hash_stream(stream) -> tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    while True:
        chunk = stream.read(1024 * 1024)
        if not chunk:
            break
        h.update(chunk)
        size += len(chunk)
    return h.hexdigest(), size


def safe_member_path(name: str, archive_name: str) -> str:
    rel = name.replace("\\", "/")
    while rel.startswith("./"):
        rel = rel[2:]
    rel = rel.lstrip("/")
    parts = [p for p in rel.split("/") if p not in ("", ".")]
    if not parts or ".." in parts:
        raise ValueError(f"{archive_name}: unsafe archive member path {name!r}")
    return "/".join(parts)


def iter_members(path: Path):
    """Yield (relative path, sha256 hex, size) for each regular file member."""
    name = path.name
    if name.endswith(".tar.gz"):
        with tarfile.open(path, "r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                rel = safe_member_path(member.name, name)
                stream = tf.extractfile(member)
                if stream is None:
                    continue
                with stream:
                    digest, size = hash_stream(stream)
                yield rel, digest, size
    elif name.endswith(".zip"):
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                mode = (info.external_attr >> 16) & 0xFFFF
                if stat.S_ISLNK(mode):
                    continue
                rel = safe_member_path(info.filename, name)
                with zf.open(info) as stream:
                    digest, size = hash_stream(stream)
                yield rel, digest, size
    else:
        raise ValueError(f"unsupported archive type: {name}")


def is_main_executable(rel: str, tool: str) -> bool:
    base = rel.rsplit("/", 1)[-1].lower()
    tool_l = tool.lower()
    return base in (tool_l, tool_l + ".exe")


def build_sbom(archive: Path, tool: str, version: str, timestamp: str) -> dict:
    archive_name = archive.name
    components = []
    for rel, digest, size in iter_members(archive):
        components.append({
            "type": "application" if is_main_executable(rel, tool) else "file",
            "name": rel,
            "version": version,
            "hashes": [{"alg": "SHA-256", "content": digest}],
            "properties": [
                {"name": "archive", "value": archive_name},
                {"name": "path", "value": rel},
                {"name": "size_bytes", "value": str(size)},
            ],
        })
    components.sort(key=lambda c: (archive_name, c["name"]))
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {"type": "application", "name": "agentsec-make-sbom", "version": "1.0.0"},
                ],
            },
            "component": {"type": "application", "name": tool, "version": version},
        },
        "components": components,
    }


def write_json(path: Path, doc: dict) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(doc, indent=2, sort_keys=True) + "\n")


def rewrite_checksums(dist: Path) -> list[str]:
    names = sorted(
        p.name for p in dist.iterdir()
        if p.is_file() and (p.name.endswith(".tar.gz") or p.name.endswith(".zip") or p.name.endswith(".cdx.json"))
    )
    lines = []
    for name in names:
        with (dist / name).open("rb") as fh:
            digest, _ = hash_stream(fh)
        lines.append(f"{digest}  {name}")
    with (dist / "checksums.txt").open("w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + ("\n" if lines else ""))
    return names


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    dist = Path(args.dist)
    if not dist.is_dir():
        print(f"make-sbom: dist directory not found: {dist}", file=sys.stderr)
        return 1
    archives = sorted(p for p in dist.iterdir() if p.is_file() and (p.name.endswith(".tar.gz") or p.name.endswith(".zip")))
    if not archives:
        print(f"make-sbom: no .tar.gz or .zip archives in {dist}", file=sys.stderr)
        return 1
    timestamp = resolve_timestamp(args.timestamp)
    for archive in archives:
        base = archive.name[:-len(".tar.gz")] if archive.name.endswith(".tar.gz") else archive.name[:-len(".zip")]
        doc = build_sbom(archive, args.tool, args.version, timestamp)
        out = dist / f"{base}.cdx.json"
        write_json(out, doc)
        print(f"make-sbom: wrote {out.name} ({len(doc['components'])} components)")
    names = rewrite_checksums(dist)
    print(f"make-sbom: rewrote checksums.txt ({len(names)} files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
