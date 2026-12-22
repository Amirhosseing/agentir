# Case vault format and integrity model

A **case** is a self-contained directory produced by `agentir collect`. It holds immutable copies of evidence, a SHA-256 manifest and an append-only custody log. `agentir verify` and `agentir analyze` never modify the vault.

```text
cases/laptop-01/
├── manifest.json          # schema agentir.case/v1 — artifact hashes and metadata
├── custody.jsonl          # append-only chain-of-custody entries (one JSON object per line)
└── evidence/              # read-only copies of collected artifacts
    ├── claude/
    │   ├── history.jsonl
    │   ├── settings.json
    │   └── projects/-home-dev-agent-platform/session-attack.jsonl
    ├── codex/…
    ├── cursor/state.vscdb
    ├── gemini/…
    └── local/share/opencode/…
```

## manifest.json

```json
{
  "schema": "agentir.case/v1",
  "created_at": "2026-12-17T00:00:00Z",
  "source_root": "C:/Users/analyst",
  "tool": "agentir",
  "files": [
    {
      "id": "EV-0001",
      "original_path": "/home/dev/.claude/projects/-home-dev-agent-platform/session-attack.jsonl",
      "evidence_path": "claude/projects/-home-dev-agent-platform/session-attack.jsonl",
      "sha256": "2d923945…",
      "size": 1345,
      "harness": "claude",
      "category": "session",
      "collected_at": "2026-12-17T00:00:00Z"
    }
  ]
}
```

Merged cases (`agentir merge`, v0.6.0) add optional fields, omitted by plain `collect`:

```json
{
  "schema": "agentir.case/v1",
  "created_at": "2026-12-22T12:00:00Z",
  "tool": "agentir",
  "merged_from": ["cases/laptop-01", "cases/laptop-02"],
  "files": [
    {
      "id": "EV-0001",
      "original_path": "/home/dev/.claude/projects/.../session.jsonl",
      "evidence_path": "laptop-01-1a2b3c/claude/projects/.../session.jsonl",
      "sha256": "2d923945…",
      "size": 1345,
      "harness": "claude",
      "category": "session",
      "collected_at": "2026-12-22T12:00:00Z",
      "source_case": "cases/laptop-01",
      "source_artifact_id": "EV-0005",
      "merged_from": ["cases/laptop-02#EV-0005"]
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `schema` | Always `agentir.case/v1` |
| `created_at` | Case creation time (RFC3339 UTC) |
| `source_root` | `--home` value, for provenance |
| `files[].id` | `EV-0001` … assigned in sorted evidence-path order |
| `original_path` | Path as found on the source system |
| `evidence_path` | Sanitized path relative to `evidence/`; forward slashes |
| `sha256` | Lowercase hex SHA-256 of the copied bytes |
| `size` | Byte size of the copied file |
| `harness` | `claude`, `codex`, `opencode`, `gemini`, `cursor` or empty for custom sources |
| `category` | `session` (parsed), `config` (preserved, not parsed), `raw` (preserved, not parsed), `custom` (parsed) |
| `collected_at` | Per-artifact RFC3339 UTC timestamp |
| `merged_from` (manifest, optional) | Source case directories merged into this case (sorted, forward slashes) |
| `source_case` / `source_artifact_id` (artifact, optional) | Source case directory and original artifact ID the copy came from in a merged case |
| `merged_from` (artifact, optional) | Extra provenance references `<source-case>#<artifact-id>` for byte-identical duplicates that were deduplicated into this artifact |

### Evidence path sanitization

- Backslashes become `/`; empty and `.` components are dropped.
- Each component is restricted to ASCII letters, digits, `.`, `_`, `-`, `@`, `+`; other characters become `_`.
- A leading or trailing `.` is stripped, so hidden directories lose their dot: `.claude/projects/…` → `claude/projects/…`.
- `..` components become `_`; sanitized paths can never escape `evidence/`.
- Collisions receive a deterministic `-2`, `-3`, … suffix.

`LoadManifest` re-validates every `evidence_path` (`SafeEvidenceRel`): absolute paths, drive letters, backslashes, `..` escapes and empty paths are rejected. Unknown JSON fields are rejected, as are duplicate IDs, duplicate evidence paths, missing artifacts and malformed SHA-256 values.

### Categories

| Category | Collected from | Parsed into timeline? |
|---|---|---|
| `session` | Claude/Codex/OpenCode/Gemini/Copilot session or history files; Windows PowerShell 5.x/7 PSReadLine `ConsoleHost_history.txt` | Yes, when harness is recognized |
| `config` | Harness settings files (Claude settings, Codex config, Gemini settings, OpenCode config) | No — preserved as context evidence; a warning is emitted |
| `raw` | Cursor `state.vscdb`, Cursor logs, Cursor CLI config (`--include-raw`) | No — preserved for external analysis; a warning is emitted |
| `custom` | Explicit `--source` files/directories (including OTLP GenAI exports and Windows event log JSON/XML exports) | Yes, using content auto-detection or `--format` |

## custody.jsonl

Each line is a JSON object. The file is append-only; `collect` writes it once for a new case.

```json
{"seq":1,"time":"2026-12-17T00:00:00Z","action":"case_created","actor":"analyst","note":"read-only collection started"}
{"seq":2,"time":"2026-12-17T00:00:00Z","action":"artifact_collected","artifact_id":"EV-0001","evidence_path":"claude/projects/...jsonl","sha256":"2d923945…","actor":"analyst","note":"session/claude"}
{"seq":13,"time":"2026-12-17T00:00:00Z","action":"manifest_written","actor":"analyst","note":"11 artifacts; sha256 manifest"}
```

| Field | Meaning |
|---|---|
| `seq` | Monotonic sequence starting at 1 |
| `time` | RFC3339 UTC timestamp |
| `action` | `case_created`, `case_merged`, `artifact_collected`, `artifact_deduplicated`, `manifest_written` (`case_merged`/`artifact_deduplicated` only in merged cases) |
| `artifact_id`, `evidence_path`, `sha256` | Present for `artifact_collected`/`artifact_deduplicated`; `case_merged` stores the source manifest's SHA-256 |
| `actor` | `--actor`, defaulting to the OS username |
| `note` | Free-text context |

`verify` and `analyze` do **not** append to the custody log; the log records collection (and, for merged cases, the merge provenance entries) but not later analysis. If you need analysis events recorded, archive the report alongside the case and document it in your case management system. `merge` never modifies source cases and writes a new custody log for the output case.

## Collection behavior

`agentir collect --case DIR [--home DIR] [--source PATH ...]`

1. `--case` must be absent or empty; collection refuses to overwrite a non-empty directory.
2. If `--home` is set, known harness paths are probed under it (see [README](../README.md#1-collect--create-a-read-only-evidence-vault)). Missing paths are ignored.
3. `.cursor/*` raw paths are only collected with `--include-raw`. Config files under known paths are collected by default.
4. `--source` files/directories are collected under `external/<slug>/...`; they are parsed as `custom` artifacts.
5. Symlinks are never followed and are listed as warnings. Non-regular files are skipped.
6. Files larger than `--max-file-bytes` (default 32 MiB) are skipped with a warning. More than `--max-files` (default 5000) stops collection with a warning.
7. Each source file is copied with `O_EXCL` and hashed while streaming to `evidence/`. A failed copy is removed and skipped.
8. If no artifacts can be collected, collection fails with an error and any created directories remain empty for cleanup.
9. Artifacts are sorted by evidence path before ID assignment, so repeated collections with the same filters produce equivalent IDs.
10. `--now TIME` fixes the timestamp for reproducible manifests/tests.

## Merging cases (`agentir merge`)

`agentir merge --case OUT [--now TIME] [--actor NAME] <source-case-dir>...` creates a new case from one or more collected cases (e.g. one per machine):

1. `OUT` must be absent or empty and must not be inside any source case; source paths are canonicalized and duplicate source cases are rejected.
2. Every source case is loaded with the strict manifest parser and verified (`Verify`: SHA-256, size, unlisted files). Any integrity failure aborts before `OUT` is created; sources are never modified.
3. Source cases are sorted by their canonical path and assigned a deterministic evidence namespace `<slug(basename)>-<first 6 hex of SHA-256(canonical path)>` (collision suffix `-2`, … if needed). Each artifact is placed at `evidence/<label>/<source evidence_path>`.
4. Artifacts are sorted by merged evidence path; byte-identical artifacts (same SHA-256 and size) are copied once. The first occurrence keeps its own provenance and gains `merged_from` entries (`<source-case>#<source-artifact-id>`) for every deduplicated copy; `artifact_deduplicated` custody entries reference the surviving artifact.
5. Each copied file is re-hashed while streaming; a hash/size mismatch against the verified source manifest aborts the merge.
6. New IDs `EV-0001…` are assigned in merged evidence-path order. `original_path`, `sha256`, `size`, `harness` and `category` are preserved; `collected_at` is the merge time, and `source_case`/`source_artifact_id` record provenance.
7. The merged manifest has `merged_from` (sorted source paths) and is written with `custody.jsonl` (`case_created`, one `case_merged` per source with the source manifest SHA-256, artifact/dedup entries, `manifest_written`). The merged case verifies and analyzes like any collected case.
8. Detached signatures are not copied or re-verified: the merged manifest is a new file, so run `agentir sign OUT --key …` if you pin a public key.

Merging is deterministic for the same source paths, arguments and `--now` timestamp, independent of source argument order.

## Verification algorithm

`agentir verify <case>`:

1. Strict-load `manifest.json`.
2. For each artifact, compute SHA-256 and size of `evidence/<evidence_path>`.
3. Entry is `OK` only if the file exists and both hash and size match.
4. Walk `evidence/` and collect every regular file not listed in the manifest as `unexpected_files`.
5. Report `ok = failed == 0 && len(unexpected_files) == 0`, with per-entry expected/actual hashes.

`agentir analyze <case>` calls the same verifier first. If `ok` is false, analysis stops with `evidence integrity verification failed (…)` and exits `1`. There is no flag to skip verification for a case directory; copy the evidence you want to analyze as raw files if you must analyze outside a vault.

## Threat model notes

- **Hashes prove integrity, not origin.** A case created from tampered source logs faithfully records the tampered logs. Preserve originals and compare with independent sources.
- **The manifest is unsigned unless you sign it.** Since v0.3.0 `agentir sign` writes a detached Ed25519 signature (`manifest.json.sig`) and `verify`/`analyze --public-key` check it; the custody log itself is not signed. Anyone who can rewrite evidence, manifest and signature key trust can still produce a self-consistent case. For stronger provenance, pin the public key and archive verification output.
- **Merged cases are new cases.** `merge` preserves hashes/provenance from verified sources, but the merged manifest and custody log are new files. Carry over trust explicitly (re-sign and re-verify); source signatures are not re-checked by `merge`.
- **Case directories contain sensitive data.** Usage logs, prompts, commands and file paths may include secrets or personal data. Store cases with restrictive permissions and retention controls. Report redaction is not a substitute for vault protection.
- **No secure erase.** Deleting a case does not securely wipe files on SSDs or journaling filesystems.
