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
| `session` | Claude/Codex/OpenCode/Gemini session or history files | Yes, when harness is recognized |
| `config` | Harness settings files (Claude settings, Codex config, Gemini settings, OpenCode config) | No — preserved as context evidence; a warning is emitted |
| `raw` | Cursor `state.vscdb`, Cursor logs, Cursor CLI config (`--include-raw`) | No — preserved for external analysis; a warning is emitted |
| `custom` | Explicit `--source` files/directories | Yes, using content auto-detection or `--format` |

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
| `action` | `case_created`, `artifact_collected`, `manifest_written` |
| `artifact_id`, `evidence_path`, `sha256` | Present for `artifact_collected` |
| `actor` | `--actor`, defaulting to the OS username |
| `note` | Free-text context |

`verify` and `analyze` do **not** append to the custody log in `v0.1.0`; the log proves what was collected, not who later analyzed it. If you need analysis events recorded, archive the report alongside the case and document it in your case management system.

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
- **The manifest is not signed.** Anyone who can rewrite both evidence and manifest can produce a self-consistent case. For stronger provenance, archive the case creation report or hash the `manifest.json` digest into an external immutable system.
- **Case directories contain sensitive data.** Usage logs, prompts, commands and file paths may include secrets or personal data. Store cases with restrictive permissions and retention controls. Report redaction is not a substitute for vault protection.
- **No secure erase.** Deleting a case does not securely wipe files on SSDs or journaling filesystems.

Roadmap: signed case manifests (Ed25519) and `verify --public-key`.
