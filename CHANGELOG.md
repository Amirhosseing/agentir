# Changelog

All notable changes to AgentIR are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Planned

- OTel GenAI span ingestion inside AgentIR, signed custody logs and SIEM integrations.
- Case merge across machines, encryption at rest guidance, interactive HTML timeline filters.

## [0.5.0] - 2026-12-18

### Added

- **Cursor SQLite parser** (`internal/trace/cursor.go`, pure-Go `modernc.org/sqlite` driver, read-only): opens `state.vscdb` with `mode=ro&immutable=1`, extracts composer/chat/conversation/session `ItemTable` rows (max 5000 rows, 512 KiB per value), converts bubbles and `toolCall(s)` (`run_terminal_cmd`, `read_file`, `edit_file`, `web_search`, etc.) into canonical prompt/model_output/command/file/network/mcp/tool events. Raw `.vscdb` paths are accepted by `agentir analyze`, collected `state.vscdb`/`state.vscdb.backup` artifacts are parsed from verified cases, non-chat UI keys are ignored and invalid SQLite files produce a warning.
- **GitHub Copilot parser** (`internal/trace/copilot.go`): parses Copilot CLI session events (`events.jsonl`: `session.start`, `user.message`, `assistant.message` + `toolRequests`, `tool.execution_start/complete`, `assistant.turn_end`), wrapped `{"events":[...]}` documents and SDK-style `{"messages":[...]}` exports; maps tool requests (bash/shell, view/read, edit/write, github-mcp/mcp tools, web_fetch/search) to canonical events; auto-detects JSONL/JSON Copilot files and supports `--format copilot`.
- **Collection**: `~/.copilot/session-state/` and `~/.copilot/history-session-state/` (session) plus `~/.copilot/logs/` (raw with `--include-raw`) and `~/.cursor/state.vscdb.backup`.
- Unit and CLI tests: read-only SQLite extraction with non-modification check, tool mapping, non-chat key filtering, invalid DB warning, Copilot event/wrapped/SDK parsing, raw analyze (`--format` auto and explicit) and collected-case analyze.

## [0.4.0] - 2026-12-17

### Added

- `agentir analyze --out ocsf`: OCSF 1.3 Detection Finding (`class_uid` 2004, category 2, activity Create, `type_uid` 200401) JSON array export of findings with severity mapping, deterministic finding UID, evidence data (summary, evidence, event/session IDs, agent), and `unmapped` fields for rule ID, tags, recommendation, source timestamp and case/signature metadata.
- Report and CLI tests for OCSF output (26 findings on the demo case, class/metadata/rule mapping, deterministic ordering, invalid format handling).

## [0.3.0] - 2026-12-17

### Added

- Ed25519 detached manifest signing (`agentir.signature/v1`):
  - `agentir keygen --private PATH --public PATH` generates PKCS#8/PKIX PEM keys (refuses to overwrite existing files; private key mode 0600 on Unix).
  - `agentir sign <case> --key PRIVATE [--output SIG] [--now RFC3339]` writes `manifest.json.sig` with key ID, signing time, manifest SHA-256 and Ed25519 signature over raw `manifest.json` bytes.
  - `agentir verify <case> --public-key PUBLIC [--sig FILE]` verifies artifact hashes and the signature; fails on missing/corrupt signature, unsupported schema/algorithm, wrong key ID, changed manifest digest or invalid Ed25519 signature. JSON verification reports include a `signature` object.
  - `agentir analyze <case> --public-key PUBLIC [--sig FILE]` verifies the signature before analysis, refuses unsigned/invalid cases, and records `signature_verified`/`signature` in `case` report metadata. Raw paths cannot be signed/verified.
- Unit and CLI tests for key generation, overwrite refusal, sign/verify (default and custom `--sig`), wrong key, tampered manifest, invalid schema/encoding, analyze refusal and signature metadata.

## [0.2.0] - 2026-12-17

### Added

- `agentir analyze --out jsonl` (alias `--out ndjson`): timeline export with one canonical, chronologically sorted, redacted/clipped event object per line. Intended for SIEM/timeline ingestion; `--no-timeline` yields empty output and findings remain in the JSON/HTML/Markdown reports.
- Report and CLI tests for JSONL output (48 events on the synthetic demo, valid JSON per line, `ndjson` alias, empty timeline behavior).

## [0.1.0] - 2026-12-17

Initial alpha release.

### Added

- Offline Go CLI `agentir` with `collect`, `verify`, `analyze`, `detections`, `doctor` and `version`.
- Read-only evidence collection (`agentir collect`) into a new case directory:
  - common Claude Code, Codex CLI, OpenCode, Gemini CLI and Cursor locations under `--home`;
  - repeatable `--source` external artifacts;
  - `--include-raw` for Cursor raw artifacts;
  - SHA-256 manifest (`agentir.case/v1`), append-only custody log, sanitized evidence paths, `O_EXCL` copies, symlink/size/count guards.
- Integrity verification (`agentir verify`) that recomputes SHA-256 and size for every artifact and flags unlisted files; `analyze` auto-verifies case directories and fails closed.
- Canonical timeline event model and parsers for Claude Code JSONL/history, Codex CLI rollouts/history, OpenCode message exports, Gemini CLI session exports and generic JSON/JSONL aliases, with content auto-detection.
- Secret redaction (private keys, GitHub tokens, `sk-` keys, AWS access key IDs and secret access keys/session tokens, JWTs, Bearer values, password/secret/token assignments) and text clipping before report rendering; evidence originals remain untouched.
- 14 forensic detections (`IR-001` … `IR-014`) covering credential access, credential access → network/MCP exfiltration sequence (15-minute window, per session), download/encoded execution, reverse shells/destructive commands, persistence/agent config changes, direct/indirect prompt injection, suspicious MCP calls, staging/upload, git force push, untrusted packages, anti-forensics, OS credential dumping and cloud metadata access.
- Reports in text, JSON, HTML and Markdown with case summary, warnings, findings (IDs, linked event IDs, evidence, recommendations) and chronological timeline; `--no-timeline`.
- Synthetic multi-harness demo (`examples/demo/home/`) with 11 artifacts, 48 events, 6 sessions, 26 findings, 14/14 rule coverage and a benign near-miss session with 0 findings.
- CI workflow, unit/CLI tests and documentation (case format, harness formats, detections, threat model).

### Known limitations

- Cursor SQLite (`state.vscdb`) is collected/hashed as raw evidence but not parsed.
- No Copilot parser; no live acquisition or memory/disk imaging.
- Manifests can be signed with Ed25519 via `agentir sign`/`verify --public-key`; the custody log itself is not yet signed, and there is no encryption at rest.
- Heuristic detections; absence of findings is not proof of benign activity.

[Unreleased]: https://github.com/Amirhosseing/agentir/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/Amirhosseing/agentir/releases/tag/v0.5.0
[0.4.0]: https://github.com/Amirhosseing/agentir/releases/tag/v0.4.0
[0.3.0]: https://github.com/Amirhosseing/agentir/releases/tag/v0.3.0
[0.2.0]: https://github.com/Amirhosseing/agentir/releases/tag/v0.2.0
[0.1.0]: https://github.com/Amirhosseing/agentir/releases/tag/v0.1.0
