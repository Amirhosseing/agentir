# Changelog

All notable changes to AgentIR are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- Added package-manager distribution manifests for the latest release: Homebrew formula (`Formula/agentir.rb`, macOS/Linux amd64 + arm64 archive URLs and SHA-256), Scoop manifest (`bucket/agentir.json`, Windows amd64 zip with `extract_dir` and `autoupdate`) and winget singleton manifest (`packaging/winget/Amirhosseing.AgentIR.yaml`, schema 1.6.0, portable nested installer). `scripts/update_packaging.py` deterministically refreshes version, URLs and hashes from release `checksums.txt`, and the release workflow commits manifest updates to `main` after publishing. README documents `brew`, `scoop` and `go install` installation; winget submission remains manual.

### Planned

- Sigma-lite rule evaluation and YARA-lite content matching.
- Signed custody logs, SIEM integrations/shipping and encryption at rest guidance.

## [0.6.1] - 2026-12-26

### Added

- **CycloneDX 1.5 SBOMs per release archive** (`scripts/make-sbom.py`, stdlib Python 3): every regular member of each `dist/*.tar.gz` and `dist/*.zip` archive is hashed (SHA-256 + size) and recorded in `dist/<archive>.cdx.json` with archive/path/size properties; `dist/checksums.txt` is rewritten to cover all archives and SBOMs. Deterministic output (sorted components, `SOURCE_DATE_EPOCH`/`--timestamp` support).
- **Keyless cosign signatures and in-CI verification**: the release workflow generates SBOMs, attests every archive, SBOM and `checksums.txt` with GitHub build provenance (`actions/attest-build-provenance@v4.2.2`, keyless OIDC), signs each file with cosign (`*.sigstore.json`), then verifies provenance (`gh attestation verify`) and signatures (`cosign verify-blob`, certificate identity restricted to this repository's `release.yml` tag workflow) before publishing. Build-provenance attestation is active now for all release assets; verification commands are documented in README ("Verifying releases") and SECURITY.md.
- **Published JSON Schema** `schemas/agentir.report.v1.schema.json` (JSON Schema draft 2020-12) for the `agentir.report/v1` document emitted by `agentir analyze --out json`, documented in `schemas/README.md` with a deterministic synthetic-demo fixture `schemas/examples/agentir.report.v1.demo.json`. A stdlib validator in `internal/schemacheck` and `go test ./...` validate the committed fixture and freshly generated case/raw/`--no-timeline` reports.
- **CodeQL and OpenSSF Scorecard workflows** (`.github/workflows/codeql.yml`, `.github/workflows/scorecard.yml`), SHA-pinned to verified commit SHAs.
- **CI reliability**: macOS test runner pinned to `macos-15-intel`; workflow concurrency cancels superseded runs; job timeouts on CI, CodeQL, Scorecard and release jobs.

### Changed

- Release workflow now attests archives, SBOMs and `checksums.txt` with build provenance and signs them with cosign; the previously untagged attestation commit on `main` (`ci(release): attest build provenance for release archives`) is included here and its capability is active for releases tagged from v0.6.1 onward (the earlier "tagged after this change" caveat no longer applies).
- Version bumped to `0.6.1`; README, SECURITY.md and CONTRIBUTING.md document release verification, SBOMs/attestations/signatures, schemas and the new CI checks.
- `scripts/build-release.sh` default version updated to `0.6.1` and cleans stale SBOM/cosign bundle outputs before building.

## [0.6.0] - 2026-12-22

### Added

- **OTel GenAI span/log ingestion** (`internal/trace/otel.go`, `--format otel` / `otlp`, auto-detected): parses OTLP JSON trace (`resourceSpans`) and log (`resourceLogs`) exports plus JSONL span/log streams with `gen_ai.*` and MCP (`mcp.*`, `rpc.*`) semantic-convention attributes. Decodes OTLP `AnyValue`/`KeyValue` attributes (including nested `kvlistValue`/`arrayValue` and legacy flattened `gen_ai.prompt.N.*`/`gen_ai.completion.N.*`), maps chat/generate-content messages to `prompt`/`model_output`, `execute_tool` spans to `command`/`file_read`/`file_write`/`file_delete`/`network`/`mcp_call`/`tool_call` plus `tool_result`, MCP spans to `mcp_call`, status/exception errors to `error`, and applies existing redaction/clipping. Conversation IDs come from `gen_ai.conversation.id`/`gen_ai.session.id`/`mcp.session.id`, else the trace ID, with propagation to later spans in the same trace. Agent names come from `gen_ai.agent.name`, `service.name`, or `otel`. Synthetic OTLP trace/log fixtures and unit/CLI tests included.
- **Windows forensic helpers**: `powershell` parser for PSReadLine `ConsoleHost_history.txt` (line-per-command, UTF-8/UTF-16 BOM support, no fabricated timestamps) and `winevent` parser for Windows event log JSON (`wevtutil /f:json`, `Get-WinEvent | ConvertTo-Json`, wrapped `Events`) and XML (`<Events>` or standalone `<Event>`, UTF-8/UTF-16). Security 4688 / Sysmon 1 process creation and PowerShell 4104/4103 script-block records map to `command` events (with `cwd` where available and provider in `tool`), PowerShell 400/600/403 engine events to `session_start`, and other records to `win_event` with message/data summary. `collect --home` now picks up Windows PowerShell 5.x and PowerShell 7 PSReadLine history paths; Windows event exports are collected via `--source`; raw directory analysis accepts `.xml`; `--format` accepts `powershell`/`pwsh`/`psreadline` and `winevent`/`winlog`/`windows`/`eventlog` aliases. Synthetic JSON/XML/history fixtures and unit/CLI tests included.
- **Multi-machine case merge**: `agentir merge --case OUT [--now TIME] [--actor NAME] <case-dir...>` (library `evidence.Merge`) verifies every source case before copying, refuses non-empty/in-source outputs, namespaces evidence under deterministic per-source labels, preserves original paths/hashes/sizes/harness/category and adds additive provenance fields (`source_case`, `source_artifact_id`, `merged_from` on artifacts; `merged_from` on the manifest). Byte-identical artifacts (SHA-256 + size) are copied once with duplicate provenance recorded; artifacts are ordered deterministically by merged evidence path with new `EV-xxxx` IDs; `custody.jsonl` records `case_merged` (source manifest SHA-256) and `artifact_deduplicated` entries alongside `case_created`/`artifact_collected`/`manifest_written`. Merged cases pass `agentir verify` and analyze like collected cases. Unit and CLI tests cover dedup, provenance, deterministic ordering, integrity refusal and usage errors.
- **Interactive HTML report filters** (`internal/report/html.go`): self-contained client-side text search plus severity, agent and event-type filters with visible counts and reset for findings and timeline rows. No external resources, network calls or `eval`; untrusted values reach the script only through auto-escaped `data-*` attributes. Tests cover controls, absence of external URLs and attribute escaping.
- Detection refinement: IR-003 download-and-execute now also recognizes PowerShell `irm`/`Invoke-RestMethod` piped to `iex`/`Invoke-Expression` (including commands recovered from PowerShell history).

### Changed

- Version bumped to `0.6.0`; README, `docs/harness-formats.md`, `docs/case-format.md`, `docs/detections.md` and `docs/threat-model.md` document OTel/Windows parsers, merge provenance/custody actions and HTML filtering limits.
- Existing CLI commands, flags, exit codes and text/JSON/JSONL/OCSF/HTML/Markdown report schemas remain backward compatible; manifest changes are additive optional fields, and the synthetic demo case still yields 11 artifacts, 48 events, 6 sessions, 26 findings and 14/14 detection coverage.

### Known limitations

- OTLP protobuf/binary and OTel metrics are not ingested; conversation-ID propagation depends on an earlier span/log in the same trace carrying the ID.
- Windows `.evtx` binary logs and PowerShell transcripts are not parsed; positional event-data mapping is limited to known event IDs.
- Merge does not re-verify or carry over detached source signatures; re-sign the merged manifest if signature pinning is required.
- Sigma-lite rule evaluation and YARA-lite content matching are not implemented and remain roadmap items.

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

[Unreleased]: https://github.com/Amirhosseing/agentir/compare/v0.6.1...HEAD
[0.6.1]: https://github.com/Amirhosseing/agentir/releases/tag/v0.6.1
[0.6.0]: https://github.com/Amirhosseing/agentir/releases/tag/v0.6.0
[0.5.0]: https://github.com/Amirhosseing/agentir/releases/tag/v0.5.0
[0.4.0]: https://github.com/Amirhosseing/agentir/releases/tag/v0.4.0
[0.3.0]: https://github.com/Amirhosseing/agentir/releases/tag/v0.3.0
[0.2.0]: https://github.com/Amirhosseing/agentir/releases/tag/v0.2.0
[0.1.0]: https://github.com/Amirhosseing/agentir/releases/tag/v0.1.0
