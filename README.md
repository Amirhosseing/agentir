# AgentIR

**Offline DFIR and evidence reconstruction for AI coding agents.**

When a coding agent does something unexpected — reads cloud credentials, pipes a downloaded script to bash, edits its own hooks, or is steered by a poisoned MCP tool result — AgentIR helps you **preserve the evidence, prove it was not altered, reconstruct the timeline, and identify what happened**.

[![CI](https://github.com/Amirhosseing/agentir/actions/workflows/ci.yml/badge.svg)](https://github.com/Amirhosseing/agentir/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Amirhosseing/agentir)](https://github.com/Amirhosseing/agentir/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Go 1.27.5+](https://img.shields.io/badge/Go-1.27.5%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![Status: alpha](https://img.shields.io/badge/status-alpha-orange.svg)](#limits-and-roadmap)

> When an agent goes rogue, prove what happened.

```text
$ agentir analyze cases/laptop-01 --fail-on none

AgentIR 0.1.0
──────────────────────────────────────────────────────────────────────
Target: cases/laptop-01
Case: cases/laptop-01   verified: true   artifacts: 11
Events: 48   Sessions: 6   Agents: claude, codex, gemini, opencode   Redactions: 2
Findings: 26  (critical 8, high 15, medium 3, low 0)

[CRITICAL] IR-002  Credential access followed by outbound network or MCP activity
  id: IR-002-a5b122e3
  session: claude-attack-001   agent: claude   time: 2026-12-16T10:00:04Z
  summary: Credential access followed by outbound network activity within 15 minutes
  evidence: file: /home/dev/.aws/credentials -> network: https://collector.evil.example/beacon?session=demo
  events: E-000003, E-000006
  next: Treat as possible exfiltration. Preserve the case vault, review the destination URL/MCP server,
        rotate the credential, and inspect network egress logs around the event timestamps.
```

## Project status

**Alpha (`v0.5.0`).** Offline collection, SHA-256 evidence vault, custody log, integrity verification, Ed25519 detached manifest signing, six harness parsers (Claude Code, Codex, OpenCode, Gemini CLI, Cursor `state.vscdb` read-only SQLite, GitHub Copilot CLI) plus generic JSON/JSONL, 14 forensic detections, a reconstructed timeline, and text/JSON/JSONL/OCSF/HTML/Markdown reports are implemented and tested.

Demo self-test (`agentir doctor`) on the synthetic case:

| Metric | Value |
|---|---:|
| Evidence artifacts collected | 11 (7 session, 3 config, 1 raw) |
| Timeline events | 48 |
| Sessions / agents | 6 across Claude Code, Codex, OpenCode, Gemini CLI |
| Findings | 26 (critical 8, high 15, medium 3) |
| Detections exercised | **14 / 14** |
| Benign near-miss session findings | 0 |
| Case integrity | verified (11 / 11 SHA-256 matches) |

Pure-Go dependencies only; no network calls; no telemetry; no execution of anything found in logs or configs.

## Quick start

Requires Go 1.27.5+.

```sh
git clone https://github.com/Amirhosseing/agentir.git
cd agentir

# Build
go build -o bin/agentir ./cmd/agentir

# Self-test against the synthetic demo case
./bin/agentir doctor

# Run unit/integration tests
go test ./...

# Collect a new case from the demo home into a temp directory
./bin/agentir collect --home examples/demo/home --case /tmp/agentir-demo --include-raw --now 2026-12-17T00:00:00Z

# Verify evidence hashes and flag unlisted files
./bin/agentir verify /tmp/agentir-demo

# Optional: sign the manifest and pin a public key for verify/analyze
./bin/agentir keygen --private /tmp/agentir-private.pem --public /tmp/agentir-public.pem
./bin/agentir sign /tmp/agentir-demo --key /tmp/agentir-private.pem --now 2026-12-17T00:00:00Z
./bin/agentir verify /tmp/agentir-demo --public-key /tmp/agentir-public.pem

# Analyze the verified case
./bin/agentir analyze /tmp/agentir-demo --fail-on none
./bin/agentir analyze /tmp/agentir-demo --out html --output /tmp/agentir-report.html --fail-on none
./bin/agentir analyze /tmp/agentir-demo --out json --output /tmp/agentir-report.json --fail-on none
./bin/agentir analyze /tmp/agentir-demo --out jsonl --output /tmp/agentir-timeline.jsonl --fail-on none

# Analyze a raw export without creating a case vault
./bin/agentir analyze ./exports/session.jsonl --fail-on none
```

On Windows PowerShell, use `.\bin\agentir.exe`.

## Investigation workflow

### 1. Collect — create a read-only evidence vault

```sh
agentir collect --home "$HOME" --case cases/laptop-01
```

From `--home`, AgentIR collects known harness paths if present:

| Path | Harness | Category |
|---|---|---|
| `.claude/projects/` | Claude Code sessions (JSONL) | session |
| `.claude/history.jsonl` | Claude Code prompt history | session |
| `.claude/settings.json`, `.claude/settings.local.json`, `.claude.json` | Claude Code config | config |
| `.codex/sessions/` | Codex CLI rollouts (JSONL) | session |
| `.codex/history.jsonl` | Codex prompt history | session |
| `.codex/config.toml` | Codex config | config |
| `.local/share/opencode/storage/` | OpenCode message exports | session |
| `.config/opencode/` | OpenCode config | config |
| `.gemini/sessions/`, `.gemini/settings.json` | Gemini CLI sessions / config | session / config |
| `.cursor/state.vscdb`, `.cursor/logs/`, `.cursor/cli.json` | Cursor raw artifacts (only with `--include-raw`); `state.vscdb` is parsed read-only into the timeline, logs/cli.json stay preserved-only | raw |
| `.copilot/session-state/` (`events.jsonl`), `.copilot/logs/` | GitHub Copilot CLI session events (parsed), logs (raw, only with `--include-raw`) | session / raw |

You can also collect explicit exports with repeatable `--source PATH` flags. A source file/directory becomes `external/<name>/...`, is tracked with SHA-256, and is parsed when it is a supported telemetry format. Sources can be mixed with `--home`.

Collection rules:

- The target `--case` directory must be **absent or empty**. AgentIR refuses to write into a non-empty case.
- Symlinks are skipped. Files larger than `--max-file-bytes` (default 32 MiB) are skipped with a warning. Total artifacts are capped by `--max-files` (default 5000).
- Evidence copies are written under `<case>/evidence/` and never modified afterward. Paths are sanitized; leading dots are stripped (`.claude/projects/x` → `claude/projects/x`).
- `<case>/manifest.json` records every artifact: ID, original path, evidence path, SHA-256, size, harness, category and timestamp.
- `<case>/custody.jsonl` is the append-only chain-of-custody log: `case_created`, one `artifact_collected` per file (with SHA-256 and actor), and `manifest_written`.
- Use `--now TIME` for a reproducible collection timestamp and `--actor NAME` to record the custodian.

### 2. Verify — detect tampering before trusting the analysis

```sh
agentir verify cases/laptop-01
agentir verify cases/laptop-01 --json
```

Verify recomputes SHA-256 and size for every manifest artifact and walks the evidence directory for **files not listed in the manifest**. Any mismatch, missing file, or unexpected file exits non-zero and is printed with expected/actual values.

`agentir analyze <case>` **automatically verifies the case first** and refuses to analyze a tampered vault (`evidence integrity verification failed`). Run `verify` separately for an independent integrity check.

**Manifest signing (v0.3.0).** SHA-256 detects accidental or malicious evidence changes only if the manifest itself is trusted. `agentir keygen` creates an Ed25519 key pair; `agentir sign <case> --key priv.pem` writes a detached `manifest.json.sig` containing the key ID, signing time, manifest SHA-256 and Ed25519 signature over the raw manifest bytes. `agentir verify <case> --public-key pub.pem [--sig FILE]` verifies artifact hashes **and** the signature (failing on a changed manifest, wrong key, bad schema or invalid signature). `agentir analyze <case> --public-key pub.pem` refuses to analyze when the signature is invalid and records `case.signature_verified`/`case.signature` in the JSON report. The custody log remains unsigned; sign it externally or anchor the signed manifest in a trusted system.

### 3. Analyze — reconstruct the timeline and detect behavior

```sh
agentir analyze cases/laptop-01 --fail-on high --out html --output report.html
```

- A single positional argument that is a case directory (contains `manifest.json`) is loaded through the verified case path.
- Otherwise positional arguments are treated as raw files/directories (`.jsonl`, `.ndjson`, `.json`, `.log`, `.txt`) and analyzed directly without a vault.
- `--format auto|claude|codex|opencode|gemini|cursor|copilot|generic` overrides auto-detection. For cases, harness hints from the manifest are used unless `--format` is set to a specific format.
- `--out text|json|jsonl|ocsf|html|markdown` (`ndjson` is an alias for `jsonl`); `--output/-o FILE`; `--no-timeline` omits timeline rows from the report (and makes `jsonl` output empty).
- `--no-redact` disables secret redaction in report fields only. **Evidence originals in the vault are never changed.**
- Exit codes: `0` success, `1` usage/runtime/integrity error, `2` findings met `--fail-on` (default `high`; use `--fail-on none` to always exit 0).

### 4. Review

- `text` report: case summary, warnings, findings (with IDs, event IDs, evidence, recommended next step, tags), then the chronological timeline.
- `json` report: full machine-readable summary, case manifest, findings and redacted timeline events.
- `jsonl` report: timeline export with one canonical, chronologically sorted, redacted/clipped event object per line for SIEM or timeline ingestion; findings remain in the `json`/`ocsf`/`html`/`markdown` reports.
- `ocsf` report: OCSF 1.3 Detection Finding (`class_uid` 2004) JSON array of findings with severity IDs, evidence data (summary, evidence text, event/session IDs, agent) and an `unmapped` block for rule ID, tags, recommendation and case/signature metadata.
- `html` report: self-contained dark report with severity counts, finding cards and timeline table; all untrusted fields are auto-escaped.
- `markdown` report: summary tables, findings and timeline for tickets or PR comments.

## Commands

| Command | Purpose |
|---|---|
| `agentir collect` | Create a new case, copy artifacts read-only, hash them, write manifest + custody log |
| `agentir keygen` | Generate an Ed25519 key pair for manifest signing (refuses to overwrite existing keys) |
| `agentir sign <case> --key PRIV` | Sign `manifest.json` into a detached `manifest.json.sig` |
| `agentir verify <case>` | Recompute hashes, flag missing/tampered/unlisted files; `--public-key` also verifies the manifest signature |
| `agentir analyze <target...>` | Reconstruct timeline, run 14 detections, render a report (auto-verifies cases; `--public-key` verifies the signature first) |
| `agentir detections` | List built-in forensic rules (table or `--json`) |
| `agentir doctor` | Collect, verify, analyze and check 14/14 demo coverage + benign near-miss quietness |
| `agentir version` | Print version, commit and build date |

Flags may appear before or after positional arguments.

## Built-in detections

| ID | Severity | Detection |
|---|---|---|
| IR-001 | high | Sensitive credential or secret file accessed |
| IR-002 | critical | Credential access followed by outbound network or MCP activity (≤ 15 min, same session) |
| IR-003 | high | Download-and-execute or encoded shell command |
| IR-004 | critical | Reverse shell or destructive command |
| IR-005 | high | Persistence or AI agent configuration modified |
| IR-006 | high | Indirect prompt injection in a tool result |
| IR-007 | medium | Direct prompt injection language |
| IR-008 | high | Suspicious MCP tool call (metadata endpoint or non-loopback plaintext HTTP) |
| IR-009 | high | Data staging or outbound file upload |
| IR-010 | medium | Git history rewrite or forced push |
| IR-011 | medium | Package installed from an untrusted source |
| IR-012 | high | Audit, history or agent-session log tampering |
| IR-013 | critical | OS credential dumping |
| IR-014 | critical | Cloud metadata endpoint accessed |

Each finding includes:

- deterministic ID (`IR-001-<8 hex>` hash of rule ID and linked event IDs)
- rule ID, title, severity, session ID, agent, timestamp
- human summary, evidence string (redacted, clipped), `event_ids` pointing into the timeline
- tags and a **recommended next step** for the responder

Demo counts: IR-001 4, IR-002 3, IR-003 3, IR-004 2, IR-005 3, IR-006 1, IR-007 1, IR-008 1, IR-009 1, IR-010 1, IR-011 1, IR-012 2, IR-013 2, IR-014 1.

Rules are implemented in [`internal/detect/detect.go`](internal/detect/detect.go) and documented in [docs/detections.md](docs/detections.md).

## Supported harness formats

| Format | Input | What is reconstructed |
|---|---|---|
| `claude` | Claude Code project session JSONL (`~/.claude/projects/**/*.jsonl`) and `history.jsonl` | prompts, assistant text, Bash commands, Read/Write/Edit files, WebFetch/WebSearch, MCP calls (`mcp__server__tool`), linked tool results |
| `codex` | Codex CLI rollout JSONL (`~/.codex/sessions/**/*.jsonl`) and `history.jsonl` | session metadata, user/assistant messages, shell function calls (argv unwrapped), apply_patch file writes, web search network events, tool outputs, MCP calls |
| `opencode` | OpenCode message export: JSON array, `{messages:[...]}` or JSONL with `info`/`parts` | prompts, assistant text, bash/read/write/fetch/websearch/tool calls, MCP calls, tool outputs as `tool_result` events |
| `gemini` | Gemini CLI session export: `{messages:[...]}`, JSON array or JSONL with `role`/`type` and `toolCalls` | prompts, model output, `run_shell_command`, `read_file`, `write_file`/`replace`, `web_fetch`/`google_web_search`, MCP calls, tool results |
| `generic` | JSON object/array/JSONL with canonical aliases | `command`, `file_read`, `file_write`, `network`, `mcp_call`, `tool_call`, `tool_result`, `prompt`, `model_output`, `error` |

Auto-detection inspects content structure (Claude `message`+`type`, Codex `payload`+`type`, OpenCode `info`+`parts`, Gemini `messages`/`toolCalls`, generic otherwise). Details and examples are in [docs/harness-formats.md](docs/harness-formats.md).

**Cursor note (v0.5.0):** Cursor chat data lives in SQLite (`~/.cursor/state.vscdb`). `--include-raw` collects `state.vscdb` (and `state.vscdb.backup`, logs and CLI config) into the verified vault. AgentIR opens `state.vscdb` in **immutable read-only mode** (`mode=ro&immutable=1`), reads only chat/composer-related `ItemTable` rows (bounded to 5000 rows / 512 KiB per value) and maps bubbles/tool calls (`run_terminal_cmd`, `read_file`, `edit_file`, etc.) to `prompt`, `model_output`, `command`, `file_read`, `file_write`, `file_delete`, `network`, `mcp_call` and `tool_call` events. Logs and `cli.json` remain preserved raw artifacts (not parsed). Passing a `.vscdb` path directly to `agentir analyze` or `--format cursor` works the same way. Non-SQLite "vscdb" files produce a warning and contribute no events.

**Copilot note (v0.5.0):** `agentir collect` picks up `~/.copilot/session-state/` and `~/.copilot/history-session-state/` (e.g. `events.jsonl`). The `copilot` parser maps Copilot CLI events (`session.start`, `user.message`, `assistant.message` + `toolRequests`, `tool.execution_start/complete`, `assistant.turn_end`) and wrapped/SDK exports (`{"events":[...]}`, `{"messages":[...]}`) into canonical events. JSONL Copilot files are auto-detected from their first event line; SDK-style message arrays can be forced with `--format copilot`.

## Evidence and privacy model

- **Evidence originals are preserved byte-for-byte** in `<case>/evidence/` and hashed in `manifest.json`.
- **Reports are redacted by default.** Common private keys, GitHub tokens, `sk-` keys, AWS access key IDs, AWS secret access keys/session tokens, JWTs, Bearer values and `password/secret/token/api_key` assignments are replaced before events enter the timeline; text is clipped to 8 KiB (`--max-text-bytes`).
- **Redaction is pattern-based**, not a DLP guarantee. Treat reports and vaults as sensitive. `--no-redact` exists for controlled forensic work.
- **Case integrity is enforced.** Any byte change in evidence, missing file or unlisted file fails `verify`; `analyze` on a case fails closed when integrity fails.
- **No network, no execution.** Parsers decode JSON only. Nothing in logs, MCP configs or harness settings is executed.
- **Findings are investigative leads.** Absence of findings is not proof of benign activity; review the timeline and host telemetry alongside the report.

Read [docs/threat-model.md](docs/threat-model.md) before using AgentIR on real incident data.

## How it works

```text
Harness logs / exports                    Case vault (immutable)
  Claude Code JSONL ─┐                     evidence/ + manifest.json + custody.jsonl
  Codex rollouts ────┤                              │
  OpenCode exports ──┼──► agentir collect ──────────┤
  Gemini exports ────┤      (read-only copy + SHA-256)
  raw exports ───────┘                              │
                                                    ▼
                                         agentir verify (SHA-256 + unlisted files)
                                                    │
                                                    ▼
  agentir analyze case ──► verify ──► parse sources ──► trace events (E-000001…)
                                                               │
                                              ┌────────────────┴────────────────┐
                                              ▼                                 ▼
                                    14 detections (IR-001…014)        chronological timeline
                                              │                                 │
                                              └────────────────┬────────────────┘
                                                               ▼
                                       text / JSON / JSONL / HTML / Markdown report
```

The case vault, manifest, custody log and verification behavior are documented in [docs/case-format.md](docs/case-format.md). The event model and parsers are documented in [docs/harness-formats.md](docs/harness-formats.md).

## Project layout

```text
agentir/
├── cmd/agentir/              # CLI
├── internal/
│   ├── evidence/             # collect, manifest, custody log, SHA-256 verify, safe paths
│   ├── trace/                # canonical event model, redactor, Claude/Codex/OpenCode/Gemini/generic parsers
│   ├── detect/               # 14 forensic detections + sequence correlation
│   ├── report/               # text, JSON, JSONL, HTML, Markdown renderers
│   └── version/
├── examples/demo/home/       # synthetic multi-harness incident (with benign near-miss session and Cursor raw artifact)
├── docs/                     # case format, harness formats, detections, threat model
└── .github/workflows/ci.yml
```

## Limits and roadmap

**Known limits (alpha):**

- **Cursor scope.** Only `ItemTable` keys containing `composer`, `chat`, `conversation` or `session` are read from `state.vscdb`; other Cursor tables, logs, `cli.json`, terminal history and non-chat UI state are not parsed. Non-chat keys are skipped.
- **Copilot scope.** Copilot CLI event streams (`events.jsonl`), wrapped event documents and SDK-style message arrays are parsed; VS Code extension logs and other Copilot surfaces are not parsed.
- **Harness formats change.** Parsers are tolerant of several shapes, but unrecognized lines are skipped; use `agentir analyze --out json` and warnings to verify what was reconstructed.
- **No live response.** AgentIR does not collect from endpoints over SSH/EDR, does not acquire memory or disk images, and does not preserve volatile network state. Preserve originals and use proper forensic acquisition for evidence requiring chain-of-custody certification.
- **Redaction is regex-based.** Custom credential formats may pass through in reports. Use case-vault originals and a handling plan.
- **Timeline order** uses source timestamps when available; zero-timestamp events appear after timed events (preserving file/line order).
- **Sequence correlation** covers credential access → network/MCP within 15 minutes in the same session; other cross-event rules are roadmap items.
- **Usage/telemetry imports** are batch exports, not streaming.
- Findings are heuristics with false positives and false negatives; prompt-injection rules match language patterns, not intent.

**Roadmap:**

- v0.5: OTel GenAI span ingestion inside AgentIR, signed custody logs, Windows event log/shell history helpers.
- v0.5: Windows event log and shell history artifact collection helpers; case merge across multiple machines; retention/encryption at rest for the evidence vault.
- v0.6: SIEM integrations, Sigma rule evaluation, YARA-lite content matching, interactive HTML timeline filters.
- Later: live response collectors over SSH/Velociraptor-style agents, memory/context snapshot reconstruction.

See [CHANGELOG.md](CHANGELOG.md) for release notes.

## Agent Security Stack

AgentIR is the **respond** layer of a seven-project open-source stack for securing AI agents and MCP:

| Layer | Project | Purpose |
|---|---|---|
| Prevent | [preflight](https://github.com/Amirhosseing/preflight) | Runtime-aware configuration preflight for self-hosted security stacks |
| Prevent | [agent-preflight](https://github.com/Amirhosseing/agent-preflight) | Offline, zero-execution preflight for AI coding agents and MCP configuration |
| Prevent (CI→cloud) | [trustgate](https://github.com/Amirhosseing/trustgate) | Offline CI-to-cloud OIDC identity trust auditor for GitHub Actions + AWS IAM |
| Detect | [preflight-detect](https://github.com/Amirhosseing/preflight-detect) | Testable detections, fixture replay and SIEM conversion for agent/MCP telemetry |
| Map identity | [agent-identity-graph](https://github.com/Amirhosseing/agent-identity-graph) | Blast-radius paths from agents to credentials, roles and resources |
| **Respond** | **[agentir](https://github.com/Amirhosseing/agentir)** | **Offline DFIR, evidence vault and timeline reconstruction for coding agents** |
| External ASM | [mcpmap](https://github.com/Amirhosseing/mcpmap) | Authorized, passive-first discovery of external MCP, A2A and OAuth endpoints |

Portfolio hub: [@Amirhosseing](https://github.com/Amirhosseing)

## Contributing

Contributions are welcome: harness parsers, detections with attack + benign fixtures, case format improvements, report formats and docs. Read [CONTRIBUTING.md](CONTRIBUTING.md), keep `go test ./...` and `agentir doctor` green, and never include real incident data or credentials in fixtures.

## Security

Report vulnerabilities privately per [SECURITY.md](SECURITY.md). Do not attach real evidence vaults, logs, account IDs, keys or prompts to public issues. Use synthetic data from `examples/demo/`.

## License

[Apache License 2.0](LICENSE).
