# AgentIR

**Offline DFIR and evidence reconstruction for AI coding agents.**

When a coding agent does something unexpected — reads cloud credentials, pipes a downloaded script to bash, edits its own hooks, or is steered by a poisoned MCP tool result — AgentIR helps you **preserve the evidence, prove it was not altered, reconstruct the timeline, and identify what happened**.

[![CI](https://github.com/Amirhosseing/agentir/actions/workflows/ci.yml/badge.svg)](https://github.com/Amirhosseing/agentir/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Amirhosseing/agentir)](https://github.com/Amirhosseing/agentir/releases)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Amirhosseing/agentir/badge)](https://scorecard.dev/viewer/?uri=github.com/Amirhosseing/agentir)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Go 1.27.5+](https://img.shields.io/badge/Go-1.27.5%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![Status: alpha](https://img.shields.io/badge/status-alpha-orange.svg)](#limits-and-roadmap)

> When an agent goes rogue, prove what happened.

```text
$ agentir analyze cases/laptop-01 --fail-on none

AgentIR 0.7.0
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

**Evidence:** [comparison and scope](docs/comparison.md) · [benchmark method](docs/benchmark.md).

## Project status

**Alpha (`v0.7.0`).** Offline collection, SHA-256 evidence vault, hash-chained and optionally Ed25519-signed custody log, integrity verification, Ed25519 detached manifest signing, nine harness parsers (Claude Code, Codex, OpenCode, Gemini CLI, Cursor `state.vscdb` read-only SQLite, GitHub Copilot CLI, OTel GenAI OTLP JSON traces/logs, Windows PowerShell PSReadLine history, Windows event log JSON/XML exports and binary `.evtx` logs) plus generic JSON/JSONL, 14 built-in forensic detections, user-supplied **Sigma-lite** and **YARA-lite** rules, a reconstructed timeline, multi-case merge, opt-in **SIEM shipping** (Splunk HEC, Elastic `_bulk`, OTLP/HTTP JSON), interactive HTML timeline filters, and text/JSON/JSONL/OCSF/HTML/Markdown reports are implemented and tested. Releases ship CycloneDX 1.5 SBOMs, GitHub build-provenance attestations and keyless cosign signatures; CodeQL and OpenSSF Scorecard run in CI.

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

The binary is pure Go (v0.6.0–v0.7.0 features use the standard library only — the `.evtx` parser, Sigma-lite/YARA-lite engines, custody signing and SIEM shipping add no third-party Go dependencies; the v0.5.0 Cursor SQLite parser keeps its pure-Go `modernc.org/sqlite` driver); release SBOM generation uses a standard-library-only Python 3 script (`scripts/make-sbom.py`). `collect`, `verify`, `analyze`, `detect`, `yara` and `doctor` make **no network calls**; the only network code is the explicit, opt-in `agentir ship` command (and `ship --dry-run` makes no requests). No telemetry, and no execution of anything found in logs, configs or rule files.

## Install

```sh
# Homebrew (macOS and Linux)
brew tap Amirhosseing/agentir https://github.com/Amirhosseing/agentir && brew install agentir

# Scoop (Windows)
scoop bucket add agentir https://github.com/Amirhosseing/agentir && scoop install agentir

# Go install (any platform with Go 1.27.5+)
go install github.com/Amirhosseing/agentir/cmd/agentir@latest
```

The repository doubles as a Homebrew tap and Scoop bucket for release archives: [`Formula/agentir.rb`](Formula/agentir.rb) and [`bucket/agentir.json`](bucket/agentir.json). The release workflow refreshes these manifests (and the winget manifest) from the published `checksums.txt` after each release. A winget singleton manifest is kept at [`packaging/winget/Amirhosseing.AgentIR.yaml`](packaging/winget/Amirhosseing.AgentIR.yaml); winget submission is manual (`wingetcreate submit` against `microsoft/winget-pkgs`). To install from a downloaded release archive directly, see [Verifying releases](#verifying-releases).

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

# Optional: sign the manifest and custody log, then pin a public key for verify/analyze
./bin/agentir keygen --private /tmp/agentir-private.pem --public /tmp/agentir-public.pem
./bin/agentir sign /tmp/agentir-demo --key /tmp/agentir-private.pem --now 2026-12-17T00:00:00Z
./bin/agentir sign-custody --case /tmp/agentir-demo --key /tmp/agentir-private.pem --now 2026-12-17T00:00:00Z
./bin/agentir verify /tmp/agentir-demo --public-key /tmp/agentir-public.pem
# or sign the custody log at collection time:
./bin/agentir collect --home examples/demo/home --case /tmp/agentir-signed --include-raw --sign-key /tmp/agentir-private.pem

# Analyze the verified case
./bin/agentir analyze /tmp/agentir-demo --fail-on none
./bin/agentir analyze /tmp/agentir-demo --out html --output /tmp/agentir-report.html --fail-on none
./bin/agentir analyze /tmp/agentir-demo --out json --output /tmp/agentir-report.json --fail-on none
./bin/agentir analyze /tmp/agentir-demo --out jsonl --output /tmp/agentir-timeline.jsonl --fail-on none

# Evaluate user Sigma-lite rules and scan evidence with YARA-lite rules
./bin/agentir detect --rules examples/rules/sigma /tmp/agentir-demo --out json --fail-on none
./bin/agentir yara --rules examples/rules/yara/agent_exfil.yar /tmp/agentir-demo
./bin/agentir analyze /tmp/agentir-demo --rules examples/rules/sigma --yara examples/rules/yara/agent_exfil.yar --fail-on none

# Preview SIEM shipping (no network requests), then ship to a collector
./bin/agentir ship --case /tmp/agentir-demo --format splunk-hec --url https://splunk.example:8088 --dry-run
./bin/agentir ship --case /tmp/agentir-demo --format splunk-hec --url https://splunk.example:8088 --token-file /tmp/hec-token

# Analyze a raw export without creating a case vault
./bin/agentir analyze ./exports/session.jsonl --fail-on none

# Analyze OTLP GenAI traces/logs, Windows event exports or binary .evtx logs directly
./bin/agentir analyze ./exports/otel-traces.json --fail-on none
./bin/agentir analyze ./exports/winlog.xml --fail-on none
./bin/agentir analyze ./exports/Security.evtx --fail-on none

# Merge verified cases collected on multiple machines into one case
./bin/agentir merge cases/laptop-01 cases/laptop-02 --case cases/combined
```

## Documentation

- [README.md](README.md) — this overview, quick start, workflow, commands and limits.
- [docs/case-format.md](docs/case-format.md) — manifest, hash-chained custody log, custody signing, merge and verification.
- [docs/harness-formats.md](docs/harness-formats.md) — event model, format auto-detection and every parser (including `.evtx`).
- [docs/detections.md](docs/detections.md) — the 14 built-in detections.
- [docs/rules.md](docs/rules.md) — Sigma-lite and YARA-lite rule subsets, limits and examples.
- [docs/siem.md](docs/siem.md) — `agentir ship` flags, payload formats, token handling and limits.
- [docs/threat-model.md](docs/threat-model.md) — trust boundaries, mitigations, deliberate boundaries and handling guidance.
- [schemas/README.md](schemas/README.md) — `agentir.report/v1` JSON Schema, additive v0.7.0 fields and validation.
- [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md).

The wider [Agent Security Stack documentation hub](https://amirhosseing.github.io/agentsec/) links to this repository's docs.

On Windows PowerShell, use `.\bin\agentir.exe`.

## Verifying releases

Every release from `v0.6.1` onward publishes five archives (Linux/macOS `tar.gz` + Windows `zip`), a CycloneDX 1.5 SBOM for each archive (`*.cdx.json`), a keyless cosign bundle for each artifact (`*.sigstore.json`), and `checksums.txt` (`checksums.txt` covers the archives and SBOMs). All archives, SBOMs and `checksums.txt` carry GitHub build-provenance attestations and cosign signatures.

Download the artifacts you need plus `checksums.txt`, then verify from the download directory:

```sh
sha256sum -c checksums.txt --ignore-missing
gh attestation verify <archive> --repo Amirhosseing/agentir
cosign verify-blob --bundle <archive>.sigstore.json \
  --certificate-identity "https://github.com/Amirhosseing/agentir/.github/workflows/release.yml@refs/tags/<tag>" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com <archive>
```

- `sha256sum -c` checks hashes of the downloaded archives/SBOMs against `checksums.txt` (`--ignore-missing` lets you verify a subset).
- `gh attestation verify` checks the build-provenance attestation against the GitHub Actions workflow of this repository (requires the GitHub CLI).
- `cosign verify-blob` checks the keyless cosign signature; replace `<tag>` with the release tag (for example `v0.6.1`) and `<archive>` with the downloaded file. The same commands work for `*.cdx.json` and `checksums.txt` (with their `.sigstore.json` bundles).
- Each archive has a CycloneDX 1.5 SBOM (`<archive-basename>.cdx.json`) listing every member with SHA-256, size and archive path.
- OpenSSF Scorecard and CodeQL analysis run in CI (`.github/workflows/scorecard.yml`, `.github/workflows/codeql.yml`).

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
| `AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt`, `AppData/Roaming/Microsoft/PowerShell/PSReadLine/ConsoleHost_history.txt` | Windows PowerShell 5.x / PowerShell 7+ command history (parsed into `command` events) | session |
| explicit `--source` exports | Windows event log JSON/XML exports and binary `.evtx` logs, OTLP GenAI JSON/JSONL exports, other custom telemetry (auto-detected) | custom |

You can also collect explicit exports with repeatable `--source PATH` flags. A source file/directory becomes `external/<name>/...`, is tracked with SHA-256, and is parsed when it is a supported telemetry format. Sources can be mixed with `--home`. Windows event log exports (`wevtutil /f:json|xml`, `Get-WinEvent | ConvertTo-Json`, exported `<Events>` XML, or native `.evtx` files such as `C:\Windows\System32\winevt\Logs\Security.evtx`) are collected this way because Windows does not keep them at a fixed home path.

Collection rules:

- The target `--case` directory must be **absent or empty**. AgentIR refuses to write into a non-empty case.
- Symlinks are skipped. Files larger than `--max-file-bytes` (default 32 MiB) are skipped with a warning. Total artifacts are capped by `--max-files` (default 5000).
- Evidence copies are written under `<case>/evidence/` and never modified afterward. Paths are sanitized; leading dots are stripped (`.claude/projects/x` → `claude/projects/x`).
- `<case>/manifest.json` records every artifact: ID, original path, evidence path, SHA-256, size, harness, category and timestamp.
- `<case>/custody.jsonl` is the append-only chain-of-custody log: `case_created`, one `artifact_collected` per file (with SHA-256 and actor), and `manifest_written`. Since v0.7.0 every entry is hash-chained (`prev_hash`/`hash`).
- `--sign-key PRIV` signs the custody log at collection time (`custody.jsonl.sig`).
- Use `--now TIME` for a reproducible collection timestamp and `--actor NAME` to record the custodian.

### 2. Verify — detect tampering before trusting the analysis

```sh
agentir verify cases/laptop-01
agentir verify cases/laptop-01 --json
```

Verify recomputes SHA-256 and size for every manifest artifact and walks the evidence directory for **files not listed in the manifest**. Any mismatch, missing file, or unexpected file exits non-zero and is printed with expected/actual values.

`agentir analyze <case>` **automatically verifies the case first** and refuses to analyze a tampered vault (`evidence integrity verification failed`). Run `verify` separately for an independent integrity check.

**Manifest signing (v0.3.0).** SHA-256 detects accidental or malicious evidence changes only if the manifest itself is trusted. `agentir keygen` creates an Ed25519 key pair; `agentir sign <case> --key priv.pem` writes a detached `manifest.json.sig` containing the key ID, signing time, manifest SHA-256 and Ed25519 signature over the raw manifest bytes. `agentir verify <case> --public-key pub.pem [--sig FILE]` verifies artifact hashes **and** the signature (failing on a changed manifest, wrong key, bad schema or invalid signature). `agentir analyze <case> --public-key pub.pem` refuses to analyze when the signature is invalid and records `case.signature_verified`/`case.signature` in the JSON report.

**Custody chain and signing (v0.7.0).** `custody.jsonl` entries are linked with `prev_hash`/`hash` (`hash = SHA-256(prev_hash + "\n" + entry JSON + "\n")`). `verify` recomputes the chain (`custody_chain`: `valid`, `unchained` for legacy pre-v0.7.0 logs, or `invalid`; a broken chain fails verification and blocks `analyze`). `agentir sign-custody --case DIR --key priv.pem [--output FILE] [--now RFC3339]` writes a detached Ed25519 signature `custody.jsonl.sig` over the raw custody log (schema `agentir.custody-signature/v1`, including the chain head and entry count); `collect --sign-key priv.pem` and `merge --sign-key priv.pem` sign the custody log at collection/merge time. With `--public-key pub.pem [--custody-sig FILE]`, `verify` and `analyze` report `custody_signature: valid | invalid | absent` (an absent custody signature is not an error; an invalid one fails closed; a legacy unchained log cannot verify as a signed chain). The JSON report records `case.custody_chain` and `case.custody_signature`; the verification JSON adds `custody_chain` and `custody_signature`. Merged cases get a new custody log — re-sign with `merge --sign-key` if you pin keys.

### 3. Analyze — reconstruct the timeline and detect behavior

```sh
agentir analyze cases/laptop-01 --fail-on high --out html --output report.html
```

- A single positional argument that is a case directory (contains `manifest.json`) is loaded through the verified case path.
- Otherwise positional arguments are treated as raw files/directories (`.jsonl`, `.ndjson`, `.json`, `.log`, `.txt`, `.xml`, `.evtx`, or a SQLite `state.vscdb`) and analyzed directly without a vault.
- `--format auto|claude|codex|opencode|gemini|cursor|copilot|otel|powershell|winevent|evtx|generic` overrides auto-detection (`otlp`, `pwsh`/`psreadline`, `winlog`/`eventlog`/`windows` are accepted aliases; `.evtx` files are also auto-detected from their `ElfFile\0` magic). For cases, harness hints from the manifest are used unless `--format` is set to a specific format.
- `--out text|json|jsonl|ocsf|html|markdown` (`ndjson` is an alias for `jsonl`); `--output/-o FILE`; `--no-timeline` omits timeline rows from the report (and makes `jsonl` output empty).
- `--rules DIR|FILE` adds findings from user **Sigma-lite** YAML rules (`source: sigma`, rule IDs `SIGMA-<id>`); `--yara FILE|DIR` scans the verified case's text evidence artifacts with **YARA-lite** rules (`source: yara`, rule IDs `YARA-<name>`). Both are optional and only run when passed. See [docs/rules.md](docs/rules.md).
- `--public-key PUB [--sig FILE] [--custody-sig FILE]` verifies the manifest signature and, when present, the custody signature before analysis; `--yara`/`--public-key` require a collected case directory.
- `--no-redact` disables secret redaction in report fields only. **Evidence originals in the vault are never changed.**
- Exit codes: `0` success, `1` usage/runtime/integrity error, `2` findings met `--fail-on` (default `high`; use `--fail-on none` to always exit 0).

### User rules — Sigma-lite and YARA-lite (v0.7.0)

```sh
agentir detect --rules examples/rules/sigma --list
agentir detect --rules examples/rules/sigma cases/laptop-01 --out json --fail-on none
agentir yara --rules examples/rules/yara/agent_exfil.yar cases/laptop-01
agentir analyze cases/laptop-01 --rules examples/rules/sigma --yara examples/rules/yara/agent_exfil.yar --fail-on high
```

- **Sigma-lite** (`internal/detect/sigma.go`): local YAML rules with `title`, `id`, `level`, `tags`, `logsource`, `detection` selections (maps, keyword lists, list of maps) and `condition` (`selection`, `not`, `and`, `or`, parentheses, `1 of sel*`, `any/all/N of them|sel*`); field modifiers `contains`, `startswith`, `endswith`, `re` (Go RE2), `all`, `cased`; case-insensitive by default. Fields map to normalized timeline fields (`command`, `file_path`, `tool`, `event_type`, `agent`, `url`, `mcp_server`, `mcp_tool`, `arguments`, `mcp_call`, `prompt`, `content`, `cwd`, `model`, `session_id`, …). Unsupported fields, modifiers or condition syntax are load errors. No aggregations, `near`/`sequence` or timeframes. A small stdlib YAML subset loader is used (block maps/sequences, flow scalar lists, quotes, comments; no anchors, block scalars or flow maps).
- **YARA-lite** (`internal/detect/yara.go`): `rule NAME : tags { meta: ... strings: $a = "text" [nocase] [wide] [ascii] | $b = /regex/ [i][s] condition: any of them | all of them | N of them | any/all/N of ($a*) | $a and not $b | (...) }`. Scans **collected case evidence** only (a verified case directory; binary artifacts such as Cursor SQLite, `.evtx` and NUL-containing files are skipped; 4 MiB per-artifact scan bound), reporting rule name/tags/meta, artifact ID, matched strings and bounded string-hit previews. **Not full YARA**: no hex strings/jumps, modules (`pe`/`elf`/`math`/`hash`), offsets, counts, loops, `fullword`, `import`/`include` — all load errors.
- Example rules: [`examples/rules/sigma/`](examples/rules/sigma) and [`examples/rules/yara/agent_exfil.yar`](examples/rules/yara/agent_exfil.yar). On the demo case they add 4 Sigma findings and 3 YARA findings; the benign near-miss rules stay quiet.
- Full subsets, limits and output details: [docs/rules.md](docs/rules.md).

### 5. Ship to a SIEM (v0.7.0, opt-in)

```sh
agentir ship --case cases/laptop-01 --format splunk-hec --url https://splunk.example:8088 --token-file hec.token --batch 50 --dry-run
agentir ship --case cases/laptop-01 --format elastic-bulk --url https://elastic.example:9200 --index agentir   # ELASTIC_API_KEY env
agentir ship --case cases/laptop-01 --format otlp-http --url https://otel.example:4318
```

- `agentir ship` is the **only** command that makes network requests, and only when run without `--dry-run`. It verifies the case first, then POSTs redacted findings and timeline events as **Splunk HEC** JSON events (`/services/collector/event`, `Authorization: Splunk <token>`), **Elastic `_bulk`** NDJSON pairs (`/_bulk`, `Authorization: ApiKey <token>`) or **OTLP/HTTP JSON logs** (`/v1/logs`, optional `Authorization: Bearer <token>`).
- Tokens come from `--token-file FILE` or `SPLUNK_HEC_TOKEN` / `ELASTIC_API_KEY`; they are sent only in the `Authorization` header and never printed, logged or included in summaries or payload bodies.
- `--batch N` (default 50), bounded retries (`--max-retries`, default 3) on network errors, HTTP 429/5xx and Elastic `errors: true`; `https://` is the default and plaintext `http://` is refused for non-loopback hosts unless `--insecure` is given (which also skips TLS verification for self-signed collectors). `--dry-run` prints the batch/item/byte summary and makes zero requests.
- `--rules`/`--yara` include user-rule findings; `--fail-on` (default `high`) exits `2` after a successful ship if findings meet the threshold.
- Payload examples, flags and limits: [docs/siem.md](docs/siem.md).

### 4. Review

- `text` report: case summary, warnings, findings (with IDs, event IDs, evidence, recommended next step, tags), then the chronological timeline.
- `json` report: full machine-readable summary, case manifest, findings and redacted timeline events. The format is identified by `"schema": "agentir.report/v1"` and published as JSON Schema draft 2020-12 at [`schemas/agentir.report.v1.schema.json`](schemas/agentir.report.v1.schema.json) (see [`schemas/README.md`](schemas/README.md) for compatibility policy and validation). Consumers should ignore unknown properties; additive fields keep the `v1` schema id.
- `jsonl` report: timeline export with one canonical, chronologically sorted, redacted/clipped event object per line for SIEM or timeline ingestion; findings remain in the `json`/`ocsf`/`html`/`markdown` reports.
- `ocsf` report: OCSF 1.3 Detection Finding (`class_uid` 2004) JSON array of findings with severity IDs, evidence data (summary, evidence text, event/session IDs, agent) and an `unmapped` block for rule ID, tags, recommendation and case/signature metadata.
- `html` report: self-contained dark report with severity counts, finding cards and timeline table, plus a client-side filter bar (free-text search, severity, agent, event type, reset, visible counts). The inline JavaScript only toggles rows/cards using escaped `data-*` attributes; there are no external assets, network calls or `eval`. All untrusted fields are auto-escaped.
- `markdown` report: summary tables, findings and timeline for tickets or PR comments.

## Commands

| Command | Purpose |
|---|---|
| `agentir collect` | Create a new case, copy artifacts read-only, hash them, write manifest + custody log |
| `agentir merge --case OUT <case-dir...>` | Verify source cases, then merge them into a new case with namespaced evidence, preserved hashes/provenance and content deduplication |
| `agentir keygen` | Generate an Ed25519 key pair for manifest signing (refuses to overwrite existing keys) |
| `agentir sign <case> --key PRIV` | Sign `manifest.json` into a detached `manifest.json.sig` |
| `agentir sign-custody --case DIR --key PRIV` | Sign the hash-chained `custody.jsonl` into a detached `custody.jsonl.sig` (v0.7.0) |
| `agentir verify <case>` | Recompute hashes, flag missing/tampered/unlisted files, validate the custody hash chain; `--public-key` also verifies the manifest signature and reports the custody signature (`valid`/`invalid`/`absent`) |
| `agentir analyze <target...>` | Reconstruct timeline, run 14 built-in detections (+ optional `--rules` Sigma-lite / `--yara` YARA-lite), render a report (auto-verifies cases; `--public-key` verifies signatures first) |
| `agentir detect --rules DIR <target>` | Evaluate user Sigma-lite YAML rules against the timeline (findings `source: sigma`); `--list` shows loaded rules |
| `agentir yara --rules FILE <case>` | Scan verified case evidence with YARA-lite content rules (findings `source: yara`); `--json`/`--list` |
| `agentir ship --case DIR --format F --url URL` | Ship findings and timeline events to Splunk HEC, Elastic `_bulk` or OTLP/HTTP JSON (opt-in network egress; `--dry-run`, `--token-file`, `--batch`, `--insecure`) |
| `agentir detections` | List built-in forensic rules (table or `--json`) |
| `agentir doctor` | Collect (with a signed custody log), verify, analyze and check 14/14 demo coverage, custody chain/signature and benign near-miss quietness |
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
- optional `source` (`sigma` for Sigma-lite findings, `yara` for YARA-lite findings; omitted for built-in rules)

Demo counts: IR-001 4, IR-002 3, IR-003 3, IR-004 2, IR-005 3, IR-006 1, IR-007 1, IR-008 1, IR-009 1, IR-010 1, IR-011 1, IR-012 2, IR-013 2, IR-014 1.

Rules are implemented in [`internal/detect/detect.go`](internal/detect/detect.go) and documented in [docs/detections.md](docs/detections.md). User rules are documented in [docs/rules.md](docs/rules.md); the built-in count stays at 14 (`agentir detections`, `agentir doctor` 14/14).

## Supported harness formats

| Format | Input | What is reconstructed |
|---|---|---|
| `claude` | Claude Code project session JSONL (`~/.claude/projects/**/*.jsonl`) and `history.jsonl` | prompts, assistant text, Bash commands, Read/Write/Edit files, WebFetch/WebSearch, MCP calls (`mcp__server__tool`), linked tool results |
| `codex` | Codex CLI rollout JSONL (`~/.codex/sessions/**/*.jsonl`) and `history.jsonl` | session metadata, user/assistant messages, shell function calls (argv unwrapped), apply_patch file writes, web search network events, tool outputs, MCP calls |
| `opencode` | OpenCode message export: JSON array, `{messages:[...]}` or JSONL with `info`/`parts` | prompts, assistant text, bash/read/write/fetch/websearch/tool calls, MCP calls, tool outputs as `tool_result` events |
| `gemini` | Gemini CLI session export: `{messages:[...]}`, JSON array or JSONL with `role`/`type` and `toolCalls` | prompts, model output, `run_shell_command`, `read_file`, `write_file`/`replace`, `web_fetch`/`google_web_search`, MCP calls, tool results |
| `otel` (v0.6.0) | OTLP JSON trace exports (`resourceSpans`), log exports (`resourceLogs`) and JSONL span/log streams | GenAI chat/completion messages (`gen_ai.input.messages` / `gen_ai.output.messages`, legacy prompt/completion events), `execute_tool` spans mapped to `command`, `file_read`, `file_write`, `file_delete`, `network`, `mcp_call` or `tool_call` plus `tool_result`, MCP `tools/call`/resource/prompt spans to `mcp_call`, span errors/exceptions to `error` |
| `powershell` (v0.6.0) | PSReadLine `ConsoleHost_history.txt` (UTF-8 or UTF-16 with BOM) | one `command` event per non-empty history line (no timestamps in PSReadLine history; events stay in file order) |
| `winevent` (v0.6.0, `.evtx` in v0.7.0) | Windows event log exports: `wevtutil /f:json`, `Get-WinEvent \| ConvertTo-Json`, `wevtutil /f:xml` / `<Events>` XML (UTF-8/UTF-16) and native binary `.evtx` files (`--format evtx` or auto-detected) | process-creation and PowerShell script-block events with command text → `command` (+ `cwd` / provider in `tool`); PowerShell engine start → `session_start`; other records → `win_event` with message/data summary |
| `generic` | JSON object/array/JSONL with canonical aliases | `command`, `file_read`, `file_write`, `network`, `mcp_call`, `tool_call`, `tool_result`, `prompt`, `model_output`, `error` |

Auto-detection inspects content structure (Claude `message`+`type`, Codex `payload`+`type`, OpenCode `info`+`parts`, Gemini `messages`/`toolCalls`, Copilot event types, OTLP `resourceSpans`/`resourceLogs`/span shapes, Windows event `Event`/`System`/`Events` JSON, `<Event>` XML or the binary `ElfFile\0` magic; PSReadLine history by `ConsoleHost_history.txt` path/harness hint, generic otherwise). Details and examples are in [docs/harness-formats.md](docs/harness-formats.md).

**Cursor note (v0.5.0):** Cursor chat data lives in SQLite (`~/.cursor/state.vscdb`). `--include-raw` collects `state.vscdb` (and `state.vscdb.backup`, logs and CLI config) into the verified vault. AgentIR opens `state.vscdb` in **immutable read-only mode** (`mode=ro&immutable=1`), reads only chat/composer-related `ItemTable` rows (bounded to 5000 rows / 512 KiB per value) and maps bubbles/tool calls (`run_terminal_cmd`, `read_file`, `edit_file`, etc.) to `prompt`, `model_output`, `command`, `file_read`, `file_write`, `file_delete`, `network`, `mcp_call` and `tool_call` events. Logs and `cli.json` remain preserved raw artifacts (not parsed). Passing a `.vscdb` path directly to `agentir analyze` or `--format cursor` works the same way. Non-SQLite "vscdb" files produce a warning and contribute no events.

**Copilot note (v0.5.0):** `agentir collect` picks up `~/.copilot/session-state/` and `~/.copilot/history-session-state/` (e.g. `events.jsonl`). The `copilot` parser maps Copilot CLI events (`session.start`, `user.message`, `assistant.message` + `toolRequests`, `tool.execution_start/complete`, `assistant.turn_end`) and wrapped/SDK exports (`{"events":[...]}`, `{"messages":[...]}`) into canonical events. JSONL Copilot files are auto-detected from their first event line; SDK-style message arrays can be forced with `--format copilot`.

**OTel GenAI note (v0.6.0):** `agentir analyze exports/otel.json --format otel` (or auto-detected) decodes OTLP JSON `AnyValue` attributes, resources, scopes, spans, span events and log records using `gen_ai.*` and MCP semantic conventions. Session IDs come from `gen_ai.conversation.id`, `gen_ai.session.id` or `mcp.session.id`; otherwise the trace ID is used and a conversation ID discovered on an earlier span is propagated to later spans with the same trace ID. Agent names come from `gen_ai.agent.name`, then `service.name`, then `otel`. All text fields are redacted/clipped by the usual rules. OTel protobuf/binary exports and metrics are not parsed.

**Windows note (v0.6.0, `.evtx` in v0.7.0):** `collect --home` picks up PSReadLine history for Windows PowerShell and PowerShell 7. PSReadLine history has no timestamps; each non-empty line becomes a `command` event attributed to `powershell` and is evaluated by the normal command detections. Windows event log JSON/XML exports and binary `.evtx` files can be analyzed directly (including `.xml`/`.evtx` files discovered in a raw directory) or collected with `--source` (for example `--source C:\Windows\System32\winevt\Logs\Security.evtx`). Security 4688 / Sysmon 1 process creation and PowerShell 4104/4103 script-block records become `command` events (feeding IR-001/IR-003/IR-009 etc.), PowerShell engine start (400/600/403) becomes `session_start`, and everything else is preserved as `win_event` with `content` carrying the message or a data summary. Named `EventData` values are preferred; positional `Properties`/`Data` arrays are mapped for Sysmon 1, 4688, 4104/4103 and 400/600. The stdlib-only `.evtx` parser decodes the ELFF header, 64 KiB chunks, event records and BinXML templates/substitutions to XML and feeds the same mapping; it does not validate CRC32 checksums, does not perform E6-style chunk recovery, and skips corrupt records/chunks with warnings.

**Merge note (v0.6.0, custody signing v0.7.0):** `agentir merge --case OUT [--now TIME] [--actor NAME] [--sign-key PRIV] <case-dir...>` verifies every source case first (hash, size, unlisted-file and custody-chain checks; tampered sources abort the merge) and refuses a non-empty or in-source output directory. Each source is copied under `evidence/<label>/...`, where `<label>` is `<case-basename>-<6 hex of source path>`; merged artifacts keep their original `original_path`, `sha256`, `size`, `harness` and `category` and gain `source_case`, `source_artifact_id` and (for deduplicated copies) `merged_from` provenance. Byte-identical artifacts (same SHA-256 and size) are copied once and listed in the surviving artifact's `merged_from`. Artifacts are ordered by merged evidence path, IDs are reassigned `EV-0001…`, and the manifest records `merged_from` source cases. `custody.jsonl` is hash-chained and adds `case_merged` (source manifest SHA-256) and `artifact_deduplicated` entries. The merged manifest/custody are new files; verify with `agentir verify OUT`, sign the manifest with `agentir sign` if you pin a key, and pass `--sign-key` (or run `agentir sign-custody --case OUT --key …`) to sign the merged custody log — source signatures are not carried over. Source manifests are not modified.

## Evidence and privacy model

- **Evidence originals are preserved byte-for-byte** in `<case>/evidence/` and hashed in `manifest.json`.
- **Reports are redacted by default.** Common private keys, GitHub tokens, `sk-` keys, AWS access key IDs, AWS secret access keys/session tokens, JWTs, Bearer values and `password/secret/token/api_key` assignments are replaced before events enter the timeline; text is clipped to 8 KiB (`--max-text-bytes`).
- **Redaction is pattern-based**, not a DLP guarantee. Treat reports and vaults as sensitive. `--no-redact` exists for controlled forensic work.
- **Case integrity is enforced.** Any byte change in evidence, missing file or unlisted file fails `verify`; a broken `custody.jsonl` hash chain or an invalid custody signature also fails verification; `analyze` on a case fails closed when integrity fails. Legacy unchained custody logs remain accepted and are reported as `unchained`.
- **No network by default, no execution.** Parsers decode JSON/XML/SQLite/binary event logs only; rule files (Sigma-lite/YARA-lite) are read-only local data and nothing in logs, MCP configs, harness settings or rules is executed. `collect`, `verify`, `analyze`, `detect`, `yara` and `doctor` make no network calls. The only network code is the explicit `agentir ship` command (and `--dry-run` makes no requests); SIEM tokens are sent only in the `Authorization` header and never printed.
- **Findings are investigative leads.** Absence of findings is not proof of benign activity; review the timeline and host telemetry alongside the report.

Read [docs/threat-model.md](docs/threat-model.md) before using AgentIR on real incident data.

## How it works

```text
Harness logs / exports                    Case vault (immutable)
  Claude/Codex/Copilot ─┐                  evidence/ + manifest.json (+ .sig)
  OpenCode/Gemini/Cursor┤                  + custody.jsonl (hash chain) (+ .sig)
  OTel GenAI JSON/JSONL┼──► agentir collect ────────┤
  PowerShell history ──┤      (read-only copy + SHA-256, optional --sign-key)
  Windows events JSON/ │
  XML and .evtx logs ──┘                           ├──► agentir merge cases... --case combined [--sign-key]
                                                   ▼
                                         agentir verify (SHA-256 + unlisted files + custody chain/signatures)
                                                    │
                                                    ▼
  agentir analyze case ──► verify ──► parse sources ──► trace events (E-000001…)
                                                               │
                                              ┌────────────────┴────────────────┐
                                              ▼                                 ▼
                                    14 built-in detections             chronological timeline
                                    (+ user Sigma-lite / YARA-lite)
                                              │                                 │
                                              └────────────────┬────────────────┘
                                                               ▼
                              text / JSON / JSONL / OCSF / HTML (filters) / Markdown report
                                                               │
                                                               ▼  (explicit, opt-in)
                              agentir ship ──► Splunk HEC / Elastic _bulk / OTLP-HTTP JSON
```

The case vault, manifest, custody log, custody signing and verification behavior are documented in [docs/case-format.md](docs/case-format.md). The event model and parsers are documented in [docs/harness-formats.md](docs/harness-formats.md); user rules in [docs/rules.md](docs/rules.md); SIEM shipping in [docs/siem.md](docs/siem.md).

## Project layout

```text
agentir/
├── cmd/agentir/              # CLI (collect, merge, keygen, sign, sign-custody, verify, analyze, detect, yara, ship, detections, doctor)
├── internal/
│   ├── evidence/             # collect, merge, manifest, hash-chained custody log, SHA-256 verify, Ed25519 manifest/custody signing, safe paths (Cursor SQLite parser also uses pure-Go modernc.org/sqlite)
│   ├── trace/                # canonical event model, redactor, harness parsers (Claude/Codex/OpenCode/Gemini/Cursor/Copilot/OTel/PowerShell/WinEvent/EVTX/generic)
│   ├── evtxtest/             # synthetic .evtx builder for tests only
│   ├── detect/               # 14 forensic detections + sequence correlation, Sigma-lite YAML loader/evaluator, YARA-lite parser/matcher
│   ├── siem/                 # Splunk HEC, Elastic _bulk, OTLP/HTTP JSON payload builders + bounded-retry HTTP shipper (stdlib only)
│   ├── report/               # text, JSON, JSONL, OCSF, HTML (with client-side filters), Markdown renderers
│   ├── schemacheck/          # stdlib JSON Schema validator + report schema tests
│   └── version/
├── schemas/                  # published JSON Schema (agentir.report/v1), notes and demo fixture
├── Formula/                  # Homebrew formula for the latest release
├── bucket/                   # Scoop manifest for the latest release
├── packaging/winget/         # winget singleton manifest (manual submission)
├── scripts/                  # build-release.sh, make-sbom.py, update_packaging.py
├── examples/demo/home/       # synthetic multi-harness incident (with benign near-miss session and Cursor raw artifact)
├── examples/rules/           # example Sigma-lite (sigma/*.yml) and YARA-lite (yara/*.yar) rules
├── docs/                     # case format, harness formats, detections, rules, SIEM shipping, threat model
└── .github/workflows/        # ci.yml, codeql.yml, scorecard.yml, release.yml
```

## Limits and roadmap

**Known limits (alpha):**

- **Cursor scope.** Only `ItemTable` keys containing `composer`, `chat`, `conversation` or `session` are read from `state.vscdb`; other Cursor tables, logs, `cli.json`, terminal history and non-chat UI state are not parsed. Non-chat keys are skipped. Cursor parsing keeps the pure-Go `modernc.org/sqlite` module from v0.5.0; v0.6.x and v0.7.0 features (`.evtx`, Sigma-lite, YARA-lite, custody signing, SIEM shipping) add no third-party Go dependencies.
- **Copilot scope.** Copilot CLI event streams (`events.jsonl`), wrapped event documents and SDK-style message arrays are parsed; VS Code extension logs and other Copilot surfaces are not parsed.
- **OTel scope.** Only OTLP JSON traces/logs are ingested, not protobuf/binary OTLP or metrics. Coverage focuses on GenAI and MCP semantic conventions (`gen_ai.*`, `mcp.*`, `rpc.*`); conversation IDs are propagated to later spans sharing a trace ID only when an earlier span/log declared one. Unrecognized JSON objects produce warnings. The OTel parser is stdlib-only.
- **Windows scope.** PowerShell support reads line-oriented PSReadLine `ConsoleHost_history.txt` only (no PowerShell transcripts or timestamps). Event log support reads JSON/XML exports and binary `.evtx` files; positional event-data mapping is limited to Security 4688, Sysmon 1, PowerShell 4104/4103 and 400/600, and unmapped records remain `win_event` with a message/data summary. Windows event log exports have no fixed home path and must be passed via `--source` (or analyzed raw).
- **`.evtx` scope (v0.7.0).** The stdlib parser decodes the ELFF header, `ElfChnk\0` 64 KiB chunks, event records and BinXML template instances with substitutions (UTF-16LE/ANSI strings, integers, floats, booleans, binary, GUID, FILETIME, SYSTEMTIME, SID, hex32/64, nested BinXML, string arrays). CRC32 checksums are **not** validated; there is no E6-style chunk/CRC recovery — corrupt chunks or records are skipped with warnings; only the common BinXML tokens needed to render `Event`/`System`/`EventData`/`UserData` are supported; records with a mismatched size trailer are skipped. Synthetic `.evtx` fixtures are built in tests (`internal/evtxtest`).
- **Sigma-lite / YARA-lite scope (v0.7.0).** Not full Sigma or YARA: Sigma-lite has no aggregations, `near`/`sequence`, timeframes or logsource filtering and uses a YAML subset (no anchors, block scalars, flow mappings); YARA-lite has no hex strings/jumps, modules, offsets, counts, loops, `fullword`, `import`/`include`, scans only case evidence artifacts (binary artifacts skipped, 4 MiB per-artifact bound) and has no `wide`/`ascii` on regexes. Unsupported syntax is a load error. Rules are local read-only files; nothing is downloaded or executed.
- **SIEM shipping scope (v0.7.0).** `agentir ship` posts JSON over HTTP(S) to one endpoint per run (Splunk HEC, Elastic `_bulk` or OTLP/HTTP JSON logs) with sequential bounded retries and no spooling/checkpointing; no gRPC, syslog or vendor SDKs. `--insecure` disables TLS verification for the whole client.
- **Custody signatures (v0.7.0).** Legacy unchained logs are reported as `unchained` and cannot be verified as signed chains; an absent `custody.jsonl.sig` is reported as `absent` (not an error); `merge` does not carry over source signatures. Encryption at rest is not built in — use OS disk encryption and restrictive permissions.
- **Merge scope.** Merge requires verified source cases and writes a new manifest/custody log with a new hash chain; source signatures are not re-verified or carried over, so re-sign with `merge --sign-key` (or `sign`/`sign-custody`) if signature pinning is required. Deduplication is exact content matching by SHA-256 and size. Evidence paths are namespaced by source case label; a merged case can itself be merged again, nesting labels.
- **Harness formats change.** Parsers are tolerant of several shapes, but unrecognized lines are skipped; use `agentir analyze --out json` and warnings to verify what was reconstructed.
- **No live response.** AgentIR does not collect from endpoints over SSH/EDR, does not acquire memory or disk images, and does not preserve volatile network state. Preserve originals and use proper forensic acquisition for evidence requiring chain-of-custody certification.
- **Redaction is regex-based.** Custom credential formats may pass through in reports. Use case-vault originals and a handling plan.
- **Timeline order** uses source timestamps when available; zero-timestamp events (e.g. PowerShell history commands) appear after timed events (preserving file/line order).
- **Sequence correlation** covers credential access → network/MCP within 15 minutes in the same session; other cross-event rules are roadmap items.
- **Usage/telemetry imports** are batch exports, not streaming.
- **HTML report filters** are client-side static JavaScript over the rendered rows/cards; they are a usability aid, not an access-control boundary — redact before sharing the file.
- Findings are heuristics with false positives and false negatives; prompt-injection rules match language patterns, not intent.

**Roadmap:**

- Retention and encryption at rest guidance for the evidence vault (built-in vault encryption is not implemented; use OS disk encryption).
- Live response collectors over SSH/Velociraptor-style agents; memory/context snapshot reconstruction.
- Richer Sigma-lite/YARA-lite coverage (more modifiers/operators, hex strings) and additional SIEM formats (syslog, gRPC OTLP), keeping unsupported syntax a clear load error.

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
