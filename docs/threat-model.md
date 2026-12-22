# Threat model and handling guidance

AgentIR processes highly sensitive incident data: prompts, commands, file paths, credentials, MCP configurations and usage logs. This document describes trust boundaries, protections and limits.

## Components and trust boundaries

```text
Source host filesystem (read)           Case vault (new directory, immutable after collect)
  ~/.claude, ~/.codex, ~/.gemini,          manifest.json + custody.jsonl + evidence/
  ~/.local/share/opencode, ~/.cursor          │
  explicit --source paths                      ├── agentir verify (SHA-256 + unlisted files)
          │                                    │
          └──► agentir collect ────────────────┤
               copy with O_EXCL + stream hash  └──► agentir analyze (auto-verifies case first)
                                                          │
                                                          ▼
                                                redacted text/JSON/HTML/Markdown report
```

1. **Harness logs and exports are untrusted data.** They may contain hostile JSON, huge strings, Unicode tricks, prompt-injection payloads, secrets, fabricated timestamps or misleading tool names. Parsers only decode JSON and treat all strings as data. Nothing found in logs is executed.
2. **The source filesystem is read-only.** `collect` reads files and writes only inside the new `--case` directory. It refuses to use a non-empty case directory.
3. **The evidence vault is trusted only after verification.** `analyze` auto-verifies a case and fails closed if any hash/size mismatches or unlisted file exists. Hash integrity does not prove origin: a case built from fabricated logs faithfully preserves the fabrication.
4. **Manifests can be signed, the custody log cannot (since v0.3.0).** `agentir sign` writes a detached Ed25519 signature over raw `manifest.json`; `verify`/`analyze --public-key` check it. The custody log remains unsigned. Someone who can rewrite evidence, manifest and the signature (or control the pinned public key) can create a self-consistent case, so archive verification output or anchor the signed manifest externally. Merged cases (v0.6.0) get a new manifest/custody log and must be re-signed if signature pinning is required.
5. **Reports leave the vault.** Text/JSON/HTML/Markdown reports contain redacted fields by default and are the artifacts most likely copied into tickets, chat or CI. Treat them as sensitive. `--no-redact` produces unredacted report fields and should be used only on controlled workstations.
6. **The local machine, Go toolchain and operator are trusted.** AgentIR runs with the operator's file permissions; a compromised host or malicious binary can do anything the operator can.

## Assets

- Evidence originals in `evidence/` (prompts, tool arguments, tool outputs, commands, file paths, possibly secrets).
- Manifest and custody log integrity and evidence path safety.
- Timeline reconstruction accuracy (event ordering, session attribution, tool call/result linking).
- Finding integrity (deterministic IDs, linked event IDs, evidence strings).
- Hosts and cloud accounts referenced by the logs.
- Operator privacy: usernames, home paths, project paths.

## Threats and mitigations

| Threat | Mitigation |
|---|---|
| Evidence modified after collection | SHA-256 + size recomputed for every manifest artifact; `analyze` fails closed on a case; `verify` flags mismatches with expected/actual values. |
| Evidence planted in vault | `verify` walks `evidence/` and flags files not listed in the manifest. |
| Path traversal through manifest/evidence paths | Strict manifest decoder and `SafeEvidenceRel`: rejects absolute paths, drive letters, `..` escapes, backslashes; collector sanitizes all components and uses `O_EXCL` when writing. |
| Overwriting existing evidence | `collect` refuses non-empty case directories; files opened with `O_CREATE|O_EXCL`. |
| Symlink escape during collection | `Lstat` + `WalkDir` skip symlinks; symlinked files are not followed. |
| Oversized files / runaway collection | `--max-file-bytes` (default 32 MiB per artifact) and `--max-files` (default 5000) with warnings; raw analysis default 64 MiB. |
| Secret leakage in reports | Pattern-based redaction before events enter the timeline: private keys, GitHub tokens, `sk-` keys, AWS access key IDs/secrets/session tokens, JWTs, Bearer values, password/secret/token/api_key assignments. Text clipped to 8 KiB. Evidence vault keeps originals untouched. |
| XSS in HTML report from crafted node/tool content | `html/template` auto-escapes every field and every filter `data-*` attribute; CSS and the small timeline-filter script are static inline code. The script only toggles CSS classes from text/`data-*` comparisons — it does not use `eval`, `innerHTML` with report data, dynamic URLs or network calls. |
| Tampered source case entering a merge | `merge` strict-loads and fully verifies every source case (hashes, sizes, unlisted files) before creating the output; copies are re-hashed while streaming; the output must be absent/empty and not inside a source. |
| Malicious OTLP / Windows exports | Treated as untrusted decoded data like every other parser: stdlib JSON/XML only, no entity expansion/network, bounded warnings, regexes with bounded quantifiers, redaction/clipping on all text fields. OTel attributes are flattened with a recursion bound by the decoded JSON depth. |
| Corrupt or hostile Microsoft event XML | Decoded with Go `encoding/xml` token streaming into fixed structs; no external entities, DTDs or file includes are supported; malformed XML produces a warning. UTF-16 BOM input is transcoded in memory. |
| Prompt injection in logs steering the analyzer | No LLM/agent is used to parse or analyze; prompt-injection content is only matched as regex text. |
| Wrong attribution of tool results | Claude/Codex tool call IDs are linked to results; OpenCode/Gemini tool outputs are paired with their call. Unlinked results remain `tool_result` events without a tool name. |
| Silent parser failure | Unrecognized JSON objects are skipped with warnings; `analyze` reports warnings and JSON/HTML timeline shows reconstructed events. Review warnings for new harness versions. |
| Timestamp manipulation | Display order uses source timestamps, but `event_ids` follow ingestion order. Cross-event IR-002 uses per-session timestamp sort when all events have timestamps. Correlate with independent host telemetry. |
| Malicious export trying to exhaust regex | RE2 (linear-time, no backtracking) and bounded quantifiers (`[^\n]{0,320}`). |

## Deliberate boundaries (not provided)

- **No live acquisition.** AgentIR does not connect to endpoints, run remote commands, acquire memory/disk images, or collect volatile network state. Preserve originals and use proper forensic acquisition when certification is needed.
- **No secure deletion or encryption at rest.** The vault is plain files under the case directory. Use OS disk encryption, restrictive permissions and retention controls.
- **No malware execution/detonation.** Payloads, scripts, packages and MCP servers are never run.
- **Cursor SQLite scope (v0.5.0+).** `state.vscdb` is opened read-only/immutable and only chat/composer-related `ItemTable` rows are read; other tables, logs and UI state are not parsed.
- **No OTel protobuf or Windows `.evtx` parsing (v0.6.0).** OTel ingestion is JSON OTLP traces/logs only; Windows event ingestion is JSON/XML exports only. Binary formats must be converted to JSON/XML externally before analysis.
- **No full code-content reconstruction.** AgentIR reconstructs actions, commands, paths, URLs, MCP calls and tool outputs, not the full content of files written or read.
- **No proof of compromise.** Findings are heuristic leads. Absence of findings is not proof of benign activity.
- **No forensic certification.** The custody log is a useful record, not a certified chain-of-custody system.

## Operational guidance

- **Before collection:** if possible, snapshot or hash the source logs independently; preserve original storage. Record who collected and why (`--actor`).
- **Case creation:** write cases to encrypted storage with restricted permissions; never commit cases or keys. Use `--now` only for synthetic/test cases; real cases should record actual collection time.
- **Verification:** run `agentir verify` immediately after collection and before analysis. Archive the verification output with the report.
- **Reporting:** prefer `--out html` or JSON inside a controlled location; redact further before sharing externally. Use `--no-redact` only inside a controlled case environment with a handling plan.
- **Retention:** delete cases according to incident-handling policy; deleting is not secure erase.
- **Untrusted exports:** analyze raw exports (including OTLP traces/logs and Windows event log/history exports) in an isolated VM/container without credentials. The tool makes no network calls, but treat the machine as handling sensitive data.
- **Multi-machine incidents:** collect one case per machine, verify each source case, then `agentir merge --case combined <case...>`; verify the merged case and re-sign it before pinning a public key. Deduplicated artifacts record the other source references in `merged_from`.
- **Incident response:** start with critical findings (IR-002, IR-004, IR-013, IR-014), preserve the vault before remediation, rotate credentials that appear in evidence, and validate against cloud/host telemetry.
- **CI use:** do not run `collect` on developer homes in CI. Use `analyze` on synthetic or explicitly approved exports with `--fail-on`; review the test suite and pin the commit.

## Reporting vulnerabilities

See [SECURITY.md](../SECURITY.md). Do not attach real cases, logs, account IDs, secrets or prompts to public issues. Use synthetic data from `examples/demo/` or redact aggressively.
