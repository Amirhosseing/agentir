# Threat model and handling guidance

AgentIR processes highly sensitive incident data: prompts, commands, file paths, credentials, MCP configurations and usage logs. This document describes trust boundaries, protections and limits.

## Components and trust boundaries

```text
Source host filesystem (read)           Case vault (new directory, immutable after collect)
  ~/.claude, ~/.codex, ~/.gemini,          manifest.json (+ .sig) + custody.jsonl (+ .sig, hash chain) + evidence/
  ~/.local/share/opencode, ~/.cursor          │
  explicit --source paths                      ├── agentir verify (SHA-256 + unlisted files + custody chain/signature)
          │                                    │
          └──► agentir collect ────────────────┤
               copy with O_EXCL + stream hash  └──► agentir analyze / detect / yara (auto-verifies case first)
                                                          │
                                                          ▼
                                       redacted text/JSON/HTML/Markdown report ──► agentir ship (explicit, opt-in)
                                                                                     to Splunk HEC / Elastic / OTLP-HTTP
```

1. **Harness logs and exports are untrusted data.** They may contain hostile JSON, huge strings, Unicode tricks, prompt-injection payloads, secrets, fabricated timestamps or misleading tool names. Parsers only decode JSON and treat all strings as data. Nothing found in logs is executed.
2. **The source filesystem is read-only.** `collect` reads files and writes only inside the new `--case` directory. It refuses to use a non-empty case directory.
3. **The evidence vault is trusted only after verification.** `analyze` auto-verifies a case and fails closed if any hash/size mismatches or unlisted file exists. Hash integrity does not prove origin: a case built from fabricated logs faithfully preserves the fabrication.
4. **Manifests and custody logs can be signed (v0.3.0, extended v0.7.0).** `agentir sign` writes a detached Ed25519 signature over raw `manifest.json`; since v0.7.0 `custody.jsonl` entries are hash-chained (`prev_hash`/`hash`) and `agentir sign-custody` (or `collect/merge --sign-key`) writes a detached Ed25519 signature over the raw log (`custody.jsonl.sig`). `verify`/`analyze --public-key` check the manifest signature and, when present, the custody signature (`valid`/`invalid`/`absent`; `invalid` fails closed and also fails `verify` without a key because the chain is broken). Legacy logs without a chain are reported `unchained` and cannot be verified as signed chains. Someone who can rewrite evidence, manifest, custody log and signatures (or control the pinned public key) can create a self-consistent case, so archive verification output or anchor the signed manifest/custody head externally. Merged cases (v0.6.0) get a new manifest and custody log and must be re-signed (`merge --sign-key`) if signature pinning is required.
5. **Reports and SIEM payloads leave the vault.** Text/JSON/HTML/Markdown reports contain redacted fields by default and are the artifacts most likely copied into tickets, chat or CI. `agentir ship` (v0.7.0) is the only command that performs network requests: it posts redacted events and findings to the explicit `--url` in Splunk HEC, Elastic `_bulk` or OTLP/HTTP JSON format, sends the token only in the `Authorization` header, never prints it, refuses plaintext `http://` to non-loopback hosts unless `--insecure` is given, and makes no requests with `--dry-run`. Treat reports and shipped payloads as sensitive; `--no-redact` should be used only on controlled workstations.
6. **User rules are untrusted input (v0.7.0).** Sigma-lite YAML and YARA-lite rule files are local, read-only files parsed with bounded sizes; they cannot execute code, read arbitrary files or contact the network. Regexes use Go RE2 (linear time) with length caps, YARA scanning is bounded to 4 MiB per artifact, and unsupported rule syntax is a load error rather than a silent mismatch. Rule metadata is escaped in HTML reports.
7. **The local machine, Go toolchain and operator are trusted.** AgentIR runs with the operator's file permissions; a compromised host or malicious binary can do anything the operator can.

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
| Corrupt or hostile `.evtx` binary logs (v0.7.0) | Parsed with bounds-checked stdlib binary decoding: offsets/lengths validated against the 64 KiB chunk and record limits, node/recursion/substitution counts bounded, entity references restricted to alphanumeric names, CRC32 not trusted and not validated, corrupt records skipped with bounded warnings. Rendered XML only contains decoded event data and is re-parsed by the XML event parser. Fuzz target `FuzzParseEVTX`. |
| Tampered custody log | Per-entry hash chain (`prev_hash`/`hash`) validated by `verify` and `analyze`; a broken chain fails verification. Optional Ed25519 signature over the raw log (`custody.jsonl.sig`) fails closed on mismatch. A legacy unchained log is reported as `unchained` (not failed) for backward compatibility. |
| SIEM token or payload leakage | Tokens read from file/env only, sent only as `Authorization`, scrubbed from error messages, never in summaries or payload bodies. Shipped fields are redacted by default. `--dry-run` performs no network I/O. Plaintext `http://` refused except loopback or explicit `--insecure`. |
| Hostile Sigma-lite / YARA-lite rule files | 1 MiB rule file cap, bounded rule/string/meta counts, regex length caps, Go RE2 only, YAML subset loader rejects unknown constructs, unknown fields/modifiers/sections are load errors. YARA scan bound 4 MiB per artifact; tampered cases are refused before scanning. |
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
- **No OTel protobuf parsing.** OTel ingestion is JSON OTLP traces/logs only; protobuf/binary OTLP must be converted to JSON externally before analysis.
- **`.evtx` scope (v0.7.0).** Binary Windows Event Logs are decoded from the ELFF header, `ElfChnk\0` chunks and BinXML template records into XML events. CRC32 checksums are not validated, corrupt chunks/records are skipped with warnings (no E6-style chunk recovery), and only the common BinXML tokens and value types are supported.
- **Not full Sigma or YARA (v0.7.0).** Sigma-lite supports field selections, common modifiers and boolean/quantifier conditions without aggregations, `near`/`sequence` or timeframes. YARA-lite supports text/regex strings with `nocase`/`wide`/`ascii` and boolean/quantifier conditions over the collected case artifacts only (not arbitrary files or processes); no hex strings/jumps, modules, offsets, counts or loops. See [rules.md](rules.md).
- **SIEM shipping is explicit and basic (v0.7.0).** `ship` posts JSON over HTTP(S) to one endpoint in Splunk HEC, Elastic `_bulk` or OTLP/HTTP JSON format with bounded sequential retries; no gRPC, spooling, checkpointing or delivery guarantees beyond the HTTP response.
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
- **Multi-machine incidents:** collect one case per machine, verify each source case, then `agentir merge --case combined <case...>`; verify the merged case and re-sign manifest and custody log (`sign` + `sign-custody`, or `merge --sign-key`) before pinning a public key. Deduplicated artifacts record the other source references in `merged_from`.
- **Custody signing:** generate a key pair once (`agentir keygen`), sign the manifest and custody log at collection time (`collect --sign-key`, `sign`, `sign-custody`) or immediately after, and archive `verify --public-key --json` output in a system the analyst cannot rewrite. Never store the private key inside a case directory.
- **SIEM shipping:** preview with `--dry-run` first, prefer `--token-file` with restrictive permissions or environment variables, keep TLS verification on (avoid `--insecure` except for a self-signed collector on a trusted network), and ship only from a verified case.
- **Incident response:** start with critical findings (IR-002, IR-004, IR-013, IR-014), preserve the vault before remediation, rotate credentials that appear in evidence, and validate against cloud/host telemetry.
- **CI use:** do not run `collect` on developer homes in CI. Use `analyze` on synthetic or explicitly approved exports with `--fail-on`; review the test suite and pin the commit.

## Reporting vulnerabilities

See [SECURITY.md](../SECURITY.md). Do not attach real cases, logs, account IDs, secrets or prompts to public issues. Use synthetic data from `examples/demo/` or redact aggressively.
