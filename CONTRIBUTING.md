# Contributing to AgentIR

Thanks for helping improve offline forensics for AI coding agents.

## Ways to contribute

- New harness parsers (Cursor SQLite, Copilot, other agent runtimes).
- New detections with positive **and** benign near-miss demo events.
- Evidence collection helpers (platform-specific artifact locations, shell histories).
- Report formats (OCSF/JSONL timeline export, SARIF) and usability improvements.
- Sigma-lite / YARA-lite subset improvements (more field modifiers, value types, condition operators) with synthetic rule fixtures and tests; unsupported syntax must stay a clear load error.
- SIEM payload formats and shipping hardening (see `docs/siem.md`); tests must stay offline (`httptest` only).
- Documentation, threat-model refinements and tests.
- Bug reports with **synthetic** reproductions only. Never attach real cases, logs, credentials, account IDs or prompts.

## Development setup

Requires Go 1.27.5+ (standard library plus the pure-Go `modernc.org/sqlite` driver for Cursor `.vscdb` parsing; avoid new third-party Go dependencies). Python 3 (standard library only) is used by `scripts/make-sbom.py`.

```sh
git clone https://github.com/Amirhosseing/agentir.git
cd agentir

go test ./...
go vet ./...
go run ./cmd/agentir doctor
python3 scripts/make-sbom.py --help
```

`go test ./...` includes JSON Schema validation: `internal/schemacheck` validates the committed demo report (`schemas/examples/agentir.report.v1.demo.json`) against `schemas/agentir.report.v1.schema.json`, and `cmd/agentir` tests validate freshly generated `analyze --out json` reports against the same schema.

## Repository layout

| Path | Purpose |
|---|---|
| `cmd/agentir/` | CLI commands and exit codes |
| `internal/evidence/` | Collection, manifest/custody, hash chain, Ed25519 signing (`manifest.json.sig`, `custody.jsonl.sig`), merge, verification, safe paths |
| `internal/trace/` | Event model, redactor, format detection, parsers (including stdlib-only `.evtx`) |
| `internal/evtxtest/` | Synthetic `.evtx` builder used only by tests |
| `internal/detect/` | Built-in rules, Sigma-lite YAML loader/evaluator, YARA-lite parser/matcher, finding IDs |
| `internal/siem/` | Splunk HEC, Elastic `_bulk` and OTLP/HTTP JSON payload builders and bounded-retry HTTP shipper |
| `internal/report/` | Text, JSON, JSONL, OCSF, HTML, Markdown renderers |
| `internal/schemacheck/` | stdlib JSON Schema validator and report schema tests |
| `schemas/` | Published JSON Schema (`agentir.report/v1`), notes and demo fixture |
| `scripts/` | `build-release.sh` (cross-platform archives) and `make-sbom.py` (CycloneDX 1.5 SBOM generator, stdlib Python 3) |
| `examples/demo/home/` | Synthetic multi-harness demo artifacts |
| `examples/rules/` | Example Sigma-lite (`sigma/*.yml`) and YARA-lite (`yara/*.yar`) rules used by tests and docs |
| `docs/` | Case format, harness formats, built-in detections, user rules, SIEM shipping, threat model |

## Adding a detection

1. Add a `Rule` entry in `internal/detect/detect.go` with the next `IR-0NN` ID, severity, description, recommendation and tags.
2. Implement matching with typed `trace.Event` fields and bounded regexes. Use `[^\n]{0,N}` quantifiers; never use unbounded `.*` on commands or content.
3. Extend the synthetic Claude attack session in `examples/demo/home/.claude/projects/-home-dev-agent-platform/session-attack.jsonl` so the rule fires at least once.
4. Add a benign near-miss to the Claude benign session or `TestBenignTraps`, and a positive test.
5. Update exact counts in:
   - `internal/detect/detect_test.go` (rule counts and total)
   - `cmd/agentir/main_test.go` (doctor coverage string, severity counts if changed)
   - `internal/report/report_test.go` if sample counts change
6. Update `docs/detections.md`, README counts and `CHANGELOG.md`.
7. Run `go test ./...` and `go run ./cmd/agentir doctor`. `doctor` expects 14/14 coverage for the current rule set; if you add rules, update `doctor`'s expected coverage implicitly (it uses `detect.Rules()`), the doctor test string, and the benign-session check remains mandatory.

Rules must:
- never execute or resolve anything from logs
- not rely on redacted secret values; match behavior, paths, commands, URLs or injection phrases
- include a concrete benign near-miss unless inherently unambiguous
- produce deterministic findings (sorted, stable IDs)

## Adding a harness parser

1. Add `parse<Harness>` in `internal/trace/` using `newBuilder`, `b.event`, `b.text`, `b.add`.
2. Register it in `ParseSources`, `normalizeFormat`, `DetectFormat` and `pickFormat`.
3. Add collection metadata in `internal/evidence/collect.go` (`knownPaths`, `guessHarness`).
4. Add a synthetic sample under `examples/demo/home/` and tests in `internal/trace/trace_test.go` (including auto-detection).
5. Document only the input shapes you actually tested; list unrecognized shapes as limitations.
6. Update `docs/harness-formats.md`, README and CHANGELOG.

For binary formats like `.evtx`, build fixtures in code (see `internal/evtxtest`) instead of committing binary blobs, bound every offset/length/count, skip corrupt records with warnings, and add a bounded `Fuzz*` target.

## Changing custody logs, user rules or SIEM shipping

- **Custody chain/signature:** never silently drop `prev_hash`/`hash` from new logs; keep legacy unchained logs verifiable (`unchained`) and make invalid chains/signatures fail closed. Add unit tests for tamper, wrong key, broken link, legacy log and `collect/merge --sign-key`.
- **Sigma-lite / YARA-lite:** document every supported field/modifier/operator in `docs/rules.md`; anything unsupported must be a load error. Keep rules local-file only, bound file/string/regex sizes, use Go RE2, and add positive, negative and malformed-rule tests plus a bounded fuzz target. Example rules live in `examples/rules/`.
- **SIEM shipping:** stdlib `net/http` only; tokens come from `--token-file` or env and must never be logged or put in summaries/payload bodies; `--dry-run` must make no requests; tests must use `httptest` servers only (no real endpoints). `ship` is the only package allowed to perform network I/O.

## Changing the case format

- Keep manifest decoding strict (unknown fields rejected).
- Never write inside an existing non-empty case directory.
- Evidence paths must pass `SafeEvidenceRel`; no absolute paths, drive letters, backslashes or `..`.
- Hash verification must compare both SHA-256 and size and flag unlisted files.
- `analyze` on a case must keep failing closed when verification fails.
- Bump the `agentir.case/v1` schema for backward-incompatible changes and document migration.

## Changing the JSON report

- Keep `agentir.report/v1` backward compatible within `v1`: add optional fields rather than renaming or removing existing ones.
- Update `schemas/agentir.report.v1.schema.json` and the committed fixture `schemas/examples/agentir.report.v1.demo.json` (see `schemas/README.md` for the regeneration commands) when the report shape intentionally changes.
- `go test ./...` must pass, including `internal/schemacheck` and the CLI report-schema checks.

## Release and SBOM tooling

- `python3 scripts/make-sbom.py --dist DIR --tool NAME --version X.Y.Z [--timestamp RFC3339]` writes one deterministic CycloneDX 1.5 JSON SBOM per `.tar.gz`/`.zip` and rewrites `checksums.txt` to cover archives and SBOMs.
- Test it locally against a small fake `dist/` directory (one `.tar.gz` and one `.zip`): run twice with the same `--timestamp` (or `SOURCE_DATE_EPOCH`) and confirm identical output and `sha256sum -c checksums.txt`.
- Workflows must keep actions pinned to full 40-hex commit SHAs with a `# vN` comment; verify new SHAs via the GitHub API (dereference annotated tags).

## Code style

- `gofmt -w cmd internal` and `go vet ./...`.
- Prefer the standard library; adding a dependency needs a clear justification.
- Keep outputs deterministic: sort timelines, findings and manifest artifacts; avoid timestamps in verification output.
- No network calls, no subprocess execution, no telemetry.
- Conventional commit prefixes encouraged: `feat(trace):`, `feat(detect):`, `fix(evidence):`, `docs:`, `test:`, `ci:`.

## Fixtures and privacy

- Use synthetic data only: fake domains (`*.evil.example`), documentation IPs (`203.0.113.0/24`), clearly placeholder tokens.
- Never include real prompts, keys, customer data, incident logs or case vaults.
- Real-world false-positive reports should be reduced to a minimal synthetic trace that reproduces the behavior.

## Pull request checklist

- [ ] `go test ./...` passes (includes JSON Schema validation).
- [ ] `go vet ./...` passes.
- [ ] Workflow YAML stays valid and new actions are pinned to verified commit SHAs.
- [ ] `go run ./cmd/agentir doctor` reports `14/14` (or updated rule total) and `benign session findings: 0`.
- [ ] Positive and benign tests added for new behavior (fuzz seeds for new parsers/rules).
- [ ] Docs (README, harness formats, detections, rules, SIEM, case format, threat model, CHANGELOG) updated.
- [ ] No real evidence, secrets or account identifiers in the PR.

## Community expectations

Be precise and kind. Forensics is about evidence and uncertainty: state what you observed, what you inferred, and what the tool cannot prove.
