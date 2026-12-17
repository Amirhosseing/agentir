# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes (alpha) |
| < 0.1 | No |

AgentIR is alpha software. Fixes are applied to the latest release and `main`.

## Reporting a vulnerability

Please **do not open a public issue** for security vulnerabilities.

Use GitHub's private vulnerability reporting for this repository (**Security → Advisories → Report a vulnerability**). If unavailable, contact the maintainer through the GitHub profile linked in the repository sidebar.

Include:

- Affected version/commit and OS.
- Vulnerability description and impact.
- Minimal reproduction steps or synthetic case/trace (no real logs, secrets, account IDs or prompts).
- Whether the issue is in `collect`, `verify`, `analyze`, parsers, detections, report rendering or CI.

You can expect acknowledgment within a few days and a coordinated disclosure timeline after triage.

## In scope

- Evidence verification bypass: accepting tampered/missing/unlisted evidence as valid, or analyzing a tampered case without failing closed.
- Path traversal or arbitrary file write/read via manifest evidence paths, collection sources or output paths.
- Writing into a non-empty case directory or overwriting collected evidence.
- Unintended execution or network access by the binary; telemetry collection.
- Secret leaks in default report output that the default redactor should have caught for supported secret formats.
- HTML report XSS from crafted node names/evidence/prompts/tool output.
- Parser crashes, panics or unbounded CPU/memory from crafted artifacts within documented limits.
- CI supply-chain issues in this repository's workflows.

## Out of scope

- Detection false positives/negatives caused by heuristic rule limitations (open a normal issue for rule tuning).
- Findings from fabricated/incomplete logs (the export is the source of truth; hashes prove integrity, not truth).
- Documented limitations: no Cursor SQLite parsing, no manifest signing, no secure erase/encryption at rest.
- Issues in third-party harnesses or tools whose logs are analyzed.

## Handling sensitive evidence

Do not attach real AgentIR cases, evidence vaults, harness logs, credentials, private keys, account IDs or prompts to issues, PRs or discussions. Use the synthetic data in `examples/demo/` or redact aggressively.

## Safe harbor

We will not pursue legal action against researchers who make a good-faith effort to avoid privacy violations, data destruction and service interruption while testing this project.
