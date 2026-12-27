# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.7.x | Yes (alpha) |
| < 0.7 | No |

AgentIR is alpha software. Fixes are applied to the latest release and `main`.

## Release artifacts and verification

Release assets carry a CycloneDX 1.5 SBOM per archive (`*.cdx.json`), a GitHub build-provenance attestation (keyless OIDC) for every archive, SBOM and `checksums.txt`, and keyless cosign signature bundles (`*.sigstore.json`). Verify downloads with:

```sh
sha256sum -c checksums.txt --ignore-missing
gh attestation verify <archive> --repo Amirhosseing/agentir
cosign verify-blob --bundle <archive>.sigstore.json \
  --certificate-identity "https://github.com/Amirhosseing/agentir/.github/workflows/release.yml@refs/tags/<tag>" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com <archive>
```

The release workflow verifies provenance and signatures before publishing, and CodeQL and OpenSSF Scorecard run in CI. See [README.md](README.md#verifying-releases) for details.

## Reporting a vulnerability

Please **do not open a public issue** for security vulnerabilities.

Use GitHub's private vulnerability reporting for this repository (**Security → Advisories → Report a vulnerability**). If unavailable, contact the maintainer through the GitHub profile linked in the repository sidebar.

Include:

- Affected version/commit and OS.
- Vulnerability description and impact.
- Minimal reproduction steps or synthetic case/trace (no real logs, secrets, account IDs or prompts).
- Whether the issue is in `collect`, `verify`, `analyze`, `detect`, `yara`, `ship`, parsers (including `.evtx`), detections, rule loaders, report rendering, release/SBOM tooling or CI.

You can expect acknowledgment within a few days and a coordinated disclosure timeline after triage.

## In scope

- Evidence verification bypass: accepting tampered/missing/unlisted evidence or a broken/tampered custody hash chain as valid, accepting an invalid custody signature, or analyzing a tampered case without failing closed.
- Path traversal or arbitrary file write/read via manifest evidence paths, collection sources, rule files or output paths.
- Writing into a non-empty case directory or overwriting collected evidence.
- Unintended execution or network access by the binary. Since v0.7.0 the only network code is `agentir ship`, and it must make requests only when invoked without `--dry-run` and only to the `--url` endpoint; `collect`, `verify`, `analyze`, `detect`, `yara` and `doctor` must stay offline. No telemetry.
- Secret leaks in default report output that the default redactor should have caught for supported secret formats; SIEM token values appearing in stdout, stderr, JSON summaries, error messages or payload bodies.
- Plaintext `http://` shipping to a non-loopback host without `--insecure`, or TLS verification being skipped without `--insecure`.
- HTML report XSS from crafted node names/evidence/prompts/tool output or Sigma/YARA rule metadata.
- Parser crashes, panics, regex blow-ups or unbounded CPU/memory from crafted artifacts or rule files within documented limits (`.evtx`, Sigma-lite YAML, YARA-lite rules).
- CI supply-chain issues in this repository's workflows, release SBOM generation or published schemas.

## Out of scope

- Detection false positives/negatives caused by heuristic rule limitations (open a normal issue for rule tuning).
- Findings from fabricated/incomplete logs (the export is the source of truth; hashes prove integrity, not truth).
- Documented limitations: OTLP protobuf/gRPC inputs, `.evtx` CRC validation and E6-style chunk recovery, the Sigma-lite/YARA-lite subsets (not full Sigma or YARA), unsigned custody logs when the operator chooses not to sign them, and no secure erase/encryption at rest (see `docs/threat-model.md` and `docs/rules.md`).
- Issues in third-party harnesses or tools whose logs are analyzed, or in SIEM/collector endpoints you ship to.

## Handling custody signing keys and SIEM tokens

- Ed25519 private keys (`agentir keygen`) are written with mode `0600` on Unix; keep them off case directories and never commit them. `agentir sign-custody`/`collect --sign-key`/`merge --sign-key` only read the key file.
- Custody signatures cover the raw `custody.jsonl` bytes, which include the per-entry hash chain. A legacy log without a chain is reported as `unchained` and cannot be verified as a signed chain; re-collect or re-chain before relying on it.
- SIEM tokens (`--token-file`, `SPLUNK_HEC_TOKEN`, `ELASTIC_API_KEY`) are sent only in the `Authorization` header and are never printed. Prefer `--token-file` with restrictive permissions or environment variables over shell history.

## Handling sensitive evidence

Do not attach real AgentIR cases, evidence vaults, harness logs, credentials, private keys, account IDs or prompts to issues, PRs or discussions. Use the synthetic data in `examples/demo/` or redact aggressively.

## Safe harbor

We will not pursue legal action against researchers who make a good-faith effort to avoid privacy violations, data destruction and service interruption while testing this project.
