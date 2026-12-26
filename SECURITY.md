# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.6.x | Yes (alpha) |
| < 0.6 | No |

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
- Whether the issue is in `collect`, `verify`, `analyze`, parsers, detections, report rendering, release/SBOM tooling or CI.

You can expect acknowledgment within a few days and a coordinated disclosure timeline after triage.

## In scope

- Evidence verification bypass: accepting tampered/missing/unlisted evidence as valid, or analyzing a tampered case without failing closed.
- Path traversal or arbitrary file write/read via manifest evidence paths, collection sources or output paths.
- Writing into a non-empty case directory or overwriting collected evidence.
- Unintended execution or network access by the binary; telemetry collection.
- Secret leaks in default report output that the default redactor should have caught for supported secret formats.
- HTML report XSS from crafted node names/evidence/prompts/tool output.
- Parser crashes, panics or unbounded CPU/memory from crafted artifacts within documented limits.
- CI supply-chain issues in this repository's workflows, release SBOM generation or published schemas.

## Out of scope

- Detection false positives/negatives caused by heuristic rule limitations (open a normal issue for rule tuning).
- Findings from fabricated/incomplete logs (the export is the source of truth; hashes prove integrity, not truth).
- Documented limitations: binary `.evtx`/OTLP protobuf inputs, unsigned custody logs, and no secure erase/encryption at rest.
- Issues in third-party harnesses or tools whose logs are analyzed.

## Handling sensitive evidence

Do not attach real AgentIR cases, evidence vaults, harness logs, credentials, private keys, account IDs or prompts to issues, PRs or discussions. Use the synthetic data in `examples/demo/` or redact aggressively.

## Safe harbor

We will not pursue legal action against researchers who make a good-faith effort to avoid privacy violations, data destruction and service interruption while testing this project.
