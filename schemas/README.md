# AgentIR JSON Schemas

Published machine-readable schemas for AgentIR output documents.

| Schema id | File | Producer |
|---|---|---|
| `agentir.report/v1` | [`agentir.report.v1.schema.json`](agentir.report.v1.schema.json) | `agentir analyze --out json` |

The report schema is a JSON Schema (draft 2020-12) document whose `$id` points at
the canonical path in this repository:

`https://github.com/Amirhosseing/agentir/blob/main/schemas/agentir.report.v1.schema.json`

## What is covered

The schema describes the `agentir.report/v1` document emitted by `agentir analyze
--out json`: top-level report metadata, `summary`, optional `case` metadata
(manifest `agentir.case/v1`, artifacts, optional `agentir.signature/v1` manifest
signature, optional `custody_chain` and `custody_signature` check results),
`findings` (severity enum `critical|high|medium|low`, linked `event_ids`, tags,
recommendation, optional `source`) and the chronological `timeline` (canonical
events). `timeline` may be `null` when empty or omitted with `--no-timeline`.

Unknown properties are allowed by default. This is intentional: the report
format follows an additive compatibility policy.

## Additive fields in v0.7.0

All v0.7.0 schema changes are optional additions; existing `agentir.report/v1`
documents remain valid and the schema id is unchanged.

| Location | Field | Type / values | Meaning |
|---|---|---|---|
| `findings[]` | `source` | `builtin` \| `sigma` \| `yara` (optional) | Rule source. Omitted (or `builtin`) for the 14 built-in `IR-NNN` rules; `sigma` for user Sigma-lite rules; `yara` for YARA-lite content matches. |
| `findings[].rule_id` | pattern widened | `IR-NNN` \| `SIGMA-<id>` \| `YARA-<name>` | Built-in IDs are unchanged. Sigma-lite rules use `SIGMA-<rule id>` (letters, digits, `.`, `_`, `-`, max 64); YARA-lite rules use `YARA-<rule name>` (letters, digits, `_`, max 64). |
| `findings[].id` | pattern widened | `<rule_id>-<8 hex>` | Deterministic ID over the rule ID and linked events (YARA findings link the artifact ID and matched strings). Built-in IDs are unchanged. |
| `findings[].event_ids` | unchanged | array of `E-NNNNNN` | YARA-lite findings are artifact-level and use an empty array `[]`. |
| `case.custody_chain` | object | `status`: `valid` \| `invalid` \| `unchained`; `entries` (integer ≥ 0); `head` (64 hex, optional); `error` (string, optional) | Result of recomputing the `custody.jsonl` per-entry hash chain. `unchained` is a legacy pre-v0.7.0 log (accepted). |
| `case.custody_signature` | object | `status`: `valid` \| `invalid` \| `absent`; `verified` (boolean); `key_id` (16 hex, optional); `signed_at` (date-time, optional); `chain_head` (64 hex, optional); `error` (string, optional) | Result of checking `custody.jsonl.sig` when `analyze --public-key` is used. Absent when no custody signature exists; present only in reports produced with `--public-key`. |
| `case.signature` (manifest) | `status` | `valid` \| `invalid` (optional) | Added alongside the existing `verified`/`key_id`/`signed_at`/`error` fields. |

`agentir verify --json` (schema id `agentir.verification/v1`, not published as a
JSON Schema file) adds the same `custody_chain` and `custody_signature` objects
and a `status` field on `signature`/`custody_signature`.

The `agentir.yara/v1` JSON emitted by `agentir yara --json` and the `agentir.ship/v1`-style
summary printed by `agentir ship --json` are command outputs, not report schema
`agentir.report/v1` documents; they are documented in `docs/rules.md` and `docs/siem.md`.

## Versioning and compatibility

- The schema id is versioned in its suffix (`v1`). Additive changes (new optional
  fields) keep `agentir.report/v1` and update this schema; breaking changes
  (removing or renaming fields, changing types or meaning) require a new schema
  id.
- Consumers should ignore unknown properties and tolerate missing optional
  properties. New optional properties may appear in any minor or patch release.
- `findings[].severity` is one of `critical`, `high`, `medium`, `low`.
- Manifest `files[].category` is one of `session`, `config`, `raw`, `custom`.
- Event `type` values emitted by built-in parsers are listed in the schema
  description; generic inputs may pass through other event type strings, so the
  schema intentionally does not close that enum.

## Validation

The repository includes a small stdlib-only validator in
[`internal/schemacheck`](../internal/schemacheck) and a deterministic demo report
fixture produced by the synthetic demo case:

- `schemas/examples/agentir.report.v1.demo.json` is generated from
  `examples/demo/home` (`agentir collect ... --now 2026-12-17T00:00:00Z` followed
  by `agentir analyze cases/demo --out json --fail-on none`). Regenerate it when
  the report shape intentionally changes:

  ```sh
  go build -o bin/agentir ./cmd/agentir
  ./bin/agentir collect --home examples/demo/home --case cases/demo --include-raw \
    --now 2026-12-17T00:00:00Z --actor ci
  ./bin/agentir analyze cases/demo --out json \
    --output schemas/examples/agentir.report.v1.demo.json --fail-on none
  rm -rf cases
  ```

- `internal/schemacheck/schema_test.go` validates the committed fixture and
  checks that invalid mutations (wrong schema const, missing required fields,
  bad enums/patterns, unknown finding `source`, invalid custody statuses) are
  rejected; `TestDemoReportAcceptsAdditiveV070Fields` checks that the v0.7.0
  additions (Sigma/YARA findings, custody chain/signature results) validate.
- `cmd/agentir/main_test.go` validates freshly generated `analyze --out json`
  output (case report, `--no-timeline`, raw-input report, `.evtx` reports,
  `--rules` Sigma reports, `--yara` reports and signed-case reports) against the schema.

All of this runs under the normal test suite (`go test ./...`), including in CI.
The validator supports the subset of keywords the schemas use: `$ref` (local
`#/$defs/...`), `type` (string or array), `required`, `properties`, `items`,
`enum`, `const`, `pattern`, `minimum`, `maximum`, `additionalProperties` (bool or
schema), `anyOf` and `oneOf`.
