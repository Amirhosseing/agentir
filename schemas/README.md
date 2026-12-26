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
(manifest `agentir.case/v1`, artifacts and optional `agentir.signature/v1`
signature), `findings` (`IR-NNN-<hex>` IDs, severity enum `critical|high|medium|low`,
linked `event_ids`, tags, recommendation) and the chronological `timeline`
(canonical events). `timeline` may be `null` when empty or omitted with
`--no-timeline`.

Unknown properties are allowed by default. This is intentional: the report
format follows an additive compatibility policy.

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
  bad enums/patterns) are rejected.
- `cmd/agentir/main_test.go` validates freshly generated `analyze --out json`
  output (case report, `--no-timeline`, and raw-input report) against the schema.

All of this runs under the normal test suite (`go test ./...`), including in CI.
The validator supports the subset of keywords the schemas use: `$ref` (local
`#/$defs/...`), `type` (string or array), `required`, `properties`, `items`,
`enum`, `const`, `pattern`, `minimum`, `maximum`, `additionalProperties` (bool or
schema), `anyOf` and `oneOf`.
