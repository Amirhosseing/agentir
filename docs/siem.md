# SIEM shipping (`agentir ship`)

`agentir ship` sends the redacted timeline events and findings of a **verified** case to a SIEM or log collector. It is the only AgentIR command that makes network requests, and it does so only when you run it explicitly. Everything else in AgentIR remains offline.

```sh
agentir ship --case DIR --format splunk-hec|elastic-bulk|otlp-http --url URL \
  [--token-file FILE] [--batch N] [--dry-run] [--insecure] [flags]
```

| Flag | Default | Meaning |
|---|---|---|
| `--case DIR` | (required) | Collected case directory. It is verified first (evidence hashes, unlisted files, custody chain); a tampered or legacy-broken case is refused before any request. |
| `--format` | (required) | `splunk-hec` (aliases `splunk`, `hec`), `elastic-bulk` (aliases `elastic`, `elasticsearch`, `es-bulk`), `otlp-http` (aliases `otlp`, `otlp-json`). |
| `--url URL` | (required) | Collector endpoint. `https://` is expected. `http://` is allowed only for loopback hosts (`localhost`, `127.0.0.1`, `::1`, `0.0.0.0`) or with `--insecure`. URLs with embedded credentials are rejected. If the URL has no path, a default path is appended: `/services/collector/event` (Splunk), `/_bulk` (Elastic), `/v1/logs` (OTLP). |
| `--token-file FILE` | — | File containing the token (trimmed, max 8 KiB). When omitted, `SPLUNK_HEC_TOKEN` (splunk-hec) or `ELASTIC_API_KEY` (elastic-bulk) is read from the environment. `otlp-http` reads no environment token and sends no auth header unless `--token-file` is given (sent as `Authorization: Bearer`). |
| `--batch N` | `50` | Items (findings + events) per HTTP request. |
| `--max-retries N` | `3` | Retries per batch on network errors, HTTP `429` and HTTP `5xx` (and Elastic `_bulk` responses with `"errors": true`). Total attempts = `1 + N`, bounded to 0–10 retries. Other `4xx` responses fail immediately. A numeric `Retry-After` up to 10 s is honored. |
| `--dry-run` | off | Format the payloads, print the summary (batches, items, bytes, token source) and make **no** network request. |
| `--insecure` | off | Allow plaintext `http://` to non-loopback hosts and skip TLS certificate verification (self-signed collectors). Opt-in only. |
| `--index NAME` | — | Elasticsearch index (default `agentir`) or Splunk `index` field. |
| `--host NAME` | OS hostname | Splunk `host` field. |
| `--rules DIR` / `--yara FILE` | — | Also evaluate Sigma-lite / YARA-lite rules and include their findings (see [rules.md](rules.md)). |
| `--fail-on SEV` | `high` | After a successful (non-dry-run) ship, exit `2` if any shipped finding meets this severity (`none` disables). |
| `--no-redact` | off | Disable secret redaction in shipped event fields (not recommended). |
| `--timeout DUR` | `2m` | Overall timeout for all requests. |
| `--json` | off | Emit the summary as JSON. |

Exit codes: `0` shipped (or dry-run), `1` error (usage, verification, HTTP failure), `2` shipped and findings met `--fail-on`.

## Payload formats

### `splunk-hec`

Splunk HTTP Event Collector JSON. One request body is newline-delimited JSON event objects (`Content-Type: application/json`, `Authorization: Splunk <token>`):

```json
{"time":1797415201.000,"host":"analyst-laptop","source":"cases/laptop-01","sourcetype":"agentir:finding","index":"agentir","event":{"id":"IR-003-…","rule_id":"IR-003",…}}
{"time":1797415201.000,"host":"analyst-laptop","source":"claude/projects/x.jsonl","sourcetype":"agentir:timeline","event":{"id":"E-000002","type":"command",…}}
```

Findings are sent first (`sourcetype: agentir:finding`), then events (`sourcetype: agentir:timeline`, `source` = the event's evidence source). `time` is epoch seconds derived from the finding/event timestamp (now when absent). The HEC token is not sent as an event field.

### `elastic-bulk`

Elasticsearch `_bulk` NDJSON (`Content-Type: application/x-ndjson`, `Authorization: ApiKey <token>`). Each item is an action line plus a document line:

```json
{"index":{"_id":"finding-IR-003-deadbeef","_index":"agentir"}}
{"id":"IR-003-deadbeef","kind":"finding","@timestamp":"2026-12-16T10:00:01Z","source":"cases/laptop-01","payload":{…}}
{"index":{"_id":"event-E-000002","_index":"agentir"}}
{"id":"E-000002","kind":"event","@timestamp":"2026-12-16T10:00:01Z","source":"claude/projects/x.jsonl","payload":{…}}
```

A batch is `--batch` document pairs (two NDJSON lines each). A `200` response containing `"errors": true` is treated as a failed attempt and retried.

### `otlp-http`

OTLP/HTTP JSON logs (`POST …/v1/logs`, `Content-Type: application/json`, optional `Authorization: Bearer <token>`):

```json
{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"agentir"}},{"key":"service.version","value":{"stringValue":"0.7.0"}}]},
  "scopeLogs":[{"scope":{"name":"agentir","version":"0.7.0"},"logRecords":[
    {"timeUnixNano":"1797415201000000000","observedTimeUnixNano":"…","severityNumber":17,"severityText":"ERROR",
     "body":{"stringValue":"[HIGH] IR-003 Download-and-execute or encoded shell command"},
     "attributes":[{"key":"agentir.kind","value":{"stringValue":"finding"}},{"key":"agentir.finding.id","value":{"stringValue":"IR-003-…"}},…]}]}]}]}
```

Findings map to severity numbers 21/17/13/9 (`FATAL`/`ERROR`/`WARN`/`INFO`) for critical/high/medium/low; events are `INFO`. Attributes use `stringValue` only; findings include the full redacted finding JSON in `agentir.finding.json`. gRPC OTLP, protobuf bodies and OTLP metrics/traces are not sent.

## Tokens and secrets

- Token values are read from `--token-file` or the environment and sent only in the `Authorization` header. They are **never** logged, printed, written into payload bodies or included in the JSON summary; error messages are scrubbed of the token value before being returned.
- The dry-run summary reports only whether a token was provided and its source (`file`, `env:SPLUNK_HEC_TOKEN`, `env:ELASTIC_API_KEY`).
- Shipped event fields are redacted with the same redactor as reports unless `--no-redact` is given. Reports, payloads and SIEM indexes are still sensitive: treat them accordingly.

## Limits

- HTTP(S) JSON only; no gRPC, no syslog, no Kafka, no vendor SDKs, no proxy configuration beyond `HTTP(S)_PROXY` environment variables.
- Retries are bounded and sequential per batch (no parallel uploads); a failure stops shipping at the failed batch.
- Payloads are held in memory (bounded by the case size; the timeline is clipped to 8 KiB per text field).
- `--insecure` disables TLS verification for the whole client; use it only against a collector you trust on a trusted network.
- No local spooling/checkpointing: re-running `ship` resends everything.
