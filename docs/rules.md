# User rules: Sigma-lite and YARA-lite

AgentIR ships 14 built-in detections (`IR-001` … `IR-014`). Since **v0.7.0** you can add your own local, read-only rule files:

- **Sigma-lite** (`agentir detect --rules DIR`, `agentir analyze --rules DIR`, `agentir ship --rules DIR`): YAML rules evaluated against the normalized timeline events. Findings get rule ID `SIGMA-<rule id>`, severity from `level`, tags prefixed with `sigma`, and `source: "sigma"`.
- **YARA-lite** (`agentir yara --rules FILE <case>`, `agentir analyze --yara FILE <case>`, `agentir ship --yara FILE`): text/regex content rules scanned over the collected text artifacts of a verified case vault. Findings get rule ID `YARA-<rule name>`, `source: "yara"`, and an empty `event_ids` array (they are artifact-level, not timeline-level).

Rules are **local files only**: nothing is downloaded, imported, or executed. Rule files are capped at 1 MiB. Neither engine is a full implementation of Sigma or YARA; the supported subsets are listed below and anything outside them is a **load error** (a misread rule can never silently match the wrong thing).

Examples live in [`examples/rules/sigma/`](../examples/rules/sigma) and [`examples/rules/yara/agent_exfil.yar`](../examples/rules/yara/agent_exfil.yar).

## Sigma-lite

### File format

- One rule per `.yml` / `.yaml` file, or a YAML list of rules in one file. Files in a directory are loaded in sorted name order (non-recursive). Duplicate rule IDs are skipped with a warning.
- YAML subset loader (`internal/detect/yaml.go`): block mappings by indentation, block sequences (`- item`, `- key: value` maps), flow sequences of scalars (`[a, b]`), plain/single/double-quoted scalars, `#` comments, blank lines. **Not supported** (load error): anchors/aliases, tags, block scalars (`|`, `>`), flow mappings (`{...}`), tab indentation, multi-document streams. Every scalar is a string.

### Rule fields

| Field | Required | Meaning |
|---|---|---|
| `title` | yes | Finding title. |
| `id` | no | Rule ID (letters, digits, `.`, `_`, `-`, max 64 chars). Auto-generated as `auto-<8 hex>` from title + file name when absent. |
| `level` | no | `critical`, `high`, `medium`, `low` or `informational` (mapped to `low`). Default `medium`. |
| `status`, `description`, `author` | no | Metadata; `description` becomes the rule description. |
| `tags` | no | List of tags; findings always include `sigma` plus these tags. |
| `logsource` | no | Parsed and listed by `--list`; **not** used for filtering. |
| `detection` | yes | Named selections plus `condition` (`timeframe` is ignored). |

### Selections

A selection is one of:

```yaml
selection_map:                 # AND across fields, OR across values
  event_type: command
  command|contains: [curl, wget]
  command|contains|all: [curl, bash]   # every value must match
selection_keywords:            # list of keywords: OR, case-insensitive substring over all event text fields
  - hidden-instruction
selection_any_of_maps:         # list of maps: OR across maps
  - event_type: mcp_call
    mcp_server: notes
  - event_type: mcp_call
    mcp_tool: upload
```

### Field modifiers

Modifiers are appended with `|` and may be combined (`command|contains|all`, `command|re|cased`):

| Modifier | Behavior |
|---|---|
| (none) | Case-insensitive equality of the whole field value. |
| `contains` | Case-insensitive substring. |
| `startswith` / `endswith` | Case-insensitive prefix/suffix. |
| `re` | Go RE2 regular expression (max 2048 chars). Case-insensitive unless `cased` is given; a leading `(?...)` flag is respected as written. |
| `all` | Every listed value must match (AND instead of OR). |
| `cased` | Make the comparison case-sensitive. |

More than one of `contains`/`startswith`/`endswith`/`re` on one field is a load error. Unsupported modifiers (`base64offset`, `windash`, `expand`, `cidr`, …) are load errors.

### Fields

Sigma field names are mapped to normalized timeline event fields (case-insensitive names):

| Canonical timeline field | Accepted Sigma field names |
|---|---|
| `command` | `command`, `commandline`, `command_line`, `cmd`, `process.commandline`, `process.command_line`, `process.cmd` |
| `file_path` | `file_path`, `filepath`, `file`, `path`, `targetfilename`, `target_filename`, `image`, `process.path` |
| `tool` | `tool`, `tool_name`, `provider`, `provider_name`, `process.name` |
| `event_type` | `event_type`, `type`, `eventtype` |
| `agent` | `agent`, `harness` |
| `url` | `url`, `uri`, `destination.url`, `network.url` |
| `mcp_server` | `mcp_server`, `mcpserver`, `mcp.server` |
| `mcp_tool` | `mcp_tool`, `mcptool`, `mcp.tool` |
| `arguments` | `arguments`, `args`, `mcp_call.args`, `mcp_call.arguments` |
| `mcp_call` | `mcp_call`, `mcp` — synthetic field combining server, tool and arguments |
| `prompt`, `content`, `cwd`, `model`, `session_id`, `source`, `id`, `file_operation`, `error`, `timestamp` | same names (`cwd` also accepts `working_directory`) |

Unsupported field names are load errors. `detect.SigmaFieldAliases()` returns the full map.

### Condition

Supported grammar (case-insensitive keywords `and`, `or`, `not`, `of`, `them`, `all`, `any`):

- selection names: `selection`
- `not selection`, parentheses
- `and`, `or`
- quantifiers: `1 of them`, `any of them`, `all of them`, `N of them`, `1 of sel*`, `any of sel*`, `all of sel*`, `N of sel*` (`*` and `?` wildcards match selection names)
- a YAML list of condition strings is combined with `or`

Not supported (load error): aggregations (`| count() by ...`), `near`, `sequence`, `timeframe` windows, and unknown selection names.

### Limits

- Evaluation is per event; there is no cross-event correlation, aggregation or time window.
- `logsource` is informational only.
- Regexes use Go RE2 (linear time, no backreferences/lookaround).

## YARA-lite

### Grammar

```text
rule NAME [: tag1 tag2] {
  meta:
    key = "value" | key = 123 | key = true
  strings:
    $a = "literal text"
    $b = "text" nocase
    $c = "text" nocase wide ascii
    $d = /regex/ [i] [s] [m]
  condition:
    any of them | all of them | N of them | any of ($a*) | all of ($a, $b) | N of ($g*)
    | $a and not $b | $a or $b | not $a | true | false | ( ... )
}
```

- Sections must appear in the order `meta`, `strings`, `condition`; only `condition` is required.
- **Strings**: literal text (`\"`, `\\`, `\n`, `\t`, `\r`, `\xNN` escapes) with optional `nocase`, `wide` (UTF-16LE), `ascii`; or `/regex/` with flags `i` (case-insensitive), `s` (dot matches newline), `m` (multi-line; Go RE2). Strings are limited to 4096 bytes and regexes to 2048 characters; up to 256 strings per rule.
- **Meta**: string, number or boolean values (strings are unquoted). `meta.title`, `meta.level` (`critical`/`high`/`medium`/`low`, default `medium`), `meta.recommendation` are used in findings; all meta is reported in `yara --json`.
- **Condition**: string identifiers, `not`, `and`, `or`, parentheses, `true`/`false`, and `any`/`all`/`N of them`, `any`/`all`/`N of ($a, $b)`, `any`/`all`/`N of ($prefix*)`.
- Rule tags are arbitrary non-whitespace tokens after `:`; duplicate rule names in a file or directory are load errors. Up to 500 rules per file.

### Not supported (load errors or documented gaps)

Hex strings and jumps (`{ 4D 5A [4-6] }`), `fullword`, `xor`, `base64` modifiers, `at`/`in` offsets, `filesize`, `entrypoint`, modules (`pe`, `elf`, `math`, `hash`, `cuckoo`), `import`, `include`, external variables, `global`/`private` rules, `for` loops, ranges (`in (a..b)`), string counts (`#a`), offsets (`@a`), lengths (`!a`), and `wide`/`ascii` on regex strings.

### What is scanned

`agentir yara` and `analyze --yara` require a **verified case directory** (tampered cases are refused before scanning). For each manifest artifact:

- Binary artifacts are skipped: Cursor `state.vscdb` SQLite databases and `.evtx` event logs, plus any artifact whose first 8 KiB contain a NUL byte (UTF-16 text artifacts are therefore skipped; convert or extract them first).
- At most **4 MiB** (`detect.MaxYaraArtifactBytes`) of each artifact is scanned; larger artifacts set `truncated: true` and matches beyond the bound are not found.
- Matches are evaluated on the redaction-independent **evidence originals** in the vault (the vault is read-only; nothing is modified).
- Up to 20 string-hit previews (offset + bounded, escaped 48-byte preview) are recorded per artifact.

### Output

- `agentir yara --rules FILE <case> [--json] [--list]`: text table or `agentir.yara/v1` JSON (`schema`, `rules`, `rules_sha256`, `artifacts_scanned`, `scanned_bytes`, `matches[]` with `artifact_id`, `evidence_path`, `size`, `scanned_bytes`, `truncated`, `matches[]` (`rule`, `tags`, `meta`, `matched_strings`), `string_hits[]`). Exit code `2` when any rule matched (use `--json`/text and check `matches`), `0` when nothing matched, `1` on errors.
- `agentir analyze <case> --yara FILE`: adds YARA findings to the report (with built-in and `--rules` Sigma findings), sorted by severity. The JSON report validates against `schemas/agentir.report.v1.schema.json`; YARA findings use `rule_id` `YARA-<rule>` and `source: "yara"`.

## Examples

```sh
# List loaded rules
agentir detect --rules examples/rules/sigma --list
agentir yara --rules examples/rules/yara/agent_exfil.yar --list

# Sigma-lite findings for a verified case (JSON report, same schema as analyze)
agentir detect --rules examples/rules/sigma cases/demo --out json --fail-on none

# Built-in + Sigma + YARA findings in one report
agentir analyze cases/demo --rules examples/rules/sigma --yara examples/rules/yara/agent_exfil.yar --out html --output report.html --fail-on none

# YARA-lite scan with JSON details and string-hit previews
agentir yara --rules examples/rules/yara/agent_exfil.yar --json cases/demo
```

On the synthetic demo case the example rules add 4 Sigma findings (`agent-cred-access-001` ×2, `agent-download-pipe-002`, `agent-mcp-metadata-003`; the benign near-miss rule stays quiet) and 3 YARA findings (`exfil_domain_beacon` ×2, `credential_dump_marker`; `benign_doc_only` stays quiet).

## Security notes

- Rule files are untrusted input: they are parsed with bounded sizes and Go RE2 (no backtracking), and regex lengths are capped. A malformed rule fails the command with a file/line error.
- Rules cannot execute commands, read arbitrary files, or make network calls.
- Built-in detections remain 14 (`agentir detections`, `agentir doctor` reports 14/14); user rules are additive and only run when `--rules` / `--yara` is passed.
