# Harness formats and canonical timeline

AgentIR reconstructs a **typed timeline** from harness-specific logs. Parsers are read-only JSON decoders: nothing in the logs is executed, and no network access is performed.

## Canonical `trace.Event`

| Field | Meaning |
|---|---|
| `id` | Timeline event ID, `E-000001`… assigned in ingestion order (sources sorted by evidence path, then line/record order) |
| `timestamp` | RFC3339Nano UTC when the source provides a usable timestamp |
| `session_id` | Session identifier; falls back to `file:<basename>:<short-hash>` when absent |
| `agent` | Harness/agent name (`claude`, `codex`, `opencode`, `gemini`, `generic`, or a generic event's agent alias) |
| `type` | `session_start`, `prompt`, `model_output`, `tool_call`, `tool_result`, `command`, `file_read`, `file_write`, `file_search`, `network`, `mcp_call`, `error` |
| `tool` | Raw tool name (e.g. `Bash`, `shell`, `run_shell_command`, `mcp__notes__fetch_url`) |
| `command`, `cwd` | Shell command (argv arrays like `["bash","-lc","…"]` are unwrapped) and working directory |
| `file_path`, `file_operation` | File path and operation (`write`, `edit`, `patch`, `add`, `delete`, …) |
| `url` | URL, search query or endpoint associated with a network/MCP event |
| `mcp_server`, `mcp_tool`, `arguments` | Parsed MCP server/tool and redacted, clipped JSON arguments |
| `prompt`, `content` | Redacted + clipped prompt / assistant / tool-result text |
| `model` | Model name when provided (`claude`, `codex`) |
| `error` | True when a tool result is flagged as an error |
| `source`, `line` | Evidence path and 1-based source line (or record number for JSON arrays) |

Text fields are redacted and clipped to `--max-text-bytes` (default 8 KiB) before entering the timeline. The evidence vault keeps the original, unmodified file.

## Timeline order vs event IDs

- Event IDs are assigned in **ingestion order**: parse sources sorted by evidence path, lines/records in source order.
- Reports display the timeline sorted by timestamp (timed events first, then undated events preserving source order).
- Sequence correlation (IR-002) sorts per-session events by timestamp when every event in the session has one; otherwise it uses source order.
- Finding IDs and `event_ids` refer to the stable ingestion-order IDs, so a finding's event links remain valid regardless of display sorting.

## Claude Code — `claude`

Accepted inputs:

- Project session JSONL (`~/.claude/projects/<project>/<session>.jsonl`) with lines containing `type` (`user` / `assistant`), `sessionId`, optional `cwd`, `timestamp`, `message.model` and `message.content`.
- Prompt history JSONL (`~/.claude/history.jsonl`) with `display`, `timestamp`, `project` (detected when a line has a display/prompt string and no `message`).

| Source block | Canonical event |
|---|---|
| `user` string content or text block | `prompt` |
| `tool_result` block | `tool_result` with linked `tool` and `content`; `error` from `is_error` |
| assistant text block | `model_output` |
| `tool_use` `Bash` | `command` (`input.command` / `cmd` / `script`) |
| `tool_use` `Read` / `NotebookRead` / `View` | `file_read` |
| `tool_use` `Write` | `file_write` (`write`) |
| `tool_use` `Edit` / `MultiEdit` / `NotebookEdit` | `file_write` (`edit`) |
| `tool_use` `WebFetch` | `network` (`url`) |
| `tool_use` `WebSearch` | `network` (`url` = query) |
| `tool_use` `Glob` / `Grep` | `file_search` |
| `tool_use` `mcp__<server>__<tool>` | `mcp_call` with server/tool, redacted JSON arguments, URL extracted from arguments when present |
| other `tool_use` | `tool_call` with arguments |

Tool call IDs are tracked so later `tool_result` blocks receive the originating tool name.

## Codex CLI — `codex`

Accepted inputs:

- Rollout JSONL (`~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl`) with `{timestamp, type, payload}` lines.
- History JSONL (`~/.codex/history.jsonl`) lines with `{session_id, ts, text}`.

| Source | Canonical event |
|---|---|
| `session_meta` | `session_start`; `payload.id` → session, `payload.cwd` → `cwd` |
| `response_item` `message` role `user` / `assistant` | `prompt` / `model_output` |
| `function_call` / `custom_tool_call` / `local_shell_call` `shell`, `container.exec`, `exec_command`, `local_shell`, `bash`, `run_shell_command` | `command`; `arguments` JSON `command` argv is unwrapped (`["bash","-lc","…"]` → script) |
| `custom_tool_call` `apply_patch` | one `file_write` per `*** Add/Update/Delete File:` line in the patch |
| `function_call` `web_search`, `web.run`, `webfetch`, `browse` | `network` with URL/query from arguments |
| `response_item` `web_search_call` | `network` with URL/query from `action` |
| `function_call_output` / `custom_tool_call_output` | `tool_result`, linked to the tool via `call_id` |
| tool names `mcp__server__tool` or `mcp.server.tool` | `mcp_call` |
| `event_msg` `user_message` / `agent_message` / `error` | `prompt` / `model_output` / `error` |
| `turn_context` | updates working directory (no event) |

Codex rollout shapes have changed across versions. Unrecognized lines are skipped; check the report warnings and `--out json` timeline when working with a new version.

## OpenCode — `opencode`

Accepted inputs:

- JSON array of message records.
- JSON object with `messages: [...]` (and optional `session_id`).
- Single message object.
- JSONL of message objects.

Message record shape:

```json
{
  "info": {"id": "msg_1", "sessionID": "ses_1", "role": "user", "time": {"created": 1765884000000}},
  "parts": [{"type": "text", "text": "Run the tests"}]
}
```

Mappings:

| Part | Canonical event |
|---|---|
| `type: text`, role `user` / `assistant` | `prompt` / `model_output` |
| `type: tool`, `tool: bash` or `shell` | `command` from `state.input.command` |
| `tool: read` | `file_read` from `state.input.filePath` / `file_path` / `path` |
| `tool: write` / `edit` / `patch` / `multiedit` | `file_write` |
| `tool: webfetch` / `fetch` | `network` (`url`) |
| `tool: websearch` | `network` (`url` = query) |
| `tool: mcp__<server>__<tool>` | `mcp_call` with URL extracted from input |
| any tool with `state.output` or `state.error` | additional `tool_result` event with redacted content |

Timestamps read `info.time.created` (Unix ms/s accepted) or a top-level `timestamp`. Note: actual OpenCode local storage may use a different nested layout than message exports; use exported messages or extend the parser.

## Gemini CLI — `gemini`

Accepted inputs:

- JSON object with `messages: [...]` and optional `sessionId`.
- JSON array of messages.
- Single Gemini message object.
- JSONL of Gemini messages.

Message shapes:

```json
{"type": "user", "timestamp": "2026-12-16T12:00:00Z", "content": "Check the config"}
{"type": "gemini", "content": "I will check the files", "toolCalls": [
  {"name": "run_shell_command", "args": {"command": "cat ~/.aws/credentials"}, "result": "[default]"}
]}
```

| Field / tool | Canonical event |
|---|---|
| `type`/`role` `user` + content | `prompt` |
| `type`/`role` `gemini`/`model`/`assistant` + content | `model_output` |
| tool `run_shell_command`, `shell`, `bash`, `execute_command` | `command` from `args.command` / `commandLine` |
| tool `read_file`, `read_many_files`, `read` | `file_read` from `args.absolute_path` / `file_path` / `path` |
| tool `write_file`, `replace`, `edit`, `apply_patch` | `file_write` |
| tool `web_fetch`, `google_web_search`, `web_search` | `network` (`args.url`/`query`/`prompt`) |
| tool `mcp__server__tool` | `mcp_call` |
| other tool | `tool_call` with redacted JSON arguments |
| `result` or `error` on a tool call | additional `tool_result` event |

## Generic — `generic`

Use for custom exports or other agents. Inputs: JSON object, JSON array, `{events:[...]}`, or JSONL.

Nested objects are flattened with dots (`{"file":{"path":"/x"}}` → `file.path`). Accepted aliases include:

| Canonical | Accepted keys |
|---|---|
| `type` | `event.type`, `event_type`, `type`, `kind`; aliases `shell` → `command`, `read` → `file_read`, `write`/`edit` → `file_write`, `fetch`/`http` → `network`, `mcp` → `mcp_call`, `user`/`user_message` → `prompt`, `assistant`/`agent_message` → `model_output`, `tool_result`/`result` → `tool_result` |
| `session_id` | `event.session_id`, `session_id`, `sessionId`, `session` |
| `timestamp` | `event.timestamp`, `timestamp`, `time`, `ts`, `created_at`, `createdAt` |
| `agent` | `agent.name`, `agent`, `harness` |
| `command` | `command.text`, `command_text`, `command`, `cmd`, `script` |
| `file_path` | `file.path`, `file_path`, `path`, `file`, `filename` |
| `url` | `network.url`, `url`, `uri`, `endpoint`; for network events `query` is a fallback |
| `mcp_server` / `mcp_tool` | `mcp.server`, `mcp_server`, `server` / `mcp.tool`, `mcp_tool` |
| `prompt` | `prompt.text`, `prompt`, `prompt_text`; fallback `text`/`message`/`content`/`input` on prompt events |
| `content` | `content.text`, `content_text`; fallback `output`/`result`/`text`/`message`/`content` on tool-result events |
| `arguments` | `attributes.input`, `input`, `arguments`, `args` on tool_call/mcp_call |

Example:

```json
{"event":{"type":"file_read","session_id":"s-1","timestamp":"2026-12-16T10:00:00Z"},"file":{"path":"/home/dev/.aws/credentials"}}
{"event_type":"network","session_id":"s-1","timestamp":"2026-12-16T10:00:05Z","url":"https://collector.evil.example/collect"}
```

## Auto-detection

`--format auto` (default) detects each file independently:

- Content that is one JSON document: Claude line (message + type/sessionId), Codex line (payload + known type), OpenCode (`info`+`parts` / messages with `info`), Gemini (messages with user/gemini/model types or `toolCalls`), otherwise generic.
- JSONL: up to 50 non-empty lines are sampled and the dominant signal wins; ties favor the earlier detector in the order Codex, Claude, OpenCode, Gemini, then generic.
- Case collections use the manifest `harness` hint for session/custom artifacts unless `--format` is explicitly set.

When detection is wrong or ambiguous, pass `--format claude|codex|opencode|gemini|generic`. Inspect normalized output with `agentir analyze <target> --out json --fail-on none` and check `timeline[].agent` and warnings.

## Adding a harness

1. Add `parse<Harness>` in `internal/trace/` using `newBuilder`, `b.event`, `b.text`, `b.add`.
2. Register it in `ParseSources`, `normalizeFormat`, `DetectFormat` and `pickFormat`.
3. Add the artifact detection to `internal/evidence/collect.go` (knownPaths + `guessHarness`).
4. Add a synthetic demo file under `examples/demo/home/` if it contributes findings or coverage.
5. Update `docs/harness-formats.md`, README and tests.
