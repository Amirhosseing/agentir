# Harness formats and canonical timeline

AgentIR reconstructs a **typed timeline** from harness-specific logs. Parsers are read-only JSON decoders: nothing in the logs is executed, and no network access is performed.

## Canonical `trace.Event`

| Field | Meaning |
|---|---|
| `id` | Timeline event ID, `E-000001`… assigned in ingestion order (sources sorted by evidence path, then line/record order) |
| `timestamp` | RFC3339Nano UTC when the source provides a usable timestamp |
| `session_id` | Session identifier; falls back to `file:<basename>:<short-hash>` when absent |
| `agent` | Harness/agent name (`claude`, `codex`, `opencode`, `gemini`, `cursor`, `copilot-cli`, `powershell`, `winevent`, an OTel `gen_ai.agent.name`/`service.name`/`otel`, `generic`, or a generic event's agent alias) |
| `type` | `session_start`, `prompt`, `model_output`, `tool_call`, `tool_result`, `command`, `file_read`, `file_write`, `file_delete`, `file_search`, `network`, `mcp_call`, `error`, `win_event` (unmapped Windows event log record) |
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

## OpenTelemetry GenAI — `otel`

Accepted inputs (`--format otel`, alias `otlp`, or auto-detected):

- OTLP JSON trace export: `{"resourceSpans":[{"resource":{"attributes":[…]},"scopeSpans":[{"spans":[…]}]}]}`
- OTLP JSON log export: `{"resourceLogs":[{"resource":{…},"scopeLogs":[{"logRecords":[…]}]}]}`
- JSON array of spans/log records, a single span/log record object, or JSONL of span/log/resource objects.

OTLP attributes (`[{"key":"…","value":{"stringValue":"…"}}]`) are decoded for `stringValue`, `intValue`, `doubleValue`, `boolValue`, `arrayValue`, `kvlistValue` and `bytesValue`; nested `kvlistValue` keys are also flattened with dots. Plain JSON object attributes are tolerated. Timestamps come from `startTimeUnixNano` (spans) or `timeUnixNano`/`observedTimeUnixNano` (logs).

Resource context (e.g. `service.name`) is applied to every span/log in that resource; span/log attributes override it. Agent name precedence: `gen_ai.agent.name`, `service.name`, `otel` (or `--format`/parser `Options.Agent` override when used programmatically). Session ID precedence: `gen_ai.conversation.id`, `gen_ai.session.id`, `mcp.session.id`, `session.id`, `conversation.id`, else the trace ID. A conversation ID seen on an earlier span/log with the same trace ID is propagated to later spans/logs lacking one.

| Source | Canonical event |
|---|---|
| `gen_ai.input.messages` / `gen_ai.output.messages` (JSON string or AnyValue array of messages with `role` + `content`/`parts`) | `prompt` for user/input, `model_output` for assistant/output, `tool_result` for tool messages |
| legacy events `gen_ai.content.prompt`, `gen_ai.user.message`, `gen_ai.system.message` | `prompt` (attribute `gen_ai.prompt`/content/body) |
| legacy events `gen_ai.content.completion`, `gen_ai.assistant.message`, `gen_ai.choice` | `model_output` (attribute `gen_ai.completion`/content/body) |
| flattened attributes `gen_ai.prompt.N.role`/`.content`, `gen_ai.completion.N.*` | `prompt` / `model_output` in index order |
| span attribute `gen_ai.prompt` / `gen_ai.completion` | `prompt` / `model_output` |
| `gen_ai.operation.name=execute_tool` (or tool name + `gen_ai.tool.call.*`): tool `Bash`/`shell`/`exec`/args with `command` | `command` (`tool`, `command`, `cwd`) |
| execute_tool Read/View/Open | `file_read` |
| execute_tool Write/Edit/Patch/Create/Replace | `file_write` |
| execute_tool Delete/Remove | `file_delete` |
| execute_tool WebFetch/WebSearch/args with `url`/`query` | `network` |
| `gen_ai.tool.call.result` / `mcp.tool.result` on a tool span | extra `tool_result` event (redacted/clipped; `error` when span status is error) |
| MCP span (`mcp.method.name`, `mcp.server.name`, `mcp.tool.name`, `mcp.session.id`, `mcp.protocol.version`, `mcp.resource.uri`) | `mcp_call` with `mcp_server`/`mcp_tool`, JSON `arguments` and `url` extracted from arguments |
| span status `STATUS_CODE_ERROR`/`ERROR` without tool result, `error.type`/`exception.type`, or exception span/event | `error` event with message |
| log records (`event.name` / `gen_ai.*` attributes / body) | `prompt`, `model_output`, `tool_result`, `error` based on event name/role; inference-detail logs with input/output messages map like spans; other GenAI chat logs become `model_output`; unknown bodies become `event` |

GenAI helper attributes such as `gen_ai.request.model`/`gen_ai.response.model`, token usage and `gen_ai.provider.name` are read for model/context only. See `internal/trace/otel.go` and `internal/trace/testdata/otel_traces.json` / `otel_logs.json`.

## Windows PowerShell history — `powershell`

Input: PSReadLine `ConsoleHost_history.txt` (Windows PowerShell 5.x `%APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\` or PowerShell 7+ `%APPDATA%\Microsoft\PowerShell\PSReadLine\`). UTF-8 (with or without BOM) and UTF-16 LE/BE with BOM are decoded; CRLF/LF line endings are accepted.

- Each non-empty line becomes one `command` event with `agent: powershell`, in file order.
- The file has no timestamps, so `timestamp` is omitted; timeline display places these events after timed events.
- Empty/whitespace lines are skipped; line numbers refer to the source file.
- Auto-detection uses the basename `ConsoleHost_history.txt`, a path containing `psreadline`, or the manifest harness hint `powershell` recorded by `collect --home`; explicit `--format powershell` (aliases `pwsh`, `psreadline`) works for renamed copies.

## Windows event logs — `winevent`

Accepted exports (auto-detected, or `--format winevent`; aliases `winlog`, `windows-eventlog`, `eventlog`, `windows`; binary logs also accept `--format evtx`):

- JSON: `wevtutil qe … /f:json` (`{"Event":{"System":{…},"EventData":{"Data":[…]}}}`), PowerShell `Get-WinEvent | ConvertTo-Json` (`TimeCreated`, `Id`, `ProviderName`, `LogName`, `Computer`, `Message`, `Properties`), wrapped `{"Events":[…]}`, arrays or JSONL.
- XML: `wevtutil qe … /f:xml` / exported `<Events><Event>…</Event></Events>` or standalone `<Event>` documents, UTF-8 (with or without BOM) or UTF-16 with BOM. XML namespaces are ignored.
- Binary `.evtx` (v0.7.0): native Windows Event Log files. Auto-detected from the `ElfFile\0` file magic (raw files, `.evtx` files discovered in a raw directory, and artifacts collected with `--source`), or forced with `--format evtx` / `--format winevent`. `internal/trace/evtx.go` (standard library only) parses the ELFF file header, 64 KiB `ElfChnk\0` chunks, event records (`0x2a2a0000` signature, size trailer), and BinXML template instances with resident or chunk-cached template definitions, normal/conditional substitutions, inline values and the common value types (UTF-16LE/ANSI strings, signed/unsigned integers, floats, booleans, binary, GUID, FILETIME, SYSTEMTIME, SID, hex32/hex64, nested BinXML, string arrays). Each record is rendered to an XML `<Event>` document and fed through the same mapping as XML exports below, so EventID, Provider, TimeCreated, Computer, EventData fields and UserData behave identically.

**`.evtx` limits:** CRC32 checksums (file header, chunk header, chunk data) are **not** validated; corrupt records or chunks are skipped with warnings and there is no E6-style chunk/CRC recovery — a chunk whose `ElfChnk\0` magic is wrong stops the chunk scan. Only the BinXML token subset needed for `Event`/`System`/`EventData`/`UserData` rendering is implemented (open/close elements, attributes, values, substitutions, CDATA, character/entity references); unknown tokens produce a per-chunk warning. The rendered XML only includes elements the event parser consumes. Records must be well-formed (record size trailer must match). Files without a valid 64 KiB chunk produce a warning and no events. Non-UTF-16 string data is decoded as Latin-1 bytes.

Field extraction:

| Field | Sources |
|---|---|
| timestamp | `System.TimeCreated.SystemTime`, `TimeCreated` (ISO-8601 or `/Date(ms)/`) |
| event ID / provider / channel / computer | `System.EventID` (string/number/`#text`), `System.Provider.Name`, `System.Channel`, `System.Computer` or top-level `Id`/`EventID`, `ProviderName`, `LogName`, `Computer` |
| event data | `EventData.Data` named entries (`Name` + `Value`/`#text`) or unnamed list (`Data0`…); top-level `EventData` / `UserData` objects; `Properties[].Value` arrays |
| command text | `CommandLine`, `ProcessCommandLine`, `ScriptBlockText`, `ScriptBlock`, `Payload` |

Mapping:

| Record | Canonical event |
|---|---|
| Command text present (Security 4688, Sysmon 1, PowerShell 4104/4103, etc.) | `command` (`command`, `cwd` from `CurrentDirectory`/`WorkingDirectory` when present, `tool` = provider name) |
| Process creation (4688, Sysmon 1, 592, 4689) with image but no command line | `command` = image path (`NewProcessName`/`Image`) |
| PowerShell engine start (provider contains PowerShell, event 400/600/403) | `session_start` with `content` |
| Any other record | `win_event` with `content` = message or compact `EventID=… Provider=… Channel=… key=value…` data summary; `tool` = provider |

`session_id` is `winevent:<Computer>` so commands from one machine correlate as one session (e.g. IR-002 sequence correlation); events without a computer use `winevent:<source>`. Positional `Properties`/`Data` arrays are mapped for Sysmon 1 (`Image` index 4, `CommandLine` 10, `CurrentDirectory` 11, `User` 12), Security 4688 (`NewProcessName` 5, `CommandLine` 8, `SubjectUserName` 1), PowerShell 4104/4103 (`ScriptBlockText` 2, `ScriptBlockId` 3, `Path` 4) and PowerShell 400/600. Named data is always preferred. Binary `.evtx` files are parsed since v0.7.0 (see above).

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

- Path-based Windows PowerShell history: basename `ConsoleHost_history.txt` or path containing `psreadline` → `powershell`.
- Binary Windows Event Log files (first 8 bytes `ElfFile\0`) → `winevent` (`.evtx` parser).
- Windows event log XML (`<Event>`/`<Events>` with `EventData`/`System`/`Provider`/win event namespace) → `winevent`.
- Content that is one JSON document: Copilot event shapes, OTLP trace/log shapes (`resourceSpans`/`resourceLogs`/spans/log records), Windows event JSON (`Event`+`System`/`EventData`, `Events`, or `Id`+`ProviderName`/`LogName`/`TimeCreated`), Claude line (message + type/sessionId), Codex line (payload + known type), OpenCode (`info`+`parts` / messages with `info`), Gemini (messages with user/gemini/model types or `toolCalls`), otherwise generic. Arrays inspect the first element for Copilot/OTel/Windows shapes.
- JSONL: the first line is checked for Copilot/OTel/Windows shapes; otherwise up to 50 non-empty lines are sampled and the dominant signal wins; ties favor the earlier detector in the order Codex, Claude, OpenCode, Gemini, then generic.
- Case collections use the manifest `harness` hint for session/custom artifacts unless `--format` is explicitly set.

When detection is wrong or ambiguous, pass `--format claude|codex|opencode|gemini|cursor|copilot|otel|powershell|winevent|evtx|generic`. Inspect normalized output with `agentir analyze <target> --out json --fail-on none` and check `timeline[].agent` and warnings.

## Adding a harness

1. Add `parse<Harness>` in `internal/trace/` using `newBuilder`, `b.event`, `b.text`, `b.add`.
2. Register it in `ParseSources`, `normalizeFormat`, `DetectFormat` and `pickFormat`.
3. Add the artifact detection to `internal/evidence/collect.go` (knownPaths + `guessHarness`).
4. Add a synthetic demo file under `examples/demo/home/` if it contributes findings or coverage.
5. Update `docs/harness-formats.md`, README and tests.
