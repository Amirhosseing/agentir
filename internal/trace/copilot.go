package trace

import (
	"bytes"
	"strings"
	"time"
)

// parseCopilot handles GitHub Copilot CLI session telemetry (events.jsonl) and
// Copilot coding-agent session exports.
func parseCopilot(src Source, opt Options) ([]Event, []string, int) {
	b := newBuilder(src.EvidencePath, FormatCopilot, "copilot-cli", opt)
	trimmed := bytes.TrimSpace(src.Data)
	if len(trimmed) == 0 {
		ev, warn := b.finish()
		return ev, warn, b.red.Count
	}
	// A whole document (JSON object/array) is parsed first so a wrapping
	// session document keeps its session ID for nested events.
	if trimmed[0] == '{' || trimmed[0] == '[' {
		if v, ok := decodeJSONValue(trimmed); ok {
			switch x := v.(type) {
			case []any:
				for i, item := range x {
					if m := asMap(item); m != nil {
						handleCopilotEvent(b, m, "", i+1)
					}
				}
				ev, warn := b.finish()
				return ev, warn, b.red.Count
			case map[string]any:
				sessionDefault := firstString(x, "sessionId", "session_id", "conversationId", "conversation_id")
				if evs := asSlice(x["events"]); len(evs) > 0 {
					for i, item := range evs {
						if m := asMap(item); m != nil {
							handleCopilotEvent(b, m, sessionDefault, i+1)
						}
					}
					ev, warn := b.finish()
					return ev, warn, b.red.Count
				}
				if msgs := asSlice(x["messages"]); len(msgs) > 0 {
					for i, item := range msgs {
						if m := asMap(item); m != nil {
							handleCopilotEvent(b, m, sessionDefault, i+1)
						}
					}
					ev, warn := b.finish()
					return ev, warn, b.red.Count
				}
				handleCopilotEvent(b, x, sessionDefault, 1)
				ev, warn := b.finish()
				return ev, warn, b.red.Count
			}
		}
	}
	sessionDefault := ""
	for idx, raw := range bytes.Split(trimmed, []byte("\n")) {
		line := bytes.TrimSpace(raw)
		if len(line) == 0 {
			continue
		}
		m, ok := decodeJSONMap(line)
		if !ok {
			continue
		}
		if sid := firstString(m, "sessionId", "session_id", "conversationId", "conversation_id"); sid != "" && sessionDefault == "" {
			sessionDefault = sid
		}
		if d := asMap(m["data"]); d != nil && sessionDefault == "" {
			if sid := firstString(d, "sessionId", "session_id", "conversationId", "conversation_id"); sid != "" {
				sessionDefault = sid
			}
		}
		handleCopilotEvent(b, m, sessionDefault, idx+1)
	}
	ev, warn := b.finish()
	return ev, warn, b.red.Count
}

func handleCopilotEvent(b *builder, m map[string]any, sessionDefault string, lineNo int) {
	sessionID := firstString(m, "sessionId", "session_id", "conversationId", "conversation_id", "threadId", "thread_id")
	if sessionID == "" {
		sessionID = sessionDefault
	}
	data := asMap(m["data"])
	evType := strings.ToLower(firstString(m, "type", "event", "eventType", "event_type"))
	ts, _ := parseTimestamp(firstValue(m, "timestamp", "time", "ts", "createdAt", "created_at"))
	if ts.IsZero() && data != nil {
		ts, _ = parseTimestamp(firstValue(data, "timestamp", "time"))
	}
	if evType == "" && data != nil {
		evType = strings.ToLower(firstString(data, "type", "role"))
	}
	getData := func(keys ...string) any {
		if data != nil {
			if v := firstValue(data, keys...); v != nil {
				return v
			}
		}
		return firstValue(m, keys...)
	}
	// Event names used by Copilot CLI session-state and SDK exports.
	switch {
	case evType == "user.message" || evType == "user_message" || evType == "user" || evType == "human":
		text := contentText(firstValue(m, "content", "text", "message"))
		if text == "" {
			text = contentText(getData("content", "text", "message", "transformedContent"))
		}
		if text == "" {
			return
		}
		ev := b.event("prompt", ts, sessionID, lineNo)
		ev.Prompt = b.text(text)
		b.add(ev)
		return
	case evType == "assistant.message" || evType == "assistant_message" || evType == "assistant" || evType == "model" || evType == "system.message" || evType == "system_message":
		var texts []string
		for _, key := range []string{"content", "text", "message"} {
			if t := contentText(firstValue(m, key)); t != "" {
				texts = append(texts, t)
			}
		}
		if len(texts) == 0 && data != nil {
			if t := contentText(firstValue(data, "content", "text", "message")); t != "" {
				texts = append(texts, t)
			}
		}
		if text := strings.TrimSpace(strings.Join(texts, "\n")); text != "" {
			ev := b.event("model_output", ts, sessionID, lineNo)
			ev.Content = b.text(text)
			b.add(ev)
		}
		// Emit tool requests carried on assistant messages.
		for _, tc := range copilotToolRequests(getData("toolRequests", "tool_requests", "toolCalls", "tool_calls")) {
			emitCopilotToolCall(b, ts, sessionID, lineNo, tc)
		}
		return
	case strings.HasPrefix(evType, "tool.user_requested") || evType == "tool.call" || evType == "tool_call" || evType == "mcp.call":
		emitCopilotToolCall(b, ts, sessionID, lineNo, m)
		return
	case strings.HasPrefix(evType, "tool.execution_start") || strings.HasPrefix(evType, "tool.execution_complete") || evType == "tool.result" || evType == "tool_result":
		status := strings.ToLower(firstString(m, "status", "outcome"))
		if data != nil {
			if s := strings.ToLower(firstString(data, "status", "outcome")); s != "" {
				status = s
			}
		}
		if status == "success" || status == "ok" || status == "completed" && strings.HasPrefix(evType, "tool.execution_complete") {
			// Successful completion is not an error outcome.
		}
		out := firstValue(m, "output", "result", "content", "message")
		if out == nil && data != nil {
			out = firstValue(data, "output", "result", "content", "message", "error")
		}
		text := contentText(out)
		if text == "" && status == "" {
			return
		}
		ev := b.event("tool_result", ts, sessionID, lineNo)
		ev.Content = b.text(text)
		ev.Error = status == "error" || status == "failed" || status == "failure" || status == "denied"
		b.add(ev)
		return
	case strings.HasPrefix(evType, "assistant.turn_end") || strings.HasPrefix(evType, "session.") || strings.HasPrefix(evType, "subagent.") || strings.HasPrefix(evType, "hook.") || evType == "response" || evType == "event":
		if text := contentText(firstValue(m, "content", "text", "message")); text != "" {
			ev := b.event("model_output", ts, sessionID, lineNo)
			ev.Content = b.text(text)
			b.add(ev)
		}
		return
	}
	// Message-shaped records (role + content/tool_calls) in SDK exports.
	role := strings.ToLower(firstString(m, "role", "type"))
	switch role {
	case "user", "human":
		if text := contentText(firstValue(m, "content", "text", "message")); text != "" {
			ev := b.event("prompt", ts, sessionID, lineNo)
			ev.Prompt = b.text(text)
			b.add(ev)
		}
	case "tool":
		ev := b.event("tool_result", ts, sessionID, lineNo)
		ev.Content = b.text(contentText(firstValue(m, "content", "text", "output", "message")))
		b.add(ev)
	case "assistant", "ai":
		if text := contentText(firstValue(m, "content", "text", "message")); text != "" {
			ev := b.event("model_output", ts, sessionID, lineNo)
			ev.Content = b.text(text)
			b.add(ev)
		}
		for _, tc := range copilotToolRequests(firstValue(m, "tool_calls", "toolCalls", "tool_requests")) {
			emitCopilotToolCall(b, ts, sessionID, lineNo, tc)
		}
	}
}

func copilotToolRequests(v any) []map[string]any {
	var out []map[string]any
	for _, item := range asSlice(v) {
		if m := asMap(item); m != nil {
			out = append(out, m)
		}
	}
	if m := asMap(v); m != nil {
		out = append(out, m)
	}
	return out
}

func emitCopilotToolCall(b *builder, ts time.Time, sessionID string, lineNo int, tc map[string]any) {
	fn := asMap(firstValue(tc, "function", "tool"))
	name := firstString(tc, "name", "toolName", "tool_name")
	if name == "" && fn != nil {
		name = firstString(fn, "name")
	}
	// Copilot CLI tool.user_requested carries arguments under data.
	var args any
	if args == nil {
		args = firstValue(tc, "arguments", "args", "input", "parameters")
	}
	if args == nil && fn != nil {
		args = firstValue(fn, "arguments", "args", "input")
	}
	if args == nil {
		if d := asMap(tc["data"]); d != nil {
			args = firstValue(d, "arguments", "args", "input", "parameters")
		}
	}
	if args == nil {
		args = tc
	}
	argMap := extractArgMap(args)
	argName := strings.ToLower(name)
	lowerArgs := strings.ToLower(jsonString(args))
	pathVal := firstString(argMap, "path", "file_path", "target_file", "filePath", "file")
	if pathVal == "" {
		pathVal = firstString(tc, "path", "filePath", "file_path")
	}
	switch {
	case argMap["command"] != nil || strings.Contains(argName, "bash") || strings.Contains(argName, "terminal") || strings.Contains(argName, "shell") || strings.Contains(argName, "command") || strings.Contains(argName, "exec") || strings.Contains(lowerArgs, "\"command\""):
		ev := b.event("command", ts, sessionID, lineNo)
		cmd := commandFromValue(firstValue(argMap, "command", "cmd", "script"))
		if cmd == "" {
			cmd = commandFromValue(args)
		}
		ev.Command = b.text(cmd)
		ev.Tool = b.text(name)
		ev.Cwd = b.text(firstString(argMap, "cwd", "workdir", "working_directory", "directory"))
		b.add(ev)
	case strings.Contains(argName, "delete") || strings.Contains(argName, "remove"):
		ev := b.event("file_delete", ts, sessionID, lineNo)
		ev.FilePath = b.text(pathVal)
		ev.FileOperation = "delete"
		ev.Tool = b.text(name)
		b.add(ev)
	case strings.Contains(argName, "write") || strings.Contains(argName, "edit") || strings.Contains(argName, "patch") || strings.Contains(argName, "create") || strings.Contains(argName, "replace"):
		ev := b.event("file_write", ts, sessionID, lineNo)
		ev.FilePath = b.text(pathVal)
		ev.FileOperation = "write"
		ev.Tool = b.text(name)
		b.add(ev)
	case strings.Contains(argName, "read") || strings.Contains(argName, "view") || strings.Contains(argName, "open"):
		ev := b.event("file_read", ts, sessionID, lineNo)
		ev.FilePath = b.text(pathVal)
		ev.FileOperation = "read"
		ev.Tool = b.text(name)
		b.add(ev)
	case strings.Contains(argName, "web") || strings.Contains(argName, "fetch") || strings.Contains(argName, "search") || strings.Contains(argName, "browser") || argMap["url"] != nil || argMap["query"] != nil:
		ev := b.event("network", ts, sessionID, lineNo)
		ev.URL = b.text(firstString(argMap, "url", "uri", "query", "q"))
		ev.Tool = b.text(name)
		b.add(ev)
	case strings.Contains(argName, "github-mcp") || strings.HasPrefix(argName, "mcp") || strings.Contains(argName, "mcp__") || strings.Contains(argName, "__"):
		ev := b.event("mcp_call", ts, sessionID, lineNo)
		ev.Tool = b.text(name)
		if i := strings.Index(argName, "__"); i >= 0 {
			ev.MCPServer = b.text(argName[:i])
			ev.MCPTool = b.text(argName[i+2:])
		}
		ev.Arguments = b.text(jsonString(args))
		b.add(ev)
	default:
		ev := b.event("tool_call", ts, sessionID, lineNo)
		ev.Tool = b.text(name)
		ev.Arguments = b.text(jsonString(args))
		b.add(ev)
	}
}
