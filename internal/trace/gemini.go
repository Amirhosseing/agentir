package trace

import (
	"bytes"
	"strings"
	"time"
)

func parseGemini(src Source, opt Options) ([]Event, []string, int) {
	b := newBuilder(src.EvidencePath, FormatGemini, "gemini", opt)
	trimmed := bytes.TrimSpace(src.Data)
	if len(trimmed) == 0 {
		return nil, nil, 0
	}
	defaultSession := ""
	handle := func(m map[string]any, lineNo int) {
		if sid := firstString(m, "sessionId", "session_id", "session"); sid != "" {
			defaultSession = sid
		}
		handleGeminiMessage(b, m, defaultSession, lineNo)
	}
	if v, ok := decodeJSONValue(trimmed); ok {
		switch x := v.(type) {
		case []any:
			for i, item := range x {
				if m := asMap(item); m != nil {
					handle(m, i+1)
				}
			}
			ev, warn := b.finish()
			return ev, warn, b.red.Count
		case map[string]any:
			defaultSession = firstString(x, "sessionId", "session_id", "session", "id")
			if msgs := asSlice(x["messages"]); msgs != nil {
				for i, item := range msgs {
					if m := asMap(item); m != nil {
						handle(m, i+1)
					}
				}
				ev, warn := b.finish()
				return ev, warn, b.red.Count
			}
			if looksGeminiMessage(x) {
				handle(x, 1)
				ev, warn := b.finish()
				return ev, warn, b.red.Count
			}
		}
	}
	for idx, raw := range bytes.Split(trimmed, []byte("\n")) {
		line := bytes.TrimSpace(raw)
		if len(line) == 0 {
			continue
		}
		m, ok := decodeJSONMap(line)
		if !ok {
			continue
		}
		handle(m, idx+1)
	}
	ev, warn := b.finish()
	return ev, warn, b.red.Count
}

func geminiRole(m map[string]any) string {
	role := strings.ToLower(firstString(m, "role", "type", "author"))
	switch role {
	case "user":
		return "user"
	case "gemini", "model", "assistant", "ai":
		return "assistant"
	default:
		return ""
	}
}

func handleGeminiMessage(b *builder, m map[string]any, sessionID string, lineNo int) {
	ts := timestampFromMap(m)
	if tm := asMap(m["time"]); tm != nil {
		if t, ok := parseTimestamp(tm["created"]); ok {
			ts = t
		}
	}
	role := geminiRole(m)
	text := contentText(m["content"])
	if text == "" {
		text = firstString(m, "text", "message", "prompt")
	}
	if strings.TrimSpace(text) != "" {
		switch role {
		case "user":
			ev := b.event("prompt", ts, sessionID, lineNo)
			ev.Prompt = b.text(text)
			b.add(ev)
		case "assistant":
			ev := b.event("model_output", ts, sessionID, lineNo)
			ev.Content = b.text(text)
			b.add(ev)
		}
	}
	for _, item := range asSlice(m["toolCalls"]) {
		call := asMap(item)
		if call == nil {
			continue
		}
		emitGeminiTool(b, ts, sessionID, lineNo, call)
	}
}

func emitGeminiTool(b *builder, ts time.Time, sessionID string, lineNo int, call map[string]any) {
	name := firstString(call, "name", "tool")
	if name == "" {
		return
	}
	args := asMap(call["args"])
	if args == nil {
		args = asMap(call["arguments"])
	}
	if args == nil {
		args = asMap(call["input"])
	}
	lower := strings.ToLower(name)
	base := func(typ string) Event {
		ev := b.event(typ, ts, sessionID, lineNo)
		ev.Tool = b.text(name)
		return ev
	}
	if strings.HasPrefix(lower, "mcp__") {
		rest := strings.TrimPrefix(name, "mcp__")
		server, tool := rest, ""
		if p := strings.SplitN(rest, "__", 2); len(p) == 2 {
			server, tool = p[0], p[1]
		}
		ev := base("mcp_call")
		ev.MCPServer = b.text(server)
		ev.MCPTool = b.text(tool)
		if args != nil {
			ev.Arguments = b.text(jsonString(args))
			ev.URL = b.text(extractURL(args))
		}
		b.add(ev)
	} else {
		switch lower {
		case "run_shell_command", "shell", "bash", "execute_command":
			ev := base("command")
			if args != nil {
				ev.Command = b.text(commandFromValue(firstValue(args, "command", "commandLine", "cmd", "script")))
				if ev.Command == "" {
					ev.Command = b.text(firstString(args, "commandLine", "command", "cmd"))
				}
			}
			b.add(ev)
		case "read_file", "read_many_files", "read":
			ev := base("file_read")
			if args != nil {
				ev.FilePath = b.text(firstString(args, "absolute_path", "file_path", "filePath", "path"))
				if ev.FilePath == "" {
					if files := asSlice(args["paths"]); len(files) > 0 {
						ev.FilePath = b.text(asString(files[0]))
					}
				}
			}
			b.add(ev)
		case "write_file", "replace", "edit", "apply_patch":
			ev := base("file_write")
			ev.FileOperation = lower
			if args != nil {
				ev.FilePath = b.text(firstString(args, "absolute_path", "file_path", "filePath", "path"))
			}
			b.add(ev)
		case "web_fetch", "google_web_search", "web_search":
			ev := base("network")
			if args != nil {
				ev.URL = b.text(firstString(args, "url", "uri", "query", "prompt"))
			}
			b.add(ev)
		default:
			ev := base("tool_call")
			if args != nil {
				ev.Arguments = b.text(jsonString(args))
			}
			b.add(ev)
		}
	}
	if result := contentText(call["result"]); strings.TrimSpace(result) != "" {
		ev := b.event("tool_result", ts, sessionID, lineNo)
		ev.Tool = b.text(name)
		ev.Content = b.text(result)
		ev.Error = asBool(call["error"])
		b.add(ev)
	} else if errText := firstString(call, "error"); errText != "" {
		ev := b.event("tool_result", ts, sessionID, lineNo)
		ev.Tool = b.text(name)
		ev.Content = b.text(errText)
		ev.Error = true
		b.add(ev)
	}
}
