package trace

import (
	"bytes"
	"strings"
	"time"
)

func parseOpenCode(src Source, opt Options) ([]Event, []string, int) {
	b := newBuilder(src.EvidencePath, FormatOpenCode, "opencode", opt)
	trimmed := bytes.TrimSpace(src.Data)
	if len(trimmed) == 0 {
		events, warnings := b.finish()
		return events, warnings, 0
	}
	if v, ok := decodeJSONValue(trimmed); ok {
		switch x := v.(type) {
		case []any:
			for i, item := range x {
				if m := asMap(item); m != nil {
					handleOpenCodeMessage(b, m, "", i+1)
				}
			}
			events, warnings := b.finish()
			return events, warnings, b.red.Count
		case map[string]any:
			if msgs := asSlice(x["messages"]); msgs != nil {
				defaultSession := firstString(x, "session_id", "sessionID", "session")
				for i, item := range msgs {
					if m := asMap(item); m != nil {
						if sid := handleOpenCodeMessage(b, m, defaultSession, i+1); sid != "" {
							defaultSession = sid
						}
					}
				}
				events, warnings := b.finish()
				return events, warnings, b.red.Count
			}
			if looksOpenCodeMessage(x) {
				handleOpenCodeMessage(b, x, "", 1)
				events, warnings := b.finish()
				return events, warnings, b.red.Count
			}
		}
	}
	defaultSession := ""
	for idx, raw := range bytes.Split(trimmed, []byte("\n")) {
		line := bytes.TrimSpace(raw)
		if len(line) == 0 {
			continue
		}
		m, ok := decodeJSONMap(line)
		if !ok {
			continue
		}
		if sid := handleOpenCodeMessage(b, m, defaultSession, idx+1); sid != "" {
			defaultSession = sid
		}
	}
	events, warnings := b.finish()
	return events, warnings, b.red.Count
}

func openCodeTimestamp(info, m map[string]any) time.Time {
	if v, ok := m["timestamp"]; ok {
		if t, ok := parseTimestamp(v); ok {
			return t
		}
	}
	if v, ok := info["timestamp"]; ok {
		if t, ok := parseTimestamp(v); ok {
			return t
		}
	}
	if tm := asMap(info["time"]); tm != nil {
		if t, ok := parseTimestamp(tm["created"]); ok {
			return t
		}
	}
	if tm := asMap(m["time"]); tm != nil {
		if t, ok := parseTimestamp(tm["created"]); ok {
			return t
		}
	}
	return timestampFromMap(m)
}

func handleOpenCodeMessage(b *builder, m map[string]any, defaultSession string, lineNo int) string {
	info := asMap(m["info"])
	if info == nil {
		info = map[string]any{}
	}
	sessionID := firstString(info, "sessionID", "session_id", "session")
	if sessionID == "" {
		sessionID = firstString(m, "sessionID", "session_id", "session")
	}
	if sessionID == "" {
		sessionID = defaultSession
	}
	ts := openCodeTimestamp(info, m)
	role := firstString(info, "role")
	if role == "" {
		role = firstString(m, "role")
	}
	parts := asSlice(m["parts"])
	if parts == nil {
		if strings.EqualFold(asString(m["type"]), "text") || strings.EqualFold(asString(m["type"]), "tool") {
			parts = []any{m}
		}
	}
	for _, item := range parts {
		part := asMap(item)
		if part == nil {
			continue
		}
		switch asString(part["type"]) {
		case "text":
			text := asString(part["text"])
			if strings.TrimSpace(text) == "" {
				continue
			}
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
		case "tool":
			emitOpenCodeTool(b, ts, sessionID, lineNo, part)
		}
	}
	return sessionID
}

func emitOpenCodeTool(b *builder, ts time.Time, sessionID string, lineNo int, part map[string]any) {
	tool := firstString(part, "tool", "name")
	if tool == "" {
		return
	}
	state := asMap(part["state"])
	if state == nil {
		state = map[string]any{}
	}
	input := asMap(state["input"])
	lower := strings.ToLower(tool)
	base := func(typ string) Event {
		ev := b.event(typ, ts, sessionID, lineNo)
		ev.Tool = b.text(tool)
		return ev
	}
	if strings.HasPrefix(lower, "mcp__") {
		rest := strings.TrimPrefix(tool, "mcp__")
		server, mcpTool := rest, ""
		if p := strings.SplitN(rest, "__", 2); len(p) == 2 {
			server, mcpTool = p[0], p[1]
		}
		ev := base("mcp_call")
		ev.MCPServer = b.text(server)
		ev.MCPTool = b.text(mcpTool)
		if input != nil {
			ev.Arguments = b.text(jsonString(input))
			ev.URL = b.text(extractURL(input))
		}
		b.add(ev)
	} else {
		switch lower {
		case "bash", "shell":
			ev := base("command")
			if input != nil {
				ev.Command = b.text(commandFromValue(firstValue(input, "command", "cmd", "script")))
			}
			b.add(ev)
		case "read":
			ev := base("file_read")
			if input != nil {
				ev.FilePath = b.text(firstString(input, "filePath", "file_path", "path"))
			}
			b.add(ev)
		case "write", "edit", "patch", "multiedit":
			ev := base("file_write")
			ev.FileOperation = lower
			if input != nil {
				ev.FilePath = b.text(firstString(input, "filePath", "file_path", "path"))
			}
			b.add(ev)
		case "webfetch", "fetch", "web_fetch":
			ev := base("network")
			if input != nil {
				ev.URL = b.text(firstString(input, "url", "uri"))
			}
			b.add(ev)
		case "websearch", "web_search":
			ev := base("network")
			if input != nil {
				ev.URL = b.text(firstString(input, "query"))
			}
			b.add(ev)
		default:
			ev := base("tool_call")
			if input != nil {
				ev.Arguments = b.text(jsonString(input))
			}
			b.add(ev)
		}
	}
	if out := contentText(state["output"]); strings.TrimSpace(out) != "" {
		ev := b.event("tool_result", ts, sessionID, lineNo)
		ev.Tool = b.text(tool)
		ev.Content = b.text(out)
		b.add(ev)
	} else if errText := firstString(state, "error"); errText != "" {
		ev := b.event("tool_result", ts, sessionID, lineNo)
		ev.Tool = b.text(tool)
		ev.Content = b.text(errText)
		ev.Error = true
		b.add(ev)
	}
}
