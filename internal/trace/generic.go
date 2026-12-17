package trace

import (
	"bytes"
	"strings"
)

func parseGeneric(src Source, opt Options) ([]Event, []string, int) {
	b := newBuilder(src.EvidencePath, FormatGeneric, "generic", opt)
	trimmed := bytes.TrimSpace(src.Data)
	if len(trimmed) == 0 {
		return nil, nil, 0
	}
	if v, ok := decodeJSONValue(trimmed); ok {
		switch x := v.(type) {
		case []any:
			for i, item := range x {
				if m := asMap(item); m != nil {
					b.add(genericEvent(b, m, "", i+1))
				}
			}
			ev, warn := b.finish()
			return ev, warn, b.red.Count
		case map[string]any:
			if evs := asSlice(x["events"]); evs != nil {
				sid := firstString(x, "session_id", "sessionID", "session")
				for i, item := range evs {
					if m := asMap(item); m != nil {
						b.add(genericEvent(b, m, sid, i+1))
					}
				}
				ev, warn := b.finish()
				return ev, warn, b.red.Count
			}
			b.add(genericEvent(b, x, "", 1))
			ev, warn := b.finish()
			return ev, warn, b.red.Count
		}
	}
	for idx, raw := range bytes.Split(trimmed, []byte("\n")) {
		line := bytes.TrimSpace(raw)
		if len(line) == 0 {
			continue
		}
		m, ok := decodeJSONMap(line)
		if !ok {
			if bytes.HasPrefix(line, []byte("{")) {
				b.warn("line %d: not a JSON object", idx+1)
			}
			continue
		}
		b.add(genericEvent(b, m, "", idx+1))
	}
	ev, warn := b.finish()
	return ev, warn, b.red.Count
}

func flattenInto(dst map[string]any, prefix string, v any) {
	if m, ok := v.(map[string]any); ok {
		for k, val := range m {
			key := k
			if prefix != "" {
				key = prefix + "." + k
			}
			if _, exists := dst[key]; !exists {
				dst[key] = val
			}
			flattenInto(dst, key, val)
		}
	}
}

func genericEvent(b *builder, raw map[string]any, defaultSession string, lineNo int) Event {
	flat := map[string]any{}
	flattenInto(flat, "", raw)
	if ev, ok := raw["event"].(map[string]any); ok {
		for k, v := range ev {
			if _, exists := flat["event."+k]; !exists {
				flat["event."+k] = v
			}
		}
	}
	evType := canonicalType(firstString(flat, "event.type", "event_type", "type", "kind"), flat)
	ts := timestampFromMap(flat)
	sessionID := firstString(flat, "event.session_id", "session_id", "sessionId", "session")
	if sessionID == "" {
		sessionID = defaultSession
	}
	ev := b.event(evType, ts, sessionID, lineNo)
	if agent := firstString(flat, "agent.name", "agent", "harness"); agent != "" {
		ev.Agent = b.text(agent)
	}
	ev.Model = b.text(firstString(flat, "model.name", "model"))
	ev.Tool = b.text(firstString(flat, "tool.name", "tool_name", "tool"))
	ev.Command = b.text(firstString(flat, "command.text", "command_text", "command", "cmd", "script"))
	ev.Cwd = b.text(firstString(flat, "command.cwd", "cwd", "workdir"))
	ev.FilePath = b.text(firstString(flat, "file.path", "file_path", "path", "file", "filename"))
	ev.FileOperation = b.text(firstString(flat, "file.operation", "operation"))
	ev.URL = b.text(firstString(flat, "network.url", "url", "uri", "endpoint"))
	ev.MCPServer = b.text(firstString(flat, "mcp.server", "mcp_server", "server"))
	ev.MCPTool = b.text(firstString(flat, "mcp.tool", "mcp_tool"))
	ev.Prompt = b.text(firstString(flat, "prompt.text", "prompt", "prompt_text"))
	ev.Content = b.text(firstString(flat, "content.text", "content_text"))
	ev.Error = asBool(firstValue(flat, "tool.error", "error"))
	if ev.Prompt == "" && evType == "prompt" {
		text := contentText(firstValue(flat, "text", "message", "content", "input"))
		ev.Prompt = b.text(text)
	}
	if ev.Content == "" && evType == "tool_result" {
		text := contentText(firstValue(flat, "output", "result", "text", "message", "content"))
		ev.Content = b.text(text)
	}
	if ev.Arguments == "" && (evType == "mcp_call" || evType == "tool_call") {
		if input := firstValue(flat, "attributes.input", "input", "arguments", "args"); input != nil {
			ev.Arguments = b.text(jsonString(input))
		}
	}
	if evType == "network" && ev.URL == "" {
		ev.URL = b.text(firstString(flat, "network.uri", "link", "query"))
	}
	return ev
}

func canonicalType(t string, flat map[string]any) string {
	t = strings.ToLower(strings.TrimSpace(t))
	switch t {
	case "", "event":
		if firstString(flat, "command.text", "command", "cmd") != "" {
			return "command"
		}
		if firstString(flat, "file.path", "file_path", "path") != "" {
			return "file_read"
		}
		if firstString(flat, "url", "uri") != "" {
			return "network"
		}
		return "event"
	case "shell", "bash", "exec", "execute", "cmd", "command_execution":
		return "command"
	case "read", "file_read", "fileread":
		return "file_read"
	case "write", "edit", "patch", "file_write", "filewrite":
		return "file_write"
	case "fetch", "http", "egress", "web_fetch", "web_search", "request":
		return "network"
	case "mcp", "mcp_call", "mcpcall":
		return "mcp_call"
	case "tool", "function_call", "functioncall":
		if firstString(flat, "mcp.server", "mcp_server", "mcp.tool", "mcp_tool") != "" {
			return "mcp_call"
		}
		return "tool_call"
	case "tool_result", "tool_output", "result", "function_call_output":
		return "tool_result"
	case "user", "user_message", "usermessage", "prompt":
		return "prompt"
	case "assistant", "agent_message", "agentmessage", "model_output":
		return "model_output"
	case "session_start", "sessionstart":
		return "session_start"
	case "error":
		return "error"
	default:
		return t
	}
}
