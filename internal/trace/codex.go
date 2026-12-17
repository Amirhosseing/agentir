package trace

import (
	"bytes"
	"regexp"
	"strings"
	"time"
)

var patchFileRe = regexp.MustCompile(`(?m)^\*\*\* (Add|Update|Delete) File: (.+)$`)

func parseCodex(src Source, opt Options) ([]Event, []string, int) {
	b := newBuilder(src.EvidencePath, FormatCodex, "codex", opt)
	sessionID, cwd := "", ""
	pending := map[string]string{}
	for idx, raw := range bytes.Split(src.Data, []byte("\n")) {
		line := bytes.TrimSpace(raw)
		if len(line) == 0 {
			continue
		}
		lineNo := idx + 1
		m, ok := decodeJSONMap(line)
		if !ok {
			if bytes.HasPrefix(line, []byte("{")) || bytes.HasPrefix(line, []byte("[")) {
				b.warn("line %d: not a JSON object", lineNo)
			}
			continue
		}
		ts := timestampFromMap(m)
		typ := asString(m["type"])
		if typ == "" && m["payload"] == nil {
			// Codex history.jsonl: {"session_id": "...", "ts": ..., "text": "..."}
			if text := firstString(m, "text", "prompt"); text != "" {
				if sid := firstString(m, "session_id", "sessionId"); sid != "" {
					sessionID = sid
				}
				ev := b.event("prompt", ts, sessionID, lineNo)
				ev.Prompt = b.text(text)
				b.add(ev)
			}
			continue
		}
		payload := asMap(m["payload"])
		if payload == nil {
			payload = map[string]any{}
		}
		switch typ {
		case "session_meta":
			if id := firstString(payload, "id", "session_id", "sessionId"); id != "" {
				sessionID = id
			}
			if c := firstString(payload, "cwd", "workdir"); c != "" {
				cwd = c
			}
			ev := b.event("session_start", ts, sessionID, lineNo)
			ev.Cwd = b.text(cwd)
			b.add(ev)
		case "response_item":
			handleCodexResponseItem(b, ts, sessionID, cwd, lineNo, payload, pending)
		case "event_msg":
			switch asString(payload["type"]) {
			case "user_message":
				text := firstString(payload, "message", "text")
				if text == "" {
					text = contentText(payload["message"])
				}
				if strings.TrimSpace(text) != "" {
					ev := b.event("prompt", ts, sessionID, lineNo)
					ev.Prompt = b.text(text)
					b.add(ev)
				}
			case "agent_message":
				text := firstString(payload, "message", "text")
				if text == "" {
					text = contentText(payload["message"])
				}
				if strings.TrimSpace(text) != "" {
					ev := b.event("model_output", ts, sessionID, lineNo)
					ev.Content = b.text(text)
					b.add(ev)
				}
			case "error":
				ev := b.event("error", ts, sessionID, lineNo)
				ev.Content = b.text(firstString(payload, "message", "error"))
				ev.Error = true
				b.add(ev)
			}
		case "turn_context":
			if c := firstString(payload, "cwd"); c != "" {
				cwd = c
			}
		}
	}
	events, warnings := b.finish()
	return events, warnings, b.red.Count
}

func handleCodexResponseItem(b *builder, ts time.Time, sessionID, cwd string, lineNo int, payload map[string]any, pending map[string]string) {
	ptype := asString(payload["type"])
	switch ptype {
	case "message":
		text := contentText(payload["content"])
		if strings.TrimSpace(text) == "" {
			return
		}
		switch asString(payload["role"]) {
		case "user":
			ev := b.event("prompt", ts, sessionID, lineNo)
			ev.Prompt = b.text(text)
			b.add(ev)
		case "assistant":
			ev := b.event("model_output", ts, sessionID, lineNo)
			ev.Content = b.text(text)
			b.add(ev)
		}
	case "function_call", "custom_tool_call", "local_shell_call":
		emitCodexToolUse(b, ts, sessionID, cwd, lineNo, payload, pending)
	case "function_call_output", "custom_tool_call_output":
		callID := firstString(payload, "call_id", "callId")
		text := contentText(payload["output"])
		if text == "" {
			text = asString(payload["output"])
		}
		ev := b.event("tool_result", ts, sessionID, lineNo)
		ev.Tool = b.text(pending[callID])
		ev.Content = b.text(text)
		b.add(ev)
	case "web_search_call":
		action := asMap(payload["action"])
		query := ""
		if action != nil {
			query = firstString(action, "query", "url")
		}
		if query == "" {
			query = firstString(payload, "query", "url")
		}
		ev := b.event("network", ts, sessionID, lineNo)
		ev.URL = b.text(query)
		ev.Tool = "web_search"
		b.add(ev)
	}
}

func emitCodexToolUse(b *builder, ts time.Time, sessionID, cwd string, lineNo int, payload map[string]any, pending map[string]string) {
	callID := firstString(payload, "call_id", "callId", "id")
	name := firstString(payload, "name", "tool")
	if name == "" {
		name = "local_shell"
	}
	if callID != "" {
		pending[callID] = name
	}
	var argRaw any
	var argsMap map[string]any
	if v, ok := payload["arguments"]; ok {
		argRaw = v
		argsMap = extractArgMap(v)
	}
	if v, ok := payload["input"]; ok && argRaw == nil {
		argRaw = v
		argsMap = extractArgMap(v)
	}
	if argsMap == nil {
		argsMap = asMap(payload["action"])
	}
	lower := strings.ToLower(name)
	base := func(typ string) Event {
		ev := b.event(typ, ts, sessionID, lineNo)
		ev.Tool = b.text(name)
		ev.Cwd = b.text(cwd)
		return ev
	}
	if strings.HasPrefix(lower, "mcp__") || strings.HasPrefix(lower, "mcp.") {
		rest := strings.TrimPrefix(strings.TrimPrefix(name, "mcp__"), "mcp.")
		server, tool := rest, ""
		sep := "__"
		if !strings.Contains(rest, "__") {
			sep = "."
		}
		if p := strings.SplitN(rest, sep, 2); len(p) == 2 {
			server, tool = p[0], p[1]
		}
		ev := base("mcp_call")
		ev.MCPServer = b.text(server)
		ev.MCPTool = b.text(tool)
		if argsMap != nil {
			ev.Arguments = b.text(jsonString(argsMap))
			ev.URL = b.text(extractURL(argsMap))
		} else if s := asString(argRaw); s != "" {
			ev.Arguments = b.text(s)
		}
		b.add(ev)
		return
	}
	switch lower {
	case "shell", "container.exec", "exec_command", "local_shell", "local_shell_call", "bash", "run_shell_command":
		ev := base("command")
		var cmd string
		if argsMap != nil {
			cmd = commandFromValue(firstValue(argsMap, "command", "cmd", "script", "code"))
		}
		if cmd == "" {
			cmd = commandFromValue(argRaw)
		}
		ev.Command = b.text(cmd)
		b.add(ev)
	case "apply_patch":
		patch := asString(argRaw)
		if patch == "" && argsMap != nil {
			patch = firstString(argsMap, "patch", "input", "content")
		}
		matches := patchFileRe.FindAllStringSubmatch(patch, -1)
		if len(matches) == 0 {
			ev := base("file_write")
			ev.FileOperation = "patch"
			b.add(ev)
			return
		}
		for _, match := range matches {
			op := strings.ToLower(match[1])
			if op == "add" {
				op = "write"
			}
			ev := base("file_write")
			ev.FileOperation = op
			ev.FilePath = b.text(strings.TrimSpace(match[2]))
			b.add(ev)
		}
	case "web_search", "web_search_call", "web.run", "browse", "webfetch", "web_fetch":
		ev := base("network")
		if argsMap != nil {
			ev.URL = b.text(firstString(argsMap, "url", "uri", "query", "q"))
		} else {
			ev.URL = b.text(asString(argRaw))
		}
		b.add(ev)
	default:
		ev := base("tool_call")
		if argsMap != nil {
			ev.Arguments = b.text(jsonString(argsMap))
		} else if s := asString(argRaw); s != "" {
			ev.Arguments = b.text(s)
		}
		b.add(ev)
	}
}
