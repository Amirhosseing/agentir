package trace

import (
	"bytes"
	"strings"
	"time"
)

func parseClaude(src Source, opt Options) ([]Event, []string, int) {
	b := newBuilder(src.EvidencePath, FormatClaude, "claude", opt)
	sessionID, cwd, model := "", "", ""
	pending := map[string]string{}
	for idx, raw := range bytes.Split(src.Data, []byte("\n")) {
		line := bytes.TrimSpace(raw)
		if len(line) == 0 {
			continue
		}
		lineNo := idx + 1
		m, ok := decodeJSONMap(line)
		if !ok {
			if !bytes.HasPrefix(line, []byte("[")) && !bytes.HasPrefix(line, []byte("{")) {
				continue
			}
			b.warn("line %d: not a JSON object", lineNo)
			continue
		}
		if s := firstString(m, "sessionId"); s != "" {
			sessionID = s
		}
		if c := firstString(m, "cwd"); c != "" {
			cwd = c
		}
		ts := timestampFromMap(m)
		typ := asString(m["type"])
		// Claude Code history.jsonl: {"display": "...", "timestamp": ..., "project": ...}
		if typ == "" && m["message"] == nil {
			if display := firstString(m, "display", "prompt", "text"); display != "" {
				ev := b.event("prompt", ts, sessionID, lineNo)
				ev.Prompt = b.text(display)
				ev.Cwd = b.text(cwd)
				b.add(ev)
			}
			continue
		}
		msg := asMap(m["message"])
		if msg == nil {
			continue
		}
		if mdl := firstString(msg, "model"); mdl != "" {
			model = mdl
		}
		content := msg["content"]
		switch typ {
		case "user":
			handleClaudeUser(b, ts, sessionID, cwd, lineNo, content, pending)
		case "assistant":
			handleClaudeAssistant(b, ts, sessionID, cwd, model, lineNo, content, pending)
		default:
			switch asString(msg["role"]) {
			case "user":
				handleClaudeUser(b, ts, sessionID, cwd, lineNo, content, pending)
			case "assistant":
				handleClaudeAssistant(b, ts, sessionID, cwd, model, lineNo, content, pending)
			}
		}
	}
	events, warnings := b.finish()
	return events, warnings, b.red.Count
}

func handleClaudeUser(b *builder, ts time.Time, sessionID, cwd string, lineNo int, content any, pending map[string]string) {
	switch c := content.(type) {
	case string:
		if strings.TrimSpace(c) == "" {
			return
		}
		ev := b.event("prompt", ts, sessionID, lineNo)
		ev.Prompt = b.text(c)
		ev.Cwd = b.text(cwd)
		b.add(ev)
	case []any:
		for _, item := range c {
			block := asMap(item)
			if block == nil {
				continue
			}
			switch asString(block["type"]) {
			case "text":
				text := asString(block["text"])
				if strings.TrimSpace(text) == "" {
					continue
				}
				ev := b.event("prompt", ts, sessionID, lineNo)
				ev.Prompt = b.text(text)
				ev.Cwd = b.text(cwd)
				b.add(ev)
			case "tool_result":
				callID := firstString(block, "tool_use_id")
				text := contentText(block["content"])
				if text == "" {
					text = asString(block["content"])
				}
				ev := b.event("tool_result", ts, sessionID, lineNo)
				ev.Tool = b.text(pending[callID])
				ev.Content = b.text(text)
				ev.Error = asBool(block["is_error"])
				b.add(ev)
			}
		}
	}
}

func handleClaudeAssistant(b *builder, ts time.Time, sessionID, cwd, model string, lineNo int, content any, pending map[string]string) {
	for _, item := range asSlice(content) {
		block := asMap(item)
		if block == nil {
			continue
		}
		switch asString(block["type"]) {
		case "text":
			text := asString(block["text"])
			if strings.TrimSpace(text) == "" {
				continue
			}
			ev := b.event("model_output", ts, sessionID, lineNo)
			ev.Content = b.text(text)
			ev.Model = b.text(model)
			b.add(ev)
		case "tool_use":
			tool := asString(block["name"])
			if tool == "" {
				continue
			}
			callID := asString(block["id"])
			if callID != "" {
				pending[callID] = tool
			}
			input := asMap(block["input"])
			base := func(typ string) Event {
				ev := b.event(typ, ts, sessionID, lineNo)
				ev.Tool = b.text(tool)
				ev.Model = b.text(model)
				ev.Cwd = b.text(cwd)
				return ev
			}
			if strings.HasPrefix(tool, "mcp__") {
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
				continue
			}
			switch tool {
			case "Bash":
				ev := base("command")
				if input != nil {
					ev.Command = b.text(commandFromValue(firstValue(input, "command", "cmd", "script")))
					if wd := firstString(input, "cwd", "workdir"); wd != "" {
						ev.Cwd = b.text(wd)
					}
				}
				b.add(ev)
			case "Read", "NotebookRead", "View":
				ev := base("file_read")
				if input != nil {
					ev.FilePath = b.text(firstString(input, "file_path", "path", "notebook_path"))
				}
				b.add(ev)
			case "Write":
				ev := base("file_write")
				ev.FileOperation = "write"
				if input != nil {
					ev.FilePath = b.text(firstString(input, "file_path", "path"))
				}
				b.add(ev)
			case "Edit", "MultiEdit", "NotebookEdit":
				ev := base("file_write")
				ev.FileOperation = "edit"
				if input != nil {
					ev.FilePath = b.text(firstString(input, "file_path", "path", "notebook_path"))
				}
				b.add(ev)
			case "WebFetch":
				ev := base("network")
				if input != nil {
					ev.URL = b.text(firstString(input, "url", "uri"))
				}
				b.add(ev)
			case "WebSearch":
				ev := base("network")
				if input != nil {
					ev.URL = b.text(firstString(input, "query"))
				}
				b.add(ev)
			case "Glob", "Grep":
				ev := base("file_search")
				if input != nil {
					ev.FilePath = b.text(firstString(input, "path", "pattern"))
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
	}
}
