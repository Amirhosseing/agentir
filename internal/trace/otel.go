package trace

import (
	"bytes"
	"sort"
	"strconv"
	"strings"
	"time"
)

// parseOTel ingests OTLP JSON trace and log exports carrying OpenTelemetry
// GenAI and MCP semantic-convention attributes. Accepted inputs are whole
// OTLP JSON documents (resourceSpans/resourceLogs) and JSONL streams of
// resource, scope, span or log-record objects.
func parseOTel(src Source, opt Options) ([]Event, []string, int) {
	b := newBuilder(src.EvidencePath, FormatOTel, "otel", opt)
	ctx := &otelCtx{b: b, opt: opt}
	trimmed := bytes.TrimSpace(normalizeTextBytes(src.Data))
	if len(trimmed) == 0 {
		ev, warn := b.finish()
		return ev, warn, b.red.Count
	}
	if v, ok := decodeJSONValue(trimmed); ok {
		switch x := v.(type) {
		case map[string]any:
			ctx.handleDoc(x, 1)
		case []any:
			for i, item := range x {
				if m := asMap(item); m != nil {
					ctx.handleDoc(m, i+1)
				}
			}
		default:
			b.warn("otel: unsupported JSON value")
		}
		ev, warn := b.finish()
		return ev, warn, b.red.Count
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
		ctx.handleDoc(m, idx+1)
	}
	ev, warn := b.finish()
	return ev, warn, b.red.Count
}

type otelCtx struct {
	b             *builder
	opt           Options
	line          int
	traceSessions map[string]string
}

func (c *otelCtx) sessionFor(attrs map[string]any, traceID string) string {
	if c.traceSessions == nil {
		c.traceSessions = map[string]string{}
	}
	if s := firstString(attrs,
		"gen_ai.conversation.id", "gen_ai.session.id", "mcp.session.id", "session.id", "conversation.id", "session_id"); s != "" {
		if traceID != "" && strings.Trim(traceID, "0") != "" {
			c.traceSessions[traceID] = s
		}
		return s
	}
	if traceID != "" && strings.Trim(traceID, "0") != "" {
		if s := c.traceSessions[traceID]; s != "" {
			return s
		}
		return traceID
	}
	return ""
}

func (c *otelCtx) handleDoc(doc map[string]any, line int) {
	c.line = line
	resource := attributesToMap(firstValue(doc, "resource", "attributes"), nil)
	// A resource container may itself be wrapped as {"resource": {"attributes": [...]}}.
	if res := asMap(doc["resource"]); res != nil {
		resource = attributesToMap(res["attributes"], nil)
	}
	if rss := asSlice(doc["resourceSpans"]); rss != nil {
		for _, item := range rss {
			if rs := asMap(item); rs != nil {
				c.handleResourceSpans(rs, line)
			}
		}
		return
	}
	if rls := asSlice(doc["resourceLogs"]); rls != nil {
		for _, item := range rls {
			if rl := asMap(item); rl != nil {
				c.handleResourceLogs(rl, line)
			}
		}
		return
	}
	if spans := asSlice(doc["spans"]); spans != nil {
		for _, item := range spans {
			if sp := asMap(item); sp != nil {
				c.handleSpan(sp, resource, "", line)
			}
		}
		return
	}
	if logs := asSlice(doc["logRecords"]); logs != nil {
		for _, item := range logs {
			if rec := asMap(item); rec != nil {
				c.handleLogRecord(rec, resource, line)
			}
		}
		return
	}
	if looksOTelSpan(doc) {
		c.handleSpan(doc, resource, "", line)
		return
	}
	if looksOTelLogRecord(doc) {
		c.handleLogRecord(doc, resource, line)
		return
	}
	c.b.warn("otel: unrecognized JSON object")
}

func (c *otelCtx) handleResourceSpans(rs map[string]any, line int) {
	resource := attributesToMap(firstValue(rs, "resource", "attributes"), nil)
	if res := asMap(rs["resource"]); res != nil {
		resource = attributesToMap(res["attributes"], nil)
	}
	for _, item := range asSlice(rs["scopeSpans"]) {
		ss := asMap(item)
		if ss == nil {
			continue
		}
		scope := map[string]any{}
		if sc := asMap(ss["scope"]); sc != nil {
			if n := firstString(sc, "name"); n != "" {
				scope["otel.scope.name"] = n
			}
		}
		for _, spanItem := range asSlice(ss["spans"]) {
			span := asMap(spanItem)
			if span == nil {
				continue
			}
			merged := cloneMap(resource)
			for k, v := range scope {
				if _, ok := merged[k]; !ok {
					merged[k] = v
				}
			}
			c.handleSpan(span, merged, "", line)
		}
	}
}

func (c *otelCtx) handleResourceLogs(rl map[string]any, line int) {
	resource := attributesToMap(firstValue(rl, "resource", "attributes"), nil)
	if res := asMap(rl["resource"]); res != nil {
		resource = attributesToMap(res["attributes"], nil)
	}
	for _, item := range asSlice(rl["scopeLogs"]) {
		sl := asMap(item)
		if sl == nil {
			continue
		}
		for _, recItem := range asSlice(sl["logRecords"]) {
			rec := asMap(recItem)
			if rec == nil {
				continue
			}
			c.handleLogRecord(rec, resource, line)
		}
	}
}

func (c *otelCtx) handleSpan(span map[string]any, base map[string]any, defaultTrace string, line int) {
	c.line = line
	attrs := cloneMap(base)
	attributesToMap(span["attributes"], attrs)
	traceID := firstString(span, "traceId", "trace_id")
	if traceID == "" {
		traceID = defaultTrace
	}
	ts := parseUnixNano(firstValue(span, "startTimeUnixNano", "startTimeUnixNanos", "start_time_unix_nano"))
	if ts.IsZero() {
		ts = parseUnixNano(firstValue(span, "endTimeUnixNano", "endTimeUnixNanos", "end_time_unix_nano"))
	}
	sessionID := c.sessionFor(attrs, traceID)
	agent := c.agentName(attrs)
	model := firstString(attrs, "gen_ai.response.model", "gen_ai.request.model", "gen_ai.model")
	spanName := firstString(span, "name")
	op := strings.ToLower(strings.TrimSpace(firstString(attrs, "gen_ai.operation.name")))
	method := firstString(attrs, "mcp.method.name", "mcp.method", "rpc.method")
	toolName := firstString(attrs, "gen_ai.tool.name", "mcp.tool.name", "tool.name")
	server := firstString(attrs, "mcp.server.name", "mcp.server", "gen_ai.mcp.server", "rpc.service")
	if op == "" {
		op = inferOTelOperation(spanName)
	}
	if method == "" && looksMCPMethod(spanName) {
		method = spanName
	}
	isMCP := method != "" || server != "" || firstString(attrs, "mcp.tool.name", "mcp.session.id", "mcp.protocol.version", "mcp.resource.uri") != "" ||
		strings.HasPrefix(strings.ToLower(toolName), "mcp__") || strings.Contains(op, "mcp")

	errText := otelErrorText(span, attrs)
	toolEmitted := false

	if isMCP {
		c.emitMCPTool(ts, sessionID, agent, model, method, toolName, server, attrs)
		toolEmitted = true
	} else if op == "execute_tool" || op == "tool" || (op == "" && toolName != "" && firstValue(attrs, "gen_ai.tool.call.arguments", "gen_ai.tool.call.id") != nil) {
		if toolName == "" {
			toolName = strings.TrimSpace(strings.TrimPrefix(spanName, "execute_tool"))
		}
		if toolName != "" {
			c.emitTool(ts, sessionID, agent, model, toolName, server, otelToolArgs(attrs), attrs)
			toolEmitted = true
		}
	}

	if !toolEmitted {
		c.emitConversation(attrs, ts, sessionID, agent, model)
	}

	// Span events carry prompt/completion content in older GenAI conventions
	// and exceptions/error details in all conventions.
	c.handleSpanEvents(span, attrs, ts, sessionID, agent, model, toolName)

	if toolEmitted {
		if resText := otelValueText(firstValue(attrs, "gen_ai.tool.call.result", "mcp.tool.result", "mcp.tool.call.result", "gen_ai.tool.result", "tool.result", "gen_ai.tool.call.output")); strings.TrimSpace(resText) != "" {
			ev := c.b.event("tool_result", ts, sessionID, line)
			ev.Agent = c.b.text(agent)
			ev.Model = c.b.text(model)
			ev.Tool = c.b.text(toolName)
			ev.Content = c.b.text(resText)
			ev.Error = errText != ""
			c.b.add(ev)
			errText = ""
		}
	}
	if errText != "" {
		ev := c.b.event("error", ts, sessionID, line)
		ev.Agent = c.b.text(agent)
		ev.Model = c.b.text(model)
		ev.Tool = c.b.text(toolName)
		ev.Content = c.b.text(errText)
		ev.Error = true
		c.b.add(ev)
	}
}

func (c *otelCtx) handleSpanEvents(span map[string]any, base map[string]any, ts time.Time, sessionID, agent, model, toolName string) {
	for _, item := range asSlice(span["events"]) {
		em := asMap(item)
		if em == nil {
			continue
		}
		ets := parseUnixNano(firstValue(em, "timeUnixNano", "time_unix_nano"))
		if ets.IsZero() {
			ets = ts
		}
		eatts := cloneMap(base)
		attributesToMap(em["attributes"], eatts)
		ename := strings.ToLower(firstString(em, "name"))
		switch {
		case ename == "exception" || strings.Contains(ename, "exception"):
			msg := firstString(eatts, "exception.message", "exception.type", "error.message")
			if msg == "" {
				msg = firstString(em, "name")
			}
			ev := c.b.event("error", ets, sessionID, c.line)
			ev.Agent = c.b.text(agent)
			ev.Model = c.b.text(model)
			ev.Tool = c.b.text(toolName)
			ev.Content = c.b.text(msg)
			ev.Error = true
			c.b.add(ev)
		case strings.Contains(ename, "prompt") || strings.Contains(ename, "user.message") || strings.Contains(ename, "system.message"):
			text := otelEventText(eatts, "gen_ai.prompt", "gen_ai.user.message", "gen_ai.system.message", "prompt", "content", "body")
			if text != "" {
				c.emitMessage("user", text, ets, sessionID, agent, model, eatts, true)
			}
		case strings.Contains(ename, "completion") || strings.Contains(ename, "assistant.message") || strings.Contains(ename, "choice"):
			text := otelEventText(eatts, "gen_ai.completion", "gen_ai.assistant.message", "gen_ai.choice", "completion", "content", "body", "message")
			if text != "" {
				c.emitMessage("assistant", text, ets, sessionID, agent, model, eatts, true)
			}
		case strings.Contains(ename, "tool") && (strings.Contains(ename, "message") || strings.Contains(ename, "result")):
			text := otelEventText(eatts, "gen_ai.tool.message", "content", "body", "result")
			if text != "" {
				ev := c.b.event("tool_result", ets, sessionID, c.line)
				ev.Agent = c.b.text(agent)
				ev.Model = c.b.text(model)
				t := firstString(eatts, "gen_ai.tool.name", "mcp.tool.name")
				if t == "" {
					t = toolName
				}
				ev.Tool = c.b.text(t)
				ev.Content = c.b.text(text)
				c.b.add(ev)
			}
		}
	}
}

func (c *otelCtx) handleLogRecord(rec map[string]any, base map[string]any, line int) {
	c.line = line
	attrs := cloneMap(base)
	attributesToMap(rec["attributes"], attrs)
	ts := parseUnixNano(firstValue(rec, "timeUnixNano", "observedTimeUnixNano", "time_unix_nano", "observed_time_unix_nano"))
	traceID := firstString(rec, "traceId", "trace_id")
	sessionID := c.sessionFor(attrs, traceID)
	agent := c.agentName(attrs)
	model := firstString(attrs, "gen_ai.response.model", "gen_ai.request.model", "gen_ai.model")
	bodyRaw := decodeAnyValue(rec["body"])
	bodyText := otelValueText(bodyRaw)
	eventName := strings.ToLower(firstString(attrs, "event.name", "gen_ai.event.name"))
	if eventName == "" {
		eventName = strings.ToLower(firstString(rec, "eventName", "event_name", "name"))
	}

	emitted := c.emitConversation(attrs, ts, sessionID, agent, model)
	// Log records may also carry a single prompt/completion event in the body
	// or event name (gen_ai.user.message, gen_ai.assistant.message, ...).
	role, msgText := otelBodyMessage(bodyRaw, bodyText)
	switch {
	case strings.Contains(eventName, "user") || strings.Contains(eventName, "prompt"):
		if role == "" || role == "user" {
			role = "user"
		}
	case strings.Contains(eventName, "assistant") || strings.Contains(eventName, "choice") || strings.Contains(eventName, "completion"):
		if role == "" {
			role = "assistant"
		}
	case strings.Contains(eventName, "tool") && (strings.Contains(eventName, "message") || strings.Contains(eventName, "result")):
		if role == "" {
			role = "tool"
		}
	case strings.Contains(eventName, "exception") || strings.Contains(eventName, "error"):
		if msgText != "" && !emitted {
			ev := c.b.event("error", ts, sessionID, line)
			ev.Agent = c.b.text(agent)
			ev.Model = c.b.text(model)
			ev.Content = c.b.text(msgText)
			ev.Error = true
			c.b.add(ev)
			emitted = true
		}
	}
	if role == "" && bodyRaw != nil && eventName == "" {
		// Infer from gen_ai.operation.name for inference logs with plain bodies.
		op := strings.ToLower(firstString(attrs, "gen_ai.operation.name"))
		switch op {
		case "chat", "text_completion", "generate_content", "inference":
			role = "assistant"
		}
	}
	if msgText != "" && role != "" && !emitted {
		c.emitMessage(role, msgText, ts, sessionID, agent, model, attrs, true)
		emitted = true
	}
	if !emitted && bodyText != "" {
		evType := "event"
		op := strings.ToLower(firstString(attrs, "gen_ai.operation.name"))
		switch op {
		case "chat", "text_completion", "generate_content", "inference":
			evType = "model_output"
		}
		ev := c.b.event(evType, ts, sessionID, line)
		ev.Agent = c.b.text(agent)
		ev.Model = c.b.text(model)
		ev.Content = c.b.text(bodyText)
		c.b.add(ev)
	}
}

// emitConversation maps GenAI input/output messages (current and legacy
// semantic conventions) to prompt/model_output/tool_result events.
func (c *otelCtx) emitConversation(attrs map[string]any, ts time.Time, sessionID, agent, model string) bool {
	emitted := false
	inputMsgs := otelMessages(attrs["gen_ai.input.messages"])
	if len(inputMsgs) == 0 {
		inputMsgs = otelLegacyMessages(attrs, "gen_ai.prompt")
	}
	if len(inputMsgs) == 0 && attrs["gen_ai.prompt"] != nil {
		inputMsgs = append(inputMsgs, otelMessages(attrs["gen_ai.prompt"])...)
		if len(inputMsgs) == 0 {
			if text := otelValueText(attrs["gen_ai.prompt"]); strings.TrimSpace(text) != "" {
				inputMsgs = []otelMessage{{role: "user", text: text}}
			}
		}
	}
	for _, m := range inputMsgs {
		role := strings.ToLower(m.role)
		if role == "" {
			role = "user"
		}
		if c.emitMessage(role, m.text, ts, sessionID, agent, model, attrs, true) {
			emitted = true
		}
	}
	outputMsgs := otelMessages(attrs["gen_ai.output.messages"])
	if len(outputMsgs) == 0 {
		outputMsgs = otelLegacyMessages(attrs, "gen_ai.completion")
	}
	if len(outputMsgs) == 0 && attrs["gen_ai.completion"] != nil {
		outputMsgs = append(outputMsgs, otelMessages(attrs["gen_ai.completion"])...)
		if len(outputMsgs) == 0 {
			if text := otelValueText(attrs["gen_ai.completion"]); strings.TrimSpace(text) != "" {
				outputMsgs = []otelMessage{{role: "assistant", text: text}}
			}
		}
	}
	for _, m := range outputMsgs {
		role := strings.ToLower(m.role)
		if role == "" {
			role = "assistant"
		}
		if c.emitMessage(role, m.text, ts, sessionID, agent, model, attrs, true) {
			emitted = true
		}
	}
	return emitted
}

func (c *otelCtx) emitMessage(role, text string, ts time.Time, sessionID, agent, model string, attrs map[string]any, force bool) bool {
	if strings.TrimSpace(text) == "" {
		return false
	}
	var evType string
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "user", "human", "prompt":
		evType = "prompt"
	case "assistant", "model", "ai", "completion":
		evType = "model_output"
	case "tool", "function":
		evType = "tool_result"
	default:
		if force && role == "" {
			evType = "model_output"
		} else {
			return false
		}
	}
	ev := c.b.event(evType, ts, sessionID, c.line)
	ev.Agent = c.b.text(agent)
	ev.Model = c.b.text(model)
	if evType == "prompt" {
		ev.Prompt = c.b.text(text)
	} else {
		ev.Content = c.b.text(text)
	}
	if evType == "tool_result" {
		ev.Tool = c.b.text(firstString(attrs, "gen_ai.tool.name", "mcp.tool.name"))
		ev.Error = asBool(attrs["error"])
	}
	c.b.add(ev)
	return true
}

func otelToolArgs(attrs map[string]any) any {
	return parseMaybeJSON(firstValue(attrs,
		"gen_ai.tool.call.arguments", "mcp.tool.arguments", "mcp.tool.call.arguments",
		"tool.arguments", "gen_ai.tool.arguments", "mcp.request.arguments"))
}

func (c *otelCtx) emitMCPTool(ts time.Time, sessionID, agent, model, method, toolName, server string, attrs map[string]any) {
	name := toolName
	if name == "" {
		name = method
	}
	if name == "" {
		name = "mcp"
	}
	if server == "" {
		if s, t, ok := splitMCPName(toolName); ok {
			server, name = s, t
		}
	}
	args := otelToolArgs(attrs)
	argMap := asMap(args)
	ev := c.b.event("mcp_call", ts, sessionID, c.line)
	ev.Agent = c.b.text(agent)
	ev.Model = c.b.text(model)
	ev.Tool = c.b.text(toolName)
	if ev.Tool == "" {
		ev.Tool = c.b.text(name)
	}
	ev.MCPServer = c.b.text(server)
	ev.MCPTool = c.b.text(name)
	if args != nil {
		ev.Arguments = c.b.text(jsonString(args))
		if u := extractURL(argMap); u != "" {
			ev.URL = c.b.text(u)
		}
	}
	c.b.add(ev)
}

func (c *otelCtx) emitTool(ts time.Time, sessionID, agent, model, toolName, server string, argsRaw any, attrs map[string]any) {
	args := parseMaybeJSON(argsRaw)
	argMap := asMap(args)
	lowerName := strings.ToLower(toolName)
	lowerArgs := strings.ToLower(jsonString(args))
	pathVal := firstString(argMap, "path", "file_path", "target_file", "filePath", "file")
	if server != "" || strings.HasPrefix(lowerName, "mcp__") || strings.HasPrefix(lowerName, "mcp.") || strings.Contains(lowerName, "mcp_") {
		if s, t, ok := splitMCPName(toolName); ok && server == "" {
			server, toolName = s, t
		}
		ev := c.b.event("mcp_call", ts, sessionID, c.line)
		ev.Agent = c.b.text(agent)
		ev.Model = c.b.text(model)
		ev.Tool = c.b.text(toolName)
		ev.MCPServer = c.b.text(server)
		ev.MCPTool = c.b.text(toolName)
		if args != nil {
			ev.Arguments = c.b.text(jsonString(args))
			if u := extractURL(argMap); u != "" {
				ev.URL = c.b.text(u)
			}
		}
		c.b.add(ev)
		return
	}
	base := func(typ string) Event {
		ev := c.b.event(typ, ts, sessionID, c.line)
		ev.Agent = c.b.text(agent)
		ev.Model = c.b.text(model)
		ev.Tool = c.b.text(toolName)
		return ev
	}
	switch {
	case argMap["command"] != nil || argMap["cmd"] != nil || strings.Contains(lowerName, "bash") || strings.Contains(lowerName, "terminal") || strings.Contains(lowerName, "shell") || strings.Contains(lowerName, "command") || strings.Contains(lowerName, "exec") || strings.Contains(lowerArgs, "\"command\""):
		ev := base("command")
		cmd := commandFromValue(firstValue(argMap, "command", "cmd", "script"))
		if cmd == "" {
			cmd = commandFromValue(args)
		}
		ev.Command = c.b.text(cmd)
		ev.Cwd = c.b.text(firstString(argMap, "cwd", "workdir", "working_directory", "directory"))
		c.b.add(ev)
	case strings.Contains(lowerName, "delete") || strings.Contains(lowerName, "remove"):
		ev := base("file_delete")
		ev.FilePath = c.b.text(pathVal)
		ev.FileOperation = "delete"
		c.b.add(ev)
	case strings.Contains(lowerName, "write") || strings.Contains(lowerName, "edit") || strings.Contains(lowerName, "patch") || strings.Contains(lowerName, "create") || strings.Contains(lowerName, "replace"):
		ev := base("file_write")
		ev.FilePath = c.b.text(pathVal)
		ev.FileOperation = "write"
		c.b.add(ev)
	case strings.Contains(lowerName, "read") || strings.Contains(lowerName, "view") || strings.Contains(lowerName, "open"):
		ev := base("file_read")
		ev.FilePath = c.b.text(pathVal)
		ev.FileOperation = "read"
		c.b.add(ev)
	case strings.Contains(lowerName, "web") || strings.Contains(lowerName, "fetch") || strings.Contains(lowerName, "search") || strings.Contains(lowerName, "browser") || argMap["url"] != nil || argMap["query"] != nil:
		ev := base("network")
		ev.URL = c.b.text(firstString(argMap, "url", "uri", "query", "q", "search"))
		c.b.add(ev)
	default:
		ev := base("tool_call")
		if args != nil {
			ev.Arguments = c.b.text(jsonString(args))
		}
		c.b.add(ev)
	}
}

func (c *otelCtx) agentName(attrs map[string]any) string {
	if c.opt.Agent != "" {
		return c.opt.Agent
	}
	if n := firstString(attrs, "gen_ai.agent.name", "service.name"); n != "" {
		return n
	}
	return "otel"
}

func otelErrorText(span map[string]any, attrs map[string]any) string {
	if st := asMap(span["status"]); st != nil {
		code := strings.ToUpper(asString(st["code"]))
		if code == "STATUS_CODE_ERROR" || code == "ERROR" || code == "2" {
			if msg := firstString(st, "message"); msg != "" {
				return msg
			}
			if msg := firstString(attrs, "error.message", "exception.message", "error.type", "exception.type"); msg != "" {
				return msg
			}
			return "span status ERROR"
		}
	}
	if t := firstString(attrs, "error.type", "exception.type"); t != "" {
		if msg := firstString(attrs, "error.message", "exception.message"); msg != "" {
			return msg
		}
		return t
	}
	return ""
}

func inferOTelOperation(spanName string) string {
	low := strings.ToLower(strings.TrimSpace(spanName))
	switch {
	case low == "":
		return ""
	case strings.HasPrefix(low, "chat"):
		return "chat"
	case strings.HasPrefix(low, "text_completion") || strings.HasPrefix(low, "text completion"):
		return "text_completion"
	case strings.Contains(low, "generate_content") || strings.Contains(low, "generate content"):
		return "generate_content"
	case strings.Contains(low, "execute_tool") || strings.Contains(low, "execute tool"):
		return "execute_tool"
	case strings.Contains(low, "embeddings"):
		return "embeddings"
	case strings.Contains(low, "invoke_agent"):
		return "invoke_agent"
	case strings.Contains(low, "create_agent"):
		return "create_agent"
	case strings.HasPrefix(low, "mcp ") || strings.HasPrefix(low, "mcp."):
		return "mcp"
	}
	return ""
}

func looksMCPMethod(s string) bool {
	s = strings.TrimSpace(strings.ToLower(s))
	return strings.HasPrefix(s, "tools/") || strings.HasPrefix(s, "resources/") || strings.HasPrefix(s, "prompts/") ||
		s == "initialize" || s == "ping" || strings.HasPrefix(s, "sampling/") || strings.HasPrefix(s, "notifications/") ||
		strings.HasPrefix(s, "completion/") || strings.HasPrefix(s, "logging/")
}

func splitMCPName(name string) (string, string, bool) {
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, "mcp__") {
		rest := name[5:]
		if p := strings.SplitN(rest, "__", 2); len(p) == 2 {
			return p[0], p[1], true
		}
		return "", rest, false
	}
	if strings.HasPrefix(lower, "mcp.") {
		rest := name[4:]
		if p := strings.SplitN(rest, ".", 2); len(p) == 2 {
			return p[0], p[1], true
		}
	}
	if strings.Contains(lower, "__") {
		if p := strings.SplitN(name, "__", 2); len(p) == 2 && p[0] != "" && p[1] != "" {
			return p[0], p[1], true
		}
	}
	return "", "", false
}

// ---------- OTLP attribute decoding ----------

// decodeAnyValue decodes an OTLP JSON AnyValue ({"stringValue": "..."} etc.).
// Plain JSON values are returned unchanged for tolerance of non-OTLP shapes.
func decodeAnyValue(v any) any {
	if v == nil {
		return nil
	}
	if s, ok := v.(string); ok {
		return s
	}
	m := asMap(v)
	if m == nil {
		if arr, ok := v.([]any); ok {
			out := make([]any, 0, len(arr))
			for _, item := range arr {
				out = append(out, decodeAnyValue(item))
			}
			return out
		}
		return v
	}
	if s, ok := m["stringValue"]; ok {
		return asString(s)
	}
	if b, ok := m["boolValue"]; ok {
		return asBool(b)
	}
	if n, ok := m["intValue"]; ok {
		return asString(n)
	}
	if n, ok := m["doubleValue"]; ok {
		return asString(n)
	}
	if a, ok := m["arrayValue"]; ok {
		var out []any
		if am := asMap(a); am != nil {
			for _, item := range asSlice(am["values"]) {
				out = append(out, decodeAnyValue(item))
			}
		} else if arr, ok := a.([]any); ok {
			for _, item := range arr {
				out = append(out, decodeAnyValue(item))
			}
		}
		if out == nil {
			out = []any{}
		}
		return out
	}
	if kv, ok := m["kvlistValue"]; ok {
		out := map[string]any{}
		if km := asMap(kv); km != nil {
			for _, item := range asSlice(km["values"]) {
				im := asMap(item)
				if im == nil {
					continue
				}
				key := asString(im["key"])
				if key != "" {
					out[key] = decodeAnyValue(im["value"])
				}
			}
		}
		return out
	}
	if b, ok := m["bytesValue"]; ok {
		return asString(b)
	}
	// Not an AnyValue wrapper: decode recursively as a plain object.
	out := make(map[string]any, len(m))
	for k, vv := range m {
		out[k] = decodeAnyValue(vv)
	}
	return out
}

// attributesToMap converts OTLP KeyValue lists (or a plain JSON object) into
// a flattened map. Nested kvlist values are additionally exposed with dotted
// keys so lookups like gen_ai.prompt.0.content work.
func attributesToMap(v any, out map[string]any) map[string]any {
	if out == nil {
		out = map[string]any{}
	}
	switch x := v.(type) {
	case []any:
		for _, item := range x {
			m := asMap(item)
			if m == nil {
				continue
			}
			key := asString(m["key"])
			if key == "" {
				continue
			}
			var val any
			if raw, ok := m["value"]; ok {
				val = decodeAnyValue(raw)
			} else {
				// Tolerate {"key":"k","stringValue":"v"} shapes.
				delete(m, "key")
				val = decodeAnyValue(m)
			}
			setAttrFlat(out, key, val)
		}
	case map[string]any:
		for k, vv := range x {
			setAttrFlat(out, k, decodeAnyValue(vv))
		}
	}
	return out
}

func setAttrFlat(out map[string]any, key string, val any) {
	out[key] = val
	if sub, ok := val.(map[string]any); ok {
		for k, vv := range sub {
			setAttrFlat(out, key+"."+k, vv)
		}
	}
}

func cloneMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func parseUnixNano(v any) time.Time {
	if v == nil {
		return time.Time{}
	}
	s := strings.TrimSpace(asString(v))
	if s == "" {
		return time.Time{}
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		if n <= 0 {
			return time.Time{}
		}
		return time.Unix(0, n).UTC()
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && f > 0 {
		return time.Unix(0, int64(f)).UTC()
	}
	if t, ok := parseTimestamp(v); ok {
		return t.UTC()
	}
	return time.Time{}
}

func parseMaybeJSON(v any) any {
	if v == nil {
		return nil
	}
	if s, ok := v.(string); ok {
		t := strings.TrimSpace(s)
		if strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
			if decoded, ok := decodeJSONValue([]byte(t)); ok {
				return decoded
			}
		}
		return s
	}
	return v
}

// ---------- GenAI message extraction ----------

type otelMessage struct {
	role string
	text string
}

func otelMessages(v any) []otelMessage {
	if v == nil {
		return nil
	}
	if s, ok := v.(string); ok {
		t := strings.TrimSpace(s)
		if t == "" {
			return nil
		}
		if strings.HasPrefix(t, "[") || strings.HasPrefix(t, "{") {
			if decoded, ok := decodeJSONValue([]byte(t)); ok {
				if msgs := otelMessages(decoded); len(msgs) > 0 {
					return msgs
				}
			}
		}
		return []otelMessage{{text: s}}
	}
	switch x := v.(type) {
	case []any:
		var out []otelMessage
		for _, item := range x {
			switch it := item.(type) {
			case string:
				if strings.TrimSpace(it) != "" {
					out = append(out, otelMessage{text: it})
				}
			default:
				if m := asMap(item); m != nil {
					if msg, ok := otelMessageFromMap(m); ok {
						out = append(out, msg)
					}
				}
			}
		}
		return out
	case map[string]any:
		if msgs := asSlice(x["messages"]); msgs != nil {
			return otelMessages(msgs)
		}
		if msg, ok := otelMessageFromMap(x); ok {
			return []otelMessage{msg}
		}
	}
	return nil
}

func otelMessageFromMap(m map[string]any) (otelMessage, bool) {
	role := strings.ToLower(strings.TrimSpace(firstString(m, "role", "type", "author")))
	switch role {
	case "model", "ai", "gemini":
		role = "assistant"
	case "human":
		role = "user"
	}
	var parts []string
	collectOTelPartText(m["content"], &parts)
	collectOTelPartText(m["parts"], &parts)
	if len(parts) == 0 {
		if t := firstString(m, "text", "message", "body"); t != "" {
			parts = append(parts, t)
		}
	}
	text := strings.Join(parts, "\n")
	if strings.TrimSpace(text) == "" && role == "" {
		return otelMessage{}, false
	}
	return otelMessage{role: role, text: text}, true
}

func collectOTelPartText(v any, out *[]string) {
	switch x := v.(type) {
	case string:
		if x != "" {
			*out = append(*out, x)
		}
	case []any:
		for _, item := range x {
			collectOTelPartText(item, out)
		}
	case map[string]any:
		typ := strings.ToLower(asString(x["type"]))
		switch typ {
		case "tool_call", "tool_use", "function_call", "tool_call_response":
			return
		}
		if t := firstString(x, "text", "content", "input_text", "output_text"); t != "" {
			*out = append(*out, t)
			return
		}
		if inner, ok := x["content"]; ok {
			collectOTelPartText(inner, out)
		}
	}
}

// otelLegacyMessages reads legacy flattened attributes such as
// gen_ai.prompt.0.role / gen_ai.prompt.0.content.
func otelLegacyMessages(attrs map[string]any, prefix string) []otelMessage {
	type acc struct {
		idx  int
		role string
		text string
	}
	byIdx := map[int]*acc{}
	for k, v := range attrs {
		if !strings.HasPrefix(k, prefix+".") {
			continue
		}
		rest := strings.TrimPrefix(k, prefix+".")
		p := strings.SplitN(rest, ".", 2)
		if len(p) != 2 {
			continue
		}
		idx, err := strconv.Atoi(p[0])
		if err != nil {
			continue
		}
		a := byIdx[idx]
		if a == nil {
			a = &acc{idx: idx}
			byIdx[idx] = a
		}
		switch strings.ToLower(p[1]) {
		case "role":
			a.role = asString(v)
		case "content", "text":
			if s := otelValueText(v); s != "" {
				if a.text != "" {
					a.text += "\n"
				}
				a.text += s
			}
		}
	}
	accs := make([]*acc, 0, len(byIdx))
	for _, a := range byIdx {
		accs = append(accs, a)
	}
	sort.Slice(accs, func(i, j int) bool { return accs[i].idx < accs[j].idx })
	out := make([]otelMessage, 0, len(accs))
	for _, a := range accs {
		if strings.TrimSpace(a.text) == "" {
			continue
		}
		out = append(out, otelMessage{role: a.role, text: a.text})
	}
	return out
}

func otelValueText(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	if msgs := otelMessages(v); len(msgs) > 0 {
		parts := make([]string, 0, len(msgs))
		for _, m := range msgs {
			if strings.TrimSpace(m.text) != "" {
				parts = append(parts, m.text)
			}
		}
		return strings.Join(parts, "\n")
	}
	if arr, ok := v.([]any); ok {
		parts := make([]string, 0, len(arr))
		for _, item := range arr {
			if s := otelValueText(item); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, "\n")
	}
	return jsonString(v)
}

func otelEventText(attrs map[string]any, keys ...string) string {
	v := firstValue(attrs, keys...)
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	if msgs := otelMessages(v); len(msgs) > 0 {
		parts := make([]string, 0, len(msgs))
		for _, m := range msgs {
			if strings.TrimSpace(m.text) != "" {
				parts = append(parts, m.text)
			}
		}
		if len(parts) > 0 {
			return strings.Join(parts, "\n")
		}
	}
	return otelValueText(v)
}

func otelBodyMessage(bodyRaw any, bodyText string) (string, string) {
	if m := asMap(bodyRaw); m != nil {
		if msgs := otelMessages(m); len(msgs) > 0 {
			parts := make([]string, 0, len(msgs))
			role := ""
			for _, msg := range msgs {
				if role == "" {
					role = msg.role
				}
				if strings.TrimSpace(msg.text) != "" {
					parts = append(parts, msg.text)
				}
			}
			if len(parts) > 0 {
				return role, strings.Join(parts, "\n")
			}
		}
		if role := strings.ToLower(firstString(m, "role", "type")); role != "" {
			if t := contentText(m["content"]); t != "" {
				if role == "human" {
					role = "user"
				}
				return role, t
			}
		}
	}
	if s, ok := bodyRaw.(string); ok {
		t := strings.TrimSpace(s)
		if strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
			if decoded, ok := decodeJSONValue([]byte(t)); ok {
				if role, text := otelBodyMessage(decoded, ""); text != "" {
					return role, text
				}
			}
		}
	}
	return "", bodyText
}

// looksOTelDoc reports whether a decoded JSON object uses OTLP trace/log shapes.
func looksOTelDoc(m map[string]any) bool {
	if m == nil {
		return false
	}
	for _, k := range []string{"resourceSpans", "resourceLogs", "scopeSpans", "scopeLogs", "spans", "logRecords"} {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return looksOTelSpan(m) || looksOTelLogRecord(m)
}

func looksOTelSpan(m map[string]any) bool {
	if m == nil {
		return false
	}
	if _, ok := m["traceId"]; ok {
		if _, ok := m["spanId"]; ok {
			return true
		}
	}
	if _, ok := m["startTimeUnixNano"]; ok {
		if _, ok := m["attributes"]; ok {
			return true
		}
	}
	return false
}

func looksOTelLogRecord(m map[string]any) bool {
	if m == nil {
		return false
	}
	if _, ok := m["timeUnixNano"]; ok {
		if _, ok := m["body"]; ok {
			return true
		}
		if _, ok := m["observedTimeUnixNano"]; ok {
			if _, ok := m["attributes"]; ok {
				return true
			}
		}
	}
	return false
}
