package trace

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver (read-only queries)
)

const (
	cursorMaxRows     = 5000
	cursorMaxKeyBytes = 512 * 1024
)

// IsSQLiteFile reports whether path starts with the SQLite 3 file header.
func IsSQLiteFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	header := make([]byte, 16)
	n, _ := f.Read(header)
	return n == 16 && string(header[:15]) == "SQLite format 3"
}

// StateVSCDBToJSON reads a Cursor state.vscdb database in immutable read-only
// mode and extracts chat/composer ItemTable rows into a synthetic Cursor
// session JSON document (cursor.session/v1). The database file is never
// modified and non-chat UI state keys are skipped.
func StateVSCDBToJSON(dbPath string) ([]byte, error) {
	info, err := os.Stat(dbPath)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%s is a directory", dbPath)
	}
	if !IsSQLiteFile(dbPath) {
		return nil, fmt.Errorf("not a SQLite database")
	}
	// Percent-escape characters that are significant in SQLite URIs (?, #, %)
	// so unusual but valid file names still open in read-only mode.
	uriPath := strings.ReplaceAll(dbPath, "\\", "/")
	uriPath = strings.NewReplacer("%", "%25", "?", "%3F", "#", "%23").Replace(uriPath)
	dsn := "file:" + uriPath + "?mode=ro&immutable=1"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT key, value FROM ItemTable WHERE key LIKE '%composer%' OR key LIKE '%chat%' OR key LIKE '%conversation%' OR key LIKE '%session%' LIMIT ?`, cursorMaxRows)
	if err != nil {
		return nil, fmt.Errorf("query ItemTable: %w", err)
	}
	defer rows.Close()
	var entries []cursorEntry
	for rows.Next() {
		var key string
		var value any
		if err := rows.Scan(&key, &value); err != nil {
			continue
		}
		var data []byte
		switch v := value.(type) {
		case []byte:
			data = v
		case string:
			data = []byte(v)
		default:
			continue
		}
		if len(data) == 0 || len(data) > cursorMaxKeyBytes {
			continue
		}
		var doc any
		if json.Unmarshal(data, &doc) != nil {
			continue
		}
		entries = append(entries, cursorEntry{key: key, doc: doc})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].key < entries[j].key })
	var msgs []any
	for _, e := range entries {
		collectCursorMessages(&msgs, e.key, e.doc)
	}
	out, err := json.Marshal(map[string]any{"schema": "cursor.session/v1", "messages": msgs})
	if err != nil {
		return nil, err
	}
	return out, nil
}

type cursorEntry struct {
	key string
	doc any
}

func collectCursorMessages(out *[]any, key string, doc any) {
	root, ok := doc.(map[string]any)
	if !ok {
		return
	}
	sessionID := firstString(root, "composerId", "sessionId", "id", "conversationId")
	if sessionID == "" {
		sessionID = key
	}
	appendBubble := func(bm map[string]any) {
		if len(*out) >= cursorMaxRows {
			return
		}
		msg := cursorBubbleToMessage(sessionID, bm)
		*out = append(*out, msg)
	}
	for _, listKey := range []string{"conversation", "bubbles"} {
		if bubbles := asSlice(root[listKey]); len(bubbles) > 0 {
			for _, b := range bubbles {
				if bm := asMap(b); bm != nil {
					appendBubble(bm)
				}
			}
			return
		}
	}
	if msgs := asSlice(root["messages"]); len(msgs) > 0 {
		for _, item := range msgs {
			mm := asMap(item)
			if mm == nil {
				continue
			}
			if firstString(mm, "session_id", "sessionId") == "" {
				mm["session_id"] = sessionID
			}
			*out = append(*out, mm)
		}
	}
}

func cursorBubbleToMessage(sessionID string, bm map[string]any) map[string]any {
	btype := strings.ToLower(firstString(bm, "type"))
	text := contentText(firstValue(bm, "text", "content", "message"))
	msg := map[string]any{
		"session_id": sessionID,
		"type":       btype,
		"role":       cursorRole(btype),
		"content":    text,
	}
	if ts := firstString(bm, "timestamp", "createdAt", "created_at", "time"); ts != "" {
		msg["timestamp"] = ts
	} else if f, ok := asFloatValue(bm["timestamp"]); ok && f > 0 {
		msg["timestamp"] = time.UnixMilli(int64(f)).UTC().Format(time.RFC3339Nano)
	}
	if tc := asMap(bm["toolCall"]); tc != nil {
		msg["tool_calls"] = []any{tc}
	} else if tcs := asSlice(bm["toolCalls"]); len(tcs) > 0 {
		msg["tool_calls"] = tcs
	} else if tcs := asSlice(bm["tool_calls"]); len(tcs) > 0 {
		msg["tool_calls"] = tcs
	}
	return msg
}

func cursorRole(t string) string {
	switch strings.ToLower(t) {
	case "user", "human", "1":
		return "user"
	default:
		return "assistant"
	}
}

func asFloatValue(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	}
	return 0, false
}

func parseCursor(src Source, opt Options) ([]Event, []string, int) {
	b := newBuilder(src.EvidencePath, FormatCursor, "cursor", opt)
	data := src.Data
	trimmed := trimSpaceBytes(data)
	if len(trimmed) > 0 && trimmed[0] != '{' && trimmed[0] != '[' {
		converted, err := StateVSCDBToJSON(src.EvidencePath)
		if err != nil {
			b.warn("cursor: %v; artifact preserved but not parsed", err)
			ev, warn := b.finish()
			return ev, warn, b.red.Count
		}
		data = converted
		trimmed = trimSpaceBytes(data)
	}
	if len(trimmed) == 0 {
		ev, warn := b.finish()
		return ev, warn, b.red.Count
	}
	v, ok := decodeJSONValue(trimmed)
	if !ok {
		b.warn("cursor: input is not valid JSON")
		ev, warn := b.finish()
		return ev, warn, b.red.Count
	}
	var docs []map[string]any
	switch x := v.(type) {
	case map[string]any:
		docs = append(docs, x)
	case []any:
		for _, item := range x {
			if m := asMap(item); m != nil {
				docs = append(docs, m)
			}
		}
	}
	for i, m := range docs {
		handleCursorDoc(b, m, i+1)
	}
	ev, warn := b.finish()
	return ev, warn, b.red.Count
}

func handleCursorDoc(b *builder, doc map[string]any, lineNo int) {
	sessionID := firstString(doc, "session_id", "sessionId", "session")
	if msgs := asSlice(doc["messages"]); msgs != nil {
		for _, item := range msgs {
			if mm := asMap(item); mm != nil {
				handleCursorMessage(b, mm, sessionID, lineNo)
			}
		}
		return
	}
	if firstString(doc, "text", "content", "tool_calls", "toolCalls", "toolCall", "role") != "" || doc["content"] != nil {
		handleCursorMessage(b, doc, sessionID, lineNo)
	}
}

func handleCursorMessage(b *builder, m map[string]any, defaultSession string, lineNo int) {
	sessionID := firstString(m, "session_id", "sessionId", "session")
	if sessionID == "" {
		sessionID = defaultSession
	}
	ts, _ := parseTimestamp(firstValue(m, "timestamp", "createdAt", "created_at", "time"))
	role := strings.ToLower(firstString(m, "role", "type", "author"))
	text := contentText(firstValue(m, "content", "text", "message"))
	var calls []any
	if tc := asMap(m["toolCall"]); tc != nil {
		calls = append(calls, tc)
	}
	for _, key := range []string{"tool_calls", "toolCalls"} {
		calls = append(calls, asSlice(m[key])...)
	}
	hasTool := len(calls) > 0
	switch role {
	case "user", "human":
		if text != "" {
			ev := b.event("prompt", ts, sessionID, lineNo)
			ev.Prompt = b.text(text)
			b.add(ev)
		}
		return
	case "system", "tool", "function":
		if text == "" && !hasTool {
			return
		}
	}
	if text != "" {
		ev := b.event("model_output", ts, sessionID, lineNo)
		ev.Content = b.text(text)
		b.add(ev)
	}
	for _, item := range calls {
		if tc := asMap(item); tc != nil {
			emitCursorToolCall(b, ts, sessionID, lineNo, tc)
		}
	}
}

func emitCursorToolCall(b *builder, ts time.Time, sessionID string, lineNo int, tc map[string]any) {
	fn := asMap(firstValue(tc, "function", "tool", "nameMap"))
	name := firstString(tc, "name", "toolName", "tool_name")
	if name == "" && fn != nil {
		name = firstString(fn, "name")
	}
	args := firstValue(tc, "arguments", "args", "input", "parameters")
	if args == nil && fn != nil {
		args = firstValue(fn, "arguments", "args", "input")
	}
	argMap := extractArgMap(args)
	argName := strings.ToLower(name)
	lowerArgs := strings.ToLower(jsonString(args))
	pathVal := firstString(argMap, "path", "file_path", "target_file", "filePath", "file")
	switch {
	case argMap["command"] != nil || strings.Contains(argName, "terminal") || strings.Contains(argName, "shell") || strings.Contains(argName, "command") || strings.Contains(argName, "run_cmd") || strings.Contains(lowerArgs, "\"command\""):
		ev := b.event("command", ts, sessionID, lineNo)
		cmd := commandFromValue(firstValue(argMap, "command", "cmd", "script"))
		if cmd == "" {
			cmd = commandFromValue(args)
		}
		ev.Command = b.text(cmd)
		ev.Tool = b.text(name)
		ev.Cwd = b.text(firstString(argMap, "cwd", "workdir", "working_directory"))
		b.add(ev)
	case strings.Contains(argName, "delete") || strings.Contains(argName, "remove"):
		ev := b.event("file_delete", ts, sessionID, lineNo)
		ev.FilePath = b.text(pathVal)
		ev.FileOperation = "delete"
		ev.Tool = b.text(name)
		b.add(ev)
	case strings.Contains(argName, "write") || strings.Contains(argName, "edit") || strings.Contains(argName, "patch") || strings.Contains(argName, "replace") || strings.Contains(argName, "create"):
		ev := b.event("file_write", ts, sessionID, lineNo)
		ev.FilePath = b.text(pathVal)
		ev.FileOperation = "write"
		ev.Tool = b.text(name)
		b.add(ev)
	case strings.Contains(argName, "read_file") || strings.Contains(argName, "readfile") || (pathVal != "" && strings.Contains(argName, "read")):
		ev := b.event("file_read", ts, sessionID, lineNo)
		ev.FilePath = b.text(pathVal)
		ev.FileOperation = "read"
		ev.Tool = b.text(name)
		b.add(ev)
	case strings.Contains(argName, "web") || strings.Contains(argName, "fetch") || strings.Contains(argName, "search") || argMap["url"] != nil || argMap["query"] != nil:
		ev := b.event("network", ts, sessionID, lineNo)
		ev.URL = b.text(firstString(argMap, "url", "uri", "query", "q", "search"))
		ev.Tool = b.text(name)
		b.add(ev)
	case strings.HasPrefix(argName, "mcp") || strings.Contains(argName, "__"):
		ev := b.event("mcp_call", ts, sessionID, lineNo)
		ev.Tool = b.text(name)
		b.add(ev)
	default:
		ev := b.event("tool_call", ts, sessionID, lineNo)
		ev.Tool = b.text(name)
		ev.Arguments = b.text(jsonString(args))
		b.add(ev)
	}
}

func trimSpaceBytes(b []byte) []byte {
	i, j := 0, len(b)
	for i < j && (b[i] == ' ' || b[i] == '\n' || b[i] == '\r' || b[i] == '\t') {
		i++
	}
	for j > i && (b[j-1] == ' ' || b[j-1] == '\n' || b[j-1] == '\r' || b[j-1] == '\t') {
		j--
	}
	return b[i:j]
}
