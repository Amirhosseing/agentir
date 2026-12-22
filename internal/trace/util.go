package trace

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

func decodeJSONMap(line []byte) (map[string]any, bool) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 || line[0] != '{' {
		return nil, false
	}
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		return nil, false
	}
	return m, true
}

func decodeJSONValue(data []byte) (any, bool) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, false
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return nil, false // trailing JSON values: not a single document
	}
	return v, true
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func asSlice(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}

func asString(v any) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		return strconv.FormatBool(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	default:
		return ""
	}
}

func asBool(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		b, _ := strconv.ParseBool(x)
		return b
	default:
		return false
	}
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s := asString(m[k]); s != "" {
			return s
		}
	}
	return ""
}

func firstValue(m map[string]any, keys ...string) any {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			return v
		}
	}
	return nil
}

func contentText(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		var parts []string
		for _, item := range x {
			switch b := item.(type) {
			case string:
				parts = append(parts, b)
			case map[string]any:
				if t := firstString(b, "text", "content", "input_text", "output_text"); t != "" {
					parts = append(parts, t)
				} else if b["type"] == "tool_result" || b["type"] == "function_call_output" {
					if t := contentText(b["content"]); t != "" {
						parts = append(parts, t)
					}
				}
			}
		}
		return strings.Join(parts, "\n")
	case map[string]any:
		if t := contentText(x["text"]); t != "" {
			return t
		}
		return contentText(x["content"])
	}
	return ""
}

func jsonString(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

func timestampFromMap(m map[string]any) time.Time {
	for _, k := range []string{"timestamp", "time", "ts", "created_at", "createdAt", "date"} {
		if v, ok := m[k]; ok {
			if t, ok := parseTimestamp(v); ok {
				return t
			}
		}
	}
	return time.Time{}
}

func parseTimestamp(v any) (time.Time, bool) {
	if v == nil {
		return time.Time{}, false
	}
	switch x := v.(type) {
	case time.Time:
		return x, !x.IsZero()
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return time.Time{}, false
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.999999999", "2006-01-02 15:04:05"} {
			if t, err := time.Parse(layout, s); err == nil {
				return t, true
			}
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return unixToTime(f), true
		}
	case json.Number:
		if f, err := x.Float64(); err == nil {
			return unixToTime(f), true
		}
	case float64:
		return unixToTime(x), true
	case int64:
		return unixToTime(float64(x)), true
	}
	return time.Time{}, false
}

func unixToTime(f float64) time.Time {
	if f == 0 {
		return time.Time{}
	}
	switch {
	case f > 1e15:
		return time.UnixMicro(int64(f)).UTC()
	case f > 1e12:
		return time.UnixMilli(int64(f)).UTC()
	default:
		sec := int64(f)
		return time.Unix(sec, int64((f-float64(sec))*1e9)).UTC()
	}
}

func fallbackSession(source string) string {
	base := filepath.Base(filepath.ToSlash(source))
	if base == "" || base == "." {
		base = "input"
	}
	sum := sha1.Sum([]byte(filepath.ToSlash(source)))
	return "file:" + base + ":" + hex.EncodeToString(sum[:3])
}

func sessionOrFallback(id, source string) string {
	if strings.TrimSpace(id) != "" {
		return id
	}
	return fallbackSession(source)
}

// commandFromValue extracts a shell script from string, argv array or
// {"command": ...} shapes. ["bash","-lc","script"] is unwrapped to "script".
func commandFromValue(v any) string {
	switch x := v.(type) {
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return ""
		}
		if strings.HasPrefix(s, "{") {
			if m, ok := decodeJSONMap([]byte(s)); ok {
				if inner := firstValue(m, "command", "cmd", "script"); inner != nil {
					if c := commandFromValue(inner); c != "" {
						return c
					}
				}
			}
		}
		return s
	case []any:
		if len(x) == 0 {
			return ""
		}
		argv := make([]string, 0, len(x))
		for _, item := range x {
			argv = append(argv, asString(item))
		}
		if len(argv) >= 3 {
			base := filepath.Base(argv[0])
			if (base == "bash" || base == "sh" || base == "zsh" || base == "pwsh" || base == "powershell") &&
				(argv[1] == "-lc" || argv[1] == "-c" || strings.EqualFold(argv[1], "-Command")) {
				return strings.Join(argv[2:], " ")
			}
		}
		return strings.Join(argv, " ")
	case map[string]any:
		if inner := firstValue(x, "command", "cmd", "script", "code"); inner != nil {
			return commandFromValue(inner)
		}
	}
	return ""
}

func extractArgMap(v any) map[string]any {
	switch x := v.(type) {
	case map[string]any:
		return x
	case string:
		if m, ok := decodeJSONMap([]byte(x)); ok {
			return m
		}
	}
	return nil
}

func extractURL(m map[string]any) string {
	if m == nil {
		return ""
	}
	return firstString(m, "url", "uri", "endpoint", "href")
}

// normalizeTextBytes strips a UTF-8 BOM and transcodes UTF-16 LE/BE text (with
// BOM) to UTF-8. Windows PowerShell history and event log exports are often
// written as UTF-16.
func normalizeTextBytes(b []byte) []byte {
	if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		return b[3:]
	}
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		return utf16ToUTF8(b[2:], false)
	}
	if len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF {
		return utf16ToUTF8(b[2:], true)
	}
	return b
}

func utf16ToUTF8(b []byte, bigEndian bool) []byte {
	n := len(b) / 2
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		if bigEndian {
			u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
		} else {
			u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
		}
	}
	return []byte(string(utf16.Decode(u)))
}
