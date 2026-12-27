package trace

import (
	"bytes"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// ParseSources parses a set of artifacts into one timeline. Sources are
// processed in sorted evidence-path order; event IDs follow ingestion order.
func ParseSources(sources []Source, opt Options) ([]Event, []string, int) {
	if opt.Format == "" {
		opt.Format = FormatAuto
	}
	if opt.MaxTextBytes <= 0 {
		opt.MaxTextBytes = 8 * 1024
	}
	sorted := append([]Source(nil), sources...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].EvidencePath != sorted[j].EvidencePath {
			return sorted[i].EvidencePath < sorted[j].EvidencePath
		}
		return sorted[i].OriginalPath < sorted[j].OriginalPath
	})
	var all []Event
	var warnings []string
	redactions := 0
	for _, src := range sorted {
		if !src.Parse || len(bytes.TrimSpace(src.Data)) == 0 {
			continue
		}
		format := pickFormat(src, opt)
		var events []Event
		var warningsOut []string
		var redCount int
		switch format {
		case FormatClaude:
			events, warningsOut, redCount = parseClaude(src, opt)
		case FormatCodex:
			events, warningsOut, redCount = parseCodex(src, opt)
		case FormatOpenCode:
			events, warningsOut, redCount = parseOpenCode(src, opt)
		case FormatGemini:
			events, warningsOut, redCount = parseGemini(src, opt)
		case FormatCursor:
			events, warningsOut, redCount = parseCursor(src, opt)
		case FormatCopilot:
			events, warningsOut, redCount = parseCopilot(src, opt)
		case FormatOTel:
			events, warningsOut, redCount = parseOTel(src, opt)
		case FormatPowerShell:
			events, warningsOut, redCount = parsePowerShell(src, opt)
		case FormatWinEvent:
			if LooksEVTXBytes(src.Data) {
				events, warningsOut, redCount = parseEVTX(src, opt)
			} else {
				events, warningsOut, redCount = parseWinEvent(src, opt)
			}
		default:
			events, warningsOut, redCount = parseGeneric(src, opt)
		}
		for _, w := range warningsOut {
			warnings = append(warnings, fmt.Sprintf("%s: %s", src.EvidencePath, w))
		}
		all = append(all, events...)
		redactions += redCount
	}
	for i := range all {
		all[i].ID = fmt.Sprintf("E-%06d", i+1)
	}
	return all, warnings, redactions
}

func pickFormat(src Source, opt Options) string {
	if f := strings.ToLower(strings.TrimSpace(opt.Format)); f != "" && f != FormatAuto {
		return normalizeFormat(f)
	}
	hint := strings.ToLower(strings.TrimSpace(src.Harness))
	switch hint {
	case FormatClaude, FormatCodex, FormatOpenCode, FormatGemini, FormatCursor, FormatCopilot, FormatOTel, FormatPowerShell, FormatWinEvent:
		return hint
	}
	if len(src.Data) >= 16 && string(src.Data[:15]) == "SQLite format 3" {
		return FormatCursor
	}
	return DetectFormat(src.Data, src.EvidencePath)
}

func normalizeFormat(f string) string {
	switch strings.ToLower(strings.TrimSpace(f)) {
	case "claude", "claude-code":
		return FormatClaude
	case "codex", "codex-cli":
		return FormatCodex
	case "opencode":
		return FormatOpenCode
	case "gemini", "gemini-cli":
		return FormatGemini
	case "cursor":
		return FormatCursor
	case "copilot", "github-copilot":
		return FormatCopilot
	case "otel", "otlp", "genai", "gen_ai", "gen-ai":
		return FormatOTel
	case "powershell", "pwsh", "psreadline":
		return FormatPowerShell
	case "winevent", "winlog", "windows-eventlog", "eventlog", "windows", "evtx":
		return FormatWinEvent
	default:
		return FormatGeneric
	}
}

func looksClaudeLine(m map[string]any) bool {
	if _, ok := m["message"]; !ok {
		return false
	}
	if _, ok := m["sessionId"]; ok {
		return true
	}
	if _, ok := m["type"]; ok {
		return true
	}
	if _, ok := m["uuid"]; ok {
		return true
	}
	return false
}

func looksCodexLine(m map[string]any) bool {
	if _, ok := m["payload"]; !ok {
		return false
	}
	switch asString(m["type"]) {
	case "session_meta", "response_item", "event_msg", "turn_context", "compacted":
		return true
	}
	return false
}

func looksOpenCodeMessage(m map[string]any) bool {
	if _, ok := m["parts"]; ok {
		if _, ok := m["info"]; ok {
			return true
		}
		if _, ok := m["role"]; ok {
			return true
		}
	}
	return false
}

func looksGeminiMessage(m map[string]any) bool {
	if _, ok := m["toolCalls"]; ok {
		return true
	}
	t := strings.ToLower(asString(m["type"]))
	if t == "gemini" || t == "model" {
		return true
	}
	if t == "user" && m["content"] != nil {
		return true
	}
	if role := strings.ToLower(asString(m["role"])); role == "model" || role == "gemini" {
		return true
	}
	return false
}

func looksOpenCodeDoc(m map[string]any) bool {
	if looksOpenCodeMessage(m) {
		return true
	}
	if msgs := asSlice(m["messages"]); len(msgs) > 0 {
		if first := asMap(msgs[0]); first != nil && looksOpenCodeMessage(first) {
			return true
		}
	}
	return false
}

func looksGeminiDoc(m map[string]any) bool {
	if msgs := asSlice(m["messages"]); len(msgs) > 0 {
		if first := asMap(msgs[0]); first != nil && looksGeminiMessage(first) {
			return true
		}
	}
	if looksGeminiMessage(m) {
		return true
	}
	return false
}

// DetectFormat inspects content and returns claude, codex, opencode, gemini or generic.
// LooksCursorBytes reports whether data is a raw SQLite database (Cursor state.vscdb).
func LooksCursorBytes(data []byte) bool {
	return len(data) >= 16 && string(data[:15]) == "SQLite format 3"
}

// DetectFormat inspects data/path and returns a harness format name.
func DetectFormat(data []byte, path string) string {
	// Binary Windows Event Log (.evtx) is checked before any UTF-16/UTF-8
	// normalization because the file starts with an ASCII magic.
	if LooksEVTXBytes(data) {
		return FormatWinEvent
	}
	trimmed := bytes.TrimSpace(normalizeTextBytes(data))
	if LooksCursorBytes(trimmed) {
		return FormatCursor
	}
	if len(trimmed) == 0 {
		return FormatGeneric
	}
	// Path-based Windows PowerShell PSReadLine history detection.
	slashPath := strings.ToLower(filepath.ToSlash(path))
	base := filepath.Base(slashPath)
	if base == "consolehost_history.txt" || strings.Contains(slashPath, "psreadline") {
		return FormatPowerShell
	}
	if looksWinEventXML(trimmed) {
		return FormatWinEvent
	}
	if trimmed[0] == '{' {
		if m, ok := decodeJSONMap(trimmed); ok {
			if looksCopilotDoc(m) {
				return FormatCopilot
			}
			if looksOTelDoc(m) {
				return FormatOTel
			}
			if looksWinEventDoc(m) {
				return FormatWinEvent
			}
		}
	}
	if trimmed[0] == '[' {
		if v, ok := decodeJSONValue(trimmed); ok {
			if arr, ok := v.([]any); ok && len(arr) > 0 {
				if first := asMap(arr[0]); first != nil {
					if looksOTelSpan(first) || looksOTelLogRecord(first) {
						return FormatOTel
					}
					if looksWinEventDoc(first) {
						return FormatWinEvent
					}
				}
			}
		}
	}
	// JSONL OTel / Windows event / Copilot CLI events: check the first line.
	if i := bytes.IndexByte(trimmed, '\n'); i > 0 {
		if m, ok := decodeJSONMap(trimmed[:i]); ok {
			if looksCopilotDoc(m) {
				return FormatCopilot
			}
			if looksOTelDoc(m) {
				return FormatOTel
			}
			if looksWinEventDoc(m) {
				return FormatWinEvent
			}
		}
	}
	return detectJSONFormat(trimmed, path)
}

func looksCopilotDoc(m map[string]any) bool {
	if strings.HasPrefix(strings.ToLower(asString(m["schema"])), "copilot.") {
		return true
	}
	if s := strings.ToLower(asString(m["source"])); strings.Contains(s, "copilot") {
		return true
	}
	if evs := asSlice(m["events"]); len(evs) > 0 {
		if first := asMap(evs[0]); first != nil && looksCopilotEventType(asString(first["type"])) {
			return true
		}
	}
	if first := asMap(m); first != nil && looksCopilotEventType(asString(first["type"])) && first["payload"] == nil {
		// Copilot CLI events.jsonl lines have a dotted event type and a data object.
		if _, ok := first["data"]; ok {
			return true
		}
	}
	return false
}

func looksCopilotEventType(t string) bool {
	t = strings.ToLower(strings.TrimSpace(t))
	return strings.HasPrefix(t, "session.") || strings.HasPrefix(t, "user.") || strings.HasPrefix(t, "assistant.") || strings.HasPrefix(t, "tool.") || strings.HasPrefix(t, "subagent.") || strings.HasPrefix(t, "hook.") || strings.Contains(t, "copilot")
}

func detectJSONFormat(trimmed []byte, path string) string {
	if len(trimmed) == 0 {
		return FormatGeneric
	}
	if trimmed[0] == '{' || trimmed[0] == '[' {
		if v, ok := decodeJSONValue(trimmed); ok {
			switch x := v.(type) {
			case []any:
				if len(x) > 0 {
					if first := asMap(x[0]); first != nil {
						if looksOpenCodeMessage(first) {
							return FormatOpenCode
						}
						if looksGeminiMessage(first) {
							return FormatGemini
						}
					}
				}
				return FormatGeneric
			case map[string]any:
				if looksCodexLine(x) {
					return FormatCodex
				}
				if looksOpenCodeDoc(x) {
					return FormatOpenCode
				}
				if looksGeminiDoc(x) {
					return FormatGemini
				}
				if looksClaudeLine(x) {
					return FormatClaude
				}
				// Single-line Codex/Claude export can still be JSONL if extra lines exist,
				// but decodeJSONValue guarantees there is only one document.
				return FormatGeneric
			}
		}
	}

	var claude, codex, opencode, gemini, generic int
	scanned := 0
	for _, raw := range bytes.Split(trimmed, []byte("\n")) {
		line := bytes.TrimSpace(raw)
		if len(line) == 0 {
			continue
		}
		scanned++
		m, ok := decodeJSONMap(line)
		if !ok {
			continue
		}
		switch {
		case looksCodexLine(m):
			codex++
		case looksClaudeLine(m):
			claude++
		case looksOpenCodeMessage(m):
			opencode++
		case looksGeminiMessage(m):
			gemini++
		default:
			generic++
		}
		if scanned >= 50 {
			break
		}
	}
	best := FormatGeneric
	bestN := generic
	for _, cand := range []struct {
		f string
		n int
	}{
		{FormatClaude, claude}, {FormatCodex, codex}, {FormatOpenCode, opencode}, {FormatGemini, gemini},
	} {
		if cand.n > bestN {
			best, bestN = cand.f, cand.n
		}
	}
	return best
}
