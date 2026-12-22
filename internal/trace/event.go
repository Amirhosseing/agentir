// Package trace parses AI coding-agent session logs into a canonical, typed
// forensic timeline. It never executes or contacts anything in the logs.
package trace

import (
	"strings"
	"time"
	"unicode/utf8"
)

// Formats supported by the trace parsers.
const (
	FormatAuto       = "auto"
	FormatClaude     = "claude"
	FormatCodex      = "codex"
	FormatOpenCode   = "opencode"
	FormatGemini     = "gemini"
	FormatCursor     = "cursor"
	FormatCopilot    = "copilot"
	FormatOTel       = "otel"
	FormatPowerShell = "powershell"
	FormatWinEvent   = "winevent"
	FormatGeneric    = "generic"
)

// Options controls parsing, redaction and clipping.
type Options struct {
	Format       string
	Redact       bool
	MaxTextBytes int
	Agent        string
}

// DefaultOptions returns safe defaults: redact secret-like values, clip text at 8 KiB.
func DefaultOptions() Options {
	return Options{Format: FormatAuto, Redact: true, MaxTextBytes: 8 * 1024}
}

// Event is one canonical timeline entry reconstructed from agent logs.
type Event struct {
	ID            string    `json:"id"`
	Timestamp     string    `json:"timestamp,omitempty"`
	Time          time.Time `json:"-"`
	SessionID     string    `json:"session_id"`
	Agent         string    `json:"agent"`
	Type          string    `json:"type"`
	Tool          string    `json:"tool,omitempty"`
	Command       string    `json:"command,omitempty"`
	Cwd           string    `json:"cwd,omitempty"`
	FilePath      string    `json:"file_path,omitempty"`
	FileOperation string    `json:"file_operation,omitempty"`
	URL           string    `json:"url,omitempty"`
	MCPServer     string    `json:"mcp_server,omitempty"`
	MCPTool       string    `json:"mcp_tool,omitempty"`
	Arguments     string    `json:"arguments,omitempty"`
	Prompt        string    `json:"prompt,omitempty"`
	Content       string    `json:"content,omitempty"`
	Model         string    `json:"model,omitempty"`
	Error         bool      `json:"error,omitempty"`
	Source        string    `json:"source,omitempty"`
	Line          int       `json:"line,omitempty"`
}

// Source is one input artifact for parsing.
type Source struct {
	EvidencePath string
	OriginalPath string
	Harness      string
	Category     string
	Data         []byte
	Parse        bool
}

// Summary returns the most useful one-line evidence string for an event.
func (e Event) Summary() string {
	switch {
	case e.Command != "":
		return "command: " + e.Command
	case e.FilePath != "":
		return "file: " + e.FilePath
	case e.URL != "":
		return "network: " + e.URL
	case e.MCPServer != "" || e.MCPTool != "":
		return "mcp: " + strings.Trim(e.MCPServer+"/"+e.MCPTool, "/")
	case e.Prompt != "":
		return "prompt: " + e.Prompt
	case e.Content != "":
		return "content: " + e.Content
	case e.Tool != "":
		return "tool: " + e.Tool
	default:
		return "event: " + e.Type
	}
}

// Preview returns a clipped version of Summary for compact tables.
func (e Event) Preview(max int) string {
	if max <= 0 {
		return e.Summary()
	}
	return Clip(e.Summary(), max)
}

// Clip shortens s to at most max runes on one line.
func Clip(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if max <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	if max <= 1 {
		return string(r[:max])
	}
	return string(r[:max-1]) + "…"
}

// clipBytes clips a string to at most max bytes on a valid UTF-8 boundary.
func clipBytes(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	b := []byte(s)[:max]
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return string(b) + "…[truncated]"
}
