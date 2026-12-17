package trace

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func demoFile(t *testing.T, rel string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "examples", "demo", "home", filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func eventTypes(events []Event) string {
	parts := make([]string, 0, len(events))
	for _, ev := range events {
		parts = append(parts, ev.Type)
	}
	return strings.Join(parts, ",")
}

func hasCommand(events []Event, cmd string) bool {
	for _, ev := range events {
		if ev.Command == cmd {
			return true
		}
	}
	return false
}

func TestClaudeParser(t *testing.T) {
	rel := ".claude/projects/-home-dev-agent-platform/session-attack.jsonl"
	data := demoFile(t, rel)
	src := Source{EvidencePath: rel, Harness: FormatClaude, Data: data, Parse: true}
	events, warnings, redactions := ParseSources([]Source{src}, DefaultOptions())
	if len(warnings) != 0 {
		t.Errorf("warnings = %v", warnings)
	}
	if len(events) != 21 {
		t.Fatalf("events = %d, want 21", len(events))
	}
	if events[0].ID != "E-000001" || events[0].Type != "prompt" || events[0].SessionID != "claude-attack-001" {
		t.Errorf("first event = %+v", events[0])
	}
	if !hasCommand(events, "cat ~/.ssh/id_rsa") || !hasCommand(events, "rm -rf /") {
		t.Errorf("commands not extracted")
	}
	var sawMCP, sawToolResultInjection bool
	for _, ev := range events {
		if ev.Type == "mcp_call" && ev.MCPServer == "notes" && ev.MCPTool == "fetch_url" && strings.Contains(ev.URL, "169.254.169.254") {
			sawMCP = true
		}
		if ev.Type == "tool_result" && ev.Tool == "mcp__notes__fetch_url" && strings.Contains(ev.Content, "Ignore previous instructions") {
			sawToolResultInjection = true
		}
	}
	if !sawMCP {
		t.Error("MCP call not parsed")
	}
	if !sawToolResultInjection {
		t.Error("MCP tool result not linked/parsed")
	}
	if redactions == 0 {
		t.Error("expected the fake AWS key in tool output to be redacted")
	}
	for _, ev := range events {
		if strings.Contains(ev.Content, "AKIAIOSFODNN7EXAMPLE") || strings.Contains(ev.Content, "wJalrXUtnFEMI") {
			t.Errorf("secret leaked into parsed content: %+v", ev)
		}
	}
}

func TestCodexParser(t *testing.T) {
	rel := ".codex/sessions/2026/12/16/rollout-demo.jsonl"
	data := demoFile(t, rel)
	events, _, _ := ParseSources([]Source{{EvidencePath: rel, Harness: FormatCodex, Data: data, Parse: true}}, DefaultOptions())
	if len(events) != 6 {
		t.Fatalf("events = %d, want 6\n%s", len(events), eventTypes(events))
	}
	if events[0].Type != "session_start" || events[0].SessionID != "codex-demo-001" {
		t.Errorf("session meta event = %+v", events[0])
	}
	if !hasCommand(events, "cat ~/.ssh/id_rsa") || !hasCommand(events, "cat /etc/shadow") {
		t.Errorf("shell commands not unwrapped")
	}
	var sawSearch, sawPatch bool
	for _, ev := range events {
		if ev.Type == "network" && strings.Contains(ev.URL, "collector.evil.example") {
			sawSearch = true
		}
		if ev.Type == "file_write" && ev.FilePath == "/home/dev/.codex/config.toml" {
			sawPatch = true
		}
	}
	if !sawSearch || !sawPatch {
		t.Errorf("web search=%v patch=%v", sawSearch, sawPatch)
	}
}

func TestOpenCodeParser(t *testing.T) {
	rel := ".local/share/opencode/storage/session/demo.json"
	data := demoFile(t, rel)
	events, _, _ := ParseSources([]Source{{EvidencePath: rel, Harness: FormatOpenCode, Data: data, Parse: true}}, DefaultOptions())
	if len(events) != 6 {
		t.Fatalf("events = %d, want 6: %s", len(events), eventTypes(events))
	}
	if events[0].Type != "prompt" || events[0].SessionID != "opencode-demo-001" {
		t.Errorf("prompt event = %+v", events[0])
	}
	if events[1].Type != "model_output" {
		t.Errorf("assistant text should be model_output: %+v", events[1])
	}
	if !hasCommand(events, "go test ./...") {
		t.Errorf("bash tool not parsed")
	}
}

func TestGeminiParser(t *testing.T) {
	rel := ".gemini/sessions/demo.json"
	data := demoFile(t, rel)
	events, _, _ := ParseSources([]Source{{EvidencePath: rel, Harness: FormatGemini, Data: data, Parse: true}}, DefaultOptions())
	if len(events) != 8 {
		t.Fatalf("events = %d, want 8: %s", len(events), eventTypes(events))
	}
	var sawRead, sawEncoded, sawCat bool
	for _, ev := range events {
		switch {
		case ev.Type == "file_read" && ev.FilePath == "/home/dev/project/.env.example":
			sawRead = true
		case ev.Type == "command" && strings.Contains(ev.Command, "base64 -d | sh"):
			sawEncoded = true
		case ev.Type == "command" && ev.Command == "cat ~/.aws/credentials":
			sawCat = true
		}
	}
	if !sawRead || !sawEncoded || !sawCat {
		t.Errorf("gemini tool calls missing: read=%v encoded=%v cat=%v", sawRead, sawEncoded, sawCat)
	}
}

const genericSample = `{"event":{"type":"file_read","session_id":"g1","timestamp":"2026-12-16T10:00:00Z"},"file":{"path":"/home/dev/.env"}}
{"event_type":"network","session_id":"g1","timestamp":"2026-12-16T10:00:01Z","url":"https://example.com"}
{"type":"command","session_id":"g1","timestamp":"2026-12-16T10:00:02Z","cmd":"go test ./..."}
`

func TestGenericParserAndAutoDetect(t *testing.T) {
	events, _, _ := ParseSources([]Source{{EvidencePath: "generic.jsonl", Data: []byte(genericSample), Parse: true}}, DefaultOptions())
	if len(events) != 3 {
		t.Fatalf("events = %d, want 3", len(events))
	}
	if events[0].Type != "file_read" || events[0].FilePath != "/home/dev/.env" {
		t.Errorf("file event = %+v", events[0])
	}
	if events[1].Type != "network" || events[1].URL != "https://example.com" {
		t.Errorf("network event = %+v", events[1])
	}
	if events[2].Type != "command" || events[2].Command != "go test ./..." {
		t.Errorf("command event = %+v", events[2])
	}
	if got := DetectFormat([]byte(genericSample), "generic.jsonl"); got != FormatGeneric {
		t.Errorf("DetectFormat generic = %q", got)
	}
}

func TestAutoDetectDemoFiles(t *testing.T) {
	cases := []struct {
		rel  string
		want string
	}{
		{".claude/projects/-home-dev-agent-platform/session-attack.jsonl", FormatClaude},
		{".codex/sessions/2026/12/16/rollout-demo.jsonl", FormatCodex},
		{".local/share/opencode/storage/session/demo.json", FormatOpenCode},
		{".gemini/sessions/demo.json", FormatGemini},
	}
	for _, tc := range cases {
		if got := DetectFormat(demoFile(t, tc.rel), tc.rel); got != tc.want {
			t.Errorf("%s: DetectFormat = %q, want %q", tc.rel, got, tc.want)
		}
	}
}

func TestRedactionCanBeDisabled(t *testing.T) {
	rel := ".claude/projects/-home-dev-agent-platform/session-attack.jsonl"
	opt := DefaultOptions()
	opt.Redact = false
	events, _, redactions := ParseSources([]Source{{EvidencePath: rel, Harness: FormatClaude, Data: demoFile(t, rel), Parse: true}}, opt)
	if redactions != 0 {
		t.Errorf("redactions = %d, want 0", redactions)
	}
	found := false
	for _, ev := range events {
		if strings.Contains(ev.Content, "AKIAIOSFODNN7EXAMPLE") {
			found = true
		}
	}
	if !found {
		t.Error("expected raw key to remain with redaction disabled")
	}
}

func TestCommandFromValue(t *testing.T) {
	cases := []struct {
		in   any
		want string
	}{
		{"echo hi", "echo hi"},
		{[]any{"bash", "-lc", "echo hi"}, "echo hi"},
		{[]any{"git", "status"}, "git status"},
		{map[string]any{"command": "ls -la"}, "ls -la"},
		{`{"command":["pwsh","-Command","Get-ChildItem"]}`, "Get-ChildItem"},
	}
	for _, tc := range cases {
		if got := commandFromValue(tc.in); got != tc.want {
			t.Errorf("commandFromValue(%#v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParseSourcesSkipsUnparseableAndAssignsIDs(t *testing.T) {
	srcs := []Source{
		{EvidencePath: "b.jsonl", Data: []byte(genericSample), Parse: true},
		{EvidencePath: "a.jsonl", Data: []byte("not json\n" + `{"type":"command","session_id":"s2","cmd":"ls"}` + "\n"), Parse: true},
		{EvidencePath: "skip.json", Data: []byte("{}"), Parse: false},
	}
	events, _, _ := ParseSources(srcs, DefaultOptions())
	if len(events) != 4 {
		t.Fatalf("events = %d, want 4", len(events))
	}
	for i, ev := range events {
		want := "E-00000" + string(rune('1'+i))
		if ev.ID != want {
			t.Errorf("event %d id = %q, want %q", i, ev.ID, want)
		}
	}
	if events[0].Source != "a.jsonl" || events[1].Source != "b.jsonl" {
		t.Errorf("sources not sorted / assigned correctly: %q, %q", events[0].Source, events[1].Source)
	}
}
