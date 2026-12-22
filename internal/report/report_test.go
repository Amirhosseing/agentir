package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Amirhosseing/agentir/internal/detect"
	"github.com/Amirhosseing/agentir/internal/trace"
)

func sampleReport() Report {
	t0 := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	events := []trace.Event{
		{ID: "E-000001", Timestamp: t0.Format(time.RFC3339), Time: t0, SessionID: "s1", Agent: "claude", Type: "prompt", Prompt: "hello"},
		{ID: "E-000002", Timestamp: t0.Add(time.Second).Format(time.RFC3339), Time: t0.Add(time.Second), SessionID: "s1", Agent: "claude", Type: "command", Command: "cat /etc/shadow"},
	}
	findings := []detect.Finding{{
		ID: "IR-013-deadbeef", RuleID: "IR-013", Title: "OS credential dumping", Severity: "critical",
		SessionID: "s1", Agent: "claude", Timestamp: events[1].Timestamp,
		Summary: "command: cat /etc/shadow", Evidence: "command: cat /etc/shadow",
		EventIDs: []string{"E-000002"}, Tags: []string{"credential-access"}, Recommendation: "Isolate the host.",
	}}
	return Build(BuildOptions{Version: "test", Target: "case-dir", Events: events, Findings: findings, Redactions: 1})
}

func TestRenderFormats(t *testing.T) {
	r := sampleReport()
	if r.Schema != "agentir.report/v1" || r.Summary.Events != 2 || r.Summary.Findings != 1 || r.Summary.BySeverity["critical"] != 1 {
		t.Fatalf("summary = %+v", r.Summary)
	}
	if len(r.Timeline) != 2 || r.Timeline[0].ID != "E-000001" {
		t.Errorf("timeline not sorted: %+v", r.Timeline)
	}
	js, err := RenderJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(js), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	text := RenderText(r)
	if !strings.Contains(text, "Findings: 1") || !strings.Contains(text, "IR-013") || !strings.Contains(text, "Timeline:") || !strings.Contains(text, "E-000002") {
		t.Errorf("text report missing content:\n%s", text)
	}
	md := RenderMarkdown(r)
	if !strings.HasPrefix(md, "# AgentIR report") || !strings.Contains(md, "IR-013") || !strings.Contains(md, "## Timeline") {
		t.Errorf("markdown report unexpected:\n%s", md)
	}
	html, err := RenderHTML(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(html, "<!doctype html>") || !strings.Contains(html, "IR-013") || !strings.Contains(html, "E-000002") {
		t.Errorf("HTML report missing content")
	}
	// Interactive client-side filter controls (self-contained, no external scripts).
	for _, want := range []string{`id="filter-text"`, `id="filter-severity"`, `id="filter-agent"`, `id="filter-type"`, `data-finding="1"`, `data-event="1"`, `data-type="command"`, `<script>`} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML timeline filter missing %q", want)
		}
	}
	if strings.Contains(html, "http://") || strings.Contains(html, "https://") {
		t.Error("HTML report must not reference external resources")
	}
}

func TestHTMLEscapesUntrustedContent(t *testing.T) {
	r := sampleReport()
	r.Findings[0].Summary = `<script>alert("x")</script>`
	r.Findings[0].Evidence = `<img src=x onerror=alert(1)>`
	r.Findings[0].Title = `Title <b>bold</b>`
	r.Timeline[0].Prompt = `<script>alert("timeline")</script>`
	r.Timeline[1].Command = `"><script>alert("attr")</script>`
	out, err := RenderHTML(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, `<script>alert("x")</script>`) || strings.Contains(out, `<img src=x`) || strings.Contains(out, `<script>alert("timeline")</script>`) || strings.Contains(out, `<script>alert("attr")</script>`) {
		t.Fatal("HTML report contains unescaped untrusted content")
	}
	if strings.Contains(out, `data-text=""><script>`) {
		t.Fatal("HTML filter data attribute not escaped")
	}
	if !strings.Contains(out, "&lt;script&gt;alert") {
		t.Error("escaped content missing")
	}
}

func TestRenderJSONL(t *testing.T) {
	r := sampleReport()
	out, err := RenderJSONL(r)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("JSONL lines = %d, want 2\n%s", len(lines), out)
	}
	var first, second trace.Event
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("line 1 invalid JSON: %v", err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
		t.Fatalf("line 2 invalid JSON: %v", err)
	}
	if first.ID != "E-000001" || first.Type != "prompt" || first.Prompt != "hello" {
		t.Errorf("first event = %+v", first)
	}
	if second.ID != "E-000002" || second.Type != "command" || second.Command != "cat /etc/shadow" {
		t.Errorf("second event = %+v", second)
	}
	if strings.Contains(out, "\n\n") || strings.HasPrefix(out, "[") {
		t.Errorf("JSONL should be one object per line, got: %q", out)
	}
	empty, err := RenderJSONL(Build(BuildOptions{Version: "test", Target: "empty"}))
	if err != nil || empty != "" {
		t.Errorf("empty JSONL = %q, %v", empty, err)
	}
}

func TestRenderOCSF(t *testing.T) {
	r := sampleReport()
	out, err := RenderOCSF(r)
	if err != nil {
		t.Fatal(err)
	}
	out2, _ := RenderOCSF(r)
	if out != out2 {
		t.Error("OCSF output must be deterministic")
	}
	var events []struct {
		ClassUID    int    `json:"class_uid"`
		ClassName   string `json:"class_name"`
		CategoryUID int    `json:"category_uid"`
		ActivityID  int    `json:"activity_id"`
		TypeUID     int    `json:"type_uid"`
		Time        int64  `json:"time"`
		SeverityID  int    `json:"severity_id"`
		Severity    string `json:"severity"`
		StatusID    int    `json:"status_id"`
		Metadata    struct {
			Version string `json:"version"`
			Product struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"product"`
		} `json:"metadata"`
		FindingInfo struct {
			Title string `json:"title"`
			Desc  string `json:"desc"`
			UID   string `json:"uid"`
		} `json:"finding_info"`
		Evidences []struct {
			Data map[string]any `json:"data"`
		} `json:"evidences"`
		Unmapped map[string]any `json:"unmapped"`
	}
	if err := json.Unmarshal([]byte(out), &events); err != nil {
		t.Fatalf("invalid OCSF JSON: %v\n%s", err, out)
	}
	if len(events) != 1 {
		t.Fatalf("events = %d", len(events))
	}
	e := events[0]
	if e.ClassUID != 2004 || e.ClassName != "Detection Finding" || e.CategoryUID != 2 || e.ActivityID != 1 || e.TypeUID != 200401 {
		t.Errorf("header = %+v", e)
	}
	if e.SeverityID != 5 || e.Severity != "Critical" || e.StatusID != 1 || e.Time <= 0 {
		t.Errorf("severity/time = %+v", e)
	}
	if e.Metadata.Version != "1.3.0" || e.Metadata.Product.Name != "AgentIR" || e.Metadata.Product.Version != "test" {
		t.Errorf("metadata = %+v", e.Metadata)
	}
	if e.FindingInfo.UID != "IR-013-deadbeef" || e.FindingInfo.Title == "" {
		t.Errorf("finding_info = %+v", e.FindingInfo)
	}
	if len(e.Evidences) != 1 || e.Evidences[0].Data["evidence"] == "" {
		t.Errorf("evidences = %+v", e.Evidences)
	}
	if e.Unmapped["rule_id"] != "IR-013" {
		t.Errorf("unmapped = %+v", e.Unmapped)
	}
	empty, err := RenderOCSF(Build(BuildOptions{Version: "test", Target: "empty"}))
	if err != nil || strings.TrimSpace(empty) != "[]" {
		t.Errorf("empty OCSF = %q, %v", empty, err)
	}
}

func TestEmptyReport(t *testing.T) {
	r := Build(BuildOptions{Version: "test", Target: "empty"})
	if !strings.Contains(RenderText(r), "No findings.") {
		t.Error("empty text report should say No findings")
	}
	if !strings.Contains(RenderMarkdown(r), "| Findings | 0 |") {
		t.Error("empty markdown summary wrong")
	}
	out, err := RenderHTML(r)
	if err != nil || !strings.Contains(out, "No detections fired") {
		t.Errorf("empty HTML report wrong: %v", err)
	}
}
