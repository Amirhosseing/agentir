package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func demoHome() string { return filepath.Join("..", "..", "examples", "demo", "home") }

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	code := run(args, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func collectDemo(t *testing.T, caseDir string) {
	t.Helper()
	code, out, errOut := runCLI(t, "collect", "--home", demoHome(), "--case", caseDir, "--include-raw", "--now", "2026-12-17T00:00:00Z", "--actor", "test")
	if code != 0 {
		t.Fatalf("collect code=%d stderr=%s out=%s", code, errOut, out)
	}
}

func TestCollectVerifyAnalyzeFlow(t *testing.T) {
	dir := t.TempDir()
	caseDir := filepath.Join(dir, "case")
	collectDemo(t, caseDir)
	if _, err := os.Stat(filepath.Join(caseDir, "manifest.json")); err != nil {
		t.Fatalf("manifest not created: %v", err)
	}
	code, out, errOut := runCLI(t, "verify", caseDir)
	if code != 0 || !strings.Contains(out, "OK: 11/11 artifacts verified") {
		t.Fatalf("verify code=%d stderr=%s out=%s", code, errOut, out)
	}
	code, out, _ = runCLI(t, "verify", caseDir, "--json")
	var vrep struct {
		Schema  string `json:"schema"`
		Files   int    `json:"files"`
		OK      bool   `json:"ok"`
		OKCount int    `json:"verified"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &vrep) != nil || vrep.Schema != "agentir.verification/v1" || !vrep.OK || vrep.Files != 11 || vrep.OKCount != 11 {
		t.Errorf("verify json code=%d out=%s", code, out)
	}

	// Default fail-on=high -> exit 2.
	code, _, _ = runCLI(t, "analyze", caseDir)
	if code != exitFindings {
		t.Fatalf("default analyze exit = %d, want %d", code, exitFindings)
	}
	code, out, errOut = runCLI(t, "analyze", caseDir, "--fail-on", "none", "--out", "json")
	if code != 0 {
		t.Fatalf("analyze json code=%d stderr=%s", code, errOut)
	}
	var rep struct {
		Schema  string `json:"schema"`
		Target  string `json:"target"`
		Summary struct {
			Events     int            `json:"events"`
			Sessions   int            `json:"sessions"`
			Findings   int            `json:"findings"`
			BySeverity map[string]int `json:"findings_by_severity"`
			Agents     []string       `json:"agents"`
		} `json:"summary"`
		Redactions int `json:"redactions"`
		Findings   []struct {
			ID       string   `json:"id"`
			RuleID   string   `json:"rule_id"`
			Severity string   `json:"severity"`
			EventIDs []string `json:"event_ids"`
		} `json:"findings"`
		Timeline []struct {
			ID string `json:"id"`
		} `json:"timeline"`
		Case *struct {
			Verified bool `json:"verified"`
			Manifest struct {
				Files []any `json:"files"`
			} `json:"manifest"`
		} `json:"case"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("invalid analyze JSON: %v", err)
	}
	if rep.Schema != "agentir.report/v1" || rep.Summary.Events != 48 || rep.Summary.Sessions != 6 || rep.Summary.Findings != 26 || len(rep.Findings) != 26 || len(rep.Timeline) != 48 {
		t.Fatalf("unexpected report: events=%d sessions=%d findings=%d timeline=%d", rep.Summary.Events, rep.Summary.Sessions, rep.Summary.Findings, len(rep.Timeline))
	}
	if rep.Case == nil || !rep.Case.Verified || len(rep.Case.Manifest.Files) != 11 {
		t.Errorf("case info missing: %+v", rep.Case)
	}
	if rep.Summary.BySeverity["critical"] != 8 || rep.Summary.BySeverity["high"] != 15 || rep.Summary.BySeverity["medium"] != 3 {
		t.Errorf("severity counts = %v", rep.Summary.BySeverity)
	}
	if rep.Redactions == 0 {
		t.Errorf("expected default report redactions > 0")
	}
	ruleSet := map[string]bool{}
	for _, f := range rep.Findings {
		ruleSet[f.RuleID] = true
		if len(f.EventIDs) == 0 {
			t.Errorf("finding %s has no event ids", f.ID)
		}
	}
	if len(ruleSet) != 14 {
		t.Errorf("rules exercised = %d, want 14", len(ruleSet))
	}

	// --no-timeline drops timeline from report but keeps event summary.
	code, out, _ = runCLI(t, "analyze", caseDir, "--fail-on", "none", "--out", "json", "--no-timeline")
	var noTL struct {
		Summary struct {
			Events int `json:"events"`
		} `json:"summary"`
		Timeline []any `json:"timeline"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &noTL) != nil || len(noTL.Timeline) != 0 || noTL.Summary.Events != 48 {
		t.Errorf("--no-timeline output wrong: code=%d", code)
	}

	// Other formats and file output.
	for _, format := range []string{"text", "html", "markdown"} {
		code, out, errOut = runCLI(t, "analyze", caseDir, "--fail-on", "none", "--out", format)
		if code != 0 {
			t.Errorf("%s analyze code=%d stderr=%s", format, code, errOut)
		}
		if format == "html" && !strings.Contains(out, "<!doctype html>") {
			t.Errorf("HTML missing doctype")
		}
		if format == "text" && !strings.Contains(out, "Findings: 26") {
			t.Errorf("text report missing findings count")
		}
	}
	// JSONL timeline export: one canonical event per line, 48 events on the demo.
	code, out, errOut = runCLI(t, "analyze", caseDir, "--fail-on", "none", "--out", "jsonl")
	if code != 0 {
		t.Fatalf("jsonl analyze code=%d stderr=%s", code, errOut)
	}
	jsonlLines := strings.Split(strings.TrimSpace(out), "\n")
	if len(jsonlLines) != 48 {
		t.Fatalf("jsonl lines = %d, want 48", len(jsonlLines))
	}
	for i, line := range jsonlLines {
		var ev struct {
			ID    string `json:"id"`
			Agent string `json:"agent"`
			Type  string `json:"type"`
		}
		if err := json.Unmarshal([]byte(line), &ev); err != nil || ev.ID == "" || ev.Agent == "" || ev.Type == "" {
			t.Fatalf("jsonl line %d invalid: err=%v line=%q", i+1, err, line)
		}
	}
	code, out, _ = runCLI(t, "analyze", caseDir, "--fail-on", "none", "--out", "ndjson")
	if code != 0 || len(strings.Split(strings.TrimSpace(out), "\n")) != 48 {
		t.Errorf("ndjson alias failed: code=%d", code)
	}
	code, out, _ = runCLI(t, "analyze", caseDir, "--fail-on", "none", "--out", "jsonl", "--no-timeline")
	if code != 0 || strings.TrimSpace(out) != "" {
		t.Errorf("jsonl --no-timeline should be empty: code=%d out=%q", code, out)
	}
	reportPath := filepath.Join(dir, "report.html")
	code, _, errOut = runCLI(t, "analyze", caseDir, "--fail-on", "none", "--out", "html", "--output", reportPath)
	if code != 0 {
		t.Fatalf("file output code=%d stderr=%s", code, errOut)
	}
	if data, err := os.ReadFile(reportPath); err != nil || !strings.Contains(string(data), "AgentIR") {
		t.Errorf("HTML file not written")
	}

	// Detections.
	code, out, _ = runCLI(t, "detections")
	if code != 0 || !strings.Contains(out, "14 built-in forensic detections") || !strings.Contains(out, "IR-014") {
		t.Errorf("detections output:\n%s", out)
	}
	code, out, _ = runCLI(t, "detections", "--json")
	var rules []map[string]any
	if code != 0 || json.Unmarshal([]byte(out), &rules) != nil || len(rules) != 14 {
		t.Errorf("detections --json failed: code=%d", code)
	}

	// Doctor self-test.
	code, out, errOut = runCLI(t, "doctor", "--demo", demoHome())
	if code != 0 || !strings.Contains(out, "detection coverage on demo: 14/14") || !strings.Contains(out, "benign session findings: 0") || !strings.Contains(out, "status:      OK") {
		t.Errorf("doctor code=%d stderr=%s\n%s", code, errOut, out)
	}
}

func TestTamperAndUsageErrors(t *testing.T) {
	dir := t.TempDir()
	caseDir := filepath.Join(dir, "case")
	collectDemo(t, caseDir)
	// Tamper with one evidence file.
	target := filepath.Join(caseDir, "evidence", "claude", "projects", "-home-dev-agent-platform", "session-benign.jsonl")
	orig, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, append(orig, []byte("\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runCLI(t, "verify", caseDir)
	if code != exitError || !strings.Contains(out, "FAIL: 10/11 artifacts verified") {
		t.Errorf("tampered verify code=%d out=%s", code, out)
	}
	code, _, errOut := runCLI(t, "analyze", caseDir, "--fail-on", "none")
	if code != exitError || !strings.Contains(errOut, "integrity verification failed") {
		t.Errorf("tampered analyze code=%d stderr=%s", code, errOut)
	}
	if err := os.WriteFile(target, orig, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(t, "verify", caseDir); code != 0 {
		t.Errorf("restored verify exit = %d, want 0", code)
	}

	// Collecting into a non-empty case must fail.
	if code, _, _ := runCLI(t, "collect", "--home", demoHome(), "--case", caseDir, "--now", "2026-12-17T00:00:00Z"); code != exitError {
		t.Errorf("collect into non-empty case exit = %d, want %d", code, exitError)
	}
	if code, _, _ := runCLI(t, "collect"); code != exitError {
		t.Errorf("collect without --case exit = %d", code)
	}
	if code, _, _ := runCLI(t, "collect", "--home", demoHome(), "--case", filepath.Join(dir, "x"), "--now", "not-a-time"); code != exitError {
		t.Errorf("collect invalid --now exit = %d", code)
	}
	if code, _, _ := runCLI(t, "analyze"); code != exitError {
		t.Errorf("analyze without target exit = %d", code)
	}
	if code, _, _ := runCLI(t, "analyze", filepath.Join(dir, "missing")); code != exitError {
		t.Errorf("analyze missing target exit = %d", code)
	}
	if code, _, _ := runCLI(t, "verify", filepath.Join(dir, "missing")); code != exitError {
		t.Errorf("verify missing case exit = %d", code)
	}
	if code, _, _ := runCLI(t, "nope"); code != exitError {
		t.Errorf("unknown command exit = %d", code)
	}
	if code, out, _ := runCLI(t, "version"); code != 0 || !strings.Contains(out, "agentir 0.2.0") {
		t.Errorf("version output = %q", out)
	}
	if code, out, _ := runCLI(t, "help"); code != 0 || !strings.Contains(out, "agentir collect") {
		t.Errorf("help output missing usage")
	}
}

func TestRawAnalyze(t *testing.T) {
	raw := filepath.Join(demoHome(), ".claude", "projects", "-home-dev-agent-platform", "session-attack.jsonl")
	code, out, errOut := runCLI(t, "analyze", raw, "--fail-on", "none", "--out", "json", "--format", "auto")
	if code != 0 {
		t.Fatalf("raw analyze code=%d stderr=%s", code, errOut)
	}
	var rep struct {
		Target  string `json:"target"`
		Summary struct {
			Events   int `json:"events"`
			Findings int `json:"findings"`
		} `json:"summary"`
		Case *any `json:"case"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if rep.Summary.Events != 21 || rep.Summary.Findings == 0 || rep.Case != nil {
		t.Errorf("raw analyze summary = %+v case=%v", rep.Summary, rep.Case)
	}
	// Default fail-on high must return 2 for raw attack trace.
	if code, _, _ := runCLI(t, "analyze", raw); code != exitFindings {
		t.Errorf("raw analyze gate exit = %d, want %d", code, exitFindings)
	}
	// Invalid format is rejected.
	if code, _, _ := runCLI(t, "analyze", raw, "--format", "nope"); code != exitError {
		t.Errorf("invalid format exit = %d", code)
	}
}
