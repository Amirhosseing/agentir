// Package report renders AgentIR timeline and finding reports.
package report

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/Amirhosseing/agentir/internal/detect"
	"github.com/Amirhosseing/agentir/internal/evidence"
	"github.com/Amirhosseing/agentir/internal/trace"
)

// CaseInfo is included when the target was a collected case directory.
// CustodyChain and CustodySignature are additive v0.7.0 fields.
type CaseInfo struct {
	CaseDir           string                       `json:"case_dir"`
	Verified          bool                         `json:"verified"`
	SignatureVerified bool                         `json:"signature_verified,omitempty"`
	Signature         *evidence.Signature          `json:"signature,omitempty"`
	CustodyChain      *evidence.CustodyChainReport `json:"custody_chain,omitempty"`
	CustodySignature  *evidence.SignatureCheck     `json:"custody_signature,omitempty"`
	Manifest          evidence.Manifest            `json:"manifest"`
}

// Summary aggregates timeline and finding counts.
type Summary struct {
	Events     int            `json:"events"`
	Sessions   int            `json:"sessions"`
	Findings   int            `json:"findings"`
	Agents     []string       `json:"agents"`
	EventTypes map[string]int `json:"event_types"`
	BySeverity map[string]int `json:"findings_by_severity"`
}

// Report is the JSON document emitted by `agentir analyze --out json`.
type Report struct {
	Schema     string           `json:"schema"`
	Tool       string           `json:"tool"`
	Version    string           `json:"version"`
	Target     string           `json:"target"`
	Case       *CaseInfo        `json:"case,omitempty"`
	Summary    Summary          `json:"summary"`
	Warnings   []string         `json:"warnings,omitempty"`
	Redactions int              `json:"redactions"`
	Findings   []detect.Finding `json:"findings"`
	Timeline   []trace.Event    `json:"timeline"`
}

// BuildOptions supplies report inputs.
type BuildOptions struct {
	Version    string
	Target     string
	Events     []trace.Event
	Findings   []detect.Finding
	Warnings   []string
	Redactions int
	Case       *CaseInfo
}

// Build constructs a Report and sorts the timeline chronologically.
func Build(o BuildOptions) Report {
	timeline := append([]trace.Event(nil), o.Events...)
	sortTimeline(timeline)
	findings := append([]detect.Finding(nil), o.Findings...)
	if findings == nil {
		findings = []detect.Finding{}
	}
	sessions := map[string]bool{}
	agents := map[string]bool{}
	types := map[string]int{}
	for _, ev := range o.Events {
		sessions[ev.SessionID] = true
		agents[ev.Agent] = true
		types[ev.Type]++
	}
	sev := detectSeverityCounts(findings)
	agentList := make([]string, 0, len(agents))
	for a := range agents {
		agentList = append(agentList, a)
	}
	sort.Strings(agentList)
	return Report{
		Schema:     "agentir.report/v1",
		Tool:       "agentir",
		Version:    o.Version,
		Target:     o.Target,
		Case:       o.Case,
		Warnings:   o.Warnings,
		Redactions: o.Redactions,
		Findings:   findings,
		Timeline:   timeline,
		Summary: Summary{
			Events:     len(o.Events),
			Sessions:   len(sessions),
			Findings:   len(findings),
			Agents:     agentList,
			EventTypes: types,
			BySeverity: sev,
		},
	}
}

func detectSeverityCounts(findings []detect.Finding) map[string]int {
	counts := map[string]int{}
	for _, f := range findings {
		counts[f.Severity]++
	}
	return counts
}

func sortTimeline(events []trace.Event) {
	sort.SliceStable(events, func(i, j int) bool {
		a, b := events[i], events[j]
		if a.Time.IsZero() != b.Time.IsZero() {
			return !a.Time.IsZero()
		}
		if !a.Time.IsZero() && !a.Time.Equal(b.Time) {
			return a.Time.Before(b.Time)
		}
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		return a.Line < b.Line
	})
}

// RenderJSON renders the JSON report.
func RenderJSON(r Report) (string, error) {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

// RenderJSONL renders the report timeline as JSON Lines: one canonical,
// chronologically sorted event per line (already redacted/clipped by the trace
// options). It is intended for SIEM/timeline ingestion; findings stay in the
// JSON/HTML/Markdown reports.
func RenderJSONL(r Report) (string, error) {
	var b strings.Builder
	for _, ev := range r.Timeline {
		line, err := json.Marshal(ev)
		if err != nil {
			return "", err
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// RenderText renders a terminal-friendly report.
func RenderText(r Report) string {
	var b strings.Builder
	b.WriteString("AgentIR " + r.Version + "\n")
	b.WriteString("──────────────────────────────────────────────────────────────────────\n")
	b.WriteString("Target: " + r.Target + "\n")
	if r.Case != nil {
		b.WriteString("Case: " + r.Case.CaseDir + "   verified: " + boolWord(r.Case.Verified) + "   artifacts: " + itoa(len(r.Case.Manifest.Files)) + "\n")
	}
	b.WriteString("Events: " + itoa(r.Summary.Events) + "   Sessions: " + itoa(r.Summary.Sessions) + "   Agents: " + strings.Join(r.Summary.Agents, ", ") + "   Redactions: " + itoa(r.Redactions) + "\n")
	sev := r.Summary.BySeverity
	b.WriteString("Findings: " + itoa(r.Summary.Findings) + "  (critical " + itoa(sev["critical"]) + ", high " + itoa(sev["high"]) + ", medium " + itoa(sev["medium"]) + ", low " + itoa(sev["low"]) + ")\n")
	if len(r.Warnings) > 0 {
		b.WriteString("Warnings: " + itoa(len(r.Warnings)) + "\n")
		limit := len(r.Warnings)
		if limit > 6 {
			limit = 6
		}
		for _, w := range r.Warnings[:limit] {
			b.WriteString("  ! " + w + "\n")
		}
		if len(r.Warnings) > limit {
			b.WriteString("  ! … " + itoa(len(r.Warnings)-limit) + " more warning(s)\n")
		}
	}
	if len(r.Findings) == 0 {
		b.WriteString("\nNo findings.\n")
	} else {
		b.WriteString("\n")
		for i, f := range r.Findings {
			b.WriteString("[" + strings.ToUpper(f.Severity) + "] " + f.RuleID + "  " + f.Title + "\n")
			b.WriteString("  id: " + f.ID + "\n")
			b.WriteString("  session: " + f.SessionID + "   agent: " + f.Agent + "   time: " + f.Timestamp + "\n")
			b.WriteString("  summary: " + f.Summary + "\n")
			b.WriteString("  evidence: " + f.Evidence + "\n")
			b.WriteString("  events: " + strings.Join(f.EventIDs, ", ") + "\n")
			if f.Source != "" {
				b.WriteString("  source: " + f.Source + "\n")
			}
			if f.Recommendation != "" {
				b.WriteString("  next: " + f.Recommendation + "\n")
			}
			if len(f.Tags) > 0 {
				b.WriteString("  tags: " + strings.Join(f.Tags, ", ") + "\n")
			}
			if i < len(r.Findings)-1 {
				b.WriteString("\n")
			}
		}
	}
	if len(r.Timeline) > 0 {
		b.WriteString("\nTimeline:\n")
		for _, ev := range r.Timeline {
			ts := ev.Timestamp
			if ts == "" {
				ts = "-"
			}
			b.WriteString("  " + ev.ID + "  " + ts + "  " + ev.Agent + "  " + ev.Type + "  " + ev.Preview(140) + "\n")
		}
	}
	return b.String()
}

// RenderMarkdown renders a Markdown report.
func RenderMarkdown(r Report) string {
	var b strings.Builder
	b.WriteString("# AgentIR report\n\n")
	b.WriteString("**Target:** `" + r.Target + "`\n\n")
	b.WriteString("| Metric | Value |\n|---|---:|\n")
	b.WriteString("| Events | " + itoa(r.Summary.Events) + " |\n")
	b.WriteString("| Sessions | " + itoa(r.Summary.Sessions) + " |\n")
	b.WriteString("| Findings | " + itoa(r.Summary.Findings) + " |\n")
	b.WriteString("| Redactions | " + itoa(r.Redactions) + " |\n")
	if r.Case != nil {
		b.WriteString("| Evidence artifacts | " + itoa(len(r.Case.Manifest.Files)) + " |\n")
		b.WriteString("| Evidence verified | " + boolWord(r.Case.Verified) + " |\n")
	}
	b.WriteString("\n")
	if len(r.Findings) > 0 {
		b.WriteString("| Severity | Rule | Finding | Session | Time | Evidence |\n|---|---|---|---|---|---|\n")
		for _, f := range r.Findings {
			b.WriteString("| " + mdCell(strings.ToUpper(f.Severity)) + " | " + f.RuleID + " | " + mdCell(f.Summary) + " | " + mdCell(f.SessionID) + " | " + mdCell(f.Timestamp) + " | `" + strings.ReplaceAll(mdCell(f.Evidence), "`", "'") + "` |\n")
		}
		b.WriteString("\n")
		seen := map[string]bool{}
		for _, f := range r.Findings {
			if seen[f.RuleID] {
				continue
			}
			seen[f.RuleID] = true
			b.WriteString("### " + f.RuleID + " — " + f.Title + "\n\n")
			if f.Recommendation != "" {
				b.WriteString("**Recommended next step:** " + f.Recommendation + "\n\n")
			}
		}
	}
	if len(r.Timeline) > 0 {
		b.WriteString("## Timeline\n\n| ID | Time | Agent | Type | Summary |\n|---|---|---|---|---|\n")
		for _, ev := range r.Timeline {
			b.WriteString("| " + ev.ID + " | " + mdCell(ev.Timestamp) + " | " + mdCell(ev.Agent) + " | " + ev.Type + " | " + mdCell(ev.Preview(160)) + " |\n")
		}
	}
	return b.String()
}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

func boolWord(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
