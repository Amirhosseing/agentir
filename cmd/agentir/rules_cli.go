package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/Amirhosseing/agentir/internal/detect"
	"github.com/Amirhosseing/agentir/internal/evidence"
	"github.com/Amirhosseing/agentir/internal/report"
	"github.com/Amirhosseing/agentir/internal/siem"
	"github.com/Amirhosseing/agentir/internal/trace"
	"github.com/Amirhosseing/agentir/internal/version"
)

// ---------- shared analysis helpers ----------

// analyzeTarget loads events from a verified case directory or raw paths,
// exactly like `agentir analyze` does.
func analyzeTarget(positional []string, format string, noRedact bool, maxTextBytes int, maxFileBytes int64) (events []trace.Event, warnings []string, redactions int, target string, caseInfo *report.CaseInfo, err error) {
	opt := trace.DefaultOptions()
	opt.Format = strings.ToLower(strings.TrimSpace(format))
	if opt.Format == "" {
		opt.Format = trace.FormatAuto
	}
	opt.Redact = !noRedact
	opt.MaxTextBytes = maxTextBytes
	if len(positional) == 1 && evidence.IsCaseDir(positional[0]) {
		target = filepath.ToSlash(positional[0])
		events, warnings, redactions, caseInfo, err = loadCaseAnalysis(positional[0], opt)
		return
	}
	events, warnings, redactions, target, err = rawAnalysis(positional, opt, maxFileBytes)
	return
}

// yaraResult is the JSON document emitted by `agentir yara --json` and the
// `yara` block of reports produced with --yara.
type yaraResult struct {
	Schema       string                     `json:"schema"`
	Tool         string                     `json:"tool"`
	Version      string                     `json:"version"`
	Target       string                     `json:"target"`
	Rules        []detect.YaraRuleSummary   `json:"rules"`
	RulesSHA256  string                     `json:"rules_sha256"`
	Artifacts    int                        `json:"artifacts_scanned"`
	ScannedBytes int64                      `json:"scanned_bytes"`
	Matches      []detect.YaraArtifactMatch `json:"matches"`
	StringHits   []detect.YaraStringHit     `json:"string_hits,omitempty"`
}

// runYaraOnCase scans the text-like artifacts of a verified case vault with
// the YARA-lite rules. Binary artifacts (SQLite state.vscdb, .evtx) are
// skipped; artifacts are scanned up to detect.MaxYaraArtifactBytes bytes.
// Findings are returned with rule ID "YARA-<rule>" and source "yara".
func runYaraOnCase(caseDir string, rules []detect.YaraRule) ([]detect.Finding, *yaraResult, error) {
	m, err := evidence.LoadManifest(caseDir)
	if err != nil {
		return nil, nil, err
	}
	ver, err := evidence.Verify(caseDir)
	if err != nil {
		return nil, nil, err
	}
	if !ver.OK {
		return nil, nil, fmt.Errorf("evidence integrity verification failed; refusing to scan tampered case %s", caseDir)
	}
	res := &yaraResult{
		Schema: "agentir.yara/v1", Tool: "agentir", Version: version.Version,
		Target: filepath.ToSlash(caseDir), Rules: detect.YaraSummaries(rules), RulesSHA256: detect.YaraRuleHash(rules),
	}
	var findings []detect.Finding
	for _, a := range m.Files {
		if isYaraSkippedArtifact(a) {
			continue
		}
		data, err := evidence.ReadArtifact(caseDir, a)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", a.EvidencePath, err)
		}
		if looksBinaryForYara(data) {
			continue
		}
		res.Artifacts++
		scanned := int64(len(data))
		if scanned > detect.MaxYaraArtifactBytes {
			scanned = detect.MaxYaraArtifactBytes
		}
		res.ScannedBytes += scanned
		am, hits := detect.ScanYara(rules, a.ID, a.EvidencePath, data, 20)
		res.StringHits = append(res.StringHits, hits...)
		if am == nil {
			continue
		}
		res.Matches = append(res.Matches, *am)
		for _, ym := range am.Matches {
			findings = append(findings, yaraFinding(a, ym, hits))
		}
	}
	if res.Matches == nil {
		res.Matches = []detect.YaraArtifactMatch{}
	}
	return detect.Finalize(findings), res, nil
}

func isYaraSkippedArtifact(a evidence.Artifact) bool {
	base := strings.ToLower(filepath.Base(filepath.ToSlash(a.OriginalPath)))
	if a.Harness == trace.FormatCursor && (base == "state.vscdb" || base == "state.vscdb.backup") {
		return true
	}
	if strings.HasSuffix(strings.ToLower(a.EvidencePath), ".evtx") || strings.HasSuffix(strings.ToLower(a.OriginalPath), ".evtx") {
		return true
	}
	return false
}

// looksBinaryForYara reports whether data appears to be binary (a NUL byte in
// the first 8 KiB). Evidence text artifacts (JSON/JSONL/XML/TOML/logs) are
// scanned; binary artifacts are skipped and documented as a limit.
func looksBinaryForYara(data []byte) bool {
	n := len(data)
	if n > 8192 {
		n = 8192
	}
	for i := 0; i < n; i++ {
		if data[i] == 0 {
			return true
		}
	}
	return false
}

func yaraFinding(a evidence.Artifact, ym detect.YaraMatch, hits []detect.YaraStringHit) detect.Finding {
	sev := "medium"
	if lv := strings.ToLower(strings.TrimSpace(ym.Meta["level"])); lv == "critical" || lv == "high" || lv == "medium" || lv == "low" {
		sev = lv
	} else if lv == "informational" {
		sev = "low"
	}
	title := ym.Meta["title"]
	if title == "" {
		title = "YARA-lite content match: " + ym.Rule
	}
	ruleID := "YARA-" + ym.Rule
	sum := sha256.Sum256([]byte(ruleID + "|" + a.ID + "|" + strings.Join(ym.Matched, ",")))
	tags := append([]string{"yara"}, ym.Tags...)
	var previews []string
	for _, h := range hits {
		if h.ArtifactID == a.ID {
			previews = append(previews, fmt.Sprintf("%s@%d:%s", h.Ident, h.Offset, h.Preview))
		}
	}
	ev := fmt.Sprintf("%s (%s) matched %s", a.ID, a.EvidencePath, strings.Join(ym.Matched, ","))
	if len(previews) > 0 {
		ev += " :: " + strings.Join(previews, " | ")
	}
	rec := ym.Meta["recommendation"]
	if rec == "" {
		rec = "Review the matched artifact content in the case vault and validate whether the pattern is expected."
	}
	return detect.Finding{
		ID: ruleID + "-" + hex.EncodeToString(sum[:4]), RuleID: ruleID, Title: title, Severity: sev,
		Timestamp: "", Summary: fmt.Sprintf("YARA-lite rule %s matched %d string(s) in %s", ym.Rule, len(ym.Matched), a.EvidencePath),
		Evidence: trace.Clip(ev, 360), EventIDs: []string{}, Tags: tags, Recommendation: rec, Source: "yara",
	}
}

// ---------- detect ----------

func cmdDetect(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("detect", stderr)
	rulesPath := fs.String("rules", "", "Sigma-lite rule directory or YAML file (required)")
	outFmt := fs.String("out", "text", "output format: text, json, jsonl, html, markdown")
	output := fs.String("output", "", "write report to file instead of stdout")
	fs.StringVar(output, "o", "", "write report to file (alias for --output)")
	failOn := fs.String("fail-on", "high", "exit 2 if findings meet this severity: critical, high, medium, low, none")
	noRedact := fs.Bool("no-redact", false, "disable secret redaction in report fields")
	maxTextBytes := fs.Int("max-text-bytes", 8*1024, "maximum bytes retained per text field")
	maxFileBytes := fs.Int64("max-file-bytes", 64*1024*1024, "skip raw files larger than this many bytes")
	noTimeline := fs.Bool("no-timeline", false, "omit the timeline from the rendered report")
	list := fs.Bool("list", false, "list loaded Sigma-lite rules (id, level, title, file) without analyzing events")
	asJSON := fs.Bool("json", false, "with --list: emit JSON")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: agentir detect --rules DIR [flags] <case-dir | raw-path ...>")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if strings.TrimSpace(*rulesPath) == "" {
		fs.Usage()
		return fail(stderr, fmt.Errorf("--rules is required"))
	}
	if !validFailOn(*failOn) {
		return fail(stderr, fmt.Errorf("invalid --fail-on %q", *failOn))
	}
	rules, warns, err := detect.LoadSigmaRules(*rulesPath)
	if err != nil {
		return fail(stderr, err)
	}
	for _, w := range warns {
		fmt.Fprintf(stderr, "warning: %s\n", w)
	}
	if *list {
		var b []byte
		if *asJSON {
			b, _ = json.MarshalIndent(func() []detect.SigmaRuleSummary {
				out := make([]detect.SigmaRuleSummary, 0, len(rules))
				for _, r := range rules {
					out = append(out, r.Summary())
				}
				return out
			}(), "", "  ")
			b = append(b, '\n')
		} else {
			var sb strings.Builder
			fmt.Fprintf(&sb, "%-28s %-8s %-28s %s\n", "ID", "LEVEL", "FILE", "TITLE")
			for _, r := range rules {
				fmt.Fprintf(&sb, "%-28s %-8s %-28s %s\n", r.ID, r.Level, r.File, r.Title)
			}
			fmt.Fprintf(&sb, "\n%d Sigma-lite rule(s) loaded\n", len(rules))
			b = []byte(sb.String())
		}
		if err := writeOutput(*output, string(b), stdout); err != nil {
			return fail(stderr, err)
		}
		return exitOK
	}
	if len(positional) == 0 {
		fs.Usage()
		return fail(stderr, fmt.Errorf("at least one case directory or raw path is required (or use --list)"))
	}
	events, analysisWarns, redactions, target, caseInfo, err := analyzeTarget(positional, trace.FormatAuto, *noRedact, *maxTextBytes, *maxFileBytes)
	if err != nil {
		return fail(stderr, err)
	}
	analysisWarns = append(analysisWarns, warns...)
	findings := detect.Finalize(detect.EvaluateSigma(rules, events))
	rep := report.Build(report.BuildOptions{
		Version: version.Version, Target: target, Events: events, Findings: findings,
		Warnings: analysisWarns, Redactions: redactions, Case: caseInfo,
	})
	if *noTimeline {
		rep.Timeline = nil
	}
	content, err := renderReport(rep, *outFmt)
	if err != nil {
		return fail(stderr, err)
	}
	if err := writeOutput(*output, content, stdout); err != nil {
		return fail(stderr, err)
	}
	if *output != "" && *output != "-" {
		fmt.Fprintf(stderr, "agentir: %d event(s), %d Sigma-lite finding(s) from %d rule(s); report written to %s\n", len(events), len(findings), len(rules), *output)
	}
	for _, fnd := range findings {
		if detect.MeetsThreshold(fnd.Severity, *failOn) {
			return exitFindings
		}
	}
	return exitOK
}

// ---------- yara ----------

func cmdYara(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("yara", stderr)
	rulesPath := fs.String("rules", "", "YARA-lite rule file or directory of *.yar/*.yara files (required)")
	asJSON := fs.Bool("json", false, "emit JSON scan results")
	output := fs.String("output", "", "write results to file instead of stdout")
	fs.StringVar(output, "o", "", "write results to file (alias for --output)")
	list := fs.Bool("list", false, "list loaded YARA-lite rules without scanning")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: agentir yara --rules FILE [flags] <case-dir>")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if strings.TrimSpace(*rulesPath) == "" {
		fs.Usage()
		return fail(stderr, fmt.Errorf("--rules is required"))
	}
	rules, err := detect.LoadYaraRules(*rulesPath)
	if err != nil {
		return fail(stderr, err)
	}
	if *list {
		if *asJSON {
			b, _ := json.MarshalIndent(detect.YaraSummaries(rules), "", "  ")
			if err := writeOutput(*output, string(b)+"\n", stdout); err != nil {
				return fail(stderr, err)
			}
			return exitOK
		}
		var sb strings.Builder
		fmt.Fprintf(&sb, "%-28s %-6s %-24s %s\n", "RULE", "STRINGS", "FILE", "CONDITION")
		for _, r := range detect.YaraSummaries(rules) {
			fmt.Fprintf(&sb, "%-28s %-6d %-24s %s\n", r.Name, r.Strings, r.File, r.Condition)
		}
		fmt.Fprintf(&sb, "\n%d YARA-lite rule(s) loaded\n", len(rules))
		if err := writeOutput(*output, sb.String(), stdout); err != nil {
			return fail(stderr, err)
		}
		return exitOK
	}
	if len(positional) != 1 || !evidence.IsCaseDir(positional[0]) {
		fs.Usage()
		return fail(stderr, fmt.Errorf("yara requires exactly one collected case directory (evidence artifacts are scanned from the verified vault)"))
	}
	findings, res, err := runYaraOnCase(positional[0], rules)
	if err != nil {
		return fail(stderr, err)
	}
	if *asJSON {
		b, _ := json.MarshalIndent(res, "", "  ")
		if err := writeOutput(*output, string(b)+"\n", stdout); err != nil {
			return fail(stderr, err)
		}
	} else {
		var sb strings.Builder
		fmt.Fprintf(&sb, "YARA-lite scan: %s\n", res.Target)
		fmt.Fprintf(&sb, "Rules: %d (%s)   Artifacts scanned: %d   Bytes: %d\n\n", len(res.Rules), res.RulesSHA256, res.Artifacts, res.ScannedBytes)
		if len(res.Matches) == 0 {
			sb.WriteString("No matches.\n")
		} else {
			for _, m := range res.Matches {
				for _, ym := range m.Matches {
					fmt.Fprintf(&sb, "MATCH  %-24s %-7s %s  strings=%s", ym.Rule, m.ArtifactID, m.EvidencePath, strings.Join(ym.Matched, ","))
					if t := ym.Meta["title"]; t != "" {
						fmt.Fprintf(&sb, "  title=%q", t)
					}
					sb.WriteByte('\n')
				}
			}
			if len(res.StringHits) > 0 {
				sb.WriteString("\nString hits:\n")
				for _, h := range res.StringHits {
					fmt.Fprintf(&sb, "  %-7s %-6s offset=%-6d %s\n", h.ArtifactID, h.Ident, h.Offset, h.Preview)
				}
			}
		}
		fmt.Fprintf(&sb, "\n%d match(es) across %d artifact(s), %d finding(s)\n", len(res.Matches), res.Artifacts, len(findings))
		if err := writeOutput(*output, sb.String(), stdout); err != nil {
			return fail(stderr, err)
		}
	}
	if len(findings) > 0 {
		return exitFindings
	}
	return exitOK
}

// ---------- ship ----------

func cmdShip(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("ship", stderr)
	caseDir := fs.String("case", "", "verified case directory whose timeline and findings to ship (required)")
	format := fs.String("format", "", "target format: splunk-hec, elastic-bulk or otlp-http (required)")
	urlFlag := fs.String("url", "", "collector endpoint URL (https://; http:// only for loopback or with --insecure) (required)")
	tokenFile := fs.String("token-file", "", "file containing the API token/HEC token (else SPLUNK_HEC_TOKEN or ELASTIC_API_KEY env)")
	batch := fs.Int("batch", 50, "items per HTTP request")
	maxRetries := fs.Int("max-retries", 3, "retries per batch on network errors, HTTP 429 and 5xx")
	dryRun := fs.Bool("dry-run", false, "format payloads and print a summary without making any network request")
	insecure := fs.Bool("insecure", false, "allow plaintext http:// to non-loopback hosts and skip TLS certificate verification")
	index := fs.String("index", "", "Elasticsearch index or Splunk index (optional)")
	hostFlag := fs.String("host", "", "host value for Splunk HEC events (default: OS hostname)")
	rulesDir := fs.String("rules", "", "also evaluate Sigma-lite rules from this directory and include the findings")
	yaraFile := fs.String("yara", "", "also scan the case with YARA-lite rules from this file and include the findings")
	failOn := fs.String("fail-on", "high", "exit 2 if findings meet this severity: critical, high, medium, low, none")
	asJSON := fs.Bool("json", false, "emit the summary as JSON")
	noRedact := fs.Bool("no-redact", false, "disable secret redaction in shipped event fields")
	timeout := fs.Duration("timeout", 2*time.Minute, "overall HTTP timeout for shipping")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: agentir ship --case DIR --format splunk-hec|elastic-bulk|otlp-http --url URL [flags]")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) > 0 {
		return fail(stderr, fmt.Errorf("ship takes no positional arguments (use --case DIR)"))
	}
	if strings.TrimSpace(*caseDir) == "" {
		fs.Usage()
		return fail(stderr, fmt.Errorf("--case is required"))
	}
	normFormat, ferr := siem.NormalizeFormat(*format)
	if ferr != nil {
		return fail(stderr, ferr)
	}
	if strings.TrimSpace(*urlFlag) == "" {
		return fail(stderr, fmt.Errorf("--url is required"))
	}
	if *batch <= 0 {
		return fail(stderr, fmt.Errorf("--batch must be at least 1"))
	}
	if *maxRetries < 0 || *maxRetries > 10 {
		return fail(stderr, fmt.Errorf("--max-retries must be between 0 and 10"))
	}
	if !validFailOn(*failOn) {
		return fail(stderr, fmt.Errorf("invalid --fail-on %q", *failOn))
	}
	if _, uerr := siem.ValidateURL(*urlFlag, *insecure); uerr != nil {
		return fail(stderr, uerr)
	}
	if !evidence.IsCaseDir(*caseDir) {
		return fail(stderr, fmt.Errorf("%s is not an AgentIR case directory (missing manifest.json)", *caseDir))
	}
	token, tokenSource, terr := siem.LoadToken(normFormat, *tokenFile)
	if terr != nil {
		return fail(stderr, terr)
	}
	if token == "" && normFormat != "otlp-http" {
		fmt.Fprintf(stderr, "warning: no token provided (use --token-file or %s); sending unauthenticated requests\n", siem.EnvName(normFormat))
	}
	var sigmaRules []detect.SigmaRule
	var yaraRules []detect.YaraRule
	if strings.TrimSpace(*rulesDir) != "" {
		r, _, rerr := detect.LoadSigmaRules(*rulesDir)
		if rerr != nil {
			return fail(stderr, fmt.Errorf("load Sigma-lite rules: %w", rerr))
		}
		sigmaRules = r
	}
	if strings.TrimSpace(*yaraFile) != "" {
		r, rerr := detect.LoadYaraRules(*yaraFile)
		if rerr != nil {
			return fail(stderr, fmt.Errorf("load YARA-lite rules: %w", rerr))
		}
		yaraRules = r
	}
	events, _, _, _, _, err := analyzeTarget([]string{*caseDir}, trace.FormatAuto, *noRedact, 8*1024, 64*1024*1024)
	if err != nil {
		return fail(stderr, err)
	}
	findings := detect.Analyze(events)
	if len(sigmaRules) > 0 {
		findings = detect.Finalize(append(findings, detect.EvaluateSigma(sigmaRules, events)...))
	}
	if len(yaraRules) > 0 {
		yf, _, yerr := runYaraOnCase(*caseDir, yaraRules)
		if yerr != nil {
			return fail(stderr, yerr)
		}
		findings = detect.Finalize(append(findings, yf...))
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	sum, serr := siem.Ship(ctx, events, findings, siem.Options{
		CaseDir: filepath.ToSlash(*caseDir), Format: normFormat, URL: *urlFlag, Token: token, TokenSource: tokenSource,
		BatchSize: *batch, MaxRetries: *maxRetries, DryRun: *dryRun, Insecure: *insecure,
		Version: version.Version, Host: *hostFlag, Index: *index,
	})
	if *asJSON {
		b, _ := json.MarshalIndent(sum, "", "  ")
		fmt.Fprintln(stdout, string(b))
	} else {
		fmt.Fprintf(stdout, "SIEM ship: %s\n", sum.Status)
		fmt.Fprintf(stdout, "Format:    %s\n", sum.Format)
		fmt.Fprintf(stdout, "Endpoint:  %s\n", sum.URL)
		fmt.Fprintf(stdout, "Events:    %d   Findings: %d\n", sum.Events, sum.Findings)
		fmt.Fprintf(stdout, "Batches:   %d (batch size %d, %d bytes, %d request(s), %d retry(ies))\n", sum.Batches, sum.BatchSize, sum.Bytes, sum.Requests, sum.Retries)
		fmt.Fprintf(stdout, "Token:     %s\n", tokenStatus(sum.TokenProvided, sum.TokenSource))
		if sum.DryRun {
			fmt.Fprintln(stdout, "Dry run: no network requests were made.")
		}
	}
	if serr != nil {
		fmt.Fprintf(stderr, "agentir: ship failed: %v\n", serr)
		return exitError
	}
	if *dryRun {
		return exitOK
	}
	for _, f := range findings {
		if detect.MeetsThreshold(f.Severity, *failOn) {
			return exitFindings
		}
	}
	return exitOK
}

func tokenStatus(provided bool, source string) string {
	if !provided {
		return "none"
	}
	if source == "" {
		return "provided"
	}
	return "provided (" + source + ")"
}
