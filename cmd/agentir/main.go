// Command agentir performs offline DFIR collection, integrity verification and
// evidence reconstruction for AI coding agents.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Amirhosseing/agentir/internal/detect"
	"github.com/Amirhosseing/agentir/internal/evidence"
	"github.com/Amirhosseing/agentir/internal/report"
	"github.com/Amirhosseing/agentir/internal/trace"
	"github.com/Amirhosseing/agentir/internal/version"
)

const (
	exitOK       = 0
	exitError    = 1
	exitFindings = 2
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stdout)
		return exitOK
	}
	cmd := strings.ToLower(args[0])
	rest := args[1:]
	switch cmd {
	case "help", "--help", "-h":
		usage(stdout)
		return exitOK
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, "agentir "+version.String())
		return exitOK
	case "collect":
		return cmdCollect(rest, stdout, stderr)
	case "merge":
		return cmdMerge(rest, stdout, stderr)
	case "keygen":
		return cmdKeygen(rest, stdout, stderr)
	case "sign":
		return cmdSign(rest, stdout, stderr)
	case "verify":
		return cmdVerify(rest, stdout, stderr)
	case "analyze":
		return cmdAnalyze(rest, stdout, stderr)
	case "detections":
		return cmdDetections(rest, stdout, stderr)
	case "doctor":
		return cmdDoctor(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "agentir: unknown command %q\n\n", args[0])
		usage(stderr)
		return exitError
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `agentir — offline DFIR and evidence reconstruction for AI coding agents

Usage:
  agentir <command> [flags] [arguments]

Commands:
  collect     Read-only collect agent artifacts into a hashed evidence case
  merge       Merge multiple verified cases from different machines into a new case
  keygen      Generate an Ed25519 key pair for signing case manifests
  sign        Sign a case manifest.json with an Ed25519 private key
  verify      Verify evidence SHA-256 hashes, flag unlisted files and optionally verify a manifest signature
  analyze     Reconstruct a timeline, run detections and render a report
  detections  List built-in forensic detection rules
  doctor      Run an end-to-end self-test against the synthetic demo case
  version     Print version information

Examples:
  # Collect common harness artifacts from a home directory into a new case
  agentir collect --home "$HOME" --case cases/laptop-01

  # Collect explicit export files/directories as external artifacts
  agentir collect --source exports/agent-logs --case cases/export-01

  # Merge cases collected on several machines into one verified case
  agentir merge cases/laptop-01 cases/laptop-02 --case cases/combined

  # Verify integrity, then analyze a verified case (auto-verifies case dirs)
  agentir verify cases/laptop-01
  agentir analyze cases/laptop-01 --out html --output report.html --fail-on high

  # Sign a manifest and verify/analyze with a pinned public key
  agentir keygen --private agentir-private.pem --public agentir-public.pem
  agentir sign cases/laptop-01 --key agentir-private.pem
  agentir verify cases/laptop-01 --public-key agentir-public.pem
  agentir analyze cases/laptop-01 --public-key agentir-public.pem --fail-on high

  # Analyze raw JSON/JSONL exports directly (no case vault)
  agentir analyze exports/agent-logs --out json --fail-on none

  # List rules or run the self-test
  agentir detections
  agentir doctor

Supported harness formats:
  claude (Claude Code JSONL + history), codex (Codex CLI rollout JSONL + history),
  opencode (message exports), gemini (session exports), cursor (state.vscdb SQLite, read-only),
  copilot (Copilot CLI events.jsonl / session exports), otel (OTLP JSON traces/logs with
  gen_ai.*/MCP attributes), powershell (PSReadLine ConsoleHost_history.txt),
  winevent (Windows event log JSON/XML exports), generic (JSON/JSONL aliases)

Exit codes:
  0  success
  1  usage/runtime error, integrity failure, or missing target
  2  analyze findings met the --fail-on threshold
`)
}

// ---------- helpers ----------

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

// parseCommand parses flags and positionals in any order.
func parseCommand(fs *flag.FlagSet, args []string) ([]string, int, error) {
	var flagArgs, positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagArgs = append(flagArgs, a)
			if strings.Contains(a, "=") {
				continue
			}
			name := strings.TrimLeft(a, "-")
			f := fs.Lookup(name)
			if f == nil {
				continue
			}
			if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
				continue
			}
			if i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		positional = append(positional, a)
	}
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, exitOK, err
		}
		return nil, exitError, err
	}
	return positional, -1, nil
}

func fail(stderr io.Writer, err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return exitOK
	}
	fmt.Fprintf(stderr, "agentir: %v\n", err)
	return exitError
}

func writeOutput(path, content string, stdout io.Writer) error {
	if path == "" || path == "-" {
		_, err := io.WriteString(stdout, content)
		return err
	}
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, []byte(content), 0o644)
}

func validFailOn(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "none", "critical", "high", "medium", "low":
		return true
	default:
		return false
	}
}

// ---------- collect ----------

func cmdCollect(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("collect", stderr)
	caseDir := fs.String("case", "", "new case directory to create (required; must be empty or absent)")
	home := fs.String("home", "", "home directory containing known harness artifact paths")
	var sources stringList
	fs.Var(&sources, "source", "extra file or directory to collect as external/custom (repeatable)")
	includeRaw := fs.Bool("include-raw", false, "also collect raw artifacts such as Cursor state.vscdb and logs")
	maxFileBytes := fs.Int64("max-file-bytes", 32*1024*1024, "skip files larger than this many bytes")
	maxFiles := fs.Int("max-files", 5000, "maximum artifacts to collect")
	nowFlag := fs.String("now", "", "fixed RFC3339 timestamp (for reproducible cases/tests)")
	actor := fs.String("actor", "", "custodian name recorded in the custody log")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: agentir collect --case DIR [--home DIR] [--source PATH ...] [flags]")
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
		return fail(stderr, fmt.Errorf("collect takes no positional arguments (got %q); use --case/--home/--source", positional[0]))
	}
	if strings.TrimSpace(*caseDir) == "" {
		fs.Usage()
		return fail(stderr, fmt.Errorf("--case is required"))
	}
	if strings.TrimSpace(*home) == "" && len(sources) == 0 {
		h, err := os.UserHomeDir()
		if err != nil {
			return fail(stderr, fmt.Errorf("cannot determine home directory; pass --home or --source: %w", err))
		}
		*home = h
	}
	var fixedNow func() time.Time
	if strings.TrimSpace(*nowFlag) != "" {
		t, err := time.Parse(time.RFC3339, *nowFlag)
		if err != nil {
			return fail(stderr, fmt.Errorf("invalid --now %q: %w", *nowFlag, err))
		}
		fixedNow = func() time.Time { return t }
	}
	if *actor == "" {
		*actor = "agentir collect"
		if u := os.Getenv("USERNAME"); u != "" {
			*actor = u
		} else if u := os.Getenv("USER"); u != "" {
			*actor = u
		}
	}
	res, err := evidence.Collect(evidence.CollectOptions{
		CaseDir:      *caseDir,
		Home:         *home,
		Sources:      sources,
		IncludeRaw:   *includeRaw,
		MaxFileBytes: *maxFileBytes,
		MaxFiles:     *maxFiles,
		Now:          fixedNow,
		Actor:        *actor,
	})
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "Case collected: %s\n", res.CaseDir)
	fmt.Fprintf(stdout, "Artifacts:      %d\n", len(res.Manifest.Files))
	fmt.Fprintf(stdout, "Evidence:       %s\n", filepath.ToSlash(res.EvidenceDir))
	fmt.Fprintf(stdout, "Manifest:       %s\n", filepath.ToSlash(evidence.ManifestPath(res.CaseDir)))
	fmt.Fprintf(stdout, "Custody log:    %s\n\n", filepath.ToSlash(filepath.Join(res.CaseDir, evidence.CustodyFile)))
	fmt.Fprintf(stdout, "%-7s %-9s %-30s %s\n", "ID", "CATEGORY", "HARNESS", "EVIDENCE PATH")
	for _, a := range res.Manifest.Files {
		fmt.Fprintf(stdout, "%-7s %-9s %-30s %s\n", a.ID, a.Category, emptyDash(a.Harness), a.EvidencePath)
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(stderr, "warning: %s\n", w)
	}
	fmt.Fprintf(stderr, "agentir: collected %d artifact(s) into %s; next: agentir verify %s && agentir analyze %s\n", len(res.Manifest.Files), res.CaseDir, res.CaseDir, res.CaseDir)
	return exitOK
}

// ---------- merge ----------

func cmdMerge(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("merge", stderr)
	caseDir := fs.String("case", "", "new merged case directory to create (required; must be empty or absent)")
	nowFlag := fs.String("now", "", "fixed RFC3339 timestamp (for reproducible cases/tests)")
	actor := fs.String("actor", "", "custodian name recorded in the custody log")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: agentir merge --case OUT [flags] <source-case-dir>...")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if strings.TrimSpace(*caseDir) == "" {
		fs.Usage()
		return fail(stderr, fmt.Errorf("--case is required"))
	}
	if len(positional) == 0 {
		fs.Usage()
		return fail(stderr, fmt.Errorf("at least one source case directory is required"))
	}
	var fixedNow func() time.Time
	if strings.TrimSpace(*nowFlag) != "" {
		t, err := time.Parse(time.RFC3339, *nowFlag)
		if err != nil {
			return fail(stderr, fmt.Errorf("invalid --now %q: %w", *nowFlag, err))
		}
		fixedNow = func() time.Time { return t }
	}
	if *actor == "" {
		*actor = "agentir merge"
		if u := os.Getenv("USERNAME"); u != "" {
			*actor = u
		} else if u := os.Getenv("USER"); u != "" {
			*actor = u
		}
	}
	res, err := evidence.Merge(evidence.MergeOptions{
		CaseDir: *caseDir,
		Sources: positional,
		Now:     fixedNow,
		Actor:   *actor,
	})
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "Case merged:    %s\n", res.CaseDir)
	fmt.Fprintf(stdout, "Source cases:   %d\n", res.SourceCount)
	fmt.Fprintf(stdout, "Artifacts:      %d (%d duplicate(s) deduplicated)\n", len(res.Manifest.Files), res.Duplicates)
	fmt.Fprintf(stdout, "Evidence:       %s\n", filepath.ToSlash(res.EvidenceDir))
	fmt.Fprintf(stdout, "Manifest:       %s\n", filepath.ToSlash(evidence.ManifestPath(res.CaseDir)))
	fmt.Fprintf(stdout, "Custody log:    %s\n\n", filepath.ToSlash(filepath.Join(res.CaseDir, evidence.CustodyFile)))
	fmt.Fprintf(stdout, "%-7s %-9s %-30s %-24s %s\n", "ID", "CATEGORY", "HARNESS", "SOURCE", "EVIDENCE PATH")
	for _, a := range res.Manifest.Files {
		src := emptyDash(a.SourceCase)
		if len(a.MergedFrom) > 0 {
			src += fmt.Sprintf(" (+%d dup)", len(a.MergedFrom))
		}
		fmt.Fprintf(stdout, "%-7s %-9s %-30s %-24s %s\n", a.ID, a.Category, emptyDash(a.Harness), src, a.EvidencePath)
	}
	fmt.Fprintf(stderr, "agentir: merged %d artifact(s) from %d case(s) into %s; next: agentir verify %s && agentir analyze %s\n", len(res.Manifest.Files), res.SourceCount, res.CaseDir, res.CaseDir, res.CaseDir)
	return exitOK
}

func emptyDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// ---------- verify ----------

func cmdKeygen(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("keygen", stderr)
	priv := fs.String("private", "agentir-private.pem", "private key output path (PKCS#8 PEM)")
	pub := fs.String("public", "agentir-public.pem", "public key output path (PKIX PEM)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: agentir keygen [flags]")
		fs.PrintDefaults()
	}
	if _, code, err := parseCommand(fs, args); err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	keyID, err := evidence.GenerateKeypair(*priv, *pub)
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "Key ID: %s\nPrivate key: %s\nPublic key: %s\n", keyID, *priv, *pub)
	return exitOK
}

func cmdSign(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("sign", stderr)
	key := fs.String("key", "", "Ed25519 private key PEM path (required)")
	output := fs.String("output", "", "detached signature output path (default <case-dir>/manifest.json.sig)")
	fs.StringVar(output, "o", "", "detached signature output path (alias for --output)")
	nowFlag := fs.String("now", "", "fixed RFC3339 signing time (default now)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: agentir sign [flags] <case-dir>")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) != 1 {
		fs.Usage()
		return exitError
	}
	if strings.TrimSpace(*key) == "" {
		return fail(stderr, fmt.Errorf("--key is required"))
	}
	now := time.Now().UTC()
	if strings.TrimSpace(*nowFlag) != "" {
		t, err := time.Parse(time.RFC3339, *nowFlag)
		if err != nil {
			return fail(stderr, fmt.Errorf("invalid --now %q (want RFC3339): %w", *nowFlag, err))
		}
		now = t.UTC()
	}
	out := *output
	if out == "" {
		out = evidence.SignaturePath(positional[0])
	}
	sig, err := evidence.SignManifest(positional[0], *key, out, now)
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "Signed manifest for %s with key %s; signature written to %s\n", positional[0], sig.KeyID, out)
	return exitOK
}

func cmdVerify(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("verify", stderr)
	asJSON := fs.Bool("json", false, "emit JSON verification report")
	pubKey := fs.String("public-key", "", "verify manifest signature with this Ed25519 public key")
	sigPath := fs.String("sig", "", "detached signature file (default <case-dir>/manifest.json.sig when --public-key is set)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: agentir verify [flags] <case-dir>")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) != 1 {
		fs.Usage()
		return exitError
	}
	if strings.TrimSpace(*pubKey) == "" && strings.TrimSpace(*sigPath) != "" {
		return fail(stderr, fmt.Errorf("--sig requires --public-key"))
	}
	rep, err := evidence.Verify(positional[0])
	if err != nil {
		return fail(stderr, err)
	}
	if strings.TrimSpace(*pubKey) != "" {
		check := &evidence.SignatureCheck{}
		if sig, serr := evidence.VerifyManifest(positional[0], *pubKey, *sigPath); serr != nil {
			check.Error = serr.Error()
			rep.OK = false
		} else {
			check.Verified = true
			check.KeyID = sig.KeyID
			check.SignedAt = sig.SignedAt
		}
		rep.Signature = check
	}
	if *asJSON {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Fprintln(stdout, string(b))
		if !rep.OK {
			return exitError
		}
		return exitOK
	}
	for _, e := range rep.Entries {
		status := "OK  "
		if !e.OK {
			status = "FAIL"
		}
		fmt.Fprintf(stdout, "%s  %-7s  %s  %s\n", status, e.ID, e.EvidencePath, shortSHA(e.ExpectedSHA))
		if !e.OK {
			fmt.Fprintf(stdout, "      expected %s (%d bytes), got %s (%d bytes) %s\n", e.ExpectedSHA, e.ExpectedSize, emptyDash(e.ActualSHA), e.ActualSize, e.Error)
		}
	}
	for _, u := range rep.Unexpected {
		fmt.Fprintf(stdout, "FAIL  unexpected  %s\n", u)
	}
	if rep.Signature != nil {
		if rep.Signature.Verified {
			fmt.Fprintf(stdout, "Signature: OK (key %s, signed %s)\n", rep.Signature.KeyID, rep.Signature.SignedAt)
		} else {
			fmt.Fprintf(stdout, "Signature: FAIL %s\n", rep.Signature.Error)
		}
	}
	if rep.OK {
		fmt.Fprintf(stdout, "\nOK: %d/%d artifacts verified; no unlisted evidence files\n", rep.OKCount, rep.Files)
		return exitOK
	}
	fmt.Fprintf(stdout, "\nFAIL: %d/%d artifacts verified; %d unexpected file(s)\n", rep.OKCount, rep.Files, len(rep.Unexpected))
	return exitError
}

func isCursorStateVSCDB(a evidence.Artifact) bool {
	base := strings.ToLower(filepath.Base(filepath.ToSlash(a.OriginalPath)))
	return a.Harness == "cursor" && (base == "state.vscdb" || base == "state.vscdb.backup")
}

func shortSHA(s string) string {
	if len(s) > 16 {
		return s[:16] + "…"
	}
	return s
}

// ---------- analysis helpers ----------

func loadCaseAnalysis(caseDir string, opt trace.Options) ([]trace.Event, []string, int, *report.CaseInfo, error) {
	m, err := evidence.LoadManifest(caseDir)
	if err != nil {
		return nil, nil, 0, nil, err
	}
	ver, err := evidence.Verify(caseDir)
	if err != nil {
		return nil, nil, 0, nil, err
	}
	if !ver.OK {
		var details []string
		for _, e := range ver.Entries {
			if !e.OK {
				details = append(details, fmt.Sprintf("%s: %s", e.EvidencePath, emptyDash(e.Error)))
			}
		}
		if len(ver.Unexpected) > 0 {
			details = append(details, "unexpected files: "+strings.Join(ver.Unexpected, ", "))
		}
		return nil, nil, 0, nil, fmt.Errorf("evidence integrity verification failed (%s)", strings.Join(details, "; "))
	}
	info := &report.CaseInfo{CaseDir: filepath.ToSlash(caseDir), Verified: true, Manifest: m}
	var warnings []string
	var sources []trace.Source
	for _, a := range m.Files {
		parse := a.Category == "session" || a.Category == "custom"
		data, err := evidence.ReadArtifact(caseDir, a)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", a.EvidencePath, err))
			continue
		}
		// Cursor state.vscdb is a raw artifact that is parsed read-only; logs and
		// CLI JSON remain preserved-only.
		if !parse && a.Category == "raw" && isCursorStateVSCDB(a) && trace.LooksCursorBytes(data) {
			parse = true
		}
		if !parse {
			warnings = append(warnings, fmt.Sprintf("%s: preserved as %s artifact; not parsed into timeline", a.EvidencePath, a.Category))
			continue
		}
		sources = append(sources, trace.Source{
			EvidencePath: a.EvidencePath,
			OriginalPath: a.OriginalPath,
			Harness:      a.Harness,
			Category:     a.Category,
			Data:         data,
			Parse:        true,
		})
	}
	events, pwarn, redactions := trace.ParseSources(sources, opt)
	warnings = append(warnings, pwarn...)
	return events, warnings, redactions, info, nil
}

func rawAnalysis(targets []string, opt trace.Options, maxFileBytes int64) ([]trace.Event, []string, int, string, error) {
	var files []string
	var warnings []string
	seen := map[string]bool{}
	add := func(p string) {
		clean := filepath.Clean(p)
		key := strings.ToLower(clean)
		if !seen[key] {
			seen[key] = true
			files = append(files, clean)
		}
	}
	for _, target := range targets {
		info, err := os.Stat(target)
		if err != nil {
			return nil, nil, 0, "", err
		}
		if !info.IsDir() {
			add(target)
			continue
		}
		err = filepath.WalkDir(target, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if p != target && strings.HasPrefix(d.Name(), ".") && p != target {
					// Include dotdirs only when the target itself is a dotdir; raw
					// exports usually live in normal directories.
				}
				return nil
			}
			switch strings.ToLower(filepath.Ext(p)) {
			case ".jsonl", ".ndjson", ".json", ".log", ".txt", ".xml":
				add(p)
			case ".vscdb", ".db", ".sqlite", ".sqlite3":
				if trace.IsSQLiteFile(p) {
					add(p)
				}
			}
			return nil
		})
		if err != nil {
			return nil, nil, 0, "", err
		}
	}
	if len(files) == 0 {
		return nil, nil, 0, "", fmt.Errorf("no supported raw telemetry files found (want .jsonl, .ndjson, .json, .log, .txt, .xml or a SQLite state.vscdb)")
	}
	sort.Slice(files, func(i, j int) bool { return strings.ToLower(files[i]) < strings.ToLower(files[j]) })
	var sources []trace.Source
	for _, f := range files {
		info, err := os.Stat(f)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", f, err))
			continue
		}
		if info.Size() > maxFileBytes {
			warnings = append(warnings, fmt.Sprintf("%s: skipped (%d bytes exceeds %d byte limit)", f, info.Size(), maxFileBytes))
			continue
		}
		data, err := os.ReadFile(f)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", f, err))
			continue
		}
		harnessHint := ""
		if trace.LooksCursorBytes(data) {
			harnessHint = trace.FormatCursor
		}
		sources = append(sources, trace.Source{EvidencePath: filepath.ToSlash(f), OriginalPath: filepath.ToSlash(f), Harness: harnessHint, Category: "custom", Data: data, Parse: true})
	}
	if len(sources) == 0 {
		return nil, nil, 0, "", fmt.Errorf("no raw files could be read")
	}
	events, pwarn, redactions := trace.ParseSources(sources, opt)
	warnings = append(warnings, pwarn...)
	return events, warnings, redactions, filepath.ToSlash(strings.Join(targets, ", ")), nil
}

func renderReport(rep report.Report, format string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "text":
		return report.RenderText(rep), nil
	case "json":
		return report.RenderJSON(rep)
	case "jsonl", "ndjson":
		return report.RenderJSONL(rep)
	case "ocsf":
		return report.RenderOCSF(rep)
	case "html":
		return report.RenderHTML(rep)
	case "markdown", "md":
		return report.RenderMarkdown(rep), nil
	default:
		return "", fmt.Errorf("invalid --out %q (want text, json, jsonl, ocsf, html or markdown)", format)
	}
}

// ---------- analyze ----------

func cmdAnalyze(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("analyze", stderr)
	format := fs.String("format", trace.FormatAuto, "input format: auto, claude, codex, opencode, gemini, cursor, copilot, otel, powershell, winevent, generic")
	outFmt := fs.String("out", "text", "output format: text, json, jsonl, ocsf, html, markdown")
	output := fs.String("output", "", "write report to file instead of stdout")
	fs.StringVar(output, "o", "", "write report to file (alias for --output)")
	failOn := fs.String("fail-on", "high", "exit 2 if findings meet this severity: critical, high, medium, low, none")
	pubKey := fs.String("public-key", "", "for case directories: verify manifest signature with this Ed25519 public key before analysis")
	sigPath := fs.String("sig", "", "detached manifest signature file (default <case-dir>/manifest.json.sig when --public-key is set)")
	noRedact := fs.Bool("no-redact", false, "disable secret redaction in report fields (evidence originals are never changed)")
	maxTextBytes := fs.Int("max-text-bytes", 8*1024, "maximum bytes retained per text field")
	maxFileBytes := fs.Int64("max-file-bytes", 64*1024*1024, "skip raw files larger than this many bytes")
	noTimeline := fs.Bool("no-timeline", false, "omit the timeline from the rendered report")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: agentir analyze [flags] <case-dir | raw-path ...>")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) == 0 {
		fs.Usage()
		return exitError
	}
	if strings.TrimSpace(*pubKey) == "" && strings.TrimSpace(*sigPath) != "" {
		return fail(stderr, fmt.Errorf("--sig requires --public-key"))
	}
	if strings.TrimSpace(*pubKey) != "" && !(len(positional) == 1 && evidence.IsCaseDir(positional[0])) {
		return fail(stderr, fmt.Errorf("--public-key requires a collected case directory (raw paths cannot be signed)"))
	}
	f := strings.ToLower(strings.TrimSpace(*format))
	switch f {
	case "", "auto", "claude", "codex", "opencode", "gemini", "cursor", "copilot", "otel", "otlp", "powershell", "pwsh", "psreadline", "winevent", "winlog", "windows-eventlog", "eventlog", "windows", "generic":
	default:
		return fail(stderr, fmt.Errorf("invalid --format %q", *format))
	}
	if !validFailOn(*failOn) {
		return fail(stderr, fmt.Errorf("invalid --fail-on %q", *failOn))
	}
	opt := trace.DefaultOptions()
	opt.Format = f
	if opt.Format == "" {
		opt.Format = trace.FormatAuto
	}
	opt.Redact = !*noRedact
	opt.MaxTextBytes = *maxTextBytes

	var events []trace.Event
	var warnings []string
	var redactions int
	var target string
	var caseInfo *report.CaseInfo
	if len(positional) == 1 && evidence.IsCaseDir(positional[0]) {
		target = filepath.ToSlash(positional[0])
		events, warnings, redactions, caseInfo, err = loadCaseAnalysis(positional[0], opt)
		if err != nil {
			return fail(stderr, err)
		}
	} else {
		events, warnings, redactions, target, err = rawAnalysis(positional, opt, *maxFileBytes)
		if err != nil {
			return fail(stderr, err)
		}
	}
	if strings.TrimSpace(*pubKey) != "" {
		sig, serr := evidence.VerifyManifest(positional[0], *pubKey, *sigPath)
		if serr != nil {
			return fail(stderr, fmt.Errorf("manifest signature verification failed: %w", serr))
		}
		if caseInfo != nil {
			caseInfo.SignatureVerified = true
			sc := sig
			caseInfo.Signature = &sc
		}
	}
	findings := detect.Analyze(events)
	rep := report.Build(report.BuildOptions{
		Version:    version.Version,
		Target:     target,
		Events:     events,
		Findings:   findings,
		Warnings:   warnings,
		Redactions: redactions,
		Case:       caseInfo,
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
		fmt.Fprintf(stderr, "agentir: %d event(s), %d finding(s); report written to %s\n", len(events), len(findings), *output)
	}
	for _, fnd := range findings {
		if detect.MeetsThreshold(fnd.Severity, *failOn) {
			return exitFindings
		}
	}
	return exitOK
}

// ---------- detections ----------

func cmdDetections(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("detections", stderr)
	asJSON := fs.Bool("json", false, "emit JSON")
	output := fs.String("output", "", "write output to file")
	fs.StringVar(output, "o", "", "write output to file (alias)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: agentir detections [flags]")
		fs.PrintDefaults()
	}
	if _, code, err := parseCommand(fs, args); err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	rules := detect.Rules()
	if *asJSON {
		b, _ := json.MarshalIndent(rules, "", "  ")
		if err := writeOutput(*output, string(b)+"\n", stdout); err != nil {
			return fail(stderr, err)
		}
		return exitOK
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%-7s %-9s %s\n", "ID", "SEVERITY", "TITLE")
	for _, r := range rules {
		fmt.Fprintf(&b, "%-7s %-9s %s\n", r.ID, r.Severity, r.Title)
	}
	fmt.Fprintf(&b, "\n%d built-in forensic detections\n", len(rules))
	if err := writeOutput(*output, b.String(), stdout); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

// ---------- doctor ----------

func cmdDoctor(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("doctor", stderr)
	demo := fs.String("demo", filepath.Join("examples", "demo", "home"), "synthetic demo home directory")
	nowFlag := fs.String("now", "2026-12-17T00:00:00Z", "fixed collection timestamp")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: agentir doctor [flags]")
		fs.PrintDefaults()
	}
	if _, code, err := parseCommand(fs, args); err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if info, err := os.Stat(*demo); err != nil || !info.IsDir() {
		fmt.Fprintf(stdout, "FAIL demo directory: %s not found (run from repo root or pass --demo)\n", *demo)
		return exitError
	}
	t, err := time.Parse(time.RFC3339, *nowFlag)
	if err != nil {
		return fail(stderr, fmt.Errorf("invalid --now: %w", err))
	}
	tmp, err := os.MkdirTemp("", "agentir-doctor-*")
	if err != nil {
		return fail(stderr, err)
	}
	defer os.RemoveAll(tmp)
	caseDir := filepath.Join(tmp, "case")
	_, err = evidence.Collect(evidence.CollectOptions{
		CaseDir: caseDir, Home: *demo, IncludeRaw: true, Now: func() time.Time { return t }, Actor: "agentir doctor",
	})
	if err != nil {
		fmt.Fprintf(stdout, "FAIL collect: %v\n", err)
		return exitError
	}
	opt := trace.DefaultOptions()
	events, warnings, redactions, info, err := loadCaseAnalysis(caseDir, opt)
	if err != nil {
		fmt.Fprintf(stdout, "FAIL case analysis: %v\n", err)
		return exitError
	}
	findings := detect.Analyze(events)
	rules := detect.Rules()
	counts := map[string]int{}
	for _, f := range findings {
		counts[f.RuleID]++
	}
	fmt.Fprintf(stdout, "demo:        %s\n", *demo)
	fmt.Fprintf(stdout, "artifacts:   %d collected, verified=%v\n", len(info.Manifest.Files), info.Verified)
	fmt.Fprintf(stdout, "timeline:    %d events, %d sessions, %d redactions, %d warning(s)\n", len(events), len(uniqueSessions(events)), redactions, len(warnings))
	fmt.Fprintf(stdout, "findings:    %d total (critical %d, high %d, medium %d, low %d)\n", len(findings), countSev(findings, "critical"), countSev(findings, "high"), countSev(findings, "medium"), countSev(findings, "low"))
	covered := 0
	for _, r := range rules {
		if counts[r.ID] > 0 {
			covered++
		}
		fmt.Fprintf(stdout, "  %-6s %-8s findings=%-3d %s\n", r.ID, r.Severity, counts[r.ID], r.Title)
	}
	fmt.Fprintf(stdout, "detection coverage on demo: %d/%d\n", covered, len(rules))
	benignFindings := 0
	benignPresent := false
	for _, ev := range events {
		if ev.SessionID == "claude-benign-001" {
			benignPresent = true
		}
	}
	for _, f := range findings {
		if f.SessionID == "claude-benign-001" {
			benignFindings++
		}
	}
	if benignPresent {
		fmt.Fprintf(stdout, "benign session findings: %d (want 0)\n", benignFindings)
	}
	if covered != len(rules) || (benignPresent && benignFindings != 0) {
		fmt.Fprintln(stdout, "status:      FAIL")
		return exitError
	}
	fmt.Fprintln(stdout, "status:      OK")
	return exitOK
}

func uniqueSessions(events []trace.Event) []string {
	seen := map[string]bool{}
	var out []string
	for _, ev := range events {
		if ev.SessionID != "" && !seen[ev.SessionID] {
			seen[ev.SessionID] = true
			out = append(out, ev.SessionID)
		}
	}
	return out
}

func countSev(findings []detect.Finding, sev string) int {
	n := 0
	for _, f := range findings {
		if f.Severity == sev {
			n++
		}
	}
	return n
}
