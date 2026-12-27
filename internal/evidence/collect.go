package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// CollectOptions controls read-only evidence collection.
type CollectOptions struct {
	CaseDir      string
	Home         string
	Sources      []string
	IncludeRaw   bool
	MaxFileBytes int64
	MaxFiles     int
	Now          func() time.Time
	Actor        string
	// SignKey optionally signs the custody log with this Ed25519 private key
	// PEM at collection time (writes custody.jsonl.sig). Additive, v0.7.0.
	SignKey string
}

// CollectResult reports what was collected.
type CollectResult struct {
	Manifest       Manifest
	Warnings       []string
	CaseDir        string
	EvidenceDir    string
	CustodySig     *CustodySignature
	CustodyChain   string
	CustodyEntries int
}

type knownPath struct {
	rel        string
	harness    string
	category   string
	includeRaw bool
}

var knownPaths = []knownPath{
	{rel: ".claude/projects", harness: "claude", category: "session"},
	{rel: ".claude/history.jsonl", harness: "claude", category: "session"},
	{rel: ".claude/settings.json", harness: "claude", category: "config"},
	{rel: ".claude/settings.local.json", harness: "claude", category: "config"},
	{rel: ".claude.json", harness: "claude", category: "config"},
	{rel: ".codex/sessions", harness: "codex", category: "session"},
	{rel: ".codex/history.jsonl", harness: "codex", category: "session"},
	{rel: ".codex/config.toml", harness: "codex", category: "config"},
	{rel: ".local/share/opencode/storage", harness: "opencode", category: "session"},
	{rel: ".config/opencode", harness: "opencode", category: "config"},
	{rel: ".gemini/sessions", harness: "gemini", category: "session"},
	{rel: ".gemini/settings.json", harness: "gemini", category: "config"},
	{rel: ".cursor/state.vscdb", harness: "cursor", category: "raw", includeRaw: true},
	{rel: ".cursor/state.vscdb.backup", harness: "cursor", category: "raw", includeRaw: true},
	{rel: ".cursor/logs", harness: "cursor", category: "raw", includeRaw: true},
	{rel: ".cursor/cli.json", harness: "cursor", category: "raw", includeRaw: true},
	// GitHub Copilot CLI session-state (events.jsonl) and common Copilot agent logs.
	{rel: ".copilot/session-state", harness: "copilot", category: "session"},
	{rel: ".copilot/history-session-state", harness: "copilot", category: "session"},
	{rel: ".copilot/logs", harness: "copilot", category: "raw", includeRaw: true},
	// Windows PowerShell PSReadLine command history (Windows PowerShell 5.x and PowerShell 7+).
	{rel: "AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt", harness: "powershell", category: "session"},
	{rel: "AppData/Roaming/Microsoft/PowerShell/PSReadLine/ConsoleHost_history.txt", harness: "powershell", category: "session"},
}

type candidate struct {
	src         string
	evidenceRel string
	harness     string
	category    string
}

func slug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	dash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			b.WriteRune(r)
			dash = false
		} else {
			dash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "artifact"
	}
	return out
}

func guessHarness(path string) string {
	p := strings.ToLower(filepath.ToSlash(path))
	switch {
	case strings.Contains(p, "/.claude/") || strings.HasSuffix(p, "/.claude.json"):
		return "claude"
	case strings.Contains(p, "/.codex/"):
		return "codex"
	case strings.Contains(p, "/opencode/"):
		return "opencode"
	case strings.Contains(p, "/.gemini/"):
		return "gemini"
	case strings.Contains(p, "/.cursor/"):
		return "cursor"
	case strings.Contains(p, "/.copilot/") || strings.Contains(strings.ToLower(p), "copilot"):
		return "copilot"
	case strings.Contains(p, "consolehost_history.txt") || strings.Contains(p, "psreadline"):
		return "powershell"
	case strings.Contains(p, "/winevt/") || strings.Contains(p, "winevent") || strings.Contains(p, "winlog") || strings.Contains(p, "eventlog") || strings.Contains(p, "wevtutil"):
		return "winevent"
	default:
		return ""
	}
}

func sanitizeComponent(s string) string {
	if s == "" || s == "." || s == ".." {
		return "_"
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '.' || r == '_' || r == '-' || r == '@' || r == '+':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), ".")
	if out == "" {
		return "_"
	}
	return out
}

// SanitizeEvidenceRel normalizes a proposed evidence-relative path.
func SanitizeEvidenceRel(rel string) string {
	rel = strings.ReplaceAll(rel, "\\", "/")
	parts := strings.Split(rel, "/")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		out = append(out, sanitizeComponent(p))
	}
	if len(out) == 0 {
		return "artifact"
	}
	return strings.Join(out, "/")
}

func uniqueRel(rel string, seen map[string]bool) string {
	if !seen[rel] {
		seen[rel] = true
		return rel
	}
	dir, base := filepath.ToSlash(filepath.Dir(rel)), filepath.Base(rel)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	for i := 2; ; i++ {
		var cand string
		if dir == "." {
			cand = fmt.Sprintf("%s-%d%s", stem, i, ext)
		} else {
			cand = fmt.Sprintf("%s/%s-%d%s", dir, stem, i, ext)
		}
		if !seen[cand] {
			seen[cand] = true
			return cand
		}
	}
}

func collectPath(cands *[]candidate, warnings *[]string, srcPath, evidenceRel, harness, category string, opts CollectOptions) {
	info, err := os.Lstat(srcPath)
	if err != nil {
		return
	}
	if info.Mode()&os.ModeSymlink != 0 {
		*warnings = append(*warnings, fmt.Sprintf("%s: skipped symlink", srcPath))
		return
	}
	if !info.IsDir() {
		if !info.Mode().IsRegular() {
			return
		}
		if info.Size() > opts.MaxFileBytes {
			*warnings = append(*warnings, fmt.Sprintf("%s: skipped (%d bytes exceeds %d byte limit)", srcPath, info.Size(), opts.MaxFileBytes))
			return
		}
		*cands = append(*cands, candidate{src: srcPath, evidenceRel: SanitizeEvidenceRel(evidenceRel), harness: harness, category: category})
		return
	}
	_ = filepath.WalkDir(srcPath, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			*warnings = append(*warnings, fmt.Sprintf("%s: %v", p, err))
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			*warnings = append(*warnings, fmt.Sprintf("%s: skipped symlink", p))
			return nil
		}
		fi, err := d.Info()
		if err != nil || !fi.Mode().IsRegular() {
			return nil
		}
		if fi.Size() > opts.MaxFileBytes {
			*warnings = append(*warnings, fmt.Sprintf("%s: skipped (%d bytes exceeds %d byte limit)", p, fi.Size(), opts.MaxFileBytes))
			return nil
		}
		sub, err := filepath.Rel(srcPath, p)
		if err != nil {
			return nil
		}
		sub = filepath.ToSlash(sub)
		rel := evidenceRel + "/" + sub
		if evidenceRel == "" {
			rel = sub
		}
		*cands = append(*cands, candidate{src: p, evidenceRel: SanitizeEvidenceRel(rel), harness: harness, category: category})
		return nil
	})
}

// Collect creates a new case directory and copies artifacts read-only into a
// hashed evidence vault. It refuses to write into a non-empty case directory.
func Collect(opts CollectOptions) (CollectResult, error) {
	if strings.TrimSpace(opts.CaseDir) == "" {
		return CollectResult{}, fmt.Errorf("case directory is required")
	}
	if opts.MaxFileBytes <= 0 {
		opts.MaxFileBytes = 32 * 1024 * 1024
	}
	if opts.MaxFiles <= 0 {
		opts.MaxFiles = 5000
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Actor == "" {
		opts.Actor = "agentir collect"
	}
	if opts.Home == "" && len(opts.Sources) == 0 {
		return CollectResult{}, fmt.Errorf("either --home or at least one --source is required")
	}
	if err := os.MkdirAll(opts.CaseDir, 0o755); err != nil {
		return CollectResult{}, err
	}
	entries, err := os.ReadDir(opts.CaseDir)
	if err != nil {
		return CollectResult{}, err
	}
	if len(entries) > 0 {
		return CollectResult{}, fmt.Errorf("case directory %s is not empty; refusing to overwrite evidence", opts.CaseDir)
	}

	var cands []candidate
	var warnings []string
	if opts.Home != "" {
		for _, kp := range knownPaths {
			if kp.includeRaw && !opts.IncludeRaw {
				continue
			}
			full := filepath.Join(opts.Home, filepath.FromSlash(kp.rel))
			collectPath(&cands, &warnings, full, kp.rel, kp.harness, kp.category, opts)
		}
	}
	for _, src := range opts.Sources {
		info, err := os.Lstat(src)
		if err != nil {
			return CollectResult{}, fmt.Errorf("source %s: %w", src, err)
		}
		base := slug(filepath.Base(filepath.Clean(src)))
		harness := guessHarness(src)
		if info.IsDir() {
			collectPath(&cands, &warnings, src, "external/"+base, harness, "custom", opts)
		} else if info.Mode()&os.ModeSymlink != 0 {
			warnings = append(warnings, fmt.Sprintf("%s: skipped symlink", src))
		} else {
			collectPath(&cands, &warnings, src, "external/"+base+"/"+filepath.Base(src), harness, "custom", opts)
		}
	}
	if len(cands) == 0 {
		return CollectResult{}, fmt.Errorf("no collectible artifacts found%s", func() string {
			if len(warnings) > 0 {
				return " (" + strings.Join(warnings, "; ") + ")"
			}
			return ""
		}())
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].evidenceRel != cands[j].evidenceRel {
			return cands[i].evidenceRel < cands[j].evidenceRel
		}
		return cands[i].src < cands[j].src
	})
	seenRel := map[string]bool{}
	evidenceDir := EvidenceRoot(opts.CaseDir)
	if err := os.MkdirAll(evidenceDir, 0o755); err != nil {
		return CollectResult{}, err
	}
	start := opts.Now().UTC()
	manifest := Manifest{
		Schema:     CaseSchema,
		CreatedAt:  start.Format(time.RFC3339),
		SourceRoot: filepath.ToSlash(opts.Home),
		Tool:       "agentir",
	}
	custody := []CustodyEntry{{
		Seq:    1,
		Time:   start.Format(time.RFC3339),
		Action: "case_created",
		Actor:  opts.Actor,
		Note:   "read-only collection started",
	}}
	seq := 1
	copied := 0
	for _, c := range cands {
		if copied >= opts.MaxFiles {
			warnings = append(warnings, fmt.Sprintf("reached --max-files=%d; remaining artifacts were skipped", opts.MaxFiles))
			break
		}
		rel := uniqueRel(c.evidenceRel, seenRel)
		dest := filepath.Join(evidenceDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return CollectResult{}, err
		}
		sha, size, err := copyAndHash(c.src, dest)
		if err != nil {
			_ = os.Remove(dest)
			warnings = append(warnings, fmt.Sprintf("%s: copy failed: %v", c.src, err))
			continue
		}
		copied++
		aid := fmt.Sprintf("EV-%04d", copied)
		ts := opts.Now().UTC().Format(time.RFC3339)
		manifest.Files = append(manifest.Files, Artifact{
			ID:           aid,
			OriginalPath: filepath.ToSlash(c.src),
			EvidencePath: rel,
			SHA256:       sha,
			Size:         size,
			Harness:      c.harness,
			Category:     c.category,
			CollectedAt:  ts,
		})
		seq++
		custody = append(custody, CustodyEntry{
			Seq:          seq,
			Time:         ts,
			Action:       "artifact_collected",
			ArtifactID:   aid,
			EvidencePath: rel,
			SHA256:       sha,
			Actor:        opts.Actor,
			Note:         c.category + "/" + c.harness,
		})
	}
	if len(manifest.Files) == 0 {
		return CollectResult{}, fmt.Errorf("no artifacts were copied%s", func() string {
			if len(warnings) > 0 {
				return " (" + strings.Join(warnings, "; ") + ")"
			}
			return ""
		}())
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return CollectResult{}, err
	}
	manifestBytes = append(manifestBytes, '\n')
	if err := os.WriteFile(ManifestPath(opts.CaseDir), manifestBytes, 0o644); err != nil {
		return CollectResult{}, err
	}
	seq++
	custody = append(custody, CustodyEntry{
		Seq:    seq,
		Time:   opts.Now().UTC().Format(time.RFC3339),
		Action: "manifest_written",
		Actor:  opts.Actor,
		Note:   fmt.Sprintf("%d artifacts; sha256 manifest", len(manifest.Files)),
	})
	custodyBytes, chainHead, err := MarshalCustody(custody)
	if err != nil {
		return CollectResult{}, err
	}
	if err := os.WriteFile(filepath.Join(opts.CaseDir, CustodyFile), custodyBytes, 0o644); err != nil {
		return CollectResult{}, err
	}
	res := CollectResult{Manifest: manifest, Warnings: warnings, CaseDir: opts.CaseDir, EvidenceDir: evidenceDir, CustodyChain: chainHead, CustodyEntries: len(custody)}
	if strings.TrimSpace(opts.SignKey) != "" {
		sig, err := SignCustody(opts.CaseDir, opts.SignKey, "", opts.Now().UTC())
		if err != nil {
			return CollectResult{}, fmt.Errorf("sign custody log: %w", err)
		}
		res.CustodySig = &sig
	}
	return res, nil
}

func copyAndHash(src, dest string) (string, int64, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", 0, err
	}
	defer in.Close()
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return "", 0, err
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(out, h), in)
	closeErr := out.Close()
	if copyErr != nil {
		return "", n, copyErr
	}
	if closeErr != nil {
		return "", n, closeErr
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
