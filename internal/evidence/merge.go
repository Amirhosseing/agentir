package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// MergeOptions controls merging several verified cases into a new case.
type MergeOptions struct {
	CaseDir string
	Sources []string
	Now     func() time.Time
	Actor   string
	// SignKey optionally signs the new merged case's custody log with this
	// Ed25519 private key PEM (writes custody.jsonl.sig). Additive, v0.7.0.
	SignKey string
}

// MergeResult reports what a merge produced.
type MergeResult struct {
	Manifest       Manifest
	Warnings       []string
	CaseDir        string
	EvidenceDir    string
	SourceCases    []string
	Artifacts      int
	Duplicates     int
	SourceCount    int
	CustodySig     *CustodySignature
	CustodyChain   string
	CustodyEntries int
}

type mergeSource struct {
	dir         string
	canonical   string
	manifest    Manifest
	label       string
	manifestSHA string
}

type mergeCandidate struct {
	srcIdx    int
	artifact  Artifact
	mergedRel string
}

// Merge verifies each source case, copies its evidence into a new case under a
// deterministic per-source namespace, preserves SHA-256 hashes and provenance
// fields, deduplicates byte-identical artifacts, and writes manifest.json and
// custody.jsonl. The output directory must be absent or empty.
func Merge(opts MergeOptions) (MergeResult, error) {
	if strings.TrimSpace(opts.CaseDir) == "" {
		return MergeResult{}, fmt.Errorf("case directory is required")
	}
	if len(opts.Sources) == 0 {
		return MergeResult{}, fmt.Errorf("at least one source case is required")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Actor == "" {
		opts.Actor = "agentir merge"
	}
	outAbs, err := filepath.Abs(opts.CaseDir)
	if err != nil {
		return MergeResult{}, err
	}
	if info, err := os.Stat(opts.CaseDir); err == nil {
		if !info.IsDir() {
			return MergeResult{}, fmt.Errorf("output case path %s is not a directory", opts.CaseDir)
		}
		entries, err := os.ReadDir(opts.CaseDir)
		if err != nil {
			return MergeResult{}, err
		}
		if len(entries) > 0 {
			return MergeResult{}, fmt.Errorf("case directory %s is not empty; refusing to overwrite evidence", opts.CaseDir)
		}
	} else if !os.IsNotExist(err) {
		return MergeResult{}, err
	}

	seenSrc := map[string]bool{}
	var sources []mergeSource
	for _, raw := range opts.Sources {
		if strings.TrimSpace(raw) == "" {
			return MergeResult{}, fmt.Errorf("empty source case path")
		}
		dir := filepath.Clean(raw)
		abs, err := filepath.Abs(dir)
		if err != nil {
			return MergeResult{}, err
		}
		info, err := os.Stat(dir)
		if err != nil {
			return MergeResult{}, fmt.Errorf("source case %s: %w", raw, err)
		}
		if !info.IsDir() {
			return MergeResult{}, fmt.Errorf("source case %s is not a directory", raw)
		}
		if !IsCaseDir(dir) {
			return MergeResult{}, fmt.Errorf("source %s is not an AgentIR case directory (missing %s)", raw, ManifestFile)
		}
		m, err := LoadManifest(dir)
		if err != nil {
			return MergeResult{}, fmt.Errorf("source case %s: %w", raw, err)
		}
		ver, err := Verify(dir)
		if err != nil {
			return MergeResult{}, fmt.Errorf("source case %s: %w", raw, err)
		}
		if !ver.OK {
			var details []string
			for _, e := range ver.Entries {
				if !e.OK {
					details = append(details, fmt.Sprintf("%s: %s", e.EvidencePath, emptyDashStr(e.Error)))
				}
			}
			if len(ver.Unexpected) > 0 {
				details = append(details, "unexpected files: "+strings.Join(ver.Unexpected, ", "))
			}
			return MergeResult{}, fmt.Errorf("source case %s failed integrity verification (%s)", raw, strings.Join(details, "; "))
		}
		key := strings.ToLower(filepath.Clean(abs))
		if seenSrc[key] {
			return MergeResult{}, fmt.Errorf("duplicate source case %s", raw)
		}
		seenSrc[key] = true
		if rel, err := filepath.Rel(abs, outAbs); err == nil {
			if rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
				return MergeResult{}, fmt.Errorf("output case %s must not be inside source case %s", opts.CaseDir, raw)
			}
		}
		canonical := filepath.ToSlash(filepath.Clean(raw))
		manifestBytes, err := os.ReadFile(ManifestPath(dir))
		if err != nil {
			return MergeResult{}, err
		}
		sum := sha256.Sum256(manifestBytes)
		sources = append(sources, mergeSource{
			dir:         dir,
			canonical:   canonical,
			manifest:    m,
			manifestSHA: hex.EncodeToString(sum[:]),
		})
	}
	sort.SliceStable(sources, func(i, j int) bool {
		if sources[i].canonical != sources[j].canonical {
			return sources[i].canonical < sources[j].canonical
		}
		return sources[i].dir < sources[j].dir
	})
	labelSeen := map[string]bool{}
	for i := range sources {
		base := slug(filepath.Base(filepath.Clean(sources[i].dir)))
		h := sha256.Sum256([]byte(sources[i].canonical))
		label := base + "-" + hex.EncodeToString(h[:3])
		for n := 2; labelSeen[label]; n++ {
			label = fmt.Sprintf("%s-%s-%d", base, hex.EncodeToString(h[:3]), n)
		}
		labelSeen[label] = true
		sources[i].label = label
	}

	var cands []mergeCandidate
	for si, src := range sources {
		files := append([]Artifact(nil), src.manifest.Files...)
		sort.SliceStable(files, func(i, j int) bool {
			if files[i].EvidencePath != files[j].EvidencePath {
				return files[i].EvidencePath < files[j].EvidencePath
			}
			return files[i].ID < files[j].ID
		})
		for _, a := range files {
			rel, err := SafeEvidenceRel(src.label + "/" + a.EvidencePath)
			if err != nil {
				return MergeResult{}, fmt.Errorf("source case %s artifact %s: %w", src.canonical, a.ID, err)
			}
			cands = append(cands, mergeCandidate{srcIdx: si, artifact: a, mergedRel: rel})
		}
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].mergedRel != cands[j].mergedRel {
			return cands[i].mergedRel < cands[j].mergedRel
		}
		if sources[cands[i].srcIdx].canonical != sources[cands[j].srcIdx].canonical {
			return sources[cands[i].srcIdx].canonical < sources[cands[j].srcIdx].canonical
		}
		return cands[i].artifact.ID < cands[j].artifact.ID
	})

	if err := os.MkdirAll(opts.CaseDir, 0o755); err != nil {
		return MergeResult{}, err
	}
	entries, err := os.ReadDir(opts.CaseDir)
	if err != nil {
		return MergeResult{}, err
	}
	if len(entries) > 0 {
		return MergeResult{}, fmt.Errorf("case directory %s is not empty; refusing to overwrite evidence", opts.CaseDir)
	}
	evidenceDir := EvidenceRoot(opts.CaseDir)
	if err := os.MkdirAll(evidenceDir, 0o755); err != nil {
		return MergeResult{}, err
	}
	start := opts.Now().UTC()
	ts := start.Format(time.RFC3339)
	var mergedFrom []string
	for _, src := range sources {
		mergedFrom = append(mergedFrom, src.canonical)
	}
	manifest := Manifest{
		Schema:     CaseSchema,
		CreatedAt:  ts,
		Tool:       "agentir",
		MergedFrom: mergedFrom,
	}
	custody := []CustodyEntry{{
		Seq:    1,
		Time:   ts,
		Action: "case_created",
		Actor:  opts.Actor,
		Note:   fmt.Sprintf("merged case created from %d source case(s)", len(sources)),
	}}
	seq := 1
	for _, src := range sources {
		seq++
		custody = append(custody, CustodyEntry{
			Seq:    seq,
			Time:   ts,
			Action: "case_merged",
			SHA256: src.manifestSHA,
			Actor:  opts.Actor,
			Note:   fmt.Sprintf("%s (%d artifacts)", src.canonical, len(src.manifest.Files)),
		})
	}

	byContent := map[string]int{}
	duplicates := 0
	for _, cand := range cands {
		src := sources[cand.srcIdx]
		key := strings.ToLower(cand.artifact.SHA256) + "|" + strconv.FormatInt(cand.artifact.Size, 10)
		if idx, ok := byContent[key]; ok {
			ref := fmt.Sprintf("%s#%s", src.canonical, cand.artifact.ID)
			manifest.Files[idx].MergedFrom = append(manifest.Files[idx].MergedFrom, ref)
			duplicates++
			seq++
			custody = append(custody, CustodyEntry{
				Seq:          seq,
				Time:         ts,
				Action:       "artifact_deduplicated",
				ArtifactID:   manifest.Files[idx].ID,
				EvidencePath: manifest.Files[idx].EvidencePath,
				SHA256:       cand.artifact.SHA256,
				Actor:        opts.Actor,
				Note:         "duplicate of " + ref,
			})
			continue
		}
		srcPath, err := ArtifactPath(src.dir, cand.artifact)
		if err != nil {
			return MergeResult{}, fmt.Errorf("source case %s artifact %s: %w", src.canonical, cand.artifact.ID, err)
		}
		dest := filepath.Join(evidenceDir, filepath.FromSlash(cand.mergedRel))
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return MergeResult{}, err
		}
		sha, size, err := copyAndHash(srcPath, dest)
		if err != nil {
			_ = os.Remove(dest)
			return MergeResult{}, fmt.Errorf("copy %s#%s: %w", src.canonical, cand.artifact.ID, err)
		}
		if !strings.EqualFold(sha, cand.artifact.SHA256) || size != cand.artifact.Size {
			_ = os.Remove(dest)
			return MergeResult{}, fmt.Errorf("source case %s artifact %s changed during merge (hash/size mismatch)", src.canonical, cand.artifact.ID)
		}
		aid := fmt.Sprintf("EV-%04d", len(manifest.Files)+1)
		manifest.Files = append(manifest.Files, Artifact{
			ID:               aid,
			OriginalPath:     cand.artifact.OriginalPath,
			EvidencePath:     cand.mergedRel,
			SHA256:           cand.artifact.SHA256,
			Size:             cand.artifact.Size,
			Harness:          cand.artifact.Harness,
			Category:         cand.artifact.Category,
			CollectedAt:      ts,
			SourceCase:       src.canonical,
			SourceArtifactID: cand.artifact.ID,
		})
		byContent[key] = len(manifest.Files) - 1
		seq++
		custody = append(custody, CustodyEntry{
			Seq:          seq,
			Time:         ts,
			Action:       "artifact_collected",
			ArtifactID:   aid,
			EvidencePath: cand.mergedRel,
			SHA256:       cand.artifact.SHA256,
			Actor:        opts.Actor,
			Note:         fmt.Sprintf("%s/%s from %s#%s", cand.artifact.Category, cand.artifact.Harness, src.canonical, cand.artifact.ID),
		})
	}
	if len(manifest.Files) == 0 {
		return MergeResult{}, fmt.Errorf("no artifacts were merged")
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return MergeResult{}, err
	}
	manifestBytes = append(manifestBytes, '\n')
	if err := os.WriteFile(ManifestPath(opts.CaseDir), manifestBytes, 0o644); err != nil {
		return MergeResult{}, err
	}
	seq++
	custody = append(custody, CustodyEntry{
		Seq:    seq,
		Time:   ts,
		Action: "manifest_written",
		Actor:  opts.Actor,
		Note:   fmt.Sprintf("%d artifacts from %d cases (%d duplicate(s) deduplicated); sha256 manifest", len(manifest.Files), len(sources), duplicates),
	})
	custodyBytes, chainHead, err := MarshalCustody(custody)
	if err != nil {
		return MergeResult{}, err
	}
	if err := os.WriteFile(filepath.Join(opts.CaseDir, CustodyFile), custodyBytes, 0o644); err != nil {
		return MergeResult{}, err
	}
	res := MergeResult{
		Manifest:       manifest,
		CaseDir:        opts.CaseDir,
		EvidenceDir:    evidenceDir,
		SourceCases:    mergedFrom,
		Artifacts:      len(manifest.Files),
		Duplicates:     duplicates,
		SourceCount:    len(sources),
		CustodyChain:   chainHead,
		CustodyEntries: len(custody),
	}
	if strings.TrimSpace(opts.SignKey) != "" {
		sig, err := SignCustody(opts.CaseDir, opts.SignKey, "", opts.Now().UTC())
		if err != nil {
			return MergeResult{}, fmt.Errorf("sign custody log: %w", err)
		}
		res.CustodySig = &sig
	}
	return res, nil
}

func emptyDashStr(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
