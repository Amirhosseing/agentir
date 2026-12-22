package evidence

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func collectProbeCase(t *testing.T, caseDir, content string) {
	t.Helper()
	src := filepath.Join(t.TempDir(), "probe-exports")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "probe.jsonl"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Collect(CollectOptions{CaseDir: caseDir, Sources: []string{src}, Now: fixedNow, Actor: "test-analyst"}); err != nil {
		t.Fatal(err)
	}
}

func TestMergeCases(t *testing.T) {
	root := t.TempDir()
	case1 := filepath.Join(root, "machine-a")
	case2 := filepath.Join(root, "machine-b")
	case3 := filepath.Join(root, "machine-c")
	collectDemo(t, case1)
	collectDemo(t, case2)
	collectProbeCase(t, case3, `{"type":"command","session_id":"probe-1","cmd":"echo probe"}`+"\n")

	mergeTime := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	out := filepath.Join(root, "merged")
	res, err := Merge(MergeOptions{
		CaseDir: out,
		Sources: []string{case3, case1, case2},
		Now:     func() time.Time { return mergeTime },
		Actor:   "merge-test",
	})
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	if res.SourceCount != 3 || len(res.Manifest.Files) != 12 || res.Duplicates != 11 || res.Artifacts != 12 {
		t.Fatalf("merge result = sources:%d files:%d dups:%d artifacts:%d", res.SourceCount, len(res.Manifest.Files), res.Duplicates, res.Artifacts)
	}
	if res.Manifest.Schema != CaseSchema || res.Manifest.CreatedAt != "2026-12-22T12:00:00Z" || len(res.Manifest.MergedFrom) != 3 {
		t.Errorf("merged manifest header = %+v", res.Manifest)
	}
	// Verify merged vault integrity: every artifact hash matches and no unlisted files exist.
	ver, err := Verify(out)
	if err != nil || !ver.OK || ver.OKCount != 12 || ver.Failed != 0 || len(ver.Unexpected) != 0 {
		t.Fatalf("Verify(merged) = %+v, %v", ver, err)
	}
	m, err := LoadManifest(out)
	if err != nil {
		t.Fatalf("LoadManifest(merged): %v", err)
	}
	// Source manifests must still verify untouched.
	for _, src := range []string{case1, case2, case3} {
		if v, err := Verify(src); err != nil || !v.OK {
			t.Errorf("source %s verify = %+v, %v", src, v, err)
		}
	}
	// Artifact ordering is deterministic by merged evidence path; IDs follow.
	prev := ""
	probeCount := 0
	var probe Artifact
	for i, a := range m.Files {
		if a.ID != "EV-"+pad4(i+1) {
			t.Errorf("artifact %d id = %q", i, a.ID)
		}
		if a.EvidencePath <= prev {
			t.Errorf("evidence paths not sorted: %q after %q", a.EvidencePath, prev)
		}
		prev = a.EvidencePath
		if a.SourceCase == "" || a.SourceArtifactID == "" {
			t.Errorf("missing provenance: %+v", a)
		}
		if !strings.HasPrefix(a.EvidencePath, slug(filepath.Base(a.SourceCase))+"-") {
			t.Errorf("evidence path %q not namespaced by source label", a.EvidencePath)
		}
		if a.CollectedAt != "2026-12-22T12:00:00Z" {
			t.Errorf("collected_at = %q", a.CollectedAt)
		}
		if strings.HasSuffix(a.EvidencePath, "/probe.jsonl") {
			probeCount++
			probe = a
		} else {
			if len(a.MergedFrom) != 1 {
				t.Errorf("duplicate artifact %s merged_from = %v, want 1 entry", a.EvidencePath, a.MergedFrom)
			}
		}
	}
	if probeCount != 1 || !strings.Contains(probe.OriginalPath, "probe.jsonl") || probe.Category != "custom" {
		t.Errorf("probe artifact = %+v (count %d)", probe, probeCount)
	}
	// The probe artifact's source hash and size are preserved verbatim.
	srcProbe, err := LoadManifest(case3)
	if err != nil {
		t.Fatal(err)
	}
	if len(srcProbe.Files) != 1 || probe.SHA256 != srcProbe.Files[0].SHA256 || probe.Size != srcProbe.Files[0].Size {
		t.Errorf("probe hash/size not preserved: merged=%+v source=%+v", probe, srcProbe.Files)
	}
	// Duplicate provenance references both source cases ("<case>#<artifact-id>").
	for _, a := range m.Files {
		if strings.HasSuffix(a.EvidencePath, "/probe.jsonl") {
			continue
		}
		if len(a.MergedFrom) != 1 || !strings.Contains(a.MergedFrom[0], "#EV-") {
			t.Errorf("merged_from for %s = %v", a.EvidencePath, a.MergedFrom)
		}
	}
	// Custody log records creation, per-source merge entries, artifacts, dedup and manifest.
	custodyRaw, err := os.ReadFile(filepath.Join(out, CustodyFile))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(custodyRaw)), "\n")
	wantLines := 1 + 3 + 12 + 11 + 1
	if len(lines) != wantLines {
		t.Errorf("custody lines = %d, want %d", len(lines), wantLines)
	}
	actions := map[string]int{}
	for i, line := range lines {
		var c CustodyEntry
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			t.Fatalf("custody line %d invalid: %v", i+1, err)
		}
		if c.Seq != i+1 {
			t.Errorf("custody seq = %d at line %d", c.Seq, i+1)
		}
		if c.Actor != "merge-test" || c.Time != "2026-12-22T12:00:00Z" {
			t.Errorf("custody entry metadata = %+v", c)
		}
		actions[c.Action]++
	}
	if actions["case_created"] != 1 || actions["case_merged"] != 3 || actions["artifact_collected"] != 12 || actions["artifact_deduplicated"] != 11 || actions["manifest_written"] != 1 {
		t.Errorf("custody actions = %v", actions)
	}

	// Same sources in a different argument order produce byte-identical manifest/custody.
	out2 := filepath.Join(root, "merged-reordered")
	if _, err := Merge(MergeOptions{CaseDir: out2, Sources: []string{case2, case3, case1}, Now: func() time.Time { return mergeTime }, Actor: "merge-test"}); err != nil {
		t.Fatalf("Merge reordered: %v", err)
	}
	for _, name := range []string{ManifestFile, CustodyFile} {
		a, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(out2, name))
		if err != nil {
			t.Fatal(err)
		}
		if string(a) != string(b) {
			t.Errorf("%s differs when merge argument order changes", name)
		}
	}
}

func pad4(n int) string {
	if n < 10 {
		return "000" + itoaSmall(n)
	}
	if n < 100 {
		return "00" + itoaSmall(n)
	}
	if n < 1000 {
		return "0" + itoaSmall(n)
	}
	return itoaSmall(n)
}

func itoaSmall(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func TestMergeRejectsBadInputs(t *testing.T) {
	root := t.TempDir()
	case1 := filepath.Join(root, "case1")
	collectDemo(t, case1)

	if _, err := Merge(MergeOptions{Sources: []string{case1}}); err == nil {
		t.Error("missing output case should fail")
	}
	if _, err := Merge(MergeOptions{CaseDir: filepath.Join(root, "out0")}); err == nil {
		t.Error("missing sources should fail")
	}
	if _, err := Merge(MergeOptions{CaseDir: filepath.Join(root, "out0"), Sources: []string{filepath.Join(root, "missing")}}); err == nil {
		t.Error("missing source should fail")
	}
	if _, err := Merge(MergeOptions{CaseDir: filepath.Join(root, "out0"), Sources: []string{case1, case1}}); err == nil || !strings.Contains(err.Error(), "duplicate source") {
		t.Errorf("duplicate source error = %v", err)
	}
	if _, err := Merge(MergeOptions{CaseDir: filepath.Join(root, "out0"), Sources: []string{case1, case1 + string(filepath.Separator)}}); err == nil || !strings.Contains(err.Error(), "duplicate source") {
		t.Errorf("duplicate source with trailing separator error = %v", err)
	}

	// Source that is not a case directory.
	plain := filepath.Join(root, "plain")
	if err := os.MkdirAll(plain, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Merge(MergeOptions{CaseDir: filepath.Join(root, "out0"), Sources: []string{plain}}); err == nil {
		t.Error("non-case source should fail")
	}

	// Non-empty output directory is refused.
	nonEmpty := filepath.Join(root, "nonempty")
	if err := os.MkdirAll(nonEmpty, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nonEmpty, "x"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Merge(MergeOptions{CaseDir: nonEmpty, Sources: []string{case1}}); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Errorf("non-empty output error = %v", err)
	}

	// Output inside a source case is refused.
	if _, err := Merge(MergeOptions{CaseDir: filepath.Join(case1, "nested-out"), Sources: []string{case1}}); err == nil || !strings.Contains(err.Error(), "must not be inside") {
		t.Errorf("nested output error = %v", err)
	}
	if _, err := Merge(MergeOptions{CaseDir: case1, Sources: []string{case1}}); err == nil {
		t.Error("output equal to source should fail")
	}

	// Tampered source case fails integrity verification and writes no output.
	caseTampered := filepath.Join(root, "case-tampered")
	collectDemo(t, caseTampered)
	m, err := LoadManifest(caseTampered)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ArtifactPath(caseTampered, m.Files[0])
	if err != nil {
		t.Fatal(err)
	}
	orig, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, append(orig, []byte("tamper")...), 0o644); err != nil {
		t.Fatal(err)
	}
	outTampered := filepath.Join(root, "out-tampered")
	if _, err := Merge(MergeOptions{CaseDir: outTampered, Sources: []string{case1, caseTampered}}); err == nil || !strings.Contains(err.Error(), "failed integrity verification") {
		t.Errorf("tampered source error = %v", err)
	}
	if _, err := os.Stat(outTampered); err == nil {
		t.Error("tampered merge should not create the output directory")
	}

	// A source with an unlisted evidence file also fails verification.
	caseUnexpected := filepath.Join(root, "case-unexpected")
	collectDemo(t, caseUnexpected)
	if err := os.WriteFile(filepath.Join(EvidenceRoot(caseUnexpected), "planted.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Merge(MergeOptions{CaseDir: filepath.Join(root, "out-unexpected"), Sources: []string{caseUnexpected}}); err == nil || !strings.Contains(err.Error(), "failed integrity verification") {
		t.Errorf("unexpected-file source error = %v", err)
	}
}
