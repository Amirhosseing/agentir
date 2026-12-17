package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func demoHome() string { return filepath.Join("..", "..", "examples", "demo", "home") }

func fixedNow() time.Time {
	return time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
}

func collectDemo(t *testing.T, caseDir string) CollectResult {
	t.Helper()
	res, err := Collect(CollectOptions{
		CaseDir: caseDir, Home: demoHome(), IncludeRaw: true, Now: fixedNow, Actor: "test-analyst",
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestCollectVerifyTamper(t *testing.T) {
	caseDir := filepath.Join(t.TempDir(), "case")
	res := collectDemo(t, caseDir)
	if len(res.Manifest.Files) != 11 {
		t.Fatalf("artifacts = %d, want 11", len(res.Manifest.Files))
	}
	cats := map[string]int{}
	for _, a := range res.Manifest.Files {
		cats[a.Category]++
		if len(a.SHA256) != 64 || a.Size == 0 || a.ID == "" || a.CollectedAt != "2026-12-17T00:00:00Z" {
			t.Errorf("bad artifact: %+v", a)
		}
		if _, err := SafeEvidenceRel(a.EvidencePath); err != nil {
			t.Errorf("unsafe evidence path %q: %v", a.EvidencePath, err)
		}
	}
	if cats["session"] != 7 || cats["config"] != 3 || cats["raw"] != 1 {
		t.Errorf("categories = %v", cats)
	}
	if len(res.Warnings) != 0 {
		t.Errorf("warnings = %v", res.Warnings)
	}
	// Custody log: case_created + 11 artifacts + manifest_written.
	custody, err := os.ReadFile(filepath.Join(caseDir, CustodyFile))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(custody)), "\n")
	if len(lines) != 13 {
		t.Errorf("custody lines = %d, want 13", len(lines))
	}
	if !strings.Contains(lines[0], `"action":"case_created"`) || !strings.Contains(lines[len(lines)-1], `"action":"manifest_written"`) {
		t.Errorf("custody sequence wrong: first=%s last=%s", lines[0], lines[len(lines)-1])
	}
	// Manifest strict-load.
	m, err := LoadManifest(caseDir)
	if err != nil || len(m.Files) != 11 {
		t.Fatalf("LoadManifest: %v", err)
	}
	// Verify OK.
	ver, err := Verify(caseDir)
	if err != nil || !ver.OK || ver.OKCount != 11 || ver.Failed != 0 {
		t.Fatalf("Verify = %+v, %v", ver, err)
	}

	// Tamper with evidence bytes -> hash mismatch.
	var target Artifact
	for _, a := range res.Manifest.Files {
		if strings.HasSuffix(a.EvidencePath, "session-benign.jsonl") {
			target = a
		}
	}
	p, err := ArtifactPath(caseDir, target)
	if err != nil {
		t.Fatal(err)
	}
	orig, _ := os.ReadFile(p)
	if err := os.WriteFile(p, append(orig, []byte(" ")...), 0o644); err != nil {
		t.Fatal(err)
	}
	ver, _ = Verify(caseDir)
	if ver.OK || ver.Failed != 1 {
		t.Fatalf("tampered verify = %+v, want failed=1", ver)
	}
	// Restore and plant an unlisted file -> unexpected.
	if err := os.WriteFile(p, orig, 0o644); err != nil {
		t.Fatal(err)
	}
	planted := filepath.Join(EvidenceRoot(caseDir), "planted.txt")
	if err := os.WriteFile(planted, []byte("planted"), 0o644); err != nil {
		t.Fatal(err)
	}
	ver, _ = Verify(caseDir)
	if ver.OK || len(ver.Unexpected) != 1 || ver.Unexpected[0] != "planted.txt" {
		t.Fatalf("unexpected-file verify = %+v", ver)
	}
}

func TestCollectRefusesNonEmptyCase(t *testing.T) {
	caseDir := filepath.Join(t.TempDir(), "case")
	if err := os.MkdirAll(caseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caseDir, "existing.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Collect(CollectOptions{CaseDir: caseDir, Home: demoHome(), Now: fixedNow}); err == nil {
		t.Fatal("expected refusal to write into a non-empty case directory")
	}
}

func TestCollectExternalSourceAndEmpty(t *testing.T) {
	srcDir := filepath.Join(t.TempDir(), "exports")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "trace.jsonl"), []byte(`{"type":"command","session_id":"s","cmd":"ls"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	caseDir := filepath.Join(t.TempDir(), "case")
	res, err := Collect(CollectOptions{CaseDir: caseDir, Sources: []string{srcDir}, Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Manifest.Files) != 1 || !strings.HasPrefix(res.Manifest.Files[0].EvidencePath, "external/exports/") || res.Manifest.Files[0].Category != "custom" {
		t.Errorf("external source manifest = %+v", res.Manifest.Files)
	}
	if ver, err := Verify(caseDir); err != nil || !ver.OK {
		t.Errorf("external verify = %+v, %v", ver, err)
	}

	// Empty source dir -> clear error.
	emptyDir := filepath.Join(t.TempDir(), "empty")
	if err := os.MkdirAll(emptyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Collect(CollectOptions{CaseDir: filepath.Join(t.TempDir(), "case2"), Sources: []string{emptyDir}, Now: fixedNow}); err == nil {
		t.Fatal("expected error when no artifacts can be collected")
	}
	// No home and no sources.
	if _, err := Collect(CollectOptions{CaseDir: filepath.Join(t.TempDir(), "case3"), Now: fixedNow}); err == nil {
		t.Fatal("expected error with no home or sources")
	}
}

func TestManifestAndPathSafety(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ManifestFile), []byte(`{"schema":"agentir.case/v1","created_at":"x","files":[{"id":"EV-0001","original_path":"x","evidence_path":"a.txt","sha256":"`+strings.Repeat("a", 64)+`","size":1,"harness":"claude","category":"session","collected_at":"x"}],"bogus":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadManifest(dir); err == nil {
		t.Fatal("expected unknown-field error")
	}
	bad := []string{"", "../etc/passwd", "/etc/passwd", "C:/Windows/win.ini", "a/../../b", ".."}
	for _, p := range bad {
		if _, err := SafeEvidenceRel(p); err == nil {
			t.Errorf("SafeEvidenceRel(%q) should fail", p)
		}
	}
	if got, err := SafeEvidenceRel(`a\b\c.json`); err != nil || got != "a/b/c.json" {
		t.Errorf("SafeEvidenceRel backslash = %q, %v", got, err)
	}
	if got := SanitizeEvidenceRel("../../.claude/projects/a b.jsonl"); strings.Contains(got, "..") || strings.HasPrefix(got, "/") {
		t.Errorf("SanitizeEvidenceRel traversal = %q", got)
	}
	if got := SanitizeEvidenceRel("a/b c/d.jsonl"); got != "a/b_c/d.jsonl" {
		t.Errorf("SanitizeEvidenceRel space = %q", got)
	}
}

func TestHashFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.txt")
	if err := os.WriteFile(p, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("hello"))
	got, size, err := HashFile(p)
	if err != nil || got != hex.EncodeToString(sum[:]) || size != 5 {
		t.Errorf("HashFile = %q, %d, %v", got, size, err)
	}
}
