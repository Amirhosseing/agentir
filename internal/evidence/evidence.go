// Package evidence implements read-only artifact collection into a case vault
// with SHA-256 manifest, append-only custody log and integrity verification.
package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	CaseSchema   = "agentir.case/v1"
	ManifestFile = "manifest.json"
	CustodyFile  = "custody.jsonl"
	EvidenceDir  = "evidence"
)

// Manifest is the case evidence manifest.
type Manifest struct {
	Schema     string     `json:"schema"`
	CreatedAt  string     `json:"created_at"`
	SourceRoot string     `json:"source_root,omitempty"`
	Files      []Artifact `json:"files"`
	Tool       string     `json:"tool,omitempty"`
	// MergedFrom lists the source case directories of a merged case (additive, v0.6.0).
	MergedFrom []string `json:"merged_from,omitempty"`
}

// Artifact is one hashed evidence file inside the vault.
type Artifact struct {
	ID           string `json:"id"`
	OriginalPath string `json:"original_path"`
	EvidencePath string `json:"evidence_path"`
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
	Harness      string `json:"harness"`
	Category     string `json:"category"`
	CollectedAt  string `json:"collected_at"`
	// Provenance fields for artifacts copied by `agentir merge` (additive, v0.6.0).
	SourceCase       string   `json:"source_case,omitempty"`
	SourceArtifactID string   `json:"source_artifact_id,omitempty"`
	MergedFrom       []string `json:"merged_from,omitempty"`
}

// CustodyEntry is one line in the append-only custody log. Since v0.7.0 each
// entry is linked to the previous one with PrevHash/Hash (additive fields;
// legacy logs without them are reported as "unchained").
type CustodyEntry struct {
	Seq          int    `json:"seq"`
	Time         string `json:"time"`
	Action       string `json:"action"`
	ArtifactID   string `json:"artifact_id,omitempty"`
	EvidencePath string `json:"evidence_path,omitempty"`
	SHA256       string `json:"sha256,omitempty"`
	Actor        string `json:"actor,omitempty"`
	Note         string `json:"note,omitempty"`
	PrevHash     string `json:"prev_hash,omitempty"`
	Hash         string `json:"hash,omitempty"`
}

// ManifestPath returns <caseDir>/manifest.json.
func ManifestPath(caseDir string) string { return filepath.Join(caseDir, ManifestFile) }

// EvidenceRoot returns <caseDir>/evidence.
func EvidenceRoot(caseDir string) string { return filepath.Join(caseDir, EvidenceDir) }

// IsCaseDir reports whether path looks like an AgentIR case directory.
func IsCaseDir(path string) bool {
	info, err := os.Stat(ManifestPath(path))
	return err == nil && !info.IsDir()
}

// HashFile returns the hex SHA-256 and byte size of a file.
func HashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// LoadManifest reads and validates <caseDir>/manifest.json.
func LoadManifest(caseDir string) (Manifest, error) {
	data, err := os.ReadFile(ManifestPath(caseDir))
	if err != nil {
		return Manifest{}, err
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("parse manifest: %w", err)
	}
	if dec.More() {
		return Manifest{}, fmt.Errorf("parse manifest: unexpected trailing data")
	}
	if m.Schema != CaseSchema {
		return Manifest{}, fmt.Errorf("unsupported manifest schema %q (want %q)", m.Schema, CaseSchema)
	}
	if len(m.Files) == 0 {
		return Manifest{}, fmt.Errorf("manifest has no artifacts")
	}
	ids := map[string]bool{}
	paths := map[string]bool{}
	for i, a := range m.Files {
		if a.ID == "" {
			return Manifest{}, fmt.Errorf("artifact %d has empty id", i)
		}
		if ids[a.ID] {
			return Manifest{}, fmt.Errorf("duplicate artifact id %s", a.ID)
		}
		ids[a.ID] = true
		if _, err := SafeEvidenceRel(a.EvidencePath); err != nil {
			return Manifest{}, fmt.Errorf("artifact %s: %w", a.ID, err)
		}
		if paths[a.EvidencePath] {
			return Manifest{}, fmt.Errorf("duplicate evidence_path %s", a.EvidencePath)
		}
		paths[a.EvidencePath] = true
		if len(a.SHA256) != 64 {
			return Manifest{}, fmt.Errorf("artifact %s has invalid sha256", a.ID)
		}
	}
	return m, nil
}

// SafeEvidenceRel validates an evidence-relative path and returns it cleaned
// with forward slashes.
func SafeEvidenceRel(rel string) (string, error) {
	rel = strings.TrimSpace(strings.ReplaceAll(rel, "\\", "/"))
	if rel == "" {
		return "", fmt.Errorf("empty evidence path")
	}
	if strings.HasPrefix(rel, "/") || filepath.IsAbs(rel) || strings.Contains(rel, ":") {
		return "", fmt.Errorf("evidence path %q must be relative", rel)
	}
	clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(rel)))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return "", fmt.Errorf("evidence path %q escapes the evidence directory", rel)
	}
	return clean, nil
}

// ArtifactPath returns the absolute or working-directory-relative path to one
// artifact inside the evidence vault.
func ArtifactPath(caseDir string, a Artifact) (string, error) {
	rel, err := SafeEvidenceRel(a.EvidencePath)
	if err != nil {
		return "", err
	}
	return filepath.Join(EvidenceRoot(caseDir), filepath.FromSlash(rel)), nil
}

// ReadArtifact reads one evidence artifact.
func ReadArtifact(caseDir string, a Artifact) ([]byte, error) {
	p, err := ArtifactPath(caseDir, a)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(p)
}
