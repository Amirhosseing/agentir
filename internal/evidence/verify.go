package evidence

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
)

// VerificationEntry is the integrity result for one manifest artifact.
type VerificationEntry struct {
	ID           string `json:"id"`
	EvidencePath string `json:"evidence_path"`
	ExpectedSHA  string `json:"expected_sha256"`
	ActualSHA    string `json:"actual_sha256,omitempty"`
	ExpectedSize int64  `json:"expected_size"`
	ActualSize   int64  `json:"actual_size"`
	OK           bool   `json:"ok"`
	Error        string `json:"error,omitempty"`
}

// SignatureCheck is the optional manifest signature verification result.
type SignatureCheck struct {
	Verified bool   `json:"verified"`
	KeyID    string `json:"key_id,omitempty"`
	SignedAt string `json:"signed_at,omitempty"`
	Error    string `json:"error,omitempty"`
}

// VerificationReport is the result of verifying a case vault.
type VerificationReport struct {
	Schema     string              `json:"schema"`
	Files      int                 `json:"files"`
	OKCount    int                 `json:"verified"`
	Failed     int                 `json:"failed"`
	OK         bool                `json:"ok"`
	Entries    []VerificationEntry `json:"entries"`
	Unexpected []string            `json:"unexpected_files,omitempty"`
	Signature  *SignatureCheck     `json:"signature,omitempty"`
}

// Verify checks every manifest artifact's SHA-256 and size and flags extra
// files inside the evidence directory that are not listed in the manifest.
func Verify(caseDir string) (VerificationReport, error) {
	m, err := LoadManifest(caseDir)
	if err != nil {
		return VerificationReport{}, err
	}
	rep := VerificationReport{
		Schema:  "agentir.verification/v1",
		Files:   len(m.Files),
		Entries: make([]VerificationEntry, 0, len(m.Files)),
	}
	expected := map[string]bool{}
	for _, a := range m.Files {
		entry := VerificationEntry{
			ID:           a.ID,
			EvidencePath: a.EvidencePath,
			ExpectedSHA:  a.SHA256,
			ExpectedSize: a.Size,
		}
		expected[a.EvidencePath] = true
		p, pathErr := ArtifactPath(caseDir, a)
		if pathErr != nil {
			entry.Error = pathErr.Error()
		} else {
			sha, size, hashErr := HashFile(p)
			if hashErr != nil {
				entry.Error = hashErr.Error()
			} else {
				entry.ActualSHA = sha
				entry.ActualSize = size
				entry.OK = (sha == a.SHA256 && size == a.Size)
				if !entry.OK {
					entry.Error = "hash or size mismatch"
				}
			}
		}
		if entry.OK {
			rep.OKCount++
		} else {
			rep.Failed++
		}
		rep.Entries = append(rep.Entries, entry)
	}
	// Flag files in the vault that are not in the manifest.
	root := EvidenceRoot(caseDir)
	if info, err := os.Stat(root); err == nil && info.IsDir() {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return nil
			}
			rel = filepath.ToSlash(rel)
			if !expected[rel] {
				rep.Unexpected = append(rep.Unexpected, rel)
			}
			return nil
		})
	}
	sort.Strings(rep.Unexpected)
	rep.OK = rep.Failed == 0 && len(rep.Unexpected) == 0
	return rep, nil
}
