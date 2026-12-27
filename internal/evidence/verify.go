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

// SignatureCheck is the optional manifest or custody signature verification
// result. Status is "valid", "invalid" or "absent" (additive, v0.7.0).
type SignatureCheck struct {
	Status    string `json:"status,omitempty"`
	Verified  bool   `json:"verified"`
	KeyID     string `json:"key_id,omitempty"`
	SignedAt  string `json:"signed_at,omitempty"`
	ChainHead string `json:"chain_head,omitempty"`
	Error     string `json:"error,omitempty"`
}

// VerificationReport is the result of verifying a case vault. CustodyChain
// and CustodySignature are additive v0.7.0 fields.
type VerificationReport struct {
	Schema           string              `json:"schema"`
	Files            int                 `json:"files"`
	OKCount          int                 `json:"verified"`
	Failed           int                 `json:"failed"`
	OK               bool                `json:"ok"`
	Entries          []VerificationEntry `json:"entries"`
	Unexpected       []string            `json:"unexpected_files,omitempty"`
	Signature        *SignatureCheck     `json:"signature,omitempty"`
	CustodyChain     *CustodyChainReport `json:"custody_chain,omitempty"`
	CustodySignature *SignatureCheck     `json:"custody_signature,omitempty"`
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
	// Custody log hash chain (additive, v0.7.0): a broken chain fails
	// verification; legacy unchained logs are reported but not failed.
	chain, cerr := VerifyCustodyChain(caseDir)
	if cerr != nil {
		chain = CustodyChainReport{Status: "invalid", Error: cerr.Error()}
	}
	rep.CustodyChain = &chain
	rep.OK = rep.Failed == 0 && len(rep.Unexpected) == 0 && chain.Status != "invalid"
	return rep, nil
}

// CheckCustodySignature verifies a detached custody signature with a pinned
// public key. It always returns a non-nil SignatureCheck whose Status is
// "valid", "invalid" or "absent" (when no custody.jsonl.sig exists and no
// explicit sigPath was given). Verification fails closed on any mismatch.
func CheckCustodySignature(caseDir, pubPath, sigPath string) *SignatureCheck {
	check := &SignatureCheck{}
	path := sigPath
	if path == "" {
		path = CustodySignaturePath(caseDir)
		if _, err := os.Stat(path); err != nil {
			check.Status = "absent"
			check.Error = "no custody.jsonl.sig in case directory"
			return check
		}
	}
	sig, err := VerifyCustodySignature(caseDir, pubPath, path)
	if err != nil {
		check.Status = "invalid"
		check.Error = err.Error()
		return check
	}
	check.Status = "valid"
	check.Verified = true
	check.KeyID = sig.KeyID
	check.SignedAt = sig.SignedAt
	check.ChainHead = sig.ChainHead
	return check
}

// CheckManifestSignature verifies a detached manifest signature with a pinned
// public key, returning a SignatureCheck with Status valid or invalid.
func CheckManifestSignature(caseDir, pubPath, sigPath string) *SignatureCheck {
	check := &SignatureCheck{}
	sig, err := VerifyManifest(caseDir, pubPath, sigPath)
	if err != nil {
		check.Status = "invalid"
		check.Error = err.Error()
		return check
	}
	check.Status = "valid"
	check.Verified = true
	check.KeyID = sig.KeyID
	check.SignedAt = sig.SignedAt
	return check
}
