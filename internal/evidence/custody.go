package evidence

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// CustodySignatureSchema is the detached custody-log signature schema.
	CustodySignatureSchema = "agentir.custody-signature/v1"
	// CustodySigFile is the default detached signature filename inside a case.
	CustodySigFile = "custody.jsonl.sig"
)

// CustodySignature is a detached Ed25519 signature over the raw custody.jsonl
// bytes (which include the per-entry hash chain).
type CustodySignature struct {
	Schema    string `json:"schema"`
	Algorithm string `json:"algorithm"`
	KeyID     string `json:"key_id"`
	SignedAt  string `json:"signed_at"`
	File      string `json:"file"`
	SHA256    string `json:"sha256"`
	ChainHead string `json:"chain_head"`
	Entries   int    `json:"entries"`
	Signature string `json:"signature"`
}

// CustodySignaturePath returns <caseDir>/custody.jsonl.sig.
func CustodySignaturePath(caseDir string) string { return filepath.Join(caseDir, CustodySigFile) }

// CustodyPath returns <caseDir>/custody.jsonl.
func CustodyPath(caseDir string) string { return filepath.Join(caseDir, CustodyFile) }

// custodyEntryHash computes the chain hash for one custody entry:
// hex(SHA-256(prevHash + "\n" + json(entry without hash) + "\n")).
func custodyEntryHash(prevHash string, e CustodyEntry) (string, error) {
	e.Hash = ""
	line, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(prevHash))
	h.Write([]byte{'\n'})
	h.Write(line)
	h.Write([]byte{'\n'})
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ChainCustody fills PrevHash and Hash for every entry in order, starting
// from an empty previous hash, and returns the chain head (hash of the last
// entry).
func ChainCustody(entries []CustodyEntry) ([]CustodyEntry, string, error) {
	out := make([]CustodyEntry, len(entries))
	prev := ""
	for i, e := range entries {
		e.PrevHash = prev
		e.Hash = ""
		h, err := custodyEntryHash(prev, e)
		if err != nil {
			return nil, "", err
		}
		e.Hash = h
		out[i] = e
		prev = h
	}
	return out, prev, nil
}

// MarshalCustody chains and serializes custody entries as JSON Lines.
func MarshalCustody(entries []CustodyEntry) ([]byte, string, error) {
	chained, head, err := ChainCustody(entries)
	if err != nil {
		return nil, "", err
	}
	var b strings.Builder
	for _, e := range chained {
		line, err := json.Marshal(e)
		if err != nil {
			return nil, "", err
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	return []byte(b.String()), head, nil
}

// CustodyChainReport is the result of validating custody.jsonl's hash chain.
type CustodyChainReport struct {
	Status  string `json:"status"` // "valid", "invalid" or "unchained"
	Entries int    `json:"entries"`
	Head    string `json:"head,omitempty"`
	Error   string `json:"error,omitempty"`
}

// VerifyCustodyChain validates the per-entry hash chain in custody.jsonl.
// Legacy logs written before v0.7.0 have no chain fields and report status
// "unchained". A partially chained log, a broken link, a modified entry or a
// malformed line reports "invalid" with an error.
func VerifyCustodyChain(caseDir string) (CustodyChainReport, error) {
	raw, err := os.ReadFile(CustodyPath(caseDir))
	if err != nil {
		if os.IsNotExist(err) {
			return CustodyChainReport{Status: "invalid", Error: "custody.jsonl is missing"}, nil
		}
		return CustodyChainReport{}, err
	}
	return VerifyCustodyBytes(raw), nil
}

// VerifyCustodyBytes validates a custody log held in memory.
func VerifyCustodyBytes(raw []byte) CustodyChainReport {
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	rep := CustodyChainReport{Status: "valid", Entries: len(lines)}
	if len(raw) == 0 || (len(lines) == 1 && lines[0] == "") {
		rep.Status = "invalid"
		rep.Entries = 0
		rep.Error = "custody log is empty"
		return rep
	}
	anyChained, anyUnchained := false, false
	prev := ""
	for i, line := range lines {
		var e CustodyEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			rep.Status = "invalid"
			rep.Error = fmt.Sprintf("line %d: invalid JSON: %v", i+1, err)
			return rep
		}
		if e.Hash == "" && e.PrevHash == "" {
			anyUnchained = true
			// Still advance prev so a mixed log can be described consistently.
			prev = ""
			continue
		}
		anyChained = true
		if e.PrevHash != prev {
			rep.Status = "invalid"
			rep.Error = fmt.Sprintf("line %d: prev_hash does not match the previous entry (chain broken)", i+1)
			return rep
		}
		want, err := custodyEntryHash(prev, e)
		if err != nil {
			rep.Status = "invalid"
			rep.Error = fmt.Sprintf("line %d: %v", i+1, err)
			return rep
		}
		if !strings.EqualFold(e.Hash, want) {
			rep.Status = "invalid"
			rep.Error = fmt.Sprintf("line %d: entry hash mismatch (entry was modified)", i+1)
			return rep
		}
		if e.Seq != i+1 {
			rep.Status = "invalid"
			rep.Error = fmt.Sprintf("line %d: seq is %d, want %d", i+1, e.Seq, i+1)
			return rep
		}
		prev = want
	}
	if anyChained && anyUnchained {
		rep.Status = "invalid"
		rep.Error = "custody log mixes chained and unchained entries"
		return rep
	}
	if anyUnchained {
		rep.Status = "unchained"
		return rep
	}
	rep.Head = prev
	return rep
}

// SignCustody signs the raw custody.jsonl bytes (including the hash chain)
// with an Ed25519 private key and writes a detached signature file (default
// <caseDir>/custody.jsonl.sig). It refuses to sign a custody log whose hash
// chain is broken.
func SignCustody(caseDir, privPath, sigPath string, now time.Time) (CustodySignature, error) {
	priv, err := LoadPrivateKey(privPath)
	if err != nil {
		return CustodySignature{}, err
	}
	data, err := os.ReadFile(CustodyPath(caseDir))
	if err != nil {
		return CustodySignature{}, fmt.Errorf("read custody log: %w", err)
	}
	chain := VerifyCustodyBytes(data)
	if chain.Status == "invalid" {
		return CustodySignature{}, fmt.Errorf("custody log hash chain is invalid: %s", chain.Error)
	}
	if sigPath == "" {
		sigPath = CustodySignaturePath(caseDir)
	}
	sum := sha256.Sum256(data)
	pub := priv.Public().(ed25519.PublicKey)
	sig := CustodySignature{
		Schema:    CustodySignatureSchema,
		Algorithm: "ed25519",
		KeyID:     KeyID(pub),
		SignedAt:  now.UTC().Format(time.RFC3339),
		File:      CustodyFile,
		SHA256:    hex.EncodeToString(sum[:]),
		ChainHead: chain.Head,
		Entries:   chain.Entries,
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data)),
	}
	b, err := json.MarshalIndent(sig, "", "  ")
	if err != nil {
		return CustodySignature{}, err
	}
	if err := writeKeyFile(sigPath, append(b, '\n'), 0o644); err != nil {
		return CustodySignature{}, err
	}
	return sig, nil
}

// VerifyCustodySignature checks a detached custody signature against the
// current custody.jsonl bytes and the supplied Ed25519 public key. It fails
// closed on missing files, unsupported fields, a broken hash chain, digest
// mismatch, wrong key or invalid signature.
func VerifyCustodySignature(caseDir, pubPath, sigPath string) (CustodySignature, error) {
	pub, err := LoadPublicKey(pubPath)
	if err != nil {
		return CustodySignature{}, err
	}
	if sigPath == "" {
		sigPath = CustodySignaturePath(caseDir)
	}
	raw, err := os.ReadFile(sigPath)
	if err != nil {
		return CustodySignature{}, fmt.Errorf("read custody signature: %w", err)
	}
	var sig CustodySignature
	if err := json.Unmarshal(raw, &sig); err != nil {
		return CustodySignature{}, fmt.Errorf("parse custody signature: %w", err)
	}
	if sig.Schema != CustodySignatureSchema {
		return CustodySignature{}, fmt.Errorf("unsupported custody signature schema %q", sig.Schema)
	}
	if sig.Algorithm != "ed25519" {
		return CustodySignature{}, fmt.Errorf("unsupported custody signature algorithm %q", sig.Algorithm)
	}
	if sig.File != CustodyFile {
		return CustodySignature{}, fmt.Errorf("custody signature is for unexpected file %q", sig.File)
	}
	if want := KeyID(pub); sig.KeyID != want {
		return CustodySignature{}, fmt.Errorf("custody signature key id %q does not match public key %q", sig.KeyID, want)
	}
	data, err := os.ReadFile(CustodyPath(caseDir))
	if err != nil {
		return CustodySignature{}, fmt.Errorf("read custody log: %w", err)
	}
	chain := VerifyCustodyBytes(data)
	if chain.Status == "invalid" {
		return CustodySignature{}, fmt.Errorf("custody log hash chain is invalid: %s", chain.Error)
	}
	if chain.Status == "unchained" || sig.ChainHead == "" || sig.ChainHead != chain.Head {
		return CustodySignature{}, fmt.Errorf("custody log hash chain does not match the signed chain head (log changed after signing)")
	}
	sum := sha256.Sum256(data)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), sig.SHA256) {
		return CustodySignature{}, fmt.Errorf("custody.jsonl sha256 does not match signed digest (log changed after signing)")
	}
	sigBytes, err := base64.StdEncoding.DecodeString(sig.Signature)
	if err != nil {
		return CustodySignature{}, fmt.Errorf("decode custody signature: %w", err)
	}
	if !ed25519.Verify(pub, data, sigBytes) {
		return CustodySignature{}, fmt.Errorf("ed25519 custody signature verification failed")
	}
	return sig, nil
}

// CustodySignatureState reports whether a detached custody signature exists
// in the case directory.
func CustodySignatureState(caseDir string) string {
	if _, err := os.Stat(CustodySignaturePath(caseDir)); err == nil {
		return "present"
	}
	return "absent"
}
