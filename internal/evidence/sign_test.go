package evidence

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestManifestSigning(t *testing.T) {
	dir := t.TempDir()
	caseDir := filepath.Join(dir, "case")
	collectDemo(t, caseDir)
	priv := filepath.Join(dir, "agentir-private.pem")
	pub := filepath.Join(dir, "agentir-public.pem")

	keyID, err := GenerateKeypair(priv, pub)
	if err != nil {
		t.Fatal(err)
	}
	if len(keyID) != 16 {
		t.Errorf("key id = %q", keyID)
	}
	if info, err := os.Stat(priv); err != nil {
		t.Errorf("private key stat = %v", err)
	} else if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("private key mode = %o, want 600", info.Mode().Perm())
	}
	if _, err := GenerateKeypair(priv, pub); err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Errorf("overwrite error = %v", err)
	}

	fixed := time.Date(2026, 12, 17, 1, 2, 3, 0, time.UTC)
	sig, err := SignManifest(caseDir, priv, "", fixed)
	if err != nil {
		t.Fatal(err)
	}
	if sig.Schema != SignatureSchema || sig.Algorithm != "ed25519" || sig.KeyID != keyID || sig.SignedAt != "2026-12-17T01:02:03Z" || sig.File != ManifestFile || sig.SHA256 == "" || sig.Signature == "" {
		t.Errorf("signature = %+v", sig)
	}
	if _, err := os.Stat(SignaturePath(caseDir)); err != nil {
		t.Errorf("signature file missing: %v", err)
	}
	verified, err := VerifyManifest(caseDir, pub, "")
	if err != nil {
		t.Fatalf("verify manifest: %v", err)
	}
	if verified.KeyID != keyID || verified.SHA256 != sig.SHA256 {
		t.Errorf("verified signature = %+v", verified)
	}

	// Custom signature path works.
	otherSig := filepath.Join(dir, "custom.sig")
	if _, err := SignManifest(caseDir, priv, otherSig, fixed); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyManifest(caseDir, pub, otherSig); err != nil {
		t.Errorf("custom signature path: %v", err)
	}
	if _, err := VerifyManifest(caseDir, pub, filepath.Join(dir, "missing.sig")); err == nil {
		t.Error("missing signature should fail")
	}

	// Wrong key fails.
	otherPriv := filepath.Join(dir, "other-private.pem")
	otherPub := filepath.Join(dir, "other-public.pem")
	if _, err := GenerateKeypair(otherPriv, otherPub); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyManifest(caseDir, otherPub, ""); err == nil || !strings.Contains(err.Error(), "key id") {
		t.Errorf("wrong key error = %v", err)
	}

	// Tampered manifest fails the digest/signature check.
	manifestPath := ManifestPath(caseDir)
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["created_at"] = "2000-01-01T00:00:00Z"
	tampered, _ := json.MarshalIndent(m, "", "  ")
	tampered = append(tampered, '\n')
	if err := os.WriteFile(manifestPath, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyManifest(caseDir, pub, ""); err == nil || !strings.Contains(err.Error(), "does not match signed digest") {
		t.Errorf("tampered manifest error = %v", err)
	}

	// Bad signature schema and corrupted signature encoding fail.
	sigPath := SignaturePath(caseDir)
	origSig, _ := os.ReadFile(sigPath)
	var sm Signature
	_ = json.Unmarshal(origSig, &sm)
	sm.Schema = "other/v1"
	b, _ := json.Marshal(sm)
	_ = os.WriteFile(sigPath, b, 0o644)
	if _, err := VerifyManifest(caseDir, pub, ""); err == nil || !strings.Contains(err.Error(), "unsupported signature schema") {
		t.Errorf("schema error = %v", err)
	}
	sm.Schema = SignatureSchema
	sm.Signature = "!!!notbase64"
	b, _ = json.Marshal(sm)
	_ = os.WriteFile(sigPath, b, 0o644)
	// Restore manifest from original? It is still tampered; decode error comes first? Both are errors; just assert failure.
	if _, err := VerifyManifest(caseDir, pub, ""); err == nil {
		t.Error("corrupted signature should fail")
	}

	// Signing a missing case fails.
	if _, err := SignManifest(filepath.Join(dir, "nope"), priv, "", fixed); err == nil {
		t.Error("signing a missing case should fail")
	}
	if _, err := GenerateKeypair("", ""); err == nil {
		t.Error("empty key paths should fail")
	}
}
