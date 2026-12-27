package evidence

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCustodyChainAndSigning(t *testing.T) {
	dir := t.TempDir()
	caseDir := filepath.Join(dir, "case")
	collectDemo(t, caseDir)
	priv := filepath.Join(dir, "priv.pem")
	pub := filepath.Join(dir, "pub.pem")
	keyID, err := GenerateKeypair(priv, pub)
	if err != nil {
		t.Fatal(err)
	}

	// Fresh collect produces a chained custody log.
	chain, err := VerifyCustodyChain(caseDir)
	if err != nil || chain.Status != "valid" || chain.Entries != 13 || len(chain.Head) != 64 {
		t.Fatalf("custody chain = %+v, %v", chain, err)
	}
	raw, err := os.ReadFile(CustodyPath(caseDir))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	var first, second CustodyEntry
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
		t.Fatal(err)
	}
	if first.PrevHash != "" || len(first.Hash) != 64 || second.PrevHash != first.Hash || len(second.Hash) != 64 {
		t.Errorf("chain links wrong: first=%+v second=%+v", first, second)
	}
	// The chain head is deterministic for identical content.
	entries := make([]CustodyEntry, 0, len(lines))
	for _, l := range lines {
		var e CustodyEntry
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, e)
	}
	again, head2, err := ChainCustody(entries)
	if err != nil || head2 != chain.Head || again[0].Hash != first.Hash {
		t.Errorf("ChainCustody not deterministic: %s vs %s (%v)", head2, chain.Head, err)
	}

	// No custody signature yet: state is absent, check reports absent.
	if st := CustodySignatureState(caseDir); st != "absent" {
		t.Errorf("initial custody signature state = %q", st)
	}
	chk := CheckCustodySignature(caseDir, pub, "")
	if chk.Status != "absent" || chk.Verified {
		t.Errorf("absent check = %+v", chk)
	}

	// Sign and verify.
	fixed := time.Date(2026, 12, 17, 2, 3, 4, 0, time.UTC)
	sig, err := SignCustody(caseDir, priv, "", fixed)
	if err != nil {
		t.Fatalf("SignCustody: %v", err)
	}
	if sig.Schema != CustodySignatureSchema || sig.Algorithm != "ed25519" || sig.KeyID != keyID || sig.File != CustodyFile || sig.SignedAt != "2026-12-17T02:03:04Z" || sig.ChainHead != chain.Head || sig.Entries != 13 || sig.Signature == "" {
		t.Errorf("signature = %+v", sig)
	}
	if _, err := os.Stat(CustodySignaturePath(caseDir)); err != nil {
		t.Errorf("custody signature file missing: %v", err)
	}
	verified, err := VerifyCustodySignature(caseDir, pub, "")
	if err != nil || verified.KeyID != keyID || verified.ChainHead != chain.Head {
		t.Fatalf("VerifyCustodySignature = %+v, %v", verified, err)
	}
	chk = CheckCustodySignature(caseDir, pub, "")
	if chk.Status != "valid" || !chk.Verified || chk.KeyID != keyID || chk.ChainHead != chain.Head {
		t.Errorf("valid check = %+v", chk)
	}
	// Custom signature path.
	custom := filepath.Join(dir, "custody-custom.sig")
	if _, err := SignCustody(caseDir, priv, custom, fixed); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyCustodySignature(caseDir, pub, custom); err != nil {
		t.Errorf("custom sig path: %v", err)
	}

	// Wrong key fails.
	otherPriv := filepath.Join(dir, "other-priv.pem")
	otherPub := filepath.Join(dir, "other-pub.pem")
	if _, err := GenerateKeypair(otherPriv, otherPub); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyCustodySignature(caseDir, otherPub, ""); err == nil || !strings.Contains(err.Error(), "key id") {
		t.Errorf("wrong key error = %v", err)
	}
	if chk := CheckCustodySignature(caseDir, otherPub, ""); chk.Status != "invalid" || chk.Verified {
		t.Errorf("wrong key check = %+v", chk)
	}

	// Tampering with a custody entry breaks the hash chain, the signature
	// check and Verify() itself.
	orig := append([]byte(nil), raw...)
	tampered := strings.Replace(string(raw), `"note":"session/claude"`, `"note":"session/evil"`, 1)
	if tampered == string(raw) {
		t.Fatal("test setup: custody line to tamper not found")
	}
	if err := os.WriteFile(CustodyPath(caseDir), []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}
	chain, _ = VerifyCustodyChain(caseDir)
	if chain.Status != "invalid" || !strings.Contains(chain.Error, "entry hash mismatch") {
		t.Errorf("tampered chain = %+v", chain)
	}
	if _, err := VerifyCustodySignature(caseDir, pub, ""); err == nil {
		t.Error("tampered custody log must fail signature verification")
	}
	ver, err := Verify(caseDir)
	if err != nil || ver.OK || ver.CustodyChain == nil || ver.CustodyChain.Status != "invalid" {
		t.Errorf("Verify on tampered custody = ok:%v chain:%+v err:%v", ver.OK, ver.CustodyChain, err)
	}
	// Appending a forged entry (with a recomputed self hash but wrong prev_hash) fails.
	forged := strings.TrimRight(tampered, "\n") + "\n" + `{"seq":14,"time":"2026-12-17T00:00:00Z","action":"note_added","hash":"` + strings.Repeat("a", 64) + `"}` + "\n"
	if err := os.WriteFile(CustodyPath(caseDir), []byte(forged), 0o644); err != nil {
		t.Fatal(err)
	}
	if chain, _ := VerifyCustodyChain(caseDir); chain.Status != "invalid" {
		t.Errorf("forged appended entry should be invalid: %+v", chain)
	}
	// Restore original: valid again.
	if err := os.WriteFile(CustodyPath(caseDir), orig, 0o644); err != nil {
		t.Fatal(err)
	}
	if chain, _ := VerifyCustodyChain(caseDir); chain.Status != "valid" {
		t.Errorf("restored chain = %+v", chain)
	}
	// Signing refuses a broken chain.
	if err := os.WriteFile(CustodyPath(caseDir), []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := SignCustody(caseDir, priv, "", fixed); err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Errorf("signing broken chain error = %v", err)
	}
	if err := os.WriteFile(CustodyPath(caseDir), orig, 0o644); err != nil {
		t.Fatal(err)
	}

	// Unsupported schema / algorithm / file fail closed.
	sigPath := CustodySignaturePath(caseDir)
	origSig, _ := os.ReadFile(sigPath)
	mutate := func(fn func(*CustodySignature)) {
		var s CustodySignature
		_ = json.Unmarshal(origSig, &s)
		fn(&s)
		b, _ := json.Marshal(s)
		_ = os.WriteFile(sigPath, b, 0o644)
	}
	mutate(func(s *CustodySignature) { s.Schema = "other/v1" })
	if _, err := VerifyCustodySignature(caseDir, pub, ""); err == nil || !strings.Contains(err.Error(), "unsupported custody signature schema") {
		t.Errorf("schema error = %v", err)
	}
	mutate(func(s *CustodySignature) { s.Algorithm = "rsa" })
	if _, err := VerifyCustodySignature(caseDir, pub, ""); err == nil || !strings.Contains(err.Error(), "algorithm") {
		t.Errorf("algorithm error = %v", err)
	}
	mutate(func(s *CustodySignature) { s.File = ManifestFile })
	if _, err := VerifyCustodySignature(caseDir, pub, ""); err == nil || !strings.Contains(err.Error(), "unexpected file") {
		t.Errorf("file error = %v", err)
	}
	mutate(func(s *CustodySignature) { s.Signature = "!!!notbase64" })
	if _, err := VerifyCustodySignature(caseDir, pub, ""); err == nil {
		t.Error("corrupted signature must fail")
	}
	mutate(func(s *CustodySignature) { s.ChainHead = strings.Repeat("0", 64) })
	if _, err := VerifyCustodySignature(caseDir, pub, ""); err == nil || !strings.Contains(err.Error(), "chain head") {
		t.Errorf("chain head mismatch error = %v", err)
	}
	_ = os.WriteFile(sigPath, origSig, 0o644)

	// Missing custody file and missing case.
	if _, err := SignCustody(filepath.Join(dir, "missing"), priv, "", fixed); err == nil {
		t.Error("signing a missing case must fail")
	}
	noCustody := filepath.Join(dir, "nocustody")
	collectDemo(t, noCustody)
	_ = os.Remove(CustodyPath(noCustody))
	if chain, _ := VerifyCustodyChain(noCustody); chain.Status != "invalid" || !strings.Contains(chain.Error, "missing") {
		t.Errorf("missing custody chain = %+v", chain)
	}
}

func TestCustodyLegacyUnchainedLog(t *testing.T) {
	caseDir := filepath.Join(t.TempDir(), "legacy")
	collectDemo(t, caseDir)
	// Rewrite custody.jsonl without chain fields, simulating a v0.6.x case.
	raw, err := os.ReadFile(CustodyPath(caseDir))
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, line := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
		var e CustodyEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		e.PrevHash, e.Hash = "", ""
		out, _ := json.Marshal(e)
		b.Write(out)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(CustodyPath(caseDir), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	chain, err := VerifyCustodyChain(caseDir)
	if err != nil || chain.Status != "unchained" || chain.Entries != 13 {
		t.Fatalf("legacy chain = %+v, %v", chain, err)
	}
	ver, err := Verify(caseDir)
	if err != nil || !ver.OK {
		t.Errorf("legacy unchained case should still verify: ok=%v err=%v chain=%+v", ver.OK, err, ver.CustodyChain)
	}
	// A legacy log can still be signed (hash is over the raw bytes; chain head empty).
	priv := filepath.Join(t.TempDir(), "priv.pem")
	pub := filepath.Join(t.TempDir(), "pub.pem")
	if _, err := GenerateKeypair(priv, pub); err != nil {
		t.Fatal(err)
	}
	if _, err := SignCustody(caseDir, priv, "", time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("signing legacy custody log: %v", err)
	}
	if _, err := VerifyCustodySignature(caseDir, pub, ""); err == nil {
		t.Error("a legacy unchained log must not verify as a signed chain")
	}
}

func TestCollectAndMergeWithSignKey(t *testing.T) {
	dir := t.TempDir()
	priv := filepath.Join(dir, "priv.pem")
	pub := filepath.Join(dir, "pub.pem")
	keyID, err := GenerateKeypair(priv, pub)
	if err != nil {
		t.Fatal(err)
	}
	now := func() time.Time { return time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC) }
	caseA := filepath.Join(dir, "a")
	res, err := Collect(CollectOptions{CaseDir: caseA, Home: demoHome(), IncludeRaw: true, Now: now, Actor: "test", SignKey: priv})
	if err != nil {
		t.Fatalf("Collect with SignKey: %v", err)
	}
	if res.CustodySig == nil || res.CustodySig.KeyID != keyID || res.CustodyChain == "" {
		t.Fatalf("collect custody signature = %+v chain=%q", res.CustodySig, res.CustodyChain)
	}
	if chk := CheckCustodySignature(caseA, pub, ""); chk.Status != "valid" {
		t.Errorf("collected custody signature check = %+v", chk)
	}
	// Invalid key path fails collection.
	if _, err := Collect(CollectOptions{CaseDir: filepath.Join(dir, "bad"), Home: demoHome(), Now: now, SignKey: filepath.Join(dir, "nope.pem")}); err == nil {
		t.Error("collect with missing sign key should fail")
	}
	// Merge with SignKey signs the new merged custody log; without SignKey the
	// merged case is chained but unsigned.
	caseB := filepath.Join(dir, "b")
	collectDemo(t, caseB)
	merged := filepath.Join(dir, "merged")
	mres, err := Merge(MergeOptions{CaseDir: merged, Sources: []string{caseA, caseB}, Now: now, Actor: "test", SignKey: priv})
	if err != nil {
		t.Fatalf("Merge with SignKey: %v", err)
	}
	if mres.CustodySig == nil || mres.CustodySig.KeyID != keyID {
		t.Fatalf("merge custody signature = %+v", mres.CustodySig)
	}
	if chk := CheckCustodySignature(merged, pub, ""); chk.Status != "valid" {
		t.Errorf("merged custody signature check = %+v", chk)
	}
	if ver, err := Verify(merged); err != nil || !ver.OK || ver.CustodyChain == nil || ver.CustodyChain.Status != "valid" {
		t.Errorf("merged verify = ok:%v chain:%+v err:%v", ver.OK, ver.CustodyChain, err)
	}
	merged2 := filepath.Join(dir, "merged2")
	if _, err := Merge(MergeOptions{CaseDir: merged2, Sources: []string{caseB}, Now: now, Actor: "test"}); err != nil {
		t.Fatal(err)
	}
	if chk := CheckCustodySignature(merged2, pub, ""); chk.Status != "absent" {
		t.Errorf("unsigned merged case should report absent, got %+v", chk)
	}
	if ver, err := Verify(merged2); err != nil || !ver.OK || ver.CustodyChain == nil || ver.CustodyChain.Status != "valid" {
		t.Errorf("unsigned merged verify = ok:%v chain:%+v err:%v", ver.OK, ver.CustodyChain, err)
	}
}
