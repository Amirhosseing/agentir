package detect

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const yaraSampleRules = `
// comment
/* block
   comment */
rule text_and_regex : tag1 tag2
{
  meta:
    title = "Text and regex sample"
    author = "unit test"
    level = "high"
    count = 3
    enabled = true
  strings:
    $a = "collector.evil.example"
    $b = "SECRET-MARKER" nocase
    $c = /token=[0-9a-f]{8}/i
    $w = "wide-string" wide ascii
  condition:
    any of them
}

rule needs_all
{
  meta:
    level = "critical"
  strings:
    $x = "alpha"
    $y = "beta"
  condition:
    all of them
}

rule only_a_not_b
{
  strings:
    $a = "download"
    $b = "benign"
  condition:
    $a and not $b
}

rule two_of_group
{
  strings:
    $g1 = "one-marker"
    $g2 = "two-marker"
    $g3 = "three-marker"
    $other = "unrelated"
  condition:
    2 of ($g*)
}

rule grouped_logic
{
  strings:
    $a = "ssh-rsa"
    $b = "PRIVATE KEY"
    $c = "harmless"
  condition:
    ($a and $b) or $c
}

rule n_of_them
{
  strings:
    $a = "first"
    $b = "second"
    $c = "third"
  condition:
    3 of them
}
`

func TestYaraParseAndMatch(t *testing.T) {
	rules, err := ParseYaraRules(yaraSampleRules, "sample.yar")
	if err != nil {
		t.Fatalf("ParseYaraRules: %v", err)
	}
	if len(rules) != 6 {
		t.Fatalf("rules = %d, want 6", len(rules))
	}
	if rules[0].Name != "text_and_regex" || len(rules[0].Tags) != 2 || rules[0].Tags[0] != "tag1" || rules[0].Meta["title"] != "Text and regex sample" || rules[0].Meta["level"] != "high" || len(rules[0].Strings) != 4 {
		t.Errorf("rule 0 = %+v", rules[0])
	}
	type tc struct {
		name    string
		data    string
		want    map[string][]string
		noMatch []string
	}
	wide := wideASCII("wide-string")
	cases := []tc{
		{
			name:    "text and regex matches",
			data:    "GET /x?token=DEADBEEF then secret-marker",
			want:    map[string][]string{"text_and_regex": {"$b", "$c"}},
			noMatch: []string{"needs_all", "only_a_not_b", "two_of_group", "grouped_logic", "n_of_them"},
		},
		{
			name:    "wide string matches",
			data:    "prefix " + wide + " suffix",
			want:    map[string][]string{"text_and_regex": {"$w"}},
			noMatch: []string{"needs_all"},
		},
		{
			name:    "all of them requires both",
			data:    "alpha and beta",
			want:    map[string][]string{"needs_all": {"$x", "$y"}},
			noMatch: []string{"only_a_not_b", "n_of_them"},
		},
		{
			name:    "alpha only does not match needs_all",
			data:    "alpha only",
			noMatch: []string{"needs_all", "n_of_them"},
		},
		{
			name: "not condition filters",
			data: "download something",
			want: map[string][]string{"only_a_not_b": {"$a"}},
		},
		{
			name:    "not condition suppresses match",
			data:    "download benign thing",
			noMatch: []string{"only_a_not_b"},
		},
		{
			name: "two of group wildcard",
			data: "two-marker and three-marker",
			want: map[string][]string{"two_of_group": {"$g2", "$g3"}},
		},
		{
			name:    "one of group is not enough",
			data:    "one-marker only",
			noMatch: []string{"two_of_group"},
		},
		{
			name: "grouped logic",
			data: "ssh-rsa AAAAB3NzaC1yc2E PRIVATE KEY",
			want: map[string][]string{"grouped_logic": {"$a", "$b"}},
		},
		{
			name: "N of them",
			data: "first second third",
			want: map[string][]string{"n_of_them": {"$a", "$b", "$c"}},
		},
		{
			name:    "no matches at all",
			data:    "nothing suspicious here",
			noMatch: []string{"text_and_regex", "needs_all", "only_a_not_b", "two_of_group", "grouped_logic", "n_of_them"},
		},
		{
			name: "regex is case-insensitive",
			data: "Token=00FFaa11",
			want: map[string][]string{"text_and_regex": {"$c"}},
		},
		{
			name:    "regex anchored by hex length",
			data:    "token=zzzz",
			noMatch: []string{"text_and_regex"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			matched := map[string][]string{}
			for i := range rules {
				ok, ids := rules[i].Match([]byte(c.data))
				if ok {
					matched[rules[i].Name] = ids
				}
			}
			for name, wantIDs := range c.want {
				ids, ok := matched[name]
				if !ok {
					t.Errorf("rule %s did not match; matched=%v", name, matched)
					continue
				}
				if strings.Join(ids, ",") != strings.Join(wantIDs, ",") {
					t.Errorf("rule %s matched ids %v, want %v", name, ids, wantIDs)
				}
			}
			for _, name := range c.noMatch {
				if _, ok := matched[name]; ok {
					t.Errorf("rule %s unexpectedly matched %s", name, c.data)
				}
			}
		})
	}
}

func TestYaraParseErrors(t *testing.T) {
	bad := []struct {
		name, src, want string
	}{
		{"missing rule keyword", `rule r { strings: $a = "x" condition: $a } extra`, "expected \"rule\""},
		{"import not supported", "import \"pe\"\nrule r { condition: true }", "not supported"},
		{"include not supported", "include \"other.yar\"\nrule r { condition: true }", "not supported"},
		{"missing condition", `rule r { strings: $a = "x" }`, "missing condition"},
		{"hex string", `rule r { strings: $a = { 4D 5A } condition: $a }`, "hex strings are not supported"},
		{"fullword modifier", `rule r { strings: $a = "x" fullword condition: $a }`, "fullword"},
		{"unknown string", `rule r { strings: $a = "x" condition: $b }`, "unknown string"},
		{"unsupported condition op", `rule r { strings: $a = "x" condition: #a > 2 }`, "not supported"},
		{"bad regex", `rule r { strings: $a = /(/ condition: $a }`, "invalid regex"},
		{"duplicate name", "rule r { condition: true }\nrule r { condition: true }", "duplicate rule name"},
		{"empty file", "// only a comment\n", "no rules found"},
		{"unsupported section", `rule r { meta: a = "b" hash: x condition: true }`, "unsupported section"},
		{"invalid rule name", "rule 1bad { condition: true }", "invalid rule name"},
		{"unterminated string", `rule r { strings: $a = "x condition: $a }`, "unterminated string"},
		{"unterminated block comment", "/* never ends", "expected \"rule\""},
	}
	for _, c := range bad {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParseYaraRules(c.src, "bad.yar")
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("error = %v, want substring %q", err, c.want)
			}
		})
	}
	// Meta-only and condition-only rules parse.
	rules, err := ParseYaraRules("rule empty { meta: a = \"b\" condition: true }", "ok.yar")
	if err != nil || len(rules) != 1 || rules[0].Meta["a"] != "b" {
		t.Fatalf("meta-only rule: %+v, %v", rules, err)
	}
	if ok, ids := rules[0].Match([]byte("anything")); !ok || len(ids) != 0 {
		t.Errorf("condition true should match with no strings, got ok=%v ids=%v", ok, ids)
	}
}

func TestYaraScanAndLoad(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.yar"), []byte(yaraSampleRules), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ignore.txt"), []byte("nope"), 0o644); err != nil {
		t.Fatal(err)
	}
	rules, err := LoadYaraRules(dir)
	if err != nil || len(rules) != 6 {
		t.Fatalf("LoadYaraRules: %d rules, %v", len(rules), err)
	}
	data := []byte("alpha beta and SECRET-MARKER plus two-marker three-marker")
	am, hits := ScanYara(rules, "EV-0001", "session.jsonl", data, 10)
	if am == nil {
		t.Fatal("expected matches")
	}
	if am.ArtifactID != "EV-0001" || am.EvidencePath != "session.jsonl" || am.Size != int64(len(data)) || am.ScannedBytes != len(data) || am.Truncated {
		t.Errorf("artifact match metadata = %+v", am)
	}
	if len(am.Matches) != 3 {
		t.Fatalf("matches = %d, want 3 (text_and_regex, needs_all, two_of_group): %+v", len(am.Matches), am.Matches)
	}
	if len(hits) == 0 || hits[0].ArtifactID != "EV-0001" || hits[0].Offset < 0 {
		t.Errorf("hits = %+v", hits)
	}
	// Bounded scan: oversized input is truncated at MaxYaraArtifactBytes.
	big := bytes.Repeat([]byte("a"), MaxYaraArtifactBytes+100)
	big = append(big, []byte("alpha beta")...)
	am2, _ := ScanYara(rules, "EV-0002", "big.log", big, 5)
	if am2 != nil {
		t.Errorf("match beyond the scan bound must not be reported: %+v", am2)
	}
	// No match returns nil.
	if am3, hits3 := ScanYara(rules, "EV-0003", "clean.log", []byte("nothing here"), 5); am3 != nil || hits3 != nil {
		t.Errorf("expected nil for clean artifact, got %+v %+v", am3, hits3)
	}
	// Missing path and duplicate rule names across files error.
	if _, err := LoadYaraRules(filepath.Join(dir, "missing.yar")); err == nil {
		t.Error("missing rule file should error")
	}
	dup := t.TempDir()
	_ = os.WriteFile(filepath.Join(dup, "a.yar"), []byte("rule same { condition: true }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dup, "b.yar"), []byte("rule same { condition: true }\n"), 0o644)
	if _, err := LoadYaraRules(dup); err == nil || !strings.Contains(err.Error(), "duplicate rule name") {
		t.Errorf("duplicate across files error = %v", err)
	}
	// Summaries and deterministic hash.
	sums := YaraSummaries(rules)
	if len(sums) != 6 || sums[0].Name != "text_and_regex" || sums[0].Strings != 4 {
		t.Errorf("summaries = %+v", sums)
	}
	if YaraRuleHash(rules) == "" || YaraRuleHash(rules) != YaraRuleHash(rules) {
		t.Error("rule hash must be deterministic and non-empty")
	}
}

func FuzzYaraParse(f *testing.F) {
	f.Add(`rule r : t { meta: level = "high" strings: $a = "x" nocase $b = /a+b/i condition: any of them }`)
	f.Add(`rule r { strings: $a = "x" condition: 2 of ($a*) }`)
	f.Add(`rule r { condition: true }`)
	f.Add(`rule`)
	f.Fuzz(func(t *testing.T, src string) {
		if len(src) > 8192 {
			t.Skip()
		}
		rules, err := ParseYaraRules(src, "fuzz.yar")
		if err != nil {
			return
		}
		for i := range rules {
			_, _ = rules[i].Match([]byte("xx abc aab x 1234"))
		}
	})
}
