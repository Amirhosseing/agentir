package schemacheck

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test source file")
	}
	return filepath.Join(filepath.Dir(file), "..", "..")
}

func schemaPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(repoRoot(t), "schemas", "agentir.report.v1.schema.json")
}

func fixturePath(t *testing.T) string {
	t.Helper()
	return filepath.Join(repoRoot(t), "schemas", "examples", "agentir.report.v1.demo.json")
}

func TestDemoReportMatchesSchema(t *testing.T) {
	if err := Validate(schemaPath(t), fixturePath(t)); err != nil {
		t.Fatalf("committed demo report does not match schema: %v", err)
	}
}

func loadFixture(t *testing.T) map[string]any {
	t.Helper()
	data, err := os.ReadFile(fixturePath(t))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func validateDoc(t *testing.T, doc map[string]any) error {
	t.Helper()
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return ValidateBytes(schemaPath(t), data)
}

func TestDemoReportRejectsInvalidVariants(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{
			name:   "wrong schema const",
			mutate: func(d map[string]any) { d["schema"] = "agentir.report/v2" },
			want:   "const",
		},
		{
			name:   "missing required top-level field",
			mutate: func(d map[string]any) { delete(d, "summary") },
			want:   `missing required property "summary"`,
		},
		{
			name:   "negative redactions",
			mutate: func(d map[string]any) { d["redactions"] = float64(-1) },
			want:   "less than minimum",
		},
		{
			name:   "invalid severity enum",
			mutate: func(d map[string]any) { firstFinding(d)["severity"] = "urgent" },
			want:   "enum",
		},
		{
			name:   "invalid rule id pattern",
			mutate: func(d map[string]any) { firstFinding(d)["rule_id"] = "RULE-1" },
			want:   "pattern",
		},
		{
			name:   "invalid artifact category enum",
			mutate: func(d map[string]any) { firstArtifact(d)["category"] = "unknown" },
			want:   "enum",
		},
		{
			name: "timeline event missing required agent",
			mutate: func(d map[string]any) {
				delete(firstTimelineEvent(d), "agent")
			},
			want: `missing required property "agent"`,
		},
		{
			name:   "finding event_id wrong shape",
			mutate: func(d map[string]any) { firstFinding(d)["event_ids"] = []any{"not-an-event"} },
			want:   "pattern",
		},
		{
			name:   "unknown finding source enum",
			mutate: func(d map[string]any) { firstFinding(d)["source"] = "custom" },
			want:   "enum",
		},
		{
			name:   "sigma rule id with bad characters",
			mutate: func(d map[string]any) { firstFinding(d)["rule_id"] = "SIGMA-bad id!" },
			want:   "pattern",
		},
		{
			name: "invalid custody signature status rejected",
			mutate: func(d map[string]any) {
				c := d["case"].(map[string]any)
				c["custody_signature"] = map[string]any{"status": "broken", "verified": false}
			},
			want: "enum",
		},
		{
			name: "invalid custody chain status rejected",
			mutate: func(d map[string]any) {
				c := d["case"].(map[string]any)
				c["custody_chain"] = map[string]any{"status": "missing", "entries": float64(1)}
			},
			want: "enum",
		},
		{
			name: "invalid custody chain head pattern",
			mutate: func(d map[string]any) {
				c := d["case"].(map[string]any)
				c["custody_chain"] = map[string]any{"status": "valid", "entries": float64(1), "head": "short"}
			},
			want: "pattern",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := loadFixture(t)
			tc.mutate(doc)
			err := validateDoc(t, doc)
			if err == nil {
				t.Fatalf("expected validation error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestDemoReportAcceptsAdditiveV070Fields(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{
			name: "sigma finding source and rule id",
			mutate: func(d map[string]any) {
				f := firstFinding(d)
				f["source"] = "sigma"
				f["rule_id"] = "SIGMA-agent-cred-access-001"
				f["id"] = "SIGMA-agent-cred-access-001-0123abcd"
			},
		},
		{
			name: "yara finding source and rule id with empty event_ids",
			mutate: func(d map[string]any) {
				f := firstFinding(d)
				f["source"] = "yara"
				f["rule_id"] = "YARA-exfil_domain_beacon"
				f["id"] = "YARA-exfil_domain_beacon-0123abcd"
				f["event_ids"] = []any{}
			},
		},
		{
			name:   "builtin source",
			mutate: func(d map[string]any) { firstFinding(d)["source"] = "builtin" },
		},
		{
			name: "valid custody chain and signature",
			mutate: func(d map[string]any) {
				c := d["case"].(map[string]any)
				c["custody_chain"] = map[string]any{"status": "valid", "entries": float64(13), "head": strings.Repeat("a", 64)}
				c["custody_signature"] = map[string]any{"status": "valid", "verified": true, "key_id": "0123456789abcdef", "signed_at": "2026-12-17T00:00:00Z", "chain_head": strings.Repeat("a", 64)}
			},
		},
		{
			name: "absent custody signature and unchained legacy log",
			mutate: func(d map[string]any) {
				c := d["case"].(map[string]any)
				c["custody_chain"] = map[string]any{"status": "unchained", "entries": float64(13)}
				c["custody_signature"] = map[string]any{"status": "absent", "verified": false, "error": "no custody.jsonl.sig in case directory"}
			},
		},
		{
			name: "invalid custody signature with error message",
			mutate: func(d map[string]any) {
				c := d["case"].(map[string]any)
				c["custody_signature"] = map[string]any{"status": "invalid", "verified": false, "error": "custody.jsonl sha256 does not match signed digest"}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := loadFixture(t)
			tc.mutate(doc)
			if err := validateDoc(t, doc); err != nil {
				t.Fatalf("valid v0.7.0 document rejected: %v", err)
			}
		})
	}
}

func firstFinding(d map[string]any) map[string]any {
	findings, _ := d["findings"].([]any)
	f, _ := findings[0].(map[string]any)
	return f
}

func firstTimelineEvent(d map[string]any) map[string]any {
	timeline, _ := d["timeline"].([]any)
	ev, _ := timeline[0].(map[string]any)
	return ev
}

func firstArtifact(d map[string]any) map[string]any {
	c, _ := d["case"].(map[string]any)
	m, _ := c["manifest"].(map[string]any)
	files, _ := m["files"].([]any)
	f, _ := files[0].(map[string]any)
	return f
}

func inlineValidate(t *testing.T, schema, doc string) error {
	t.Helper()
	dir := t.TempDir()
	sp := filepath.Join(dir, "schema.json")
	if err := os.WriteFile(sp, []byte(schema), 0o644); err != nil {
		t.Fatal(err)
	}
	return ValidateBytes(sp, []byte(doc))
}

func TestValidatorKeywords(t *testing.T) {
	schema := `{
	  "$defs": {
	    "item": {
	      "type": "object",
	      "required": ["name"],
	      "properties": {"name": {"type": "string", "pattern": "^[a-z]+$"}},
	      "additionalProperties": false
	    }
	  },
	  "type": "object",
	  "required": ["kind", "value"],
	  "properties": {
	    "kind": {"enum": ["a", "b"]},
	    "value": {"type": ["integer", "null"], "minimum": 1, "maximum": 10},
	    "items": {"type": "array", "items": {"$ref": "#/$defs/item"}},
	    "choice": {"oneOf": [{"type": "string"}, {"type": "integer"}]},
	    "num": {"oneOf": [{"type": "number"}, {"type": "integer"}]},
	    "loose": {"anyOf": [{"type": "string", "const": "x"}, {"type": "boolean"}]},
	    "tags": {"type": "object", "additionalProperties": {"type": "integer"}}
	  }
	}`
	ok := `{"kind":"a","value":5,"items":[{"name":"abc"}],"choice":"s","loose":true,"tags":{"n":1}}`
	if err := inlineValidate(t, schema, ok); err != nil {
		t.Fatalf("valid doc rejected: %v", err)
	}
	if err := inlineValidate(t, schema, `{"kind":"a","value":null}`); err != nil {
		t.Fatalf("null allowed by type array rejected: %v", err)
	}
	bad := []struct {
		name, doc, want string
	}{
		{"enum", `{"kind":"c","value":1}`, "enum"},
		{"integer", `{"kind":"a","value":1.5}`, "expected type"},
		{"minimum", `{"kind":"a","value":0}`, "less than minimum"},
		{"maximum", `{"kind":"a","value":11}`, "greater than maximum"},
		{"pattern", `{"kind":"a","value":1,"items":[{"name":"NOPE"}]}`, "pattern"},
		{"additionalProperties false", `{"kind":"a","value":1,"items":[{"name":"ok","extra":1}]}`, "unexpected property"},
		{"additionalProperties schema", `{"kind":"a","value":1,"tags":{"n":"str"}}`, "expected type"},
		{"oneOf none", `{"kind":"a","value":1,"choice":true}`, "oneOf"},
		{"oneOf both", `{"kind":"a","value":1,"num":3}`, "oneOf"},
		{"anyOf none", `{"kind":"a","value":1,"loose":3}`, "anyOf"},
		{"required item", `{"kind":"a","value":1,"items":[{}]}`, "missing required property"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			err := inlineValidate(t, schema, tc.doc)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestValidatorRejectsBadInputs(t *testing.T) {
	schema := `{"type":"object","additionalProperties":true}`
	if err := inlineValidate(t, schema, `{not json`); err == nil || !strings.Contains(err.Error(), "parse document") {
		t.Fatalf("invalid JSON error = %v", err)
	}
	if err := inlineValidate(t, `{not json`, `{}`); err == nil || !strings.Contains(err.Error(), "parse schema") {
		t.Fatalf("invalid schema error = %v", err)
	}
	badRef := `{"$ref":"#/$defs/missing"}`
	if err := inlineValidate(t, badRef, `{}`); err == nil || !strings.Contains(err.Error(), "unresolved $ref") {
		t.Fatalf("bad ref error = %v", err)
	}
}
