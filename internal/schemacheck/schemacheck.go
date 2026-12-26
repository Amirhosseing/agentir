// Package schemacheck implements a small, dependency-free JSON Schema validator
// for the subset of draft 2020-12 keywords used by AgentIR's published schemas.
// It supports: $ref (local #/$defs/... only), type (string or array), required,
// properties, items, enum, const, pattern, minimum, maximum, additionalProperties
// (bool or schema), anyOf, oneOf and $defs. Other keywords are ignored.
package schemacheck

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strings"
)

type validator struct {
	root map[string]any
}

// Validate reads a JSON Schema document and a JSON document from disk and
// validates the document against the schema.
func Validate(schemaPath, docPath string) error {
	doc, err := os.ReadFile(docPath)
	if err != nil {
		return err
	}
	return ValidateBytes(schemaPath, doc)
}

// ValidateBytes validates raw JSON document bytes against the schema file.
func ValidateBytes(schemaPath string, data []byte) error {
	schemaData, err := os.ReadFile(schemaPath)
	if err != nil {
		return err
	}
	var schema map[string]any
	if err := json.Unmarshal(schemaData, &schema); err != nil {
		return fmt.Errorf("parse schema: %w", err)
	}
	if schema == nil {
		return fmt.Errorf("parse schema: top-level schema must be an object")
	}
	var doc any
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse document: %w", err)
	}
	return (&validator{root: schema}).validate(schema, doc, "$")
}

func (v *validator) resolve(ref string) (any, error) {
	if !strings.HasPrefix(ref, "#/") {
		return nil, fmt.Errorf("unsupported $ref %q (only local #/$defs/... refs are supported)", ref)
	}
	var cur any = v.root
	for _, raw := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		part := strings.ReplaceAll(strings.ReplaceAll(raw, "~1", "/"), "~0", "~")
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("unresolved $ref %q", ref)
		}
		next, ok := obj[part]
		if !ok {
			return nil, fmt.Errorf("unresolved $ref %q", ref)
		}
		cur = next
	}
	return cur, nil
}

func (v *validator) validate(schema any, value any, path string) error {
	switch schema.(type) {
	case nil, bool:
		if b, ok := schema.(bool); ok && !b {
			return fmt.Errorf("%s: value rejected by false schema", path)
		}
		return nil
	}
	s, ok := schema.(map[string]any)
	if !ok {
		return fmt.Errorf("%s: invalid schema node", path)
	}
	if ref, ok := s["$ref"].(string); ok {
		target, err := v.resolve(ref)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if err := v.validate(target, value, path); err != nil {
			return err
		}
	}
	if t, ok := s["type"]; ok {
		if err := checkType(t, value, path); err != nil {
			return err
		}
	}
	if c, ok := s["const"]; ok && !reflect.DeepEqual(c, value) {
		return fmt.Errorf("%s: value %v does not equal const %v", path, value, c)
	}
	if enum, ok := s["enum"].([]any); ok {
		matched := false
		for _, allowed := range enum {
			if reflect.DeepEqual(allowed, value) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%s: value %v is not one of the allowed enum values %v", path, value, enum)
		}
	}
	if pattern, ok := s["pattern"].(string); ok {
		if str, isStr := value.(string); isStr {
			re, err := regexp.Compile(pattern)
			if err != nil {
				return fmt.Errorf("%s: invalid schema pattern %q: %w", path, pattern, err)
			}
			if !re.MatchString(str) {
				return fmt.Errorf("%s: string %q does not match pattern %q", path, str, pattern)
			}
		}
	}
	if n, isNum := value.(float64); isNum {
		if min, ok := number(s["minimum"]); ok && n < min {
			return fmt.Errorf("%s: value %v is less than minimum %v", path, n, min)
		}
		if max, ok := number(s["maximum"]); ok && n > max {
			return fmt.Errorf("%s: value %v is greater than maximum %v", path, n, max)
		}
	}
	if anyOf, ok := s["anyOf"].([]any); ok {
		var errs []string
		for _, sub := range anyOf {
			err := v.validate(sub, value, path)
			if err == nil {
				errs = nil
				break
			}
			errs = append(errs, err.Error())
		}
		if len(errs) > 0 {
			return fmt.Errorf("%s: value does not match anyOf schemas (%s)", path, strings.Join(errs, "; "))
		}
	}
	if oneOf, ok := s["oneOf"].([]any); ok {
		matches := 0
		for _, sub := range oneOf {
			if v.validate(sub, value, path) == nil {
				matches++
			}
		}
		if matches != 1 {
			return fmt.Errorf("%s: value matched %d oneOf schemas (want exactly 1)", path, matches)
		}
	}
	switch val := value.(type) {
	case map[string]any:
		return v.validateObject(s, val, path)
	case []any:
		if items, ok := s["items"]; ok {
			for i, item := range val {
				if err := v.validate(items, item, fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (v *validator) validateObject(s map[string]any, val map[string]any, path string) error {
	if req, ok := s["required"].([]any); ok {
		for _, r := range req {
			name, ok := r.(string)
			if !ok {
				continue
			}
			if _, exists := val[name]; !exists {
				return fmt.Errorf("%s: missing required property %q", path, name)
			}
		}
	}
	props, _ := s["properties"].(map[string]any)
	keys := make([]string, 0, len(props))
	for name := range props {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	for _, name := range keys {
		if pv, exists := val[name]; exists {
			if err := v.validate(props[name], pv, path+"."+name); err != nil {
				return err
			}
		}
	}
	ap, hasAP := s["additionalProperties"]
	if !hasAP {
		return nil
	}
	extra := make([]string, 0)
	for name := range val {
		if _, declared := props[name]; !declared {
			extra = append(extra, name)
		}
	}
	sort.Strings(extra)
	switch a := ap.(type) {
	case bool:
		if !a && len(extra) > 0 {
			return fmt.Errorf("%s: unexpected property %q", path, extra[0])
		}
	case map[string]any:
		for _, name := range extra {
			if err := v.validate(a, val[name], path+"."+name); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkType(t any, value any, path string) error {
	var types []string
	switch tt := t.(type) {
	case string:
		types = []string{tt}
	case []any:
		for _, item := range tt {
			if s, ok := item.(string); ok {
				types = append(types, s)
			}
		}
	default:
		return fmt.Errorf("%s: invalid schema type keyword", path)
	}
	for _, typ := range types {
		if matchesType(typ, value) {
			return nil
		}
	}
	return fmt.Errorf("%s: expected type %s, got %s", path, strings.Join(types, " or "), jsonType(value))
}

func matchesType(typ string, value any) bool {
	switch typ {
	case "object":
		_, ok := value.(map[string]any)
		return ok
	case "array":
		_, ok := value.([]any)
		return ok
	case "string":
		_, ok := value.(string)
		return ok
	case "boolean":
		_, ok := value.(bool)
		return ok
	case "null":
		return value == nil
	case "number":
		_, ok := value.(float64)
		return ok
	case "integer":
		n, ok := value.(float64)
		return ok && math.Trunc(n) == n
	default:
		return false
	}
}

func jsonType(value any) string {
	switch value.(type) {
	case nil:
		return "null"
	case map[string]any:
		return "object"
	case []any:
		return "array"
	case string:
		return "string"
	case bool:
		return "boolean"
	case float64:
		return "number"
	default:
		return fmt.Sprintf("%T", value)
	}
}

func number(v any) (float64, bool) {
	f, ok := v.(float64)
	return f, ok
}
