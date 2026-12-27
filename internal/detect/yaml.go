package detect

import (
	"fmt"
	"strconv"
	"strings"
)

// This file implements a deliberately small YAML subset loader for Sigma-lite
// rule files. Supported: block mappings by indentation, block sequences
// ("- item", including "- key: value" maps), flow sequences of scalars
// ("[a, b]"), plain/single-quoted/double-quoted scalars, comments ("# ...")
// and blank lines. Not supported: anchors/aliases, tags, multi-line block
// scalars (| and >), flow mappings, multi-document streams, dates as typed
// values. Every scalar is returned as a string. Anything outside the subset is
// a load error so a misread rule can never silently match the wrong thing.

type yamlLine struct {
	indent int
	text   string
	num    int
}

// parseYAMLSubset parses the supported YAML subset into map[string]any /
// []any / string values.
func parseYAMLSubset(src string) (any, error) {
	rawLines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	var lines []yamlLine
	for i, raw := range rawLines {
		if strings.ContainsRune(raw, '\t') && strings.TrimSpace(raw) != "" {
			// Tabs in indentation are ambiguous; reject them.
			lead := raw[:len(raw)-len(strings.TrimLeft(raw, " \t"))]
			if strings.ContainsRune(lead, '\t') {
				return nil, fmt.Errorf("line %d: tab indentation is not supported", i+1)
			}
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if trimmed == "---" && len(lines) == 0 {
			continue
		}
		if trimmed == "..." {
			break
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " "))
		lines = append(lines, yamlLine{indent: indent, text: stripYAMLComment(strings.TrimRight(raw[indent:], " ")), num: i + 1})
	}
	if len(lines) == 0 {
		return nil, fmt.Errorf("empty YAML document")
	}
	p := &yamlParser{lines: lines}
	val, err := p.parseBlock(lines[0].indent)
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.lines) {
		return nil, fmt.Errorf("line %d: unexpected content (bad indentation)", p.lines[p.pos].num)
	}
	return val, nil
}

type yamlParser struct {
	lines []yamlLine
	pos   int
}

func (p *yamlParser) parseBlock(indent int) (any, error) {
	if p.pos >= len(p.lines) {
		return nil, fmt.Errorf("unexpected end of YAML document")
	}
	l := p.lines[p.pos]
	if l.indent != indent {
		return nil, fmt.Errorf("line %d: bad indentation", l.num)
	}
	if isSeqItem(l.text) {
		return p.parseSeq(indent)
	}
	if _, _, ok := splitYAMLKey(l.text); ok {
		return p.parseMap(indent)
	}
	// A lone scalar (for example a rule file containing only a keyword list).
	p.pos++
	return parseYAMLScalar(l.text, l.num)
}

func isSeqItem(s string) bool {
	return s == "-" || strings.HasPrefix(s, "- ")
}

func (p *yamlParser) parseSeq(indent int) ([]any, error) {
	out := []any{}
	for p.pos < len(p.lines) {
		l := p.lines[p.pos]
		if l.indent < indent {
			break
		}
		if l.indent > indent || !isSeqItem(l.text) {
			if l.indent == indent {
				break
			}
			return nil, fmt.Errorf("line %d: bad indentation in sequence", l.num)
		}
		rest := strings.TrimSpace(strings.TrimPrefix(l.text, "-"))
		if rest == "" {
			p.pos++
			if p.pos < len(p.lines) && p.lines[p.pos].indent > indent {
				v, err := p.parseBlock(p.lines[p.pos].indent)
				if err != nil {
					return nil, err
				}
				out = append(out, v)
			} else {
				out = append(out, "")
			}
			continue
		}
		if k, v, ok := splitYAMLKey(rest); ok && !strings.HasPrefix(rest, "{") && !strings.HasPrefix(rest, "[") {
			// Inline map item: "- key: value" starts a mapping whose first
			// entry lives on the dash line.
			itemIndent := indent + 2
			m := map[string]any{}
			p.pos++
			if v == "" {
				if p.pos < len(p.lines) && p.lines[p.pos].indent > itemIndent {
					child, err := p.parseBlock(p.lines[p.pos].indent)
					if err != nil {
						return nil, err
					}
					m[k] = child
				} else {
					m[k] = ""
				}
			} else {
				sv, err := parseYAMLScalar(v, l.num)
				if err != nil {
					return nil, err
				}
				m[k] = sv
			}
			if p.pos < len(p.lines) && p.lines[p.pos].indent >= itemIndent && !isSeqItem(p.lines[p.pos].text) {
				more, err := p.parseMap(itemIndent)
				if err != nil {
					return nil, err
				}
				for kk, vv := range more {
					if _, dup := m[kk]; dup {
						return nil, fmt.Errorf("line %d: duplicate key %q", p.lines[p.pos-1].num, kk)
					}
					m[kk] = vv
				}
			}
			out = append(out, m)
			continue
		}
		sv, err := parseYAMLScalar(rest, l.num)
		if err != nil {
			return nil, err
		}
		p.pos++
		out = append(out, sv)
	}
	return out, nil
}

func (p *yamlParser) parseMap(indent int) (map[string]any, error) {
	out := map[string]any{}
	for p.pos < len(p.lines) {
		l := p.lines[p.pos]
		if l.indent < indent {
			break
		}
		if l.indent > indent {
			return nil, fmt.Errorf("line %d: unexpected indentation", l.num)
		}
		if isSeqItem(l.text) {
			break
		}
		k, v, ok := splitYAMLKey(l.text)
		if !ok {
			return nil, fmt.Errorf("line %d: expected \"key: value\"", l.num)
		}
		if _, dup := out[k]; dup {
			return nil, fmt.Errorf("line %d: duplicate key %q", l.num, k)
		}
		p.pos++
		if v == "" {
			// Nested block, or an empty value.
			if p.pos < len(p.lines) && p.lines[p.pos].indent > indent {
				child, err := p.parseBlock(p.lines[p.pos].indent)
				if err != nil {
					return nil, err
				}
				out[k] = child
			} else {
				out[k] = ""
			}
			continue
		}
		sv, err := parseYAMLScalar(v, l.num)
		if err != nil {
			return nil, err
		}
		out[k] = sv
	}
	return out, nil
}

// splitYAMLKey splits "key: value" respecting quoted keys. The key is
// returned unquoted.
func splitYAMLKey(s string) (string, string, bool) {
	if s == "" {
		return "", "", false
	}
	if s[0] == '"' || s[0] == '\'' {
		q := s[0]
		end := -1
		for i := 1; i < len(s); i++ {
			if s[i] == q {
				if q == '\'' && i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				if q == '"' && s[i-1] == '\\' {
					continue
				}
				end = i
				break
			}
		}
		if end < 0 {
			return "", "", false
		}
		rest := strings.TrimSpace(s[end+1:])
		if !strings.HasPrefix(rest, ":") {
			return "", "", false
		}
		key, err := unquoteYAMLScalar(s[:end+1], 0)
		if err != nil {
			return "", "", false
		}
		return key, strings.TrimSpace(rest[1:]), true
	}
	// Plain key: the first ':' followed by space or end of string, and not
	// inside brackets/quotes.
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '[', '{':
			depth++
		case ']', '}':
			if depth > 0 {
				depth--
			}
		case ':':
			if depth == 0 && (i+1 == len(s) || s[i+1] == ' ') {
				key := strings.TrimSpace(s[:i])
				if key == "" {
					return "", "", false
				}
				return key, strings.TrimSpace(s[i+1:]), true
			}
		}
	}
	return "", "", false
}

// stripYAMLComment removes a trailing " # ..." comment that is not inside
// quotes.
func stripYAMLComment(s string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\'' && !inDouble:
			inSingle = !inSingle
		case c == '"' && !inSingle:
			if i == 0 || s[i-1] != '\\' {
				inDouble = !inDouble
			}
		case c == '#' && !inSingle && !inDouble:
			if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
				return strings.TrimRight(s[:i], " ")
			}
		}
	}
	return s
}

func parseYAMLScalar(v string, line int) (any, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", nil
	}
	if strings.HasPrefix(v, "[") {
		if !strings.HasSuffix(v, "]") {
			return nil, fmt.Errorf("line %d: unterminated flow sequence", line)
		}
		inner := strings.TrimSpace(v[1 : len(v)-1])
		out := []any{}
		if inner == "" {
			return out, nil
		}
		for _, part := range splitFlowItems(inner) {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			sv, err := parseYAMLScalar(part, line)
			if err != nil {
				return nil, err
			}
			out = append(out, sv)
		}
		return out, nil
	}
	if strings.HasPrefix(v, "{") {
		return nil, fmt.Errorf("line %d: flow mappings are not supported in Sigma-lite rules", line)
	}
	if v[0] == '|' || v[0] == '>' {
		return nil, fmt.Errorf("line %d: block scalars (| and >) are not supported in Sigma-lite rules", line)
	}
	if strings.HasPrefix(v, "&") || strings.HasPrefix(v, "*") || strings.HasPrefix(v, "!") {
		return nil, fmt.Errorf("line %d: anchors, aliases and tags are not supported in Sigma-lite rules", line)
	}
	return unquoteYAMLScalar(v, line)
}

func splitFlowItems(s string) []string {
	var out []string
	var cur strings.Builder
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\'' && !inDouble:
			inSingle = !inSingle
			cur.WriteByte(c)
		case c == '"' && !inSingle:
			if i == 0 || s[i-1] != '\\' {
				inDouble = !inDouble
			}
			cur.WriteByte(c)
		case c == ',' && !inSingle && !inDouble:
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	out = append(out, cur.String())
	return out
}

func unquoteYAMLScalar(v string, line int) (string, error) {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
		return strings.ReplaceAll(v[1:len(v)-1], "''", "'"), nil
	}
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		u, err := strconv.Unquote(v)
		if err != nil {
			return "", fmt.Errorf("line %d: invalid double-quoted string: %v", line, err)
		}
		return u, nil
	}
	if strings.HasPrefix(v, "'") || strings.HasPrefix(v, "\"") {
		return "", fmt.Errorf("line %d: unterminated quoted string", line)
	}
	return v, nil
}
