package detect

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Amirhosseing/agentir/internal/trace"
)

// Sigma-lite rule evaluation.
//
// Supported subset (documented in docs/rules.md):
//   - top-level metadata: title, id, level (informational maps to low),
//     status, description, author, tags (list), logsource (parsed, informational)
//   - detection: named selections + condition. A selection is either a map of
//     field[|modifier...] -> value or list of values (AND across fields, OR
//     across values), a list of keywords (OR, substring match over all event
//     text), or a list of maps (OR of maps).
//   - field modifiers: contains, startswith, endswith, re, all, cased.
//     Default matching is case-insensitive equality for plain fields and
//     case-insensitive substring for contains/startswith/endswith; `re` uses
//     Go RE2 regular expressions (case-insensitive unless `cased`).
//   - condition: selection names, not, and, or, parentheses, and quantifiers
//     `1 of them`, `any of them`, `all of them`, `N of them`, `1 of sel*`,
//     `all of sel*`, `N of sel*`.
//
// Not supported: aggregations (| count() ...), near/sequence windows,
// timeframe, logsource-based filtering, YAML anchors/block scalars, and field
// mappings beyond the aliases listed in sigmaFieldAliases.

// SigmaRule is one parsed Sigma-lite rule.
type SigmaRule struct {
	ID          string            `json:"id"`
	Title       string            `json:"title"`
	Level       string            `json:"level"`
	Status      string            `json:"status,omitempty"`
	Description string            `json:"description,omitempty"`
	Author      string            `json:"author,omitempty"`
	Tags        []string          `json:"tags,omitempty"`
	Logsource   map[string]string `json:"logsource,omitempty"`
	Condition   string            `json:"condition"`
	File        string            `json:"file,omitempty"`
	selections  map[string]*sigmaSelection
	selOrder    []string
	cond        sigmaCond
}

type sigmaSelection struct {
	keywords []string
	maps     []sigmaMap
}

type sigmaMap struct {
	fields []sigmaMatcher
}

type sigmaMatcher struct {
	field   string
	values  []string
	regexes []*regexp.Regexp
	op      string // eq, contains, startswith, endswith, re
	all     bool
	cased   bool
}

// sigmaFieldAliases maps Sigma-style field names (lower-case) to canonical
// normalized timeline event fields. The canonical names are listed in
// sigmaCanonical.
var sigmaFieldAliases = map[string]string{
	"command": "command", "commandline": "command", "command_line": "command", "cmd": "command",
	"process.commandline": "command", "process.command_line": "command", "process.cmd": "command",
	"file_path": "file_path", "filepath": "file_path", "file": "file_path", "path": "file_path",
	"targetfilename": "file_path", "target_filename": "file_path", "image": "file_path", "process.path": "file_path",
	"tool": "tool", "tool_name": "tool", "provider": "tool", "provider_name": "tool", "process.name": "tool",
	"event_type": "event_type", "type": "event_type", "eventtype": "event_type",
	"agent": "agent", "harness": "agent",
	"url": "url", "uri": "url", "destination.url": "url", "network.url": "url",
	"mcp_server": "mcp_server", "mcpserver": "mcp_server", "mcp.server": "mcp_server",
	"mcp_tool": "mcp_tool", "mcptool": "mcp_tool", "mcp.tool": "mcp_tool",
	"arguments": "arguments", "args": "arguments", "mcp_call.args": "arguments", "mcp_call.arguments": "arguments",
	"mcp_call": "mcp_call", "mcp": "mcp_call",
	"prompt": "prompt", "content": "content", "cwd": "cwd", "working_directory": "cwd", "model": "model",
	"session_id": "session_id", "session": "session_id", "source": "source", "id": "id",
	"file_operation": "file_operation", "error": "error", "timestamp": "timestamp",
}

// SigmaFieldAliases returns the supported Sigma field names mapped to the
// canonical normalized timeline event fields.
func SigmaFieldAliases() map[string]string {
	out := make(map[string]string, len(sigmaFieldAliases))
	for k, v := range sigmaFieldAliases {
		out[k] = v
	}
	return out
}

var sigmaSeverity = map[string]string{
	"critical":      "critical",
	"high":          "high",
	"medium":        "medium",
	"low":           "low",
	"informational": "low",
}

// LoadSigmaRules reads all *.yml / *.yaml files in dir (non-recursive, sorted
// by name) and parses each as one Sigma-lite rule or a YAML list of rules.
// Only local files are read; nothing is fetched or executed.
func LoadSigmaRules(dir string) ([]SigmaRule, []string, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, nil, err
	}
	var files []string
	if !info.IsDir() {
		files = []string{dir}
	} else {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, nil, err
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			ext := strings.ToLower(filepath.Ext(e.Name()))
			if ext == ".yml" || ext == ".yaml" {
				files = append(files, filepath.Join(dir, e.Name()))
			}
		}
		sort.Strings(files)
	}
	if len(files) == 0 {
		return nil, nil, fmt.Errorf("no Sigma-lite rule files (*.yml, *.yaml) found in %s", dir)
	}
	var rules []SigmaRule
	var warnings []string
	seen := map[string]string{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, nil, err
		}
		if len(data) > 1<<20 {
			return nil, nil, fmt.Errorf("%s: rule file exceeds 1 MiB", f)
		}
		parsed, err := ParseSigmaRules(string(data), filepath.Base(f))
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", f, err)
		}
		for _, r := range parsed {
			if prev, dup := seen[r.ID]; dup {
				warnings = append(warnings, fmt.Sprintf("sigma rule id %q in %s duplicates %s; skipping duplicate", r.ID, r.File, prev))
				continue
			}
			seen[r.ID] = r.File
			rules = append(rules, r)
		}
	}
	if len(rules) == 0 {
		return nil, warnings, fmt.Errorf("no Sigma-lite rules loaded from %s", dir)
	}
	return rules, warnings, nil
}

// ParseSigmaRules parses a Sigma-lite YAML document (a single rule mapping or
// a list of rule mappings).
func ParseSigmaRules(src, sourceName string) ([]SigmaRule, error) {
	doc, err := parseYAMLSubset(src)
	if err != nil {
		return nil, err
	}
	var items []any
	switch x := doc.(type) {
	case map[string]any:
		items = []any{x}
	case []any:
		items = x
	default:
		return nil, fmt.Errorf("Sigma-lite document must be a mapping or a list of mappings")
	}
	var out []SigmaRule
	for i, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("rule %d: expected a mapping", i+1)
		}
		r, err := parseSigmaRule(m, sourceName)
		if err != nil {
			return nil, fmt.Errorf("rule %d: %w", i+1, err)
		}
		out = append(out, r)
	}
	return out, nil
}

func parseSigmaRule(m map[string]any, sourceName string) (SigmaRule, error) {
	r := SigmaRule{Level: "medium", File: sourceName}
	r.Title = strings.TrimSpace(yamlString(m["title"]))
	r.Status = strings.TrimSpace(yamlString(m["status"]))
	r.Description = strings.TrimSpace(yamlString(m["description"]))
	r.Author = strings.TrimSpace(yamlString(m["author"]))
	if lvl := strings.ToLower(strings.TrimSpace(yamlString(m["level"]))); lvl != "" {
		sev, ok := sigmaSeverity[lvl]
		if !ok {
			return r, fmt.Errorf("unsupported level %q (want critical, high, medium, low or informational)", lvl)
		}
		r.Level = sev
	}
	if r.Title == "" {
		return r, fmt.Errorf("missing required field title")
	}
	if tags, ok := m["tags"]; ok {
		switch t := tags.(type) {
		case []any:
			for _, v := range t {
				if s := strings.TrimSpace(yamlString(v)); s != "" {
					r.Tags = append(r.Tags, s)
				}
			}
		case string:
			if t != "" {
				r.Tags = append(r.Tags, t)
			}
		}
	}
	if ls, ok := m["logsource"].(map[string]any); ok {
		r.Logsource = map[string]string{}
		for k, v := range ls {
			r.Logsource[k] = yamlString(v)
		}
	}
	rawID := strings.TrimSpace(yamlString(m["id"]))
	if rawID == "" {
		sum := sha256.Sum256([]byte(r.Title + "|" + sourceName))
		rawID = "auto-" + hex.EncodeToString(sum[:4])
	}
	if !validRuleIDPart(rawID) {
		return r, fmt.Errorf("invalid rule id %q (allowed: letters, digits, '.', '_', '-', at most 64 characters)", rawID)
	}
	r.ID = rawID

	det, ok := m["detection"].(map[string]any)
	if !ok {
		return r, fmt.Errorf("missing detection mapping")
	}
	r.selections = map[string]*sigmaSelection{}
	for _, key := range sortedKeys(det) {
		if key == "condition" || key == "timeframe" {
			continue
		}
		sel, err := parseSigmaSelection(key, det[key])
		if err != nil {
			return r, err
		}
		r.selections[key] = sel
		r.selOrder = append(r.selOrder, key)
	}
	if len(r.selections) == 0 {
		return r, fmt.Errorf("detection has no selections")
	}
	condStr, err := sigmaConditionString(det["condition"])
	if err != nil {
		return r, err
	}
	r.Condition = condStr
	cond, err := parseSigmaCondition(condStr, r.selections)
	if err != nil {
		return r, fmt.Errorf("condition %q: %w", condStr, err)
	}
	r.cond = cond
	return r, nil
}

func validRuleIDPart(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i, c := range s {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-'
		if !ok || (i == 0 && !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func yamlString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		var parts []string
		for _, item := range x {
			parts = append(parts, yamlString(item))
		}
		return strings.Join(parts, ",")
	default:
		return ""
	}
}

func sigmaConditionString(v any) (string, error) {
	switch x := v.(type) {
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return "", fmt.Errorf("empty condition")
		}
		return s, nil
	case []any:
		var parts []string
		for _, item := range x {
			s, ok := item.(string)
			if !ok || strings.TrimSpace(s) == "" {
				return "", fmt.Errorf("condition list must contain non-empty strings")
			}
			parts = append(parts, "("+strings.TrimSpace(s)+")")
		}
		if len(parts) == 0 {
			return "", fmt.Errorf("empty condition")
		}
		return strings.Join(parts, " or "), nil
	default:
		return "", fmt.Errorf("missing detection condition")
	}
}

func parseSigmaSelection(name string, v any) (*sigmaSelection, error) {
	sel := &sigmaSelection{}
	switch x := v.(type) {
	case map[string]any:
		sm, err := parseSigmaMap(name, x)
		if err != nil {
			return nil, err
		}
		sel.maps = append(sel.maps, sm)
	case []any:
		if len(x) == 0 {
			return nil, fmt.Errorf("selection %q is empty", name)
		}
		allScalar := true
		for _, item := range x {
			if _, isMap := item.(map[string]any); isMap {
				allScalar = false
				break
			}
		}
		if allScalar {
			for _, item := range x {
				s, ok := item.(string)
				if !ok || strings.TrimSpace(s) == "" {
					return nil, fmt.Errorf("selection %q keyword list must contain non-empty strings", name)
				}
				sel.keywords = append(sel.keywords, s)
			}
		} else {
			for _, item := range x {
				mm, ok := item.(map[string]any)
				if !ok {
					return nil, fmt.Errorf("selection %q must be a map, a keyword list, or a list of maps", name)
				}
				sm, err := parseSigmaMap(name, mm)
				if err != nil {
					return nil, err
				}
				sel.maps = append(sel.maps, sm)
			}
		}
	case string:
		if strings.TrimSpace(x) == "" {
			return nil, fmt.Errorf("selection %q is empty", name)
		}
		sel.keywords = []string{x}
	default:
		return nil, fmt.Errorf("selection %q must be a map, a keyword list, or a list of maps", name)
	}
	return sel, nil
}

func parseSigmaMap(name string, m map[string]any) (sigmaMap, error) {
	sm := sigmaMap{}
	if len(m) == 0 {
		return sm, fmt.Errorf("selection %q has an empty map", name)
	}
	for _, fieldSpec := range sortedKeys(m) {
		matcher, err := parseSigmaMatcher(fieldSpec, m[fieldSpec])
		if err != nil {
			return sm, fmt.Errorf("selection %q: %w", name, err)
		}
		sm.fields = append(sm.fields, matcher)
	}
	return sm, nil
}

func parseSigmaMatcher(spec string, v any) (sigmaMatcher, error) {
	parts := strings.Split(spec, "|")
	fieldRaw := strings.ToLower(strings.TrimSpace(parts[0]))
	canon, ok := sigmaFieldAliases[fieldRaw]
	if !ok {
		return sigmaMatcher{}, fmt.Errorf("unsupported field %q (see docs/rules.md for supported fields and aliases)", parts[0])
	}
	mt := sigmaMatcher{field: canon, op: "eq"}
	opSet := false
	for _, mod := range parts[1:] {
		switch strings.ToLower(strings.TrimSpace(mod)) {
		case "contains", "startswith", "endswith", "re":
			if opSet {
				return mt, fmt.Errorf("field %q has more than one match modifier", spec)
			}
			mt.op = strings.ToLower(strings.TrimSpace(mod))
			opSet = true
		case "all":
			mt.all = true
		case "cased":
			mt.cased = true
		case "eq", "exact":
			// default equality; accepted explicitly
		default:
			return mt, fmt.Errorf("unsupported modifier %q on field %q", mod, spec)
		}
	}
	var vals []string
	switch x := v.(type) {
	case []any:
		if len(x) == 0 {
			return mt, fmt.Errorf("field %q has an empty value list", spec)
		}
		for _, item := range x {
			s, ok := item.(string)
			if !ok || s == "" {
				return mt, fmt.Errorf("field %q values must be non-empty strings", spec)
			}
			vals = append(vals, s)
		}
	case string:
		if x == "" {
			return mt, fmt.Errorf("field %q has an empty value", spec)
		}
		vals = []string{x}
	default:
		return mt, fmt.Errorf("field %q value must be a string or list of strings", spec)
	}
	mt.values = vals
	if mt.op == "re" {
		for _, pat := range vals {
			if len(pat) > 2048 {
				return mt, fmt.Errorf("field %q regex is too long (max 2048 characters)", spec)
			}
			expr := pat
			if !mt.cased && !strings.HasPrefix(pat, "(?") {
				expr = "(?i)" + pat
			}
			re, err := regexp.Compile(expr)
			if err != nil {
				return mt, fmt.Errorf("field %q invalid regex %q: %v", spec, pat, err)
			}
			mt.regexes = append(mt.regexes, re)
		}
	}
	return mt, nil
}

// ---------- event field extraction ----------

func sigmaFields(ev trace.Event) map[string]string {
	line := ""
	if ev.Line > 0 {
		line = strconv.Itoa(ev.Line)
	}
	errStr := ""
	if ev.Error {
		errStr = "true"
	}
	mcp := strings.Trim(ev.MCPServer+"/"+ev.MCPTool, "/")
	if ev.Arguments != "" {
		mcp = strings.TrimSpace(mcp + " " + ev.Arguments)
	}
	f := map[string]string{
		"command": ev.Command, "cwd": ev.Cwd, "file_path": ev.FilePath, "file_operation": ev.FileOperation,
		"tool": ev.Tool, "event_type": ev.Type, "agent": ev.Agent, "url": ev.URL,
		"mcp_server": ev.MCPServer, "mcp_tool": ev.MCPTool, "arguments": ev.Arguments, "mcp_call": mcp,
		"prompt": ev.Prompt, "content": ev.Content, "model": ev.Model, "session_id": ev.SessionID,
		"source": ev.Source, "id": ev.ID, "error": errStr, "line": line, "timestamp": ev.Timestamp,
	}
	return f
}

func sigmaAllText(ev trace.Event) string {
	var parts []string
	for _, v := range []string{
		ev.Type, ev.Agent, ev.Tool, ev.Command, ev.Cwd, ev.FilePath, ev.FileOperation, ev.URL,
		ev.MCPServer, ev.MCPTool, ev.Arguments, ev.Prompt, ev.Content, ev.Model, ev.SessionID, ev.Source,
	} {
		if v != "" {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, "\n")
}

func (mt *sigmaMatcher) matchValue(val, pattern string) bool {
	if !mt.cased {
		val = strings.ToLower(val)
		pattern = strings.ToLower(pattern)
	}
	switch mt.op {
	case "contains":
		return strings.Contains(val, pattern)
	case "startswith":
		return strings.HasPrefix(val, pattern)
	case "endswith":
		return strings.HasSuffix(val, pattern)
	default:
		return val == pattern
	}
}

func (mt *sigmaMatcher) match(fields map[string]string) bool {
	val, ok := fields[mt.field]
	if !ok {
		return false
	}
	if mt.op == "re" {
		matched := false
		for _, re := range mt.regexes {
			if re.MatchString(val) {
				matched = true
				break
			}
		}
		if mt.all {
			for _, re := range mt.regexes {
				if !re.MatchString(val) {
					return false
				}
			}
			return len(mt.regexes) > 0
		}
		return matched
	}
	if mt.all {
		for _, p := range mt.values {
			if !mt.matchValue(val, p) {
				return false
			}
		}
		return true
	}
	for _, p := range mt.values {
		if mt.matchValue(val, p) {
			return true
		}
	}
	return false
}

func (s *sigmaSelection) match(ev trace.Event, fields map[string]string, allText string) bool {
	for _, kw := range s.keywords {
		if allText == "" {
			allText = sigmaAllText(ev)
		}
		if strings.Contains(strings.ToLower(allText), strings.ToLower(kw)) {
			return true
		}
	}
	for _, sm := range s.maps {
		ok := true
		for i := range sm.fields {
			if !sm.fields[i].match(fields) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// ---------- condition parser ----------

type sigmaCond interface {
	eval(sel map[string]bool) bool
}

type condBool struct{ v bool }

func (c condBool) eval(map[string]bool) bool { return c.v }

type condSel struct{ name string }

func (c condSel) eval(sel map[string]bool) bool { return sel[c.name] }

type condNot struct{ inner sigmaCond }

func (c condNot) eval(sel map[string]bool) bool { return !c.inner.eval(sel) }

type condAnd struct{ left, right sigmaCond }

func (c condAnd) eval(sel map[string]bool) bool { return c.left.eval(sel) && c.right.eval(sel) }

type condOr struct{ left, right sigmaCond }

func (c condOr) eval(sel map[string]bool) bool { return c.left.eval(sel) || c.right.eval(sel) }

type condQuant struct {
	min      int // -1 means all
	patterns []*regexp.Regexp
	names    []string
}

func (c condQuant) eval(sel map[string]bool) bool {
	matched, total := 0, 0
	for _, name := range c.names {
		total++
		if sel[name] {
			matched++
		}
	}
	if c.min < 0 {
		return total > 0 && matched == total
	}
	return matched >= c.min
}

type sigmaCondParser struct {
	toks []string
	pos  int
	sel  map[string]*sigmaSelection
}

func tokenizeSigmaCondition(s string) []string {
	var toks []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		switch r {
		case '(', ')':
			flush()
			toks = append(toks, string(r))
		case ' ', '\t', '\n', '\r':
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return toks
}

func parseSigmaCondition(s string, selections map[string]*sigmaSelection) (sigmaCond, error) {
	toks := tokenizeSigmaCondition(s)
	if len(toks) == 0 {
		return nil, fmt.Errorf("empty condition")
	}
	names := make([]string, 0, len(selections))
	for k := range selections {
		names = append(names, k)
	}
	sort.Strings(names)
	p := &sigmaCondParser{toks: toks, sel: selections}
	c, err := p.parseOr(names)
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.toks) {
		return nil, fmt.Errorf("unexpected token %q", p.toks[p.pos])
	}
	return c, nil
}

func (p *sigmaCondParser) peek() string {
	if p.pos >= len(p.toks) {
		return ""
	}
	return p.toks[p.pos]
}

func (p *sigmaCondParser) next() string {
	t := p.peek()
	p.pos++
	return t
}

func (p *sigmaCondParser) parseOr(names []string) (sigmaCond, error) {
	left, err := p.parseAnd(names)
	if err != nil {
		return nil, err
	}
	for strings.EqualFold(p.peek(), "or") {
		p.next()
		right, err := p.parseAnd(names)
		if err != nil {
			return nil, err
		}
		left = condOr{left, right}
	}
	return left, nil
}

func (p *sigmaCondParser) parseAnd(names []string) (sigmaCond, error) {
	left, err := p.parseNot(names)
	if err != nil {
		return nil, err
	}
	for strings.EqualFold(p.peek(), "and") {
		p.next()
		right, err := p.parseNot(names)
		if err != nil {
			return nil, err
		}
		left = condAnd{left, right}
	}
	return left, nil
}

func (p *sigmaCondParser) parseNot(names []string) (sigmaCond, error) {
	if strings.EqualFold(p.peek(), "not") {
		p.next()
		inner, err := p.parseNot(names)
		if err != nil {
			return nil, err
		}
		return condNot{inner}, nil
	}
	return p.parsePrimary(names)
}

func (p *sigmaCondParser) parsePrimary(names []string) (sigmaCond, error) {
	tok := p.next()
	if tok == "" {
		return nil, fmt.Errorf("unexpected end of condition")
	}
	if tok == "(" {
		inner, err := p.parseOr(names)
		if err != nil {
			return nil, err
		}
		if p.next() != ")" {
			return nil, fmt.Errorf("missing closing parenthesis")
		}
		return inner, nil
	}
	low := strings.ToLower(tok)
	// Quantifier: 1 of ..., all of ..., any of ..., N of ...
	if low == "all" || low == "any" || low == "1" || isDigits(low) {
		if strings.EqualFold(p.peek(), "of") {
			p.next()
			target := p.next()
			if target == "" {
				return nil, fmt.Errorf("%q of is missing a target", tok)
			}
			q := condQuant{min: 1}
			switch {
			case low == "all":
				q.min = -1
			case low == "any":
				q.min = 1
			default:
				n, err := strconv.Atoi(low)
				if err != nil || n < 1 {
					return nil, fmt.Errorf("invalid quantifier %q", tok)
				}
				q.min = n
			}
			if strings.EqualFold(target, "them") {
				q.names = append(q.names, names...)
			} else {
				re, err := sigmaGlobRegexp(target)
				if err != nil {
					return nil, fmt.Errorf("invalid selection pattern %q", target)
				}
				q.patterns = []*regexp.Regexp{re}
				for _, n := range names {
					if re.MatchString(n) {
						q.names = append(q.names, n)
					}
				}
			}
			if len(q.names) == 0 {
				return nil, fmt.Errorf("pattern %q matches no selection", target)
			}
			if q.min > 0 && q.min > len(q.names) {
				// Valid but never true; keep as-is.
			}
			return q, nil
		}
	}
	if low == "and" || low == "or" || low == "of" || tok == ")" {
		return nil, fmt.Errorf("unexpected token %q", tok)
	}
	if _, ok := p.sel[tok]; !ok {
		return nil, fmt.Errorf("unknown selection %q", tok)
	}
	return condSel{tok}, nil
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func sigmaGlobRegexp(pattern string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.WriteString("^")
	for _, r := range pattern {
		switch r {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}

// Evaluate reports whether the rule's condition matches the event.
func (r *SigmaRule) Evaluate(ev trace.Event) bool {
	if r == nil || r.cond == nil {
		return false
	}
	fields := sigmaFields(ev)
	allText := ""
	allTextSet := false
	sel := make(map[string]bool, len(r.selections))
	for name, s := range r.selections {
		if !allTextSet && len(s.keywords) > 0 {
			allText = sigmaAllText(ev)
			allTextSet = true
		}
		sel[name] = s.match(ev, fields, allText)
	}
	return r.cond.eval(sel)
}

// SigmaRuleSummary is a JSON-friendly description of a loaded rule.
type SigmaRuleSummary struct {
	ID          string            `json:"id"`
	Title       string            `json:"title"`
	Level       string            `json:"level"`
	Tags        []string          `json:"tags,omitempty"`
	Logsource   map[string]string `json:"logsource,omitempty"`
	Condition   string            `json:"condition"`
	File        string            `json:"file,omitempty"`
	Description string            `json:"description,omitempty"`
}

// Summary returns metadata for listing loaded rules.
func (r SigmaRule) Summary() SigmaRuleSummary {
	return SigmaRuleSummary{
		ID: r.ID, Title: r.Title, Level: r.Level, Tags: append([]string(nil), r.Tags...),
		Logsource: r.Logsource, Condition: r.Condition, File: r.File, Description: r.Description,
	}
}

// EvaluateSigma runs all Sigma-lite rules against the events and returns
// findings with rule IDs prefixed "SIGMA-" and source "sigma".
func EvaluateSigma(rules []SigmaRule, events []trace.Event) []Finding {
	var out []Finding
	for i := range rules {
		rule := &rules[i]
		ruleID := "SIGMA-" + rule.ID
		tags := append([]string{"sigma"}, rule.Tags...)
		r := Rule{
			ID: ruleID, Title: rule.Title, Severity: rule.Level, Tags: tags,
			Description:    rule.Description,
			Recommendation: "Review the matched event against the Sigma-lite rule logic and validate with host or cloud telemetry.",
		}
		if rule.Description == "" {
			r.Description = "User-supplied Sigma-lite rule " + rule.ID
		}
		for _, ev := range events {
			if !rule.Evaluate(ev) {
				continue
			}
			f := newFinding(ruleID, r, []trace.Event{ev}, rule.Level, "sigma: "+rule.Title+" matched "+ev.Type+": "+ev.Preview(160), ev.Summary())
			f.Source = "sigma"
			out = append(out, f)
		}
	}
	return out
}

// DescribeSigmaRules loads and lists rule metadata without evaluating events.
func DescribeSigmaRules(dir string) ([]SigmaRuleSummary, []string, error) {
	rules, warns, err := LoadSigmaRules(dir)
	if err != nil {
		return nil, warns, err
	}
	out := make([]SigmaRuleSummary, 0, len(rules))
	for _, r := range rules {
		out = append(out, r.Summary())
	}
	return out, warns, nil
}

// walkRuleFiles is a small helper shared by rule loaders that accept either a
// file or a directory.
func walkRuleFiles(path string) ([]string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{path}, nil
	}
	var files []string
	err = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		files = append(files, p)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}
