package detect

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// YARA-lite content matching.
//
// Supported rule grammar (documented in docs/rules.md):
//
//	rule NAME [: tag1 tag2] {
//	  meta:
//	    key = "value" | key = 123 | key = true
//	  strings:
//	    $a = "literal text"
//	    $b = "text" nocase
//	    $c = "text" nocase wide ascii
//	    $d = /regex/i
//	  condition:
//	    any of them | all of them | N of them | any of ($a*) | all of ($a, $b)
//	    | $a and not $b | $a or $b | not $a | N of ($a*) | ($a and $b) ...
//	}
//
// Not supported (deliberate limits): hex strings and jumps ([4-6]), regex
// modifiers other than i/s, `at`/`in` offsets, filesize, entrypoint, modules
// (pe/elf/math/hash), external variables, include, global/private rules,
// `for` loops, `N of them in (a..b)` ranges, string counts (#a), offsets (@a)
// and length (!a). Scanning is bounded: at most MaxYaraArtifactBytes bytes per
// artifact, at most MaxYaraRules rules per file and MaxYaraPatterns patterns
// per rule, with bounded-quantifier regexes recommended.

const (
	// MaxYaraArtifactBytes bounds how many bytes of one artifact are scanned.
	MaxYaraArtifactBytes = 4 << 20
	// MaxYaraRules bounds the rules accepted from one rule file.
	MaxYaraRules = 500
	// MaxYaraPatterns bounds the strings per rule.
	MaxYaraPatterns = 256
)

// YaraRule is one parsed YARA-lite rule.
type YaraRule struct {
	Name     string            `json:"name"`
	Tags     []string          `json:"tags,omitempty"`
	Meta     map[string]string `json:"meta,omitempty"`
	Strings  []YaraString      `json:"-"`
	Cond     string            `json:"condition"`
	File     string            `json:"file,omitempty"`
	cond     yaraCond
	patterns int
}

// YaraString is one string definition.
type YaraString struct {
	Ident  string
	Text   string
	Regex  *regexp.Regexp
	IsRe   bool
	Nocase bool
	Wide   bool
	ASCII  bool
}

// YaraMatch is one rule hit against an artifact.
type YaraMatch struct {
	Rule    string            `json:"rule"`
	Tags    []string          `json:"tags,omitempty"`
	Meta    map[string]string `json:"meta,omitempty"`
	Matched []string          `json:"matched_strings"`
}

// YaraArtifactMatch links rule matches to one evidence artifact.
type YaraArtifactMatch struct {
	ArtifactID   string      `json:"artifact_id"`
	EvidencePath string      `json:"evidence_path"`
	Size         int64       `json:"size"`
	ScannedBytes int         `json:"scanned_bytes"`
	Truncated    bool        `json:"truncated,omitempty"`
	Matches      []YaraMatch `json:"matches"`
}

// YaraStringHit is a byte offset and bounded preview for a matched string.
type YaraStringHit struct {
	ArtifactID string `json:"artifact_id"`
	Ident      string `json:"ident"`
	Offset     int    `json:"offset"`
	Preview    string `json:"preview"`
}

// ---------- parser ----------

type yaraLexer struct {
	src  string
	pos  int
	line int
}

func (l *yaraLexer) skipSpace() {
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		switch {
		case c == '\n':
			l.line++
			l.pos++
		case c == ' ' || c == '\t' || c == '\r':
			l.pos++
		case c == '/' && l.pos+1 < len(l.src) && l.src[l.pos+1] == '/':
			for l.pos < len(l.src) && l.src[l.pos] != '\n' {
				l.pos++
			}
		case c == '/' && l.pos+1 < len(l.src) && l.src[l.pos+1] == '*':
			l.pos += 2
			for l.pos+1 < len(l.src) && !(l.src[l.pos] == '*' && l.src[l.pos+1] == '/') {
				if l.src[l.pos] == '\n' {
					l.line++
				}
				l.pos++
			}
			if l.pos+1 < len(l.src) {
				l.pos += 2
			}
		default:
			return
		}
	}
}

func (l *yaraLexer) eof() bool {
	l.skipSpace()
	return l.pos >= len(l.src)
}

func (l *yaraLexer) peekWord() string {
	l.skipSpace()
	start := l.pos
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' {
			l.pos++
		} else {
			break
		}
	}
	w := l.src[start:l.pos]
	l.pos = start
	return w
}

func (l *yaraLexer) word() string {
	w := l.peekWord()
	l.pos += len(w)
	return w
}

func (l *yaraLexer) expect(c byte) error {
	l.skipSpace()
	if l.pos >= len(l.src) || l.src[l.pos] != c {
		return fmt.Errorf("line %d: expected %q", l.line, string(c))
	}
	l.pos++
	return nil
}

func (l *yaraLexer) peekByte() byte {
	l.skipSpace()
	if l.pos >= len(l.src) {
		return 0
	}
	return l.src[l.pos]
}

// quoted reads a double-quoted string with backslash escapes.
func (l *yaraLexer) quoted() (string, error) {
	l.skipSpace()
	if l.pos >= len(l.src) || l.src[l.pos] != '"' {
		return "", fmt.Errorf("line %d: expected string literal", l.line)
	}
	l.pos++
	var b strings.Builder
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		l.pos++
		if c == '\n' {
			return "", fmt.Errorf("line %d: unterminated string literal", l.line)
		}
		if c == '"' {
			return b.String(), nil
		}
		if c == '\\' {
			if l.pos >= len(l.src) {
				break
			}
			e := l.src[l.pos]
			l.pos++
			switch e {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case '\\':
				b.WriteByte('\\')
			case '"':
				b.WriteByte('"')
			case 'x':
				if l.pos+2 <= len(l.src) {
					if v, err := strconv.ParseUint(l.src[l.pos:l.pos+2], 16, 8); err == nil {
						b.WriteByte(byte(v))
						l.pos += 2
						continue
					}
				}
				return "", fmt.Errorf("line %d: invalid \\x escape", l.line)
			default:
				return "", fmt.Errorf("line %d: unsupported escape \\%c", l.line, e)
			}
			continue
		}
		b.WriteByte(c)
	}
	return "", fmt.Errorf("line %d: unterminated string literal", l.line)
}

// regex reads a /.../flags regex literal (handling \/ escapes and character classes).
func (l *yaraLexer) regex() (string, string, error) {
	l.skipSpace()
	if l.pos >= len(l.src) || l.src[l.pos] != '/' {
		return "", "", fmt.Errorf("line %d: expected regex literal", l.line)
	}
	l.pos++
	var b strings.Builder
	inClass := false
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		l.pos++
		if c == '\n' {
			return "", "", fmt.Errorf("line %d: unterminated regex literal", l.line)
		}
		if c == '\\' && l.pos < len(l.src) {
			b.WriteByte(c)
			b.WriteByte(l.src[l.pos])
			l.pos++
			continue
		}
		if c == '[' {
			inClass = true
		} else if c == ']' {
			inClass = false
		}
		if c == '/' && !inClass {
			flags := ""
			for l.pos < len(l.src) {
				fc := l.src[l.pos]
				if fc == 'i' || fc == 's' || fc == 'm' {
					flags += string(fc)
					l.pos++
				} else {
					break
				}
			}
			return b.String(), flags, nil
		}
		b.WriteByte(c)
	}
	return "", "", fmt.Errorf("line %d: unterminated regex literal", l.line)
}

// ParseYaraRules parses a YARA-lite rule file.
func ParseYaraRules(src, sourceName string) ([]YaraRule, error) {
	l := &yaraLexer{src: src, line: 1}
	var rules []YaraRule
	names := map[string]bool{}
	for !l.eof() {
		w := l.peekWord()
		if w == "" {
			return nil, fmt.Errorf("line %d: expected \"rule\"", l.line)
		}
		if strings.ToLower(w) == "import" || strings.ToLower(w) == "include" {
			return nil, fmt.Errorf("line %d: %s is not supported in YARA-lite", l.line, w)
		}
		if w != "rule" {
			return nil, fmt.Errorf("line %d: expected \"rule\", got %q", l.line, w)
		}
		l.word()
		if len(rules) >= MaxYaraRules {
			return nil, fmt.Errorf("too many rules (max %d per file)", MaxYaraRules)
		}
		r, err := l.parseRule(sourceName)
		if err != nil {
			return nil, err
		}
		if names[r.Name] {
			return nil, fmt.Errorf("line %d: duplicate rule name %q", l.line, r.Name)
		}
		names[r.Name] = true
		rules = append(rules, r)
	}
	if len(rules) == 0 {
		return nil, fmt.Errorf("no rules found")
	}
	return rules, nil
}

func isYaraIdent(s string) bool {
	if s == "" {
		return false
	}
	for i, c := range s {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
		if !ok || (i == 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func (l *yaraLexer) parseRule(sourceName string) (YaraRule, error) {
	r := YaraRule{File: sourceName, Meta: map[string]string{}}
	r.Name = l.word()
	if !isYaraIdent(r.Name) {
		return r, fmt.Errorf("line %d: invalid rule name %q", l.line, r.Name)
	}
	l.skipSpace()
	if l.peekByte() == ':' {
		l.pos++
		for {
			l.skipSpace()
			start := l.pos
			for l.pos < len(l.src) {
				c := l.src[l.pos]
				if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '{' {
					break
				}
				l.pos++
			}
			tag := l.src[start:l.pos]
			if tag == "" {
				break
			}
			r.Tags = append(r.Tags, tag)
		}
	}
	if err := l.expect('{'); err != nil {
		return r, err
	}
	sawMeta, sawStrings, sawCondition := false, false, false
	for {
		if l.eof() {
			return r, fmt.Errorf("rule %s: unexpected end of file", r.Name)
		}
		if l.peekByte() == '}' {
			l.pos++
			break
		}
		sec := strings.ToLower(l.word())
		if err := l.expect(':'); err != nil {
			return r, fmt.Errorf("rule %s: %w", r.Name, err)
		}
		switch sec {
		case "meta":
			if sawMeta || sawStrings || sawCondition {
				return r, fmt.Errorf("rule %s: meta section out of order or repeated", r.Name)
			}
			sawMeta = true
			if err := l.parseMeta(&r); err != nil {
				return r, err
			}
		case "strings":
			if sawStrings || sawCondition {
				return r, fmt.Errorf("rule %s: strings section out of order or repeated", r.Name)
			}
			sawStrings = true
			if err := l.parseStrings(&r); err != nil {
				return r, err
			}
		case "condition":
			if sawCondition {
				return r, fmt.Errorf("rule %s: repeated condition section", r.Name)
			}
			sawCondition = true
			cond, err := l.parseCondition(&r)
			if err != nil {
				return r, err
			}
			r.cond = cond
		default:
			return r, fmt.Errorf("rule %s: unsupported section %q (want meta, strings or condition)", r.Name, sec)
		}
	}
	if !sawCondition {
		return r, fmt.Errorf("rule %s: missing condition section", r.Name)
	}
	return r, nil
}

func (l *yaraLexer) parseMeta(r *YaraRule) error {
	for {
		if l.eof() {
			return fmt.Errorf("rule %s: unterminated meta section", r.Name)
		}
		if l.peekByte() == '}' {
			return nil
		}
		// Peek a word; if the following token is not '=', the next section starts.
		save, saveLine := l.pos, l.line
		key := l.word()
		if key == "" {
			return fmt.Errorf("line %d: expected meta key", l.line)
		}
		l.skipSpace()
		if l.pos >= len(l.src) || l.src[l.pos] != '=' {
			l.pos, l.line = save, saveLine
			return nil
		}
		l.pos++
		l.skipSpace()
		var val string
		if l.pos < len(l.src) && l.src[l.pos] == '"' {
			s, err := l.quoted()
			if err != nil {
				return err
			}
			val = s
		} else {
			start := l.pos
			for l.pos < len(l.src) {
				c := l.src[l.pos]
				if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
					break
				}
				l.pos++
			}
			val = l.src[start:l.pos]
			if val == "" {
				return fmt.Errorf("line %d: missing meta value for %q", l.line, key)
			}
		}
		if len(r.Meta) >= 64 {
			return fmt.Errorf("rule %s: too many meta entries", r.Name)
		}
		r.Meta[key] = val
	}
}

func (l *yaraLexer) parseStrings(r *YaraRule) error {
	for {
		if l.eof() {
			return fmt.Errorf("rule %s: unterminated strings section", r.Name)
		}
		if l.peekByte() == '}' {
			return nil
		}
		l.skipSpace()
		if l.pos >= len(l.src) || l.src[l.pos] != '$' {
			// Next section begins.
			return nil
		}
		l.pos++
		start := l.pos
		for l.pos < len(l.src) {
			c := l.src[l.pos]
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' {
				l.pos++
			} else {
				break
			}
		}
		ident := "$" + l.src[start:l.pos]
		if len(ident) == 1 || !isYaraIdent(ident[1:]) {
			return fmt.Errorf("line %d: invalid string identifier %q", l.line, ident)
		}
		if len(r.Strings) >= MaxYaraPatterns {
			return fmt.Errorf("rule %s: too many strings (max %d)", r.Name, MaxYaraPatterns)
		}
		if err := l.expect('='); err != nil {
			return err
		}
		l.skipSpace()
		ys := YaraString{Ident: ident}
		if l.pos < len(l.src) && l.src[l.pos] == '/' {
			pat, flags, err := l.regex()
			if err != nil {
				return err
			}
			if len(pat) > 2048 {
				return fmt.Errorf("rule %s: regex %s is too long (max 2048 characters)", r.Name, ident)
			}
			expr := pat
			if strings.Contains(flags, "i") && !strings.HasPrefix(pat, "(?") {
				expr = "(?i)" + pat
			}
			if strings.Contains(flags, "s") && !strings.HasPrefix(pat, "(?") {
				expr = "(?s)" + expr
			}
			re, err := regexp.Compile(expr)
			if err != nil {
				return fmt.Errorf("rule %s: invalid regex for %s: %v", r.Name, ident, err)
			}
			ys.Regex = re
			ys.IsRe = true
			ys.Nocase = strings.Contains(flags, "i")
		} else if l.pos < len(l.src) && l.src[l.pos] == '"' {
			text, err := l.quoted()
			if err != nil {
				return err
			}
			if text == "" {
				return fmt.Errorf("rule %s: empty string %s", r.Name, ident)
			}
			if len(text) > 4096 {
				return fmt.Errorf("rule %s: string %s is too long (max 4096 bytes)", r.Name, ident)
			}
			ys.Text = text
		} else {
			return fmt.Errorf("line %d: %s must be a quoted string or /regex/ (hex strings are not supported in YARA-lite)", l.line, ident)
		}
		// Modifiers until newline or next $ident / section.
		for {
			l.skipSpace()
			save, saveLine := l.pos, l.line
			w := strings.ToLower(l.word())
			switch w {
			case "nocase":
				ys.Nocase = true
			case "wide":
				ys.Wide = true
			case "ascii":
				ys.ASCII = true
			case "fullword":
				return fmt.Errorf("rule %s: modifier \"fullword\" is not supported in YARA-lite", r.Name)
			default:
				l.pos, l.line = save, saveLine
				goto done
			}
		}
	done:
		if ys.IsRe && (ys.Wide || ys.ASCII) {
			return fmt.Errorf("rule %s: wide/ascii modifiers on regex %s are not supported in YARA-lite", r.Name, ident)
		}
		r.Strings = append(r.Strings, ys)
	}
}

// ---------- condition parser ----------

type yaraCond interface {
	eval(hit map[string]bool) bool
}

type yBool struct{ v bool }

func (c yBool) eval(map[string]bool) bool { return c.v }

type yIdent struct{ ident string }

func (c yIdent) eval(hit map[string]bool) bool { return hit[c.ident] }

type yNot struct{ inner yaraCond }

func (c yNot) eval(h map[string]bool) bool { return !c.inner.eval(h) }

type yAnd struct{ l, r yaraCond }

func (c yAnd) eval(h map[string]bool) bool { return c.l.eval(h) && c.r.eval(h) }

type yOr struct{ l, r yaraCond }

func (c yOr) eval(h map[string]bool) bool { return c.l.eval(h) || c.r.eval(h) }

type yQuant struct {
	min   int // -1 = all
	names []string
}

func (c yQuant) eval(hit map[string]bool) bool {
	n := 0
	for _, id := range c.names {
		if hit[id] {
			n++
		}
	}
	if c.min < 0 {
		return len(c.names) > 0 && n == len(c.names)
	}
	return n >= c.min
}

type yaraCondParser struct {
	l    *yaraLexer
	rule *YaraRule
}

func (p *yaraCondParser) parseOr() (yaraCond, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for strings.EqualFold(p.l.peekWord(), "or") {
		p.l.word()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = yOr{left, right}
	}
	return left, nil
}

func (p *yaraCondParser) parseAnd() (yaraCond, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for strings.EqualFold(p.l.peekWord(), "and") {
		p.l.word()
		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		left = yAnd{left, right}
	}
	return left, nil
}

func (p *yaraCondParser) parseNot() (yaraCond, error) {
	if strings.EqualFold(p.l.peekWord(), "not") {
		p.l.word()
		inner, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return yNot{inner}, nil
	}
	return p.parsePrimary()
}

func (p *yaraCondParser) parsePrimary() (yaraCond, error) {
	p.l.skipSpace()
	if p.l.pos >= len(p.l.src) {
		return nil, fmt.Errorf("line %d: unexpected end of condition", p.l.line)
	}
	if p.l.src[p.l.pos] == '(' {
		p.l.pos++
		inner, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if err := p.l.expect(')'); err != nil {
			return nil, err
		}
		return inner, nil
	}
	if p.l.src[p.l.pos] == '$' {
		p.l.pos++
		start := p.l.pos
		for p.l.pos < len(p.l.src) {
			c := p.l.src[p.l.pos]
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' {
				p.l.pos++
			} else {
				break
			}
		}
		ident := "$" + p.l.src[start:p.l.pos]
		if !p.hasString(ident) {
			return nil, fmt.Errorf("line %d: unknown string %s", p.l.line, ident)
		}
		return yIdent{ident}, nil
	}
	if p.l.src[p.l.pos] == '#' || p.l.src[p.l.pos] == '@' || p.l.src[p.l.pos] == '!' {
		return nil, fmt.Errorf("line %d: string count/offset/length operators are not supported in YARA-lite", p.l.line)
	}
	save, saveLine := p.l.pos, p.l.line
	w := p.l.word()
	low := strings.ToLower(w)
	if low == "any" || low == "all" || isDigits(low) {
		if strings.EqualFold(p.l.peekWord(), "of") {
			p.l.word()
			names, err := p.parseOfTarget()
			if err != nil {
				return nil, err
			}
			q := yQuant{min: 1, names: names}
			switch low {
			case "all":
				q.min = -1
			case "any":
				q.min = 1
			default:
				n, _ := strconv.Atoi(low)
				if n < 1 {
					return nil, fmt.Errorf("line %d: invalid quantifier %q", p.l.line, w)
				}
				q.min = n
			}
			if len(names) == 0 {
				return nil, fmt.Errorf("line %d: quantifier matches no strings", p.l.line)
			}
			return q, nil
		}
	}
	if low == "true" {
		return yBool{true}, nil
	}
	if low == "false" {
		return yBool{false}, nil
	}
	p.l.pos, p.l.line = save, saveLine
	return nil, fmt.Errorf("line %d: unsupported condition token near %q (supported: any/all/N of them, any/all/N of ($a*), $a, and, or, not, parentheses)", p.l.line, strings.TrimSpace(firstLine(p.l.src[p.l.pos:])))
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 40 {
		s = s[:40]
	}
	return s
}

func (p *yaraCondParser) hasString(ident string) bool {
	for _, s := range p.rule.Strings {
		if s.Ident == ident {
			return true
		}
	}
	return false
}

func (p *yaraCondParser) parseOfTarget() ([]string, error) {
	p.l.skipSpace()
	w := p.l.word()
	if strings.EqualFold(w, "them") {
		var names []string
		for _, s := range p.rule.Strings {
			names = append(names, s.Ident)
		}
		return names, nil
	}
	if err := p.l.expect('('); err != nil {
		return nil, fmt.Errorf("line %d: expected \"them\" or \"($ident...)\" after of", p.l.line)
	}
	var names []string
	for {
		p.l.skipSpace()
		if p.l.peekByte() == ')' {
			p.l.pos++
			break
		}
		if p.l.pos >= p.l.src_len() || p.l.src[p.l.pos] != '$' {
			return nil, fmt.Errorf("line %d: expected $ident or ')' in of-list", p.l.line)
		}
		p.l.pos++
		start := p.l.pos
		for p.l.pos < len(p.l.src) {
			c := p.l.src[p.l.pos]
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' {
				p.l.pos++
			} else {
				break
			}
		}
		raw := p.l.src[start:p.l.pos]
		if p.l.pos < len(p.l.src) && p.l.src[p.l.pos] == '*' {
			p.l.pos++
			raw += "*"
		}
		if strings.HasSuffix(raw, "*") {
			prefix := "$" + strings.TrimSuffix(raw, "*")
			matched := false
			for _, s := range p.rule.Strings {
				if strings.HasPrefix(s.Ident, prefix) {
					names = append(names, s.Ident)
					matched = true
				}
			}
			if !matched {
				return nil, fmt.Errorf("line %d: wildcard %s* matches no strings", p.l.line, prefix)
			}
		} else {
			ident := "$" + raw
			if !p.hasString(ident) {
				return nil, fmt.Errorf("line %d: unknown string %s", p.l.line, ident)
			}
			names = append(names, ident)
		}
		p.l.skipSpace()
		if p.l.peekByte() == ',' {
			p.l.pos++
		}
	}
	return names, nil
}

func (l *yaraLexer) src_len() int { return len(l.src) }

func (l *yaraLexer) parseCondition(r *YaraRule) (yaraCond, error) {
	l.skipSpace()
	start := l.pos
	// The condition runs until the closing brace of the rule. Parse it with a
	// sub-lexer over the same source so the main lexer resumes at '}'.
	p := &yaraCondParser{l: l, rule: r}
	cond, err := p.parseOr()
	if err != nil {
		return nil, fmt.Errorf("rule %s: %w", r.Name, err)
	}
	l.skipSpace()
	if l.pos >= len(l.src) || l.src[l.pos] != '}' {
		return nil, fmt.Errorf("rule %s: line %d: unexpected token in condition near %q", r.Name, l.line, firstLine(l.src[l.pos:]))
	}
	r.Cond = strings.Join(strings.Fields(l.src[start:l.pos]), " ")
	return cond, nil
}

// ---------- loading and matching ----------

// LoadYaraRules loads YARA-lite rules from a rule file (or every *.yar /
// *.yara file in a directory, sorted by name). Only local files are read.
func LoadYaraRules(path string) ([]YaraRule, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	var files []string
	if info.IsDir() {
		entries, err := os.ReadDir(path)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			ext := strings.ToLower(filepath.Ext(e.Name()))
			if ext == ".yar" || ext == ".yara" {
				files = append(files, filepath.Join(path, e.Name()))
			}
		}
		sort.Strings(files)
		if len(files) == 0 {
			return nil, fmt.Errorf("no YARA-lite rule files (*.yar, *.yara) found in %s", path)
		}
	} else {
		files = []string{path}
	}
	var out []YaraRule
	seen := map[string]string{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		if len(data) > 1<<20 {
			return nil, fmt.Errorf("%s: rule file exceeds 1 MiB", f)
		}
		rules, err := ParseYaraRules(string(data), filepath.Base(f))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		for _, r := range rules {
			if prev, dup := seen[r.Name]; dup {
				return nil, fmt.Errorf("%s: duplicate rule name %q (already defined in %s)", filepath.Base(f), r.Name, prev)
			}
			seen[r.Name] = filepath.Base(f)
			out = append(out, r)
		}
	}
	return out, nil
}

func foldASCII(s string) string {
	hasUpper := false
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			hasUpper = true
			break
		}
	}
	if !hasUpper {
		return s
	}
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

func wideASCII(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		b.WriteByte(s[i])
		b.WriteByte(0)
	}
	return b.String()
}

// evalString reports whether the string matched inside data and returns a
// bounded preview around the first match.
func (s *YaraString) eval(data []byte) (bool, int) {
	if s.IsRe {
		loc := s.Regex.FindIndex(data)
		if loc == nil {
			return false, -1
		}
		return true, loc[0]
	}
	variants := []string{s.Text}
	if s.Nocase {
		variants = append([]string{foldASCII(s.Text)}, variants...)
	}
	haystack := data
	if s.Nocase {
		haystack = []byte(foldASCII(string(data)))
	}
	for _, v := range variants {
		if s.ASCII || !s.Wide {
			if idx := strings.Index(string(haystack), v); idx >= 0 {
				return true, idx
			}
		}
		if s.Wide {
			wv := wideASCII(v)
			if idx := strings.Index(string(haystack), wv); idx >= 0 {
				return true, idx
			}
		}
	}
	return false, -1
}

// Match reports whether the rule matches data. It returns the identifiers of
// matched strings (in definition order) and whether the condition matched.
func (r *YaraRule) Match(data []byte) (bool, []string) {
	hit := make(map[string]bool, len(r.Strings))
	var matched []string
	for i := range r.Strings {
		ok, _ := r.Strings[i].eval(data)
		if ok {
			hit[r.Strings[i].Ident] = true
			matched = append(matched, r.Strings[i].Ident)
		}
	}
	if r.cond == nil || !r.cond.eval(hit) {
		return false, nil
	}
	if matched == nil {
		matched = []string{}
	}
	return true, matched
}

// ScanYara scans one artifact's bytes with the rules. Data beyond
// MaxYaraArtifactBytes is not scanned and sets Truncated. It returns the
// artifact match (nil when nothing matched) and up to maxHits string previews.
func ScanYara(rules []YaraRule, artifactID, evidencePath string, data []byte, maxHits int) (*YaraArtifactMatch, []YaraStringHit) {
	if maxHits <= 0 {
		maxHits = 20
	}
	scanned := data
	truncated := false
	if len(scanned) > MaxYaraArtifactBytes {
		scanned = scanned[:MaxYaraArtifactBytes]
		truncated = true
	}
	am := &YaraArtifactMatch{ArtifactID: artifactID, EvidencePath: evidencePath, Size: int64(len(data)), ScannedBytes: len(scanned), Truncated: truncated}
	var hits []YaraStringHit
	for i := range rules {
		r := &rules[i]
		ok, matched := r.Match(scanned)
		if !ok {
			continue
		}
		meta := make(map[string]string, len(r.Meta))
		for k, v := range r.Meta {
			meta[k] = v
		}
		am.Matches = append(am.Matches, YaraMatch{Rule: r.Name, Tags: append([]string(nil), r.Tags...), Meta: meta, Matched: matched})
		for si := range r.Strings {
			if len(hits) >= maxHits {
				break
			}
			ys := &r.Strings[si]
			if !containsString(matched, ys.Ident) {
				continue
			}
			found, off := ys.eval(scanned)
			if !found || off < 0 {
				continue
			}
			hits = append(hits, YaraStringHit{ArtifactID: artifactID, Ident: ys.Ident, Offset: off, Preview: previewAt(scanned, off, 48)})
		}
	}
	if len(am.Matches) == 0 {
		return nil, nil
	}
	return am, hits
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func previewAt(data []byte, off, width int) string {
	if off < 0 || off >= len(data) {
		return ""
	}
	end := off + width
	if end > len(data) {
		end = len(data)
	}
	chunk := data[off:end]
	var b strings.Builder
	for _, c := range chunk {
		switch {
		case c == '\n':
			b.WriteString("\\n")
		case c == '\r':
			b.WriteString("\\r")
		case c == '\t':
			b.WriteString("\\t")
		case c >= 0x20 && c < 0x7f:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "\\x%02x", c)
		}
	}
	out := b.String()
	if len(out) > 96 {
		out = out[:96]
	}
	return out
}

// YaraRuleSummary is a JSON-friendly description of a loaded YARA-lite rule.
type YaraRuleSummary struct {
	Name      string            `json:"name"`
	Tags      []string          `json:"tags,omitempty"`
	Meta      map[string]string `json:"meta,omitempty"`
	Strings   int               `json:"strings"`
	Condition string            `json:"condition"`
	File      string            `json:"file,omitempty"`
}

// Summaries returns metadata for listing loaded YARA-lite rules.
func YaraSummaries(rules []YaraRule) []YaraRuleSummary {
	out := make([]YaraRuleSummary, 0, len(rules))
	for _, r := range rules {
		meta := make(map[string]string, len(r.Meta))
		for k, v := range r.Meta {
			meta[k] = v
		}
		out = append(out, YaraRuleSummary{Name: r.Name, Tags: append([]string(nil), r.Tags...), Meta: meta, Strings: len(r.Strings), Condition: r.Cond, File: r.File})
	}
	return out
}

// YaraRuleHash returns a short deterministic hash of the loaded rule set,
// useful for recording which rules produced a scan.
func YaraRuleHash(rules []YaraRule) string {
	h := sha256.New()
	for _, r := range rules {
		fmt.Fprintf(h, "%s|%s|%d|%s\n", r.Name, strings.Join(r.Tags, ","), len(r.Strings), r.Cond)
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
}
