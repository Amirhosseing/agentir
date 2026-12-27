package trace

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// Binary Windows Event Log (.evtx) parsing (stdlib only).
//
// Supported: the ELFF file header ("ElfFile\x00"), 64 KiB chunks
// ("ElfChnk\x00"), event records (signature 0x2a2a0000, size, size trailer),
// BinXML template instances with resident or chunk-cached template definitions,
// normal/conditional substitutions, inline values and the common substitution
// value types (UTF-16LE/ANSI strings, integers, floats, booleans, binary, GUID,
// FILETIME, SYSTEMTIME, SID, hex32/hex64, nested BinXML, string arrays).
// Decoded records are rendered as XML <Event> documents and fed into the same
// parser used for JSON/XML Windows event exports.
//
// Not supported (deliberate limits): CRC32 validation of the file header, chunk
// header and chunk data; recovery of records from chunks whose header magic or
// record framing is corrupt (E6-style chunk carving); template/attribute
// features beyond the tokens handled below; rendering of elements other than
// what the XML event parser consumes (Event/System/EventData/UserData).
const (
	evtxFileHeaderSize   = 4096
	evtxChunkSize        = 65536
	evtxRecordHeaderSize = 0x18
	evtxRecordMagic      = 0x00002a2a
	evtxMaxSubstitutions = 4096
	evtxMaxNodes         = 20000
	evtxMaxDepth         = 12
	evtxMaxChunks        = 8192
)

// LooksEVTXBytes reports whether data starts with the EVTX file magic.
func LooksEVTXBytes(data []byte) bool {
	return len(data) >= 8 && string(data[:8]) == "ElfFile\x00"
}

// parseEVTX ingests a binary .evtx file: it decodes records to XML and feeds
// them through the existing Windows event log mapping.
func parseEVTX(src Source, opt Options) ([]Event, []string, int) {
	b := newBuilder(src.EvidencePath, FormatWinEvent, "winevent", opt)
	records, warns, err := DecodeEVTX(src.Data)
	for _, w := range warns {
		b.warn("evtx: %s", w)
	}
	if err != nil {
		b.warn("evtx: %v", err)
	}
	if len(records) == 0 {
		if err == nil {
			b.warn("evtx: no event records decoded")
		}
		ev, warn := b.finish()
		return ev, warn, b.red.Count
	}
	var sb strings.Builder
	sb.WriteString("<Events>")
	for _, r := range records {
		sb.WriteString(r)
	}
	sb.WriteString("</Events>")
	parseWinEventXML(b, []byte(sb.String()))
	ev, warn := b.finish()
	return ev, warn, b.red.Count
}

// DecodeEVTX decodes a binary Windows Event Log (.evtx) file into XML <Event>
// documents (one per record, without an XML declaration) plus non-fatal
// warnings. CRC32 checksums are not validated. A missing/truncated ELFF header
// or a file without any 64 KiB chunk is an error; corrupt records or chunks are
// reported as warnings and skipped.
func DecodeEVTX(data []byte) ([]string, []string, error) {
	if len(data) < evtxFileHeaderSize {
		return nil, nil, fmt.Errorf("truncated EVTX file header (%d bytes, want at least %d)", len(data), evtxFileHeaderSize)
	}
	if !LooksEVTXBytes(data) {
		return nil, nil, fmt.Errorf("not an EVTX file (missing ElfFile magic)")
	}
	chunkCount := int(binary.LittleEndian.Uint16(data[0x2A:]))
	var out []string
	var warns []string
	off := evtxFileHeaderSize
	scanned, valid := 0, 0
	for off+evtxChunkSize <= len(data) && scanned < evtxMaxChunks {
		chunk := data[off : off+evtxChunkSize]
		scanned++
		if string(chunk[:8]) != "ElfChnk\x00" {
			// Free/stale chunks after a log wrap (or beyond the declared
			// count) do not carry the chunk magic; skip them and keep
			// scanning later chunks, bounded warnings.
			if len(warns) < 8 {
				warns = append(warns, fmt.Sprintf("chunk %d at 0x%x: missing ElfChnk magic; skipped", scanned-1, off))
			}
			off += evtxChunkSize
			continue
		}
		valid++
		d := &evtxDecoder{
			chunk:     chunk,
			names:     map[uint32]string{},
			templates: map[uint32]*bxTemplate{},
		}
		out = append(out, d.decodeChunk()...)
		warns = append(warns, d.warns...)
		off += evtxChunkSize
	}
	if valid == 0 {
		return nil, warns, fmt.Errorf("no EVTX chunks found (header declares %d chunk(s), file is %d bytes)", chunkCount, len(data))
	}
	if chunkCount > 0 && valid != chunkCount {
		warns = append(warns, fmt.Sprintf("EVTX header declares %d chunk(s) but %d valid chunk(s) were decoded", chunkCount, valid))
	}
	return out, warns, nil
}

type evtxDecoder struct {
	chunk     []byte
	names     map[uint32]string
	templates map[uint32]*bxTemplate
	warns     []string
	warnN     int
}

func (d *evtxDecoder) warnf(format string, args ...any) {
	if d.warnN < 20 {
		d.warns = append(d.warns, fmt.Sprintf(format, args...))
		d.warnN++
	}
}

func (d *evtxDecoder) decodeChunk() []string {
	// next_record_offset at 0x30 bounds the record area. Tolerate bogus values
	// by falling back to the chunk trailer.
	next := int(binary.LittleEndian.Uint32(d.chunk[0x30:]))
	if next <= 0x200 || next > len(d.chunk) {
		next = len(d.chunk)
	}
	var out []string
	off := 0x200
	for off+evtxRecordHeaderSize <= next {
		if binary.LittleEndian.Uint32(d.chunk[off:]) != evtxRecordMagic {
			if allZeroBytes(d.chunk[off:next]) {
				break
			}
			d.warnf("record at chunk offset 0x%x: bad signature; skipping rest of chunk", off)
			break
		}
		rec, size, err := d.decodeRecord(off, next)
		if err != nil {
			d.warnf("record at chunk offset 0x%x: %v", off, err)
			break
		}
		out = append(out, rec)
		off += size
	}
	return out
}

func allZeroBytes(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// decodeRecord decodes the record starting at chunk-relative offset off.
// limit is the start of the next record (or the end of the record area); the
// record's final 4-byte size trailer sits at [off+size-4, off+size) and may
// reach the end of the 64 KiB chunk (a chunk's next_record_offset is capped
// at 0x10000 even when the last record's trailer ends exactly there).
func (d *evtxDecoder) decodeRecord(off, limit int) (string, int, error) {
	if off+evtxRecordHeaderSize+4 > len(d.chunk) {
		return "", 0, fmt.Errorf("truncated record header")
	}
	size := int(binary.LittleEndian.Uint32(d.chunk[off+4:]))
	if size < evtxRecordHeaderSize+4+4 || off+size > len(d.chunk) || off+size-4 > limit {
		return "", 0, fmt.Errorf("invalid record size %d", size)
	}
	size2 := int(binary.LittleEndian.Uint32(d.chunk[off+size-4:]))
	if size2 != size {
		return "", 0, fmt.Errorf("record size trailer mismatch (%d != %d)", size, size2)
	}
	xmlDoc, err := d.decodeRoot(off+evtxRecordHeaderSize, off+size-4, 0)
	if err != nil {
		return "", 0, err
	}
	return xmlDoc, size, nil
}

type evtxSubDecl struct {
	size int
	typ  byte
}

type bxSub struct {
	val    string
	isNull bool
}

type bxTemplate struct {
	root    *bxNode
	dataLen int
}

// decodeRoot decodes a BinXML root fragment (optional stream-start token,
// template instance, resident template definition and substitution array) at
// chunk-relative offset off, bounded by limit.
func (d *evtxDecoder) decodeRoot(off, limit, depth int) (string, error) {
	if depth > evtxMaxDepth {
		return "", fmt.Errorf("BinXML nesting too deep")
	}
	if off < 0 || off+4 > limit || limit > len(d.chunk) {
		return "", fmt.Errorf("BinXML fragment at 0x%x is truncated", off)
	}
	p := off
	if d.chunk[p]&0x0F == 0x0F {
		p += 4
	}
	if p+10 > limit {
		return "", fmt.Errorf("template instance at 0x%x is truncated", p)
	}
	if d.chunk[p]&0x0F != 0x0C {
		return "", fmt.Errorf("unsupported BinXML root token 0x%02x at 0x%x", d.chunk[p], p)
	}
	instOff := p
	tplOff := binary.LittleEndian.Uint32(d.chunk[p+6:])
	p += 10
	tpl, err := d.templateAt(tplOff)
	if err != nil {
		return "", err
	}
	if int(tplOff) > instOff {
		// Resident template definition immediately follows the instance token.
		p = instOff + 10 + 0x18 + tpl.dataLen
	}
	if p+4 > limit {
		return "", fmt.Errorf("substitution array at 0x%x is truncated", p)
	}
	count := int(binary.LittleEndian.Uint32(d.chunk[p:]))
	p += 4
	if count < 0 || count > evtxMaxSubstitutions {
		return "", fmt.Errorf("invalid substitution count %d", count)
	}
	if p+count*4 > limit {
		return "", fmt.Errorf("substitution declarations at 0x%x are truncated", p)
	}
	decls := make([]evtxSubDecl, count)
	for i := range decls {
		decls[i] = evtxSubDecl{
			size: int(binary.LittleEndian.Uint16(d.chunk[p:])),
			typ:  d.chunk[p+2],
		}
		p += 4
	}
	subs := make([]bxSub, count)
	for i, dc := range decls {
		if dc.size < 0 || p+dc.size > limit {
			return "", fmt.Errorf("substitution %d overruns the record", i)
		}
		raw := d.chunk[p : p+dc.size]
		if dc.typ == 0x21 {
			nested, err := d.decodeRoot(p, p+dc.size, depth+1)
			if err != nil {
				return "", fmt.Errorf("nested BinXML substitution %d: %w", i, err)
			}
			subs[i] = bxSub{val: nested}
		} else {
			s, isNull := formatEVTXValue(dc.typ, raw)
			subs[i] = bxSub{val: xmlEscapeText(s), isNull: isNull}
		}
		p += dc.size
	}
	var sb strings.Builder
	renderBXNode(tpl.root, subs, &sb)
	return sb.String(), nil
}

// nameAt resolves a chunk-relative name-string offset. NameStringNode layout:
// next_offset (dword), hash (word), length in UTF-16 chars (word), UTF-16LE
// characters, NUL terminator.
func (d *evtxDecoder) nameAt(off uint32) (string, error) {
	if s, ok := d.names[off]; ok {
		return s, nil
	}
	o := int(off)
	if o < 0 || o+8 > len(d.chunk) {
		return "", fmt.Errorf("name string offset 0x%x out of range", off)
	}
	n := int(binary.LittleEndian.Uint16(d.chunk[o+6:]))
	if n == 0 || o+8+n*2 > len(d.chunk) {
		return "", fmt.Errorf("name string at 0x%x has invalid length %d", off, n)
	}
	s := decodeUTF16LE(d.chunk[o+8 : o+8+n*2])
	d.names[off] = s
	return s, nil
}

func (d *evtxDecoder) templateAt(off uint32) (*bxTemplate, error) {
	if t, ok := d.templates[off]; ok {
		return t, nil
	}
	o := int(off)
	if o < 0 || o+0x18 > len(d.chunk) {
		return nil, fmt.Errorf("template offset 0x%x out of range", off)
	}
	dataLen := int(binary.LittleEndian.Uint32(d.chunk[o+0x14:]))
	if dataLen <= 0 || o+0x18+dataLen > len(d.chunk) {
		return nil, fmt.Errorf("template at 0x%x has invalid length %d", off, dataLen)
	}
	data := d.chunk[o+0x18 : o+0x18+dataLen]
	p := &bxmlParser{d: d, data: data, chunkBase: o + 0x18}
	root, err := p.parseFragment()
	if err != nil {
		return nil, fmt.Errorf("template at 0x%x: %w", off, err)
	}
	t := &bxTemplate{root: root, dataLen: dataLen}
	d.templates[off] = t
	return t, nil
}

// ---------- BinXML template parsing ----------

type bxNode struct {
	name  string
	attrs []bxAttr
	kids  []*bxNode
	text  string
}

type bxAttr struct {
	name string
	val  string
	cond bool
}

type bxmlParser struct {
	d         *evtxDecoder
	data      []byte
	pos       int
	nodes     int
	chunkBase int // chunk-relative offset of the template data start (0x18 + template offset)
}

// nameEnd returns the chunk-relative end offset of the inline NameStringNode
// at chunk-relative offset off, or -1 when it is not well-formed.
func (p *bxmlParser) nameEnd(off uint32) int {
	o := int(off)
	if o < 0 || o+8 > len(p.d.chunk) {
		return -1
	}
	n := int(binary.LittleEndian.Uint16(p.d.chunk[o+6:]))
	end := o + 8 + n*2 + 2 // 8-byte header + UTF-16 chars + 2-byte NUL (structures are 4-byte aligned by their own length fields)
	if end > len(p.d.chunk) {
		return -1
	}
	return end - p.chunkBase
}

func (p *bxmlParser) parseFragment() (*bxNode, error) {
	if len(p.data) >= 4 && p.data[0]&0x0F == 0x0F {
		p.pos = 4
	}
	if p.pos >= len(p.data) {
		return nil, fmt.Errorf("empty BinXML fragment")
	}
	if p.data[p.pos]&0x0F != 0x01 {
		return nil, fmt.Errorf("unexpected fragment token 0x%02x", p.data[p.pos])
	}
	root, err := p.parseElement(0)
	if err != nil {
		return nil, err
	}
	return root, nil
}

func (p *bxmlParser) parseElement(depth int) (*bxNode, error) {
	if depth > evtxMaxDepth {
		return nil, fmt.Errorf("BinXML element nesting too deep")
	}
	p.nodes++
	if p.nodes > evtxMaxNodes {
		return nil, fmt.Errorf("BinXML node limit exceeded")
	}
	if p.pos+11 > len(p.data) {
		return nil, fmt.Errorf("truncated open-element token")
	}
	tok := p.data[p.pos]
	if tok&0x0F != 0x01 {
		return nil, fmt.Errorf("unexpected token 0x%02x (want open element)", tok)
	}
	nameOff := binary.LittleEndian.Uint32(p.data[p.pos+7:])
	p.pos += 11
	// Real Windows logs inline a NameStringNode directly after the fixed part
	// of the open-element token when the name was not defined earlier in the
	// chunk; its offset equals the current chunk-relative position. Advance
	// past the inline name structure (next_offset dword, hash word, length
	// word, UTF-16 chars, NUL terminator) so the attribute-list size, attribute
	// tokens and children that follow line up. The optional attribute-list
	// size dword (flags & 0x04) comes after the inline name string.
	if nameOff >= uint32(p.chunkBase) {
		if nameEnd := p.nameEnd(nameOff); nameEnd > p.pos && nameEnd <= len(p.data) {
			p.pos = nameEnd
		}
	}
	if tok>>4&0x04 != 0 {
		if p.pos+4 > len(p.data) {
			return nil, fmt.Errorf("truncated attribute-list size")
		}
		p.pos += 4
	}
	name, err := p.d.nameAt(nameOff)
	if err != nil {
		return nil, err
	}
	node := &bxNode{name: name}
	// Attributes come first, each as an ATTRIBUTE token (0x06) followed by its
	// value (inline VALUE or substitution). The list ends at the close-start
	// token (0x02) for elements with content or close-empty (0x03) for empty
	// elements.
	for {
		if p.pos >= len(p.data) {
			return nil, fmt.Errorf("truncated element %q", name)
		}
		t := p.data[p.pos] & 0x0F
		if t != 0x06 {
			break
		}
		if p.pos+5 > len(p.data) {
			return nil, fmt.Errorf("truncated attribute token in %q", name)
		}
		aNameOff := binary.LittleEndian.Uint32(p.data[p.pos+1:])
		p.pos += 5
		if aNameOff >= uint32(p.chunkBase) {
			if nameEnd := p.nameEnd(aNameOff); nameEnd > p.pos && nameEnd <= len(p.data) {
				p.pos = nameEnd
			}
		}
		aName, err := p.d.nameAt(aNameOff)
		if err != nil {
			return nil, err
		}
		if p.pos >= len(p.data) {
			return nil, fmt.Errorf("truncated attribute value in %q", name)
		}
		vt := p.data[p.pos] & 0x0F
		switch vt {
		case 0x05:
			s, err := p.parseInlineValue()
			if err != nil {
				return nil, err
			}
			node.attrs = append(node.attrs, bxAttr{name: aName, val: xmlEscapeText(s)})
		case 0x0D, 0x0E:
			if p.pos+4 > len(p.data) {
				return nil, fmt.Errorf("truncated substitution in attribute %q", aName)
			}
			idx := int(binary.LittleEndian.Uint16(p.data[p.pos+1:]))
			p.pos += 4
			if vt == 0x0D {
				node.attrs = append(node.attrs, bxAttr{name: aName, val: subMarker(idx, false)})
			} else {
				node.attrs = append(node.attrs, bxAttr{name: aName, val: subMarker(idx, true), cond: true})
			}
		default:
			return nil, fmt.Errorf("unsupported attribute value token 0x%02x in %q", vt, name)
		}
	}
	if p.pos >= len(p.data) {
		return nil, fmt.Errorf("truncated element %q", name)
	}
	switch p.data[p.pos] & 0x0F {
	case 0x02: // close start element: children follow until close element
		p.pos++
		for {
			if p.pos >= len(p.data) {
				return nil, fmt.Errorf("unterminated element %q", name)
			}
			ct := p.data[p.pos] & 0x0F
			if ct == 0x04 || ct == 0x00 {
				p.pos++
				return node, nil
			}
			if err := p.parseContent(node, depth); err != nil {
				return nil, err
			}
		}
	case 0x03: // close empty element
		p.pos++
		return node, nil
	default:
		return nil, fmt.Errorf("unexpected token 0x%02x in element %q (want close-start or close-empty)", p.data[p.pos], name)
	}
}

func subMarker(idx int, cond bool) string {
	if cond {
		return "\x01" + strconv.Itoa(idx) + "\x01"
	}
	return "\x00" + strconv.Itoa(idx) + "\x00"
}

func (p *bxmlParser) parseContent(node *bxNode, depth int) error {
	t := p.data[p.pos] & 0x0F
	switch t {
	case 0x01:
		child, err := p.parseElement(depth + 1)
		if err != nil {
			return err
		}
		node.kids = append(node.kids, child)
		return nil
	case 0x05:
		s, err := p.parseInlineValue()
		if err != nil {
			return err
		}
		node.text += xmlEscapeText(s)
		return nil
	case 0x0D, 0x0E:
		if p.pos+4 > len(p.data) {
			return fmt.Errorf("truncated substitution in element %q", node.name)
		}
		idx := int(binary.LittleEndian.Uint16(p.data[p.pos+1:]))
		p.pos += 4
		node.text += subMarker(idx, t == 0x0E)
		return nil
	case 0x07: // CDATA: token, byte length word, UTF-16LE data
		if p.pos+3 > len(p.data) {
			return fmt.Errorf("truncated CDATA in %q", node.name)
		}
		n := int(binary.LittleEndian.Uint16(p.data[p.pos+1:]))
		p.pos += 3
		if p.pos+n > len(p.data) {
			return fmt.Errorf("truncated CDATA payload in %q", node.name)
		}
		node.text += xmlEscapeText(decodeUTF16LE(p.data[p.pos : p.pos+n]))
		p.pos += n
		return nil
	case 0x08: // character reference
		if p.pos+3 > len(p.data) {
			return fmt.Errorf("truncated character reference in %q", node.name)
		}
		ent := binary.LittleEndian.Uint16(p.data[p.pos+1:])
		p.pos += 3
		node.text += fmt.Sprintf("&#x%04x;", ent)
		return nil
	case 0x09, 0x0A: // entity reference / processing instruction target
		if p.pos+5 > len(p.data) {
			return fmt.Errorf("truncated token 0x%02x in %q", t, node.name)
		}
		nameOff := binary.LittleEndian.Uint32(p.data[p.pos+1:])
		p.pos += 5
		name, err := p.d.nameAt(nameOff)
		if err != nil {
			return err
		}
		if t == 0x09 {
			if !isSafeEntityName(name) {
				return fmt.Errorf("unsafe entity reference %q", name)
			}
			node.text += "&" + name + ";"
		}
		return nil
	case 0x0B: // processing instruction data
		if p.pos+3 > len(p.data) {
			return fmt.Errorf("truncated processing instruction in %q", node.name)
		}
		n := int(binary.LittleEndian.Uint16(p.data[p.pos+1:]))
		p.pos += 3 + n*2
		if p.pos > len(p.data) {
			return fmt.Errorf("truncated processing instruction data in %q", node.name)
		}
		return nil
	default:
		return fmt.Errorf("unexpected token 0x%02x in element %q", t, node.name)
	}
}

func isSafeEntityName(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

// parseInlineValue parses a VALUE token (0x05) followed by an inline typed
// value (wstring/string/fixed scalars).
func (p *bxmlParser) parseInlineValue() (string, error) {
	if p.pos+2 > len(p.data) {
		return "", fmt.Errorf("truncated value token")
	}
	if p.data[p.pos]&0x0F != 0x05 {
		return "", fmt.Errorf("unexpected value token 0x%02x", p.data[p.pos])
	}
	typ := p.data[p.pos+1]
	p.pos += 2
	switch typ {
	case 0x01: // wstring: length word (chars), UTF-16LE
		if p.pos+2 > len(p.data) {
			return "", fmt.Errorf("truncated inline string length")
		}
		n := int(binary.LittleEndian.Uint16(p.data[p.pos:]))
		p.pos += 2
		if n < 0 || p.pos+n*2 > len(p.data) {
			return "", fmt.Errorf("truncated inline string payload")
		}
		s := decodeUTF16LE(p.data[p.pos : p.pos+n*2])
		p.pos += n * 2
		return strings.TrimRight(s, "\x00"), nil
	case 0x02: // ANSI string: length word (bytes)
		if p.pos+2 > len(p.data) {
			return "", fmt.Errorf("truncated inline string length")
		}
		n := int(binary.LittleEndian.Uint16(p.data[p.pos:]))
		p.pos += 2
		if n < 0 || p.pos+n > len(p.data) {
			return "", fmt.Errorf("truncated inline string payload")
		}
		s := string(bytes.TrimRight(p.data[p.pos:p.pos+n], "\x00"))
		p.pos += n
		return s, nil
	case 0x0E: // binary: dword size + bytes
		if p.pos+4 > len(p.data) {
			return "", fmt.Errorf("truncated inline binary length")
		}
		n := int(binary.LittleEndian.Uint32(p.data[p.pos:]))
		p.pos += 4
		if n < 0 || p.pos+n > len(p.data) {
			return "", fmt.Errorf("truncated inline binary payload")
		}
		s := base64.StdEncoding.EncodeToString(p.data[p.pos : p.pos+n])
		p.pos += n
		return s, nil
	default:
		fixed, ok := evtxFixedSizes[typ]
		if !ok {
			return "", fmt.Errorf("unsupported inline value type 0x%02x", typ)
		}
		if p.pos+fixed > len(p.data) {
			return "", fmt.Errorf("truncated inline value type 0x%02x", typ)
		}
		s, _ := formatEVTXValue(typ, p.data[p.pos:p.pos+fixed])
		p.pos += fixed
		return s, nil
	}
}

func renderBXNode(node *bxNode, subs []bxSub, sb *strings.Builder) {
	if node == nil {
		return
	}
	sb.WriteByte('<')
	sb.WriteString(node.name)
	for _, a := range node.attrs {
		val, suppressed := expandBXFragment(a.val, subs)
		if a.cond && suppressed {
			continue
		}
		sb.WriteByte(' ')
		sb.WriteString(a.name)
		sb.WriteString(`="`)
		sb.WriteString(val)
		sb.WriteByte('"')
	}
	if len(node.kids) == 0 && node.text == "" {
		sb.WriteString("/>")
		return
	}
	sb.WriteByte('>')
	text, _ := expandBXFragment(node.text, subs)
	sb.WriteString(text)
	for _, k := range node.kids {
		renderBXNode(k, subs, sb)
	}
	sb.WriteString("</")
	sb.WriteString(node.name)
	sb.WriteByte('>')
}

// expandBXFragment replaces substitution markers (\x00N\x00 normal,
// \x01N\x01 conditional) with their XML-escaped values. It reports whether a
// conditional substitution resolved to an empty/null value.
func expandBXFragment(s string, subs []bxSub) (string, bool) {
	if !strings.ContainsAny(s, "\x00\x01") {
		return s, false
	}
	var sb strings.Builder
	suppressed := false
	for i := 0; i < len(s); {
		c := s[i]
		if c != 0 && c != 1 {
			sb.WriteByte(c)
			i++
			continue
		}
		end := strings.IndexByte(s[i+1:], c)
		if end < 0 {
			i++
			continue
		}
		idx, err := strconv.Atoi(s[i+1 : i+1+end])
		i = i + 1 + end + 1
		if err != nil || idx < 0 || idx >= len(subs) {
			suppressed = true
			continue
		}
		sub := subs[idx]
		if c == 1 {
			if sub.isNull {
				suppressed = true
				continue
			}
			sb.WriteString(sub.val)
			continue
		}
		sb.WriteString(sub.val)
	}
	return sb.String(), suppressed
}

// ---------- value formatting ----------

var evtxFixedSizes = map[byte]int{
	0x03: 1, 0x04: 1, 0x05: 2, 0x06: 2, 0x07: 4, 0x08: 4,
	0x09: 8, 0x0A: 8, 0x0B: 4, 0x0C: 8, 0x0D: 4,
	0x0F: 16, 0x10: 8, 0x11: 8, 0x12: 16, 0x14: 4, 0x15: 8,
}

// formatEVTXValue converts a raw substitution value of the given BinXML value
// type into text. Unknown types fall back to base64; isNull reports null/empty
// values used to suppress conditional substitutions.
func formatEVTXValue(typ byte, raw []byte) (val string, isNull bool) {
	if typ == 0x00 {
		return "", true
	}
	// Fixed-size array types (0x80 | element type).
	if typ&0x80 != 0 && typ != 0x81 {
		elem := typ & 0x7F
		sz, ok := evtxFixedSizes[elem]
		if !ok || sz == 0 {
			return base64.StdEncoding.EncodeToString(raw), len(raw) == 0
		}
		var parts []string
		for i := 0; i+sz <= len(raw); i += sz {
			s, _ := formatEVTXValue(elem, raw[i:i+sz])
			parts = append(parts, s)
		}
		return strings.Join(parts, ","), len(raw) == 0
	}
	switch typ {
	case 0x01: // UTF-16LE string
		s := strings.TrimRight(decodeUTF16LE(raw), "\x00")
		return s, strings.TrimSpace(s) == ""
	case 0x02: // ANSI string
		s := string(bytes.TrimRight(raw, "\x00"))
		return s, strings.TrimSpace(s) == ""
	case 0x03:
		if len(raw) < 1 {
			return "", true
		}
		return strconv.FormatInt(int64(int8(raw[0])), 10), false
	case 0x04:
		if len(raw) < 1 {
			return "", true
		}
		return strconv.FormatUint(uint64(raw[0]), 10), false
	case 0x05:
		if len(raw) < 2 {
			return "", true
		}
		return strconv.FormatInt(int64(int16(binary.LittleEndian.Uint16(raw))), 10), false
	case 0x06:
		if len(raw) < 2 {
			return "", true
		}
		return strconv.FormatUint(uint64(binary.LittleEndian.Uint16(raw)), 10), false
	case 0x07:
		if len(raw) < 4 {
			return "", true
		}
		return strconv.FormatInt(int64(int32(binary.LittleEndian.Uint32(raw))), 10), false
	case 0x08:
		if len(raw) < 4 {
			return "", true
		}
		return strconv.FormatUint(uint64(binary.LittleEndian.Uint32(raw)), 10), false
	case 0x09:
		if len(raw) < 8 {
			return "", true
		}
		return strconv.FormatInt(int64(binary.LittleEndian.Uint64(raw)), 10), false
	case 0x0A:
		if len(raw) < 8 {
			return "", true
		}
		return strconv.FormatUint(binary.LittleEndian.Uint64(raw), 10), false
	case 0x0B:
		if len(raw) < 4 {
			return "", true
		}
		return strconv.FormatFloat(float64(math.Float32frombits(binary.LittleEndian.Uint32(raw))), 'g', -1, 32), false
	case 0x0C:
		if len(raw) < 8 {
			return "", true
		}
		return strconv.FormatFloat(math.Float64frombits(binary.LittleEndian.Uint64(raw)), 'g', -1, 64), false
	case 0x0D:
		if len(raw) < 4 {
			return "false", true
		}
		if binary.LittleEndian.Uint32(raw) != 0 {
			return "true", false
		}
		return "false", false
	case 0x0E:
		return base64.StdEncoding.EncodeToString(raw), len(raw) == 0
	case 0x0F:
		if len(raw) < 16 {
			return "", true
		}
		return formatEVTXGUID(raw[:16]), false
	case 0x10:
		switch len(raw) {
		case 8:
			return strconv.FormatUint(binary.LittleEndian.Uint64(raw), 10), false
		case 4:
			return strconv.FormatUint(uint64(binary.LittleEndian.Uint32(raw)), 10), false
		default:
			if len(raw) >= 8 {
				return strconv.FormatUint(binary.LittleEndian.Uint64(raw), 10), false
			}
			return base64.StdEncoding.EncodeToString(raw), len(raw) == 0
		}
	case 0x11:
		if len(raw) < 8 {
			return "", true
		}
		return formatEVTXFiletime(binary.LittleEndian.Uint64(raw)), false
	case 0x12:
		if len(raw) < 16 {
			return "", true
		}
		return formatEVTXSystemtime(raw[:16]), false
	case 0x13:
		return formatEVTXSID(raw), len(raw) == 0
	case 0x14:
		if len(raw) < 4 {
			return "", true
		}
		return fmt.Sprintf("0x%08x", binary.LittleEndian.Uint32(raw)), false
	case 0x15:
		if len(raw) < 8 {
			return "", true
		}
		return fmt.Sprintf("0x%016x", binary.LittleEndian.Uint64(raw)), false
	case 0x81:
		// UTF-16LE string array: NUL-separated entries.
		s := decodeUTF16LE(raw)
		var parts []string
		for _, p := range strings.Split(s, "\x00") {
			if p != "" {
				parts = append(parts, p)
			}
		}
		return strings.Join(parts, ","), len(parts) == 0
	default:
		return base64.StdEncoding.EncodeToString(raw), len(raw) == 0
	}
}

func decodeUTF16LE(b []byte) string {
	n := len(b) / 2
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

func formatEVTXGUID(b []byte) string {
	return fmt.Sprintf("%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}

func formatEVTXFiletime(ft uint64) string {
	if ft == 0 {
		return ""
	}
	const epochDiff = 11644473600
	sec := int64(ft/10_000_000) - epochDiff
	nsec := int64(ft%10_000_000) * 100
	if sec < -62135596800 || sec > 253402300799 { // year 0001..9999
		return strconv.FormatUint(ft, 10)
	}
	return time.Unix(sec, nsec).UTC().Format(time.RFC3339Nano)
}

func formatEVTXSystemtime(b []byte) string {
	w := make([]uint16, 8)
	for i := range w {
		w[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	year, month, day := int(w[0]), int(w[1]), int(w[3])
	hour, min, sec, ms := int(w[4]), int(w[5]), int(w[6]), int(w[7])
	if year < 1 || month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || min > 59 || sec > 60 {
		return ""
	}
	return time.Date(year, time.Month(month), day, hour, min, sec, ms*1_000_000, time.UTC).Format(time.RFC3339Nano)
}

func formatEVTXSID(b []byte) string {
	if len(b) < 8 {
		return ""
	}
	rev := int(b[0])
	count := int(b[1])
	if count > 15 || len(b) < 8+4*count {
		return ""
	}
	auth := uint64(b[2])<<40 | uint64(b[3])<<32 | uint64(b[4])<<24 | uint64(b[5])<<16 | uint64(b[6])<<8 | uint64(b[7])
	var sb strings.Builder
	fmt.Fprintf(&sb, "S-%d-%d", rev, auth)
	for i := 0; i < count; i++ {
		fmt.Fprintf(&sb, "-%d", binary.LittleEndian.Uint32(b[8+4*i:]))
	}
	return sb.String()
}

func xmlEscapeText(s string) string {
	if s == "" {
		return ""
	}
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}
