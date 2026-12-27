// Package evtxtest builds small synthetic binary Windows Event Log (.evtx)
// files for tests. It is not used by the agentir binary. The layout follows
// the public ELFF/BinXML format: a 4096-byte file header ("ElfFile\0"),
// 64 KiB chunks ("ElfChnk\0") with records at 0x200, BinXML template
// instances with resident template definitions, and a substitution array.
// CRC32 checksums are left as zero because the parser does not validate them.
package evtxtest

import (
	"encoding/binary"
	"time"
	"unicode/utf16"
)

const (
	fileHeaderSize = 4096
	chunkSize      = 65536
)

// BinXML value types used by the builder.
const (
	TypeNull       byte = 0x00
	TypeWString    byte = 0x01
	TypeString     byte = 0x02
	TypeUInt16     byte = 0x06
	TypeUInt32     byte = 0x08
	TypeUInt64     byte = 0x0A
	TypeBinary     byte = 0x0E
	TypeGUID       byte = 0x0F
	TypeFiletime   byte = 0x11
	TypeSystemtime byte = 0x12
	TypeSID        byte = 0x13
	TypeWStrArray  byte = 0x81
)

// Sub is one substitution value supplied when a template is instantiated.
type Sub struct {
	Type byte
	Data []byte
}

// WString returns a UTF-16LE substitution value.
func WString(s string) Sub { return Sub{Type: TypeWString, Data: utf16le(s)} }

// String returns an ANSI substitution value.
func String(s string) Sub { return Sub{Type: TypeString, Data: []byte(s)} }

// UInt16 returns an unsigned 16-bit substitution value.
func UInt16(v uint16) Sub {
	b := make([]byte, 2)
	binary.LittleEndian.PutUint16(b, v)
	return Sub{Type: TypeUInt16, Data: b}
}

// UInt32 returns an unsigned 32-bit substitution value.
func UInt32(v uint32) Sub {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return Sub{Type: TypeUInt32, Data: b}
}

// UInt64 returns an unsigned 64-bit substitution value.
func UInt64(v uint64) Sub {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, v)
	return Sub{Type: TypeUInt64, Data: b}
}

// Binary returns a binary substitution value.
func Binary(b []byte) Sub { return Sub{Type: TypeBinary, Data: append([]byte(nil), b...)} }

// Null returns a null substitution value (suppresses conditional substitutions).
func Null() Sub { return Sub{Type: TypeNull, Data: nil} }

// SID returns a binary SID substitution value (revision 1, authority 5, one sub-authority).
func SID(subAuthority uint32) Sub {
	b := make([]byte, 12)
	b[0] = 1
	b[1] = 1
	b[7] = 5
	binary.LittleEndian.PutUint32(b[8:], subAuthority)
	return Sub{Type: TypeSID, Data: b}
}

// GUID returns a 16-byte GUID substitution value.
func GUID(b []byte) Sub {
	d := make([]byte, 16)
	copy(d, b)
	return Sub{Type: TypeGUID, Data: d}
}

// Filetime returns a FILETIME substitution value for t.
func Filetime(t time.Time) Sub {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, filetime(t))
	return Sub{Type: TypeFiletime, Data: b}
}

// WStringArray returns a NUL-separated UTF-16LE array substitution value.
func WStringArray(items ...string) Sub {
	var raw []byte
	for _, s := range items {
		raw = append(raw, utf16le(s)...)
		raw = append(raw, 0, 0)
	}
	return Sub{Type: TypeWStrArray, Data: raw}
}

func utf16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return b
}

// Attr is an element attribute. Set HasSub to make the attribute value a
// substitution reference (Sub is the index) instead of literal Text.
type Attr struct {
	Name   string
	Text   string
	Sub    int
	HasSub bool
	Cond   bool
}

type nameRef struct {
	pos  int
	name string
}

// Template is a BinXML element tree with substitution slots.
type Template struct {
	data  []byte
	names []nameRef
}

// NewTemplate returns an empty template builder.
func NewTemplate() *Template { return &Template{} }

// Bytes returns the raw template data.
func (t *Template) Bytes() []byte { return t.data }

func (t *Template) addName(name string) int {
	pos := len(t.data)
	t.names = append(t.names, nameRef{pos: pos, name: name})
	t.data = binary.LittleEndian.AppendUint32(t.data, 0) // placeholder name offset
	return pos
}

// Open writes an open-element token with optional attributes followed by a
// close-start-element token. End must be called after the children.
func (t *Template) Open(name string, attrs ...Attr) {
	tok := byte(0x01)
	if len(attrs) > 0 {
		tok = 0x41 // has attributes: an extra dword follows the name offset
	}
	t.data = append(t.data, tok, 0, 0)
	t.data = binary.LittleEndian.AppendUint32(t.data, 0) // element size (informational)
	t.addName(name)
	if len(attrs) > 0 {
		t.data = binary.LittleEndian.AppendUint32(t.data, 0) // attribute list size (informational)
	}
	for _, a := range attrs {
		t.data = append(t.data, 0x06)
		t.addName(a.Name)
		switch {
		case a.HasSub && a.Cond:
			t.data = append(t.data, 0x0E)
			t.data = binary.LittleEndian.AppendUint16(t.data, uint16(a.Sub))
			t.data = append(t.data, TypeWString)
		case a.HasSub:
			t.data = append(t.data, 0x0D)
			t.data = binary.LittleEndian.AppendUint16(t.data, uint16(a.Sub))
			t.data = append(t.data, TypeWString)
		default:
			t.data = append(t.data, 0x05, TypeWString)
			u := utf16le(a.Text)
			t.data = binary.LittleEndian.AppendUint16(t.data, uint16(len(u)/2))
			t.data = append(t.data, u...)
		}
	}
	t.data = append(t.data, 0x02)
}

// End closes the element opened by Open.
func (t *Template) End() { t.data = append(t.data, 0x04) }

// Empty writes an empty element with literal attributes.
func (t *Template) Empty(name string, attrs ...Attr) {
	t.Open(name, attrs...)
	t.End()
}

// Sub writes a normal substitution token.
func (t *Template) Sub(index int) {
	t.data = append(t.data, 0x0D)
	t.data = binary.LittleEndian.AppendUint16(t.data, uint16(index))
	t.data = append(t.data, TypeWString)
}

// SubCond writes a conditional substitution token.
func (t *Template) SubCond(index int) {
	t.data = append(t.data, 0x0E)
	t.data = binary.LittleEndian.AppendUint16(t.data, uint16(index))
	t.data = append(t.data, TypeWString)
}

// Text writes a literal UTF-16LE value token.
func (t *Template) Text(s string) {
	t.data = append(t.data, 0x05, TypeWString)
	u := utf16le(s)
	t.data = binary.LittleEndian.AppendUint16(t.data, uint16(len(u)/2))
	t.data = append(t.data, u...)
}

// Record is one event record to place into a chunk.
type Record struct {
	RecordNum uint64
	Time      time.Time
	Template  *Template
	Subs      []Sub
}

// expandedTemplate returns the template data with each element/attribute
// NameStringNode inlined directly after its name-offset dword (the layout
// Windows writes when a name is first used in a chunk). nameAt[i] is the
// offset inside the returned slice of the i-th name-offset dword, to be
// patched with the chunk-relative address of the following NameStringNode.
func expandedTemplate(t *Template) (data []byte, nameAt []int) {
	cur := 0
	for _, nr := range t.names {
		data = append(data, t.data[cur:nr.pos]...)
		nameAt = append(nameAt, len(data))
		data = binary.LittleEndian.AppendUint32(data, 0) // patched later
		u := utf16le(nr.name)
		data = binary.LittleEndian.AppendUint32(data, 0) // next_offset
		data = binary.LittleEndian.AppendUint16(data, 0) // hash
		data = binary.LittleEndian.AppendUint16(data, uint16(len(u)/2))
		data = append(data, u...)
		data = append(data, 0, 0) // UTF-16 NUL terminator
		cur = nr.pos + 4
	}
	data = append(data, t.data[cur:]...)
	return data, nameAt
}

// BuildFile assembles a synthetic .evtx file containing the records in one
// chunk. A template first used by a record is embedded in that record
// (resident); later records referencing the same *Template point back to it.
// Element and attribute names are inlined as NameStringNodes inside the
// template data, matching the layout of Windows-written logs.
func BuildFile(records []Record) []byte {
	chunk := make([]byte, chunkSize)
	copy(chunk[0:], "ElfChnk\x00")
	next := 0x200
	tplOffsets := map[*Template]int{}
	expanded := map[*Template][]byte{}
	nameAt := map[*Template][]int{}
	first, last := uint64(0), uint64(0)
	var lastOff int
	for i, rec := range records {
		if i == 0 {
			first = rec.RecordNum
		}
		last = rec.RecordNum
		r := next
		binary.LittleEndian.PutUint32(chunk[r:], 0x00002a2a) // bytes 2a 2a 00 00
		binary.LittleEndian.PutUint64(chunk[r+8:], rec.RecordNum)
		binary.LittleEndian.PutUint64(chunk[r+16:], filetime(rec.Time))
		p := r + 0x18
		// Template instance token.
		chunk[p] = 0x0C
		chunk[p+1] = 0
		binary.LittleEndian.PutUint32(chunk[p+2:], 1)
		if off, ok := tplOffsets[rec.Template]; ok {
			binary.LittleEndian.PutUint32(chunk[p+6:], uint32(off))
			p += 10
		} else {
			tplOff := p + 10
			tplOffsets[rec.Template] = tplOff
			td, at := expandedTemplate(rec.Template)
			expanded[rec.Template] = td
			nameAt[rec.Template] = at
			binary.LittleEndian.PutUint32(chunk[p+6:], uint32(tplOff))
			p += 10
			// Resident template definition: next_offset, template_id, GUID, data_length, data.
			binary.LittleEndian.PutUint32(chunk[p:], 0)
			binary.LittleEndian.PutUint32(chunk[p+4:], 1)
			for k := 0; k < 16; k++ {
				chunk[p+8+k] = byte(k + 1)
			}
			binary.LittleEndian.PutUint32(chunk[p+0x14:], uint32(len(td)))
			copy(chunk[p+0x18:], td)
			// Patch each name-offset dword to the chunk-relative address of
			// the NameStringNode immediately after it.
			base := p + 0x18
			for _, pos := range at {
				binary.LittleEndian.PutUint32(chunk[base+pos:], uint32(base+pos+4))
			}
			p += 0x18 + len(td)
		}
		// Substitution array: count, declarations (size, type, pad), values.
		binary.LittleEndian.PutUint32(chunk[p:], uint32(len(rec.Subs)))
		p += 4
		for _, s := range rec.Subs {
			binary.LittleEndian.PutUint16(chunk[p:], uint16(len(s.Data)))
			chunk[p+2] = s.Type
			chunk[p+3] = 0
			p += 4
		}
		for _, s := range rec.Subs {
			copy(chunk[p:], s.Data)
			p += len(s.Data)
		}
		size := p - r + 4
		binary.LittleEndian.PutUint32(chunk[r+4:], uint32(size))
		binary.LittleEndian.PutUint32(chunk[p:], uint32(size))
		lastOff = r
		next = p + 4
	}
	// Chunk header fields.
	binary.LittleEndian.PutUint64(chunk[0x08:], first)
	binary.LittleEndian.PutUint64(chunk[0x10:], last)
	binary.LittleEndian.PutUint64(chunk[0x18:], first)
	binary.LittleEndian.PutUint64(chunk[0x20:], last)
	binary.LittleEndian.PutUint32(chunk[0x28:], 0x80)
	binary.LittleEndian.PutUint32(chunk[0x2C:], uint32(lastOff))
	binary.LittleEndian.PutUint32(chunk[0x30:], uint32(next))
	// File header.
	fh := make([]byte, fileHeaderSize)
	copy(fh[0:], "ElfFile\x00")
	binary.LittleEndian.PutUint64(fh[0x18:], last+1)
	binary.LittleEndian.PutUint32(fh[0x20:], 0x80)
	binary.LittleEndian.PutUint16(fh[0x24:], 1)
	binary.LittleEndian.PutUint16(fh[0x26:], 3)
	binary.LittleEndian.PutUint16(fh[0x28:], fileHeaderSize)
	binary.LittleEndian.PutUint16(fh[0x2A:], 1)
	out := make([]byte, 0, fileHeaderSize+chunkSize)
	out = append(out, fh...)
	out = append(out, chunk...)
	return out
}

func filetime(t time.Time) uint64 {
	if t.IsZero() {
		return 0
	}
	return uint64(t.UTC().Unix()+11644473600)*10_000_000 + uint64(t.UTC().Nanosecond()/100)
}
