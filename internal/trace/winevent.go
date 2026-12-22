package trace

import (
	"bytes"
	"encoding/xml"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// parseWinEvent ingests exported Windows event log records in JSON
// (wevtutil /f:json, Get-WinEvent | ConvertTo-Json) or XML (/f:xml) form.
func parseWinEvent(src Source, opt Options) ([]Event, []string, int) {
	b := newBuilder(src.EvidencePath, FormatWinEvent, "winevent", opt)
	data := bytes.TrimSpace(normalizeTextBytes(src.Data))
	if len(data) == 0 {
		ev, warn := b.finish()
		return ev, warn, b.red.Count
	}
	if data[0] == '{' || data[0] == '[' {
		parseWinEventJSON(b, data)
	} else if data[0] == '<' {
		parseWinEventXML(b, data)
	} else {
		// Tolerate a JSONL stream whose first record was indented or a UTF-16
		// file whose BOM was already normalized above.
		if m, ok := decodeJSONMap(data); ok {
			handleWinEventMap(b, m, "", 1)
		} else {
			b.warn("winevent: input is neither JSON nor XML")
		}
	}
	ev, warn := b.finish()
	return ev, warn, b.red.Count
}

func parseWinEventJSON(b *builder, data []byte) {
	if v, ok := decodeJSONValue(data); ok {
		switch x := v.(type) {
		case map[string]any:
			if evs := asSlice(x["Events"]); evs != nil {
				for i, item := range evs {
					if m := asMap(item); m != nil {
						handleWinEventMap(b, m, "", i+1)
					}
				}
				return
			}
			if evs := asSlice(x["events"]); evs != nil {
				for i, item := range evs {
					if m := asMap(item); m != nil {
						handleWinEventMap(b, m, "", i+1)
					}
				}
				return
			}
			handleWinEventMap(b, x, "", 1)
		case []any:
			for i, item := range x {
				if m := asMap(item); m != nil {
					handleWinEventMap(b, m, "", i+1)
				}
			}
		default:
			b.warn("winevent: unsupported JSON value")
		}
		return
	}
	for idx, raw := range bytes.Split(data, []byte("\n")) {
		line := bytes.TrimSpace(raw)
		if len(line) == 0 {
			continue
		}
		m, ok := decodeJSONMap(line)
		if !ok {
			if bytes.HasPrefix(line, []byte("{")) {
				b.warn("line %d: not a JSON object", idx+1)
			}
			continue
		}
		handleWinEventMap(b, m, "", idx+1)
	}
}

// handleWinEventMap normalizes one Windows event object (XML-to-JSON
// {"Event":{"System":...}} shape, Get-WinEvent ConvertTo-Json shape, or a
// flattened record) into a canonical event.
func handleWinEventMap(b *builder, raw map[string]any, defaultSession string, lineNo int) {
	if raw == nil {
		return
	}
	m := raw
	if ev := asMap(raw["Event"]); ev != nil {
		m = ev
	}
	info := winEventInfo{}
	if sys := asMap(m["System"]); sys != nil {
		prov := sys["Provider"]
		if pm := asMap(prov); pm != nil {
			info.provider = firstString(pm, "Name")
		} else {
			info.provider = asString(prov)
		}
		info.eventID = winEventID(sys["EventID"])
		info.channel = asString(sys["Channel"])
		info.computer = asString(sys["Computer"])
		info.level = asString(sys["Level"])
		info.recordID = asString(sys["EventRecordID"])
		info.ts = parseWinTime(firstValue(sys, "TimeCreated"))
		info.data = winEventData(m["EventData"])
		if len(info.data) == 0 {
			if ud := asMap(m["UserData"]); ud != nil {
				collectWinMap("", ud, info.data)
			}
		}
	} else {
		info.provider = firstString(m, "ProviderName", "Provider", "provider")
		if pm := asMap(m["Provider"]); pm != nil {
			info.provider = firstString(pm, "Name")
		}
		info.eventID = winEventID(firstValue(m, "Id", "ID", "EventID", "EventId"))
		info.channel = firstString(m, "LogName", "Channel", "channel")
		info.computer = firstString(m, "Computer", "MachineName", "computer")
		info.level = firstString(m, "LevelDisplayName", "Level", "level")
		info.recordID = firstString(m, "RecordId", "RecordID", "EventRecordID")
		info.ts = parseWinTime(firstValue(m, "TimeCreated", "TimeGenerated", "Timestamp", "timestamp"))
		info.message = firstString(m, "Message", "message", "Description")
		info.data = winEventData(m["EventData"])
		if props := asSlice(m["Properties"]); len(props) > 0 {
			var positional []string
			for _, p := range props {
				pm := asMap(p)
				if pm != nil {
					positional = append(positional, firstStringOrValue(pm, "Value", "#text", "value"))
				} else {
					positional = append(positional, asString(p))
				}
			}
			applyWinPositional(&info, positional)
		}
		if ud := asMap(m["UserData"]); ud != nil {
			collectWinMap("", ud, info.data)
		}
	}
	if info.ts.IsZero() {
		info.ts = parseWinTime(firstValue(m, "TimeCreated", "timestamp", "time"))
	}
	if info.eventID == "" {
		info.eventID = winEventID(firstValue(m, "EventID", "event_id", "id"))
	}
	if info.channel == "" {
		info.channel = firstString(m, "Channel", "channel")
	}
	if info.computer == "" {
		info.computer = firstString(m, "Computer", "computer")
	}
	if len(info.position) == 0 {
		if pos := winPositionalFromData(info.data); len(pos) > 0 {
			applyWinPositional(&info, pos)
		}
	}
	if info.message == "" {
		if ri := asMap(m["RenderingInfo"]); ri != nil {
			info.message = firstString(ri, "Message", "message")
		}
		if info.message == "" {
			info.message = firstString(m, "Message", "message")
		}
	}
	emitWinEvent(b, info, defaultSession, lineNo)
}

type winEventInfo struct {
	ts       time.Time
	eventID  string
	provider string
	channel  string
	computer string
	level    string
	recordID string
	message  string
	data     map[string]string
	position []string
}

func emitWinEvent(b *builder, info winEventInfo, defaultSession string, lineNo int) {
	sessionID := defaultSession
	if sessionID == "" {
		if info.computer != "" {
			sessionID = "winevent:" + info.computer
		} else {
			sessionID = "winevent:" + b.source
		}
	}
	data := lowerKeyMap(info.data)
	commandLine := firstNonEmpty(
		data["commandline"], data["processcommandline"], data["command_line"], data["commandlinearguments"],
		data["scriptblocktext"], data["scriptblock"], data["payload"],
	)
	cwd := firstNonEmpty(data["currentdirectory"], data["workingdirectory"], data["cwd"], data["workdir"])
	image := firstNonEmpty(data["image"], data["newprocessname"], data["processname"], data["processpath"])

	base := func(typ string) Event {
		ev := b.event(typ, info.ts, sessionID, lineNo)
		if info.provider != "" {
			ev.Tool = b.text(info.provider)
		}
		return ev
	}

	// Process creation (Security 4688, Sysmon 1) or PowerShell script block
	// logging (4104 / 4103) carries command text that feeds shell detections.
	if commandLine != "" {
		ev := base("command")
		ev.Command = b.text(commandLine)
		ev.Cwd = b.text(cwd)
		b.add(ev)
		return
	}
	if image != "" && winIsProcessEvent(info) {
		ev := base("command")
		ev.Command = b.text(image)
		ev.Cwd = b.text(cwd)
		b.add(ev)
		return
	}
	if winIsSessionStart(info) {
		ev := base("session_start")
		ev.Content = b.text(firstNonEmpty(info.message, winDataSummary(info)))
		b.add(ev)
		return
	}
	ev := base("win_event")
	ev.Cwd = b.text(cwd)
	if info.message != "" {
		ev.Content = b.text(info.message)
	} else {
		ev.Content = b.text(winDataSummary(info))
	}
	b.add(ev)
}

func winIsProcessEvent(info winEventInfo) bool {
	switch info.eventID {
	case "4688", "1", "592", "4689":
		return true
	}
	return false
}

func winIsSessionStart(info winEventInfo) bool {
	p := strings.ToLower(info.provider)
	if strings.Contains(p, "powershell") && (info.eventID == "400" || info.eventID == "600" || info.eventID == "403") {
		return true
	}
	return false
}

func winDataSummary(info winEventInfo) string {
	var parts []string
	if info.eventID != "" {
		parts = append(parts, "EventID="+info.eventID)
	}
	if info.provider != "" {
		parts = append(parts, "Provider="+info.provider)
	}
	if info.channel != "" {
		parts = append(parts, "Channel="+info.channel)
	}
	keys := make([]string, 0, len(info.data))
	for k := range info.data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if info.data[k] == "" {
			continue
		}
		if len(parts) > 12 {
			parts = append(parts, "…")
			break
		}
		parts = append(parts, k+"="+info.data[k])
	}
	if len(info.position) > 0 {
		parts = append(parts, "Properties="+strings.Join(info.position, " | "))
	}
	return strings.Join(parts, " ")
}

func winEventID(v any) string {
	switch x := v.(type) {
	case map[string]any:
		return firstStringOrValue(x, "#text", "Value", "value")
	case nil:
		return ""
	default:
		return strings.TrimSpace(asString(v))
	}
}

func firstStringOrValue(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			if s := asString(v); s != "" {
				return s
			}
			if mm := asMap(v); mm != nil {
				if s := asString(mm["#text"]); s != "" {
					return s
				}
				if s := asString(mm["Value"]); s != "" {
					return s
				}
			}
		}
	}
	return ""
}

func collectWinMap(prefix string, m map[string]any, out map[string]string) {
	for k, v := range m {
		key := k
		if prefix != "" {
			key = prefix + "." + k
		}
		if mm := asMap(v); mm != nil {
			if t := firstString(mm, "#text", "Value", "value"); t != "" {
				out[key] = t
				if prefix == "" {
					out[k] = t
				}
				continue
			}
			collectWinMap(key, mm, out)
			// Also expose leaf names at the top level for lookups.
			if prefix == "" {
				collectWinMap("", mm, out)
			}
			continue
		}
		if arr := asSlice(v); arr != nil {
			var vals []string
			for _, item := range arr {
				if s := asString(item); s != "" {
					vals = append(vals, s)
				} else if im := asMap(item); im != nil {
					if s := firstString(im, "#text", "Value", "value", "Name"); s != "" {
						vals = append(vals, s)
					}
				}
			}
			if len(vals) > 0 {
				out[key] = strings.Join(vals, ",")
				if prefix == "" {
					out[k] = out[key]
				}
			}
			continue
		}
		if s := asString(v); s != "" {
			out[key] = s
			if prefix == "" {
				out[k] = s
			}
		}
	}
}

// winEventData normalizes wevtutil-style EventData ({"Data":[...]}) and
// Get-WinEvent-style named objects into a flat key/value map plus positional
// values (stored under Data0, Data1, ...).
func winEventData(v any) map[string]string {
	out := map[string]string{}
	if v == nil {
		return out
	}
	if arr := asSlice(v); arr != nil {
		for i, item := range arr {
			if m := asMap(item); m != nil {
				name := firstString(m, "Name", "name", "Key", "key", "@Name")
				val := firstStringOrValue(m, "Value", "#text", "value", "@Value")
				if name != "" {
					out[name] = val
				} else {
					out["Data"+strconv.Itoa(i)] = val
				}
			} else {
				out["Data"+strconv.Itoa(i)] = asString(item)
			}
		}
		return out
	}
	m := asMap(v)
	if m == nil {
		if s := asString(v); s != "" {
			out["Data0"] = s
		}
		return out
	}
	if data := asSlice(m["Data"]); data != nil {
		return winEventData(data)
	}
	if data := asMap(m["Data"]); data != nil {
		return winEventData([]any{data})
	}
	for k, vv := range m {
		if mm := asMap(vv); mm != nil {
			if text := firstString(mm, "#text", "Value", "value"); text != "" {
				out[k] = text
			} else if strings.HasPrefix(k, "Data") {
				// Named Data entries wrapped in an extra Data object.
				for dk, dv := range mm {
					out[dk] = asString(dv)
				}
			} else {
				collectWinMap(k, mm, out)
				collectWinMap("", mm, out)
			}
			continue
		}
		if arr := asSlice(vv); arr != nil {
			var vals []string
			for _, item := range arr {
				if s := asString(item); s != "" {
					vals = append(vals, s)
				}
			}
			if len(vals) > 0 {
				out[k] = strings.Join(vals, ",")
			}
			continue
		}
		if s := asString(vv); s != "" {
			out[k] = s
		}
	}
	return out
}

// winPositionalFromData extracts unnamed wevtutil Data0..DataN values so the
// same positional mapping used for Get-WinEvent Properties can be applied.
func winPositionalFromData(data map[string]string) []string {
	if len(data) == 0 {
		return nil
	}
	var out []string
	for i := 0; ; i++ {
		v, ok := data["Data"+strconv.Itoa(i)]
		if !ok {
			break
		}
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil
	}
	// If the record also has named keys, positional mapping is unnecessary.
	for k := range data {
		if !strings.HasPrefix(k, "Data") {
			return nil
		}
	}
	return out
}

// applyWinPositional fills well-known command-line fields from positional
// Properties arrays produced by Get-WinEvent | ConvertTo-Json.
func applyWinPositional(info *winEventInfo, props []string) {
	info.position = props
	put := func(k, v string) {
		if v == "" {
			return
		}
		if _, exists := info.data[k]; !exists {
			info.data[k] = v
		}
	}
	get := func(i int) string {
		if i >= 0 && i < len(props) {
			return strings.TrimSpace(props[i])
		}
		return ""
	}
	prov := strings.ToLower(info.provider)
	switch {
	case strings.Contains(prov, "sysmon") && info.eventID == "1":
		// RuleName,UtcTime,ProcessGuid,ProcessId,Image,FileVersion,Description,
		// Product,Company,OriginalFileName,CommandLine,CurrentDirectory,User,...
		put("Image", get(4))
		put("CommandLine", get(10))
		put("CurrentDirectory", get(11))
		put("User", get(12))
	case info.eventID == "4688":
		// SubjectUserSid,SubjectUserName,SubjectDomainName,SubjectLogonId,
		// NewProcessId,NewProcessName,TokenElevationType,ProcessId,CommandLine,...
		put("NewProcessName", get(5))
		put("CommandLine", get(8))
		put("SubjectUserName", get(1))
	case strings.Contains(prov, "powershell") && (info.eventID == "4104" || info.eventID == "4103"):
		// MessageNumber,MessageTotal,ScriptBlockText,ScriptBlockId,Path
		put("ScriptBlockText", get(2))
		put("ScriptBlockId", get(3))
		put("Path", get(4))
	case info.eventID == "400" || info.eventID == "600":
		if len(props) > 0 && info.message == "" {
			info.message = strings.Join(props, " ")
		}
	}
}

func lowerKeyMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[strings.ToLower(k)] = v
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

var winDateRe = regexp.MustCompile(`(?i)^\s*/?Date\((-?\d+)(?:[+-]\d{4})?\)/?\s*$`)

func parseWinTime(v any) time.Time {
	if v == nil {
		return time.Time{}
	}
	if m := asMap(v); m != nil {
		return parseWinTime(firstString(m, "SystemTime", "#text", "Value", "value"))
	}
	s := strings.TrimSpace(strings.ReplaceAll(asString(v), `\/`, "/"))
	if s == "" {
		return time.Time{}
	}
	if m := winDateRe.FindStringSubmatch(s); len(m) == 2 {
		s = m[1]
		if ms, err := strconv.ParseInt(s, 10, 64); err == nil {
			return time.UnixMilli(ms).UTC()
		}
	}
	if t, ok := parseTimestamp(s); ok {
		return t.UTC()
	}
	return time.Time{}
}

// ---------- XML ----------

type winXMLData struct {
	Name string `xml:"Name,attr"`
	Text string `xml:",chardata"`
}

type winXMLEvent struct {
	XMLName xml.Name `xml:"Event"`
	System  struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID struct {
			Text string `xml:",chardata"`
		} `xml:"EventID"`
		EventRecordID string `xml:"EventRecordID"`
		TimeCreated   struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		Channel  string `xml:"Channel"`
		Computer string `xml:"Computer"`
		Level    string `xml:"Level"`
	} `xml:"System"`
	EventData struct {
		Data []winXMLData `xml:"Data"`
	} `xml:"EventData"`
	UserData struct {
		Inner string `xml:",innerxml"`
	} `xml:"UserData"`
	RenderingInfo struct {
		Message string `xml:"Message"`
	} `xml:"RenderingInfo"`
}

func parseWinEventXML(b *builder, data []byte) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = false
	// Input was already transcoded to UTF-8 by normalizeTextBytes.
	dec.CharsetReader = func(charset string, input io.Reader) (io.Reader, error) {
		return input, nil
	}
	found := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			b.warn("winevent xml: %v", err)
			break
		}
		se, ok := tok.(xml.StartElement)
		if !ok || !strings.EqualFold(se.Name.Local, "Event") {
			continue
		}
		var xe winXMLEvent
		if err := dec.DecodeElement(&xe, &se); err != nil {
			b.warn("winevent xml: %v", err)
			continue
		}
		found++
		info := winEventInfo{
			provider: xe.System.Provider.Name,
			eventID:  strings.TrimSpace(xe.System.EventID.Text),
			channel:  strings.TrimSpace(xe.System.Channel),
			computer: strings.TrimSpace(xe.System.Computer),
			level:    strings.TrimSpace(xe.System.Level),
			recordID: strings.TrimSpace(xe.System.EventRecordID),
			ts:       parseWinTime(xe.System.TimeCreated.SystemTime),
			message:  strings.TrimSpace(xe.RenderingInfo.Message),
			data:     map[string]string{},
		}
		var positional []string
		for i, d := range xe.EventData.Data {
			text := strings.TrimSpace(d.Text)
			if d.Name != "" {
				info.data[d.Name] = text
			} else {
				info.data["Data"+strconv.Itoa(i)] = text
			}
			positional = append(positional, text)
		}
		if len(positional) > 0 {
			applyWinPositional(&info, positional)
		}
		if len(info.data) == 0 && strings.TrimSpace(xe.UserData.Inner) != "" {
			collectWinXMLUserData(xe.UserData.Inner, info.data)
		}
		emitWinEvent(b, info, "", found)
	}
	if found == 0 {
		b.warn("winevent xml: no <Event> elements found")
	}
}

var winXMLTagRe = regexp.MustCompile(`<([A-Za-z_][\w:.-]*)(?:\s[^>]*)?>([^<]+)</[A-Za-z_][\w:.-]*>`)

func collectWinXMLUserData(inner string, out map[string]string) {
	for _, m := range winXMLTagRe.FindAllStringSubmatch(inner, -1) {
		name := m[1]
		if i := strings.LastIndex(name, ":"); i >= 0 {
			name = name[i+1:]
		}
		out[name] = strings.TrimSpace(m[2])
	}
}

// looksWinEventDoc reports whether a decoded JSON object/array is a Windows
// event log export.
func looksWinEventDoc(m map[string]any) bool {
	if m == nil {
		return false
	}
	if ev := asMap(m["Event"]); ev != nil {
		if asMap(ev["System"]) != nil || ev["EventData"] != nil {
			return true
		}
	}
	if sys := asMap(m["System"]); sys != nil {
		if sys["EventID"] != nil || sys["Provider"] != nil {
			return true
		}
	}
	if evs := asSlice(m["Events"]); len(evs) > 0 {
		if first := asMap(evs[0]); first != nil && looksWinEventDoc(first) {
			return true
		}
	}
	if m["Id"] != nil && (m["ProviderName"] != nil || m["LogName"] != nil || m["TimeCreated"] != nil) {
		return true
	}
	return false
}

// looksWinEventXML reports whether data looks like Windows event log XML.
func looksWinEventXML(data []byte) bool {
	trimmed := bytes.TrimSpace(normalizeTextBytes(data))
	if len(trimmed) == 0 || trimmed[0] != '<' {
		return false
	}
	limit := len(trimmed)
	if limit > 4096 {
		limit = 4096
	}
	head := string(trimmed[:limit])
	low := strings.ToLower(head)
	if !strings.Contains(low, "<event") && !strings.Contains(low, "<events") {
		return false
	}
	return strings.Contains(low, "eventdata") || strings.Contains(low, "<system") || strings.Contains(low, "winevent") ||
		strings.Contains(low, "provider name=") || strings.Contains(low, "<event xmlns")
}
