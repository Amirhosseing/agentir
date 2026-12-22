package trace

import (
	"bytes"
	"strings"
	"time"
)

// parsePowerShell ingests PSReadLine command history (ConsoleHost_history.txt).
// The file is line-oriented, one command per line, with no timestamps; events
// are emitted in file order with empty timestamps.
func parsePowerShell(src Source, opt Options) ([]Event, []string, int) {
	b := newBuilder(src.EvidencePath, FormatPowerShell, "powershell", opt)
	data := normalizeTextBytes(src.Data)
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		ev, warn := b.finish()
		return ev, warn, b.red.Count
	}
	for idx, raw := range bytes.Split(data, []byte("\n")) {
		line := strings.TrimSpace(strings.TrimSuffix(string(raw), "\r"))
		if line == "" {
			continue
		}
		// PSReadLine can persist UTF-8 BOM on the first line; normalizeTextBytes
		// already stripped the file BOM, trim any remaining replacement marker.
		line = strings.TrimPrefix(line, "\ufeff")
		if strings.TrimSpace(line) == "" {
			continue
		}
		ev := b.event("command", time.Time{}, "", idx+1)
		ev.Command = b.text(line)
		b.add(ev)
	}
	ev, warn := b.finish()
	return ev, warn, b.red.Count
}
