package trace

import (
	"fmt"
	"time"
)

type builder struct {
	opt      Options
	red      *Redactor
	source   string
	format   string
	agent    string
	events   []Event
	warnings []string
}

func newBuilder(source, format, agent string, opt Options) *builder {
	if agent == "" {
		agent = format
	}
	if opt.Agent != "" {
		agent = opt.Agent
	}
	return &builder{
		opt:    opt,
		red:    NewRedactor(opt.Redact),
		source: source,
		format: format,
		agent:  agent,
	}
}

func (b *builder) text(s string) string {
	if s == "" {
		return ""
	}
	s = b.red.String(s)
	max := b.opt.MaxTextBytes
	if max <= 0 {
		max = 8 * 1024
	}
	return clipBytes(s, max)
}

func (b *builder) event(eventType string, ts time.Time, sessionID string, line int) Event {
	e := Event{
		Type:      eventType,
		Agent:     b.agent,
		SessionID: sessionOrFallback(sessionID, b.source),
		Source:    b.source,
		Line:      line,
	}
	if !ts.IsZero() {
		e.Time = ts.UTC()
		e.Timestamp = ts.UTC().Format(time.RFC3339Nano)
	}
	return e
}

func (b *builder) add(e Event) {
	if e.Type == "" {
		return
	}
	if e.Source == "" {
		e.Source = b.source
	}
	if e.SessionID == "" {
		e.SessionID = sessionOrFallback("", b.source)
	}
	if e.Agent == "" {
		e.Agent = b.agent
	}
	b.events = append(b.events, e)
}

func (b *builder) warn(format string, args ...any) {
	if len(b.warnings) < 25 {
		b.warnings = append(b.warnings, fmt.Sprintf(format, args...))
	}
}

func (b *builder) finish() ([]Event, []string) {
	return b.events, b.warnings
}
