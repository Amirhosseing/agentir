// Package siem formats AgentIR findings and timeline events as SIEM payloads
// and ships them over HTTP(S). It uses the standard library only. This is the
// only AgentIR package that performs network requests, and it does so only
// when the user explicitly runs `agentir ship` (or calls Ship).
package siem

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Amirhosseing/agentir/internal/detect"
	"github.com/Amirhosseing/agentir/internal/trace"
)

// Supported shipping formats.
const (
	FormatSplunkHEC   = "splunk-hec"
	FormatElastic     = "elastic-bulk"
	FormatOTLPHTTP    = "otlp-http"
	DefaultBatchSize  = 50
	DefaultMaxRetries = 3
	MaxResponseBytes  = 64 << 10
)

// Options controls payload formatting and shipping.
type Options struct {
	CaseDir     string
	Format      string
	URL         string
	Token       string
	BatchSize   int
	MaxRetries  int
	DryRun      bool
	Insecure    bool
	HTTPClient  *http.Client
	Now         func() time.Time
	RetryDelay  time.Duration
	Version     string
	Host        string
	Index       string
	ServiceName string
	TokenSource string
}

// Batch is one formatted HTTP request body.
type Batch struct {
	Kind string // "events" or "findings"
	Body []byte
}

// Plan is the formatted, not-yet-sent payload set.
type Plan struct {
	Format        string
	URL           string
	Host          string
	Batches       []Batch
	EventCount    int
	FindingCount  int
	Bytes         int
	TotalRequests int
}

// Summary is a JSON-friendly dry-run / result summary. It never contains the
// token or Authorization headers.
type Summary struct {
	Format        string `json:"format"`
	URL           string `json:"url"`
	Host          string `json:"host,omitempty"`
	BatchSize     int    `json:"batch_size"`
	Batches       int    `json:"batches"`
	Events        int    `json:"events"`
	Findings      int    `json:"findings"`
	Bytes         int    `json:"bytes"`
	Requests      int    `json:"requests"`
	Retries       int    `json:"retries"`
	Status        string `json:"status"` // "dry-run", "shipped" or "failed"
	DryRun        bool   `json:"dry_run"`
	TokenProvided bool   `json:"token_provided"`
	TokenSource   string `json:"token_source,omitempty"`
	Error         string `json:"error,omitempty"`
}

// NormalizeFormat validates and normalizes a --format value.
func NormalizeFormat(f string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(f)) {
	case "splunk-hec", "splunk", "hec":
		return FormatSplunkHEC, nil
	case "elastic-bulk", "elastic", "elasticsearch", "es-bulk":
		return FormatElastic, nil
	case "otlp-http", "otlp", "otlp-json":
		return FormatOTLPHTTP, nil
	default:
		return "", fmt.Errorf("invalid --format %q (want splunk-hec, elastic-bulk or otlp-http)", f)
	}
}

// ValidateURL checks that the endpoint URL is an absolute http(s) URL with a
// host. Plain http is allowed only for loopback hosts unless --insecure is set.
func ValidateURL(raw string, insecure bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("invalid --url %q (want an absolute https:// or http:// URL)", raw)
	}
	if u.User != nil {
		return nil, fmt.Errorf("--url must not embed credentials; pass --token-file or set the token environment variable")
	}
	if u.Scheme == "http" && !insecure && !isLoopbackHost(u.Hostname()) {
		return nil, fmt.Errorf("refusing plaintext http:// for non-loopback host %q; use https:// or pass --insecure", u.Hostname())
	}
	return u, nil
}

func isLoopbackHost(h string) bool {
	h = strings.ToLower(h)
	return h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "0.0.0.0"
}

// SplitBatches groups items into batches of at most batchSize (minimum 1).
func SplitBatches[T any](items []T, batchSize int) [][]T {
	if batchSize <= 0 {
		batchSize = 1
	}
	var out [][]T
	for i := 0; i < len(items); i += batchSize {
		end := i + batchSize
		if end > len(items) {
			end = len(items)
		}
		out = append(out, items[i:end])
	}
	return out
}

// ---------- payload formatting ----------

type splunkEvent struct {
	Time       float64 `json:"time"`
	Host       string  `json:"host,omitempty"`
	Source     string  `json:"source,omitempty"`
	Sourcetype string  `json:"sourcetype"`
	Index      string  `json:"index,omitempty"`
	Event      any     `json:"event"`
}

// FormatSplunkHEC renders findings and events as Splunk HTTP Event Collector
// JSON events (newline-delimited JSON objects with time/host/source/sourcetype/event).
func BuildSplunkHEC(events []trace.Event, findings []detect.Finding, host, index, source string, batchSize int) []Batch {
	var lines []string
	toSplunk := func(ts string) float64 {
		if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
			return float64(t.UnixMilli()) / 1000.0
		}
		return float64(time.Now().Unix())
	}
	for _, f := range findings {
		ev := splunkEvent{Time: toSplunk(f.Timestamp), Host: host, Source: source, Sourcetype: "agentir:finding", Index: index, Event: f}
		b, _ := json.Marshal(ev)
		lines = append(lines, string(b))
	}
	for _, e := range events {
		ev := splunkEvent{Time: toSplunk(e.Timestamp), Host: host, Source: e.Source, Sourcetype: "agentir:timeline", Index: index, Event: e}
		b, _ := json.Marshal(ev)
		lines = append(lines, string(b))
	}
	var batches []Batch
	for _, chunk := range SplitBatches(lines, batchSize) {
		var buf bytes.Buffer
		for _, l := range chunk {
			buf.WriteString(l)
			buf.WriteByte('\n')
		}
		batches = append(batches, Batch{Kind: "events", Body: buf.Bytes()})
	}
	return batches
}

// FormatElasticBulk renders findings and events as Elasticsearch _bulk NDJSON
// (an action line followed by the document source line).
func BuildElasticBulk(events []trace.Event, findings []detect.Finding, index, source string, batchSize int) []Batch {
	if strings.TrimSpace(index) == "" {
		index = "agentir"
	}
	type doc struct {
		ID      string `json:"id"`
		Kind    string `json:"kind"`
		Indexed string `json:"@timestamp,omitempty"`
		Source  string `json:"source,omitempty"`
		Host    string `json:"host,omitempty"`
		Payload any    `json:"payload"`
	}
	var pairs []string
	for _, f := range findings {
		meta, _ := json.Marshal(map[string]any{"index": map[string]any{"_index": index, "_id": "finding-" + f.ID}})
		body, _ := json.Marshal(doc{ID: f.ID, Kind: "finding", Indexed: f.Timestamp, Source: source, Payload: f})
		pairs = append(pairs, string(meta), string(body))
	}
	for _, e := range events {
		meta, _ := json.Marshal(map[string]any{"index": map[string]any{"_index": index, "_id": "event-" + e.ID}})
		body, _ := json.Marshal(doc{ID: e.ID, Kind: "event", Indexed: e.Timestamp, Source: e.Source, Payload: e})
		pairs = append(pairs, string(meta), string(body))
	}
	// Each batch holds batchSize document pairs (two NDJSON lines each).
	var batches []Batch
	for _, chunk := range SplitBatches(pairs, batchSize*2) {
		var buf bytes.Buffer
		for _, l := range chunk {
			buf.WriteString(l)
			buf.WriteByte('\n')
		}
		batches = append(batches, Batch{Kind: "events", Body: buf.Bytes()})
	}
	return batches
}

type otlpAnyValue struct {
	StringValue *string `json:"stringValue,omitempty"`
	IntValue    *string `json:"intValue,omitempty"`
	BoolValue   *bool   `json:"boolValue,omitempty"`
}

type otlpKV struct {
	Key   string       `json:"key"`
	Value otlpAnyValue `json:"value"`
}

type otlpLogRecord struct {
	TimeUnixNano         string       `json:"timeUnixNano,omitempty"`
	ObservedTimeUnixNano string       `json:"observedTimeUnixNano"`
	SeverityNumber       int          `json:"severityNumber,omitempty"`
	SeverityText         string       `json:"severityText,omitempty"`
	Body                 otlpAnyValue `json:"body"`
	Attributes           []otlpKV     `json:"attributes,omitempty"`
}

type otlpScopeLogs struct {
	Scope      map[string]string `json:"scope,omitempty"`
	LogRecords []otlpLogRecord   `json:"logRecords"`
}

type otlpResourceLogs struct {
	Resource  map[string]any  `json:"resource,omitempty"`
	ScopeLogs []otlpScopeLogs `json:"scopeLogs"`
	SchemaURL string          `json:"schemaUrl,omitempty"`
}

type otlpRequest struct {
	ResourceLogs []otlpResourceLogs `json:"resourceLogs"`
}

func otlpStr(s string) otlpAnyValue { return otlpAnyValue{StringValue: &s} }

func otlpAttrs(kv ...otlpKV) []otlpKV { return kv }

func severityNumber(sev string) (int, string) {
	switch strings.ToLower(sev) {
	case "critical":
		return 21, "FATAL"
	case "high":
		return 17, "ERROR"
	case "medium":
		return 13, "WARN"
	case "low":
		return 9, "INFO"
	default:
		return 9, "INFO"
	}
}

// FormatOTLPHTTP renders findings and events as OTLP/HTTP JSON log export
// requests (resourceLogs/scopeLogs/logRecords with stringValue attributes).
func BuildOTLPHTTP(events []trace.Event, findings []detect.Finding, serviceName, version string, batchSize int) []Batch {
	if serviceName == "" {
		serviceName = "agentir"
	}
	now := time.Now().UTC()
	res := map[string]any{"attributes": otlpAttrs(
		otlpKV{Key: "service.name", Value: otlpStr(serviceName)},
		otlpKV{Key: "service.version", Value: otlpStr(version)},
	)}
	scope := map[string]string{"name": "agentir", "version": version}
	var records []otlpLogRecord
	for _, f := range findings {
		sevNum, sevText := severityNumber(f.Severity)
		ts := now
		if t, err := time.Parse(time.RFC3339Nano, f.Timestamp); err == nil {
			ts = t.UTC()
		}
		raw, _ := json.Marshal(f)
		records = append(records, otlpLogRecord{
			TimeUnixNano: strconv.FormatInt(ts.UnixNano(), 10), ObservedTimeUnixNano: strconv.FormatInt(now.UnixNano(), 10),
			SeverityNumber: sevNum, SeverityText: sevText,
			Body: otlpStr("[" + strings.ToUpper(f.Severity) + "] " + f.RuleID + " " + f.Title),
			Attributes: otlpAttrs(
				otlpKV{Key: "agentir.kind", Value: otlpStr("finding")},
				otlpKV{Key: "agentir.finding.id", Value: otlpStr(f.ID)},
				otlpKV{Key: "agentir.finding.rule_id", Value: otlpStr(f.RuleID)},
				otlpKV{Key: "agentir.finding.severity", Value: otlpStr(f.Severity)},
				otlpKV{Key: "agentir.finding.source", Value: otlpStr(f.Source)},
				otlpKV{Key: "agentir.finding.session_id", Value: otlpStr(f.SessionID)},
				otlpKV{Key: "agentir.finding.agent", Value: otlpStr(f.Agent)},
				otlpKV{Key: "agentir.finding.summary", Value: otlpStr(f.Summary)},
				otlpKV{Key: "agentir.finding.event_ids", Value: otlpStr(strings.Join(f.EventIDs, ","))},
				otlpKV{Key: "agentir.finding.json", Value: otlpStr(string(raw))},
			),
		})
	}
	for _, e := range events {
		ts := now
		if !e.Time.IsZero() {
			ts = e.Time.UTC()
		}
		records = append(records, otlpLogRecord{
			TimeUnixNano: strconv.FormatInt(ts.UnixNano(), 10), ObservedTimeUnixNano: strconv.FormatInt(now.UnixNano(), 10),
			SeverityNumber: 9, SeverityText: "INFO",
			Body: otlpStr(e.Type + ": " + e.Summary()),
			Attributes: otlpAttrs(
				otlpKV{Key: "agentir.kind", Value: otlpStr("event")},
				otlpKV{Key: "agentir.event.id", Value: otlpStr(e.ID)},
				otlpKV{Key: "agentir.event.type", Value: otlpStr(e.Type)},
				otlpKV{Key: "agentir.event.agent", Value: otlpStr(e.Agent)},
				otlpKV{Key: "agentir.event.session_id", Value: otlpStr(e.SessionID)},
				otlpKV{Key: "agentir.event.source", Value: otlpStr(e.Source)},
			),
		})
	}
	var batches []Batch
	for _, chunk := range SplitBatches(records, batchSize) {
		req := otlpRequest{ResourceLogs: []otlpResourceLogs{{Resource: res, ScopeLogs: []otlpScopeLogs{{Scope: scope, LogRecords: chunk}}}}}
		b, _ := json.Marshal(req)
		batches = append(batches, Batch{Kind: "events", Body: b})
	}
	return batches
}

// BuildPlan formats the payload batches for the given options.
func BuildPlan(events []trace.Event, findings []detect.Finding, opt Options) (*Plan, error) {
	format, err := NormalizeFormat(opt.Format)
	if err != nil {
		return nil, err
	}
	if opt.BatchSize <= 0 {
		opt.BatchSize = DefaultBatchSize
	}
	if _, err := ValidateURL(opt.URL, opt.Insecure); err != nil {
		return nil, err
	}
	host := opt.Host
	if host == "" {
		host = defaultHost()
	}
	p := &Plan{Format: format, URL: opt.URL, Host: host, EventCount: len(events), FindingCount: len(findings)}
	switch format {
	case FormatSplunkHEC:
		p.Batches = BuildSplunkHEC(events, findings, host, opt.Index, opt.CaseDir, opt.BatchSize)
	case FormatElastic:
		p.Batches = BuildElasticBulk(events, findings, opt.Index, opt.CaseDir, opt.BatchSize)
	case FormatOTLPHTTP:
		p.Batches = BuildOTLPHTTP(events, findings, opt.ServiceName, opt.Version, opt.BatchSize)
	}
	for _, b := range p.Batches {
		p.Bytes += len(b.Body)
	}
	p.TotalRequests = len(p.Batches)
	return p, nil
}

func defaultHost() string {
	h := hostname()
	if h == "" {
		return "agentir"
	}
	return h
}

// ---------- shipping ----------

// EnvName returns the conventional token environment variable name for a
// format (empty for otlp-http).
func EnvName(format string) string {
	switch format {
	case FormatSplunkHEC:
		return "SPLUNK_HEC_TOKEN"
	case FormatElastic:
		return "ELASTIC_API_KEY"
	default:
		return ""
	}
}

// TokenFromEnv returns the conventional token environment variable for a
// format, if any.
func TokenFromEnv(format string) (string, string) {
	name := EnvName(format)
	return name, name
}

// LoadToken reads a token from tokenFile (trimmed, max 8 KiB) or, when empty,
// from the format's environment variable. It returns the token and a source
// label ("file:<path>" or "env:<NAME>"). An empty token is not an error for
// otlp-http.
func LoadToken(format, tokenFile string) (string, string, error) {
	if tokenFile != "" {
		data, err := os.ReadFile(tokenFile)
		if err != nil {
			return "", "", fmt.Errorf("read token file: %w", err)
		}
		if len(data) > 8<<10 {
			return "", "", fmt.Errorf("token file %s is too large (max 8 KiB)", tokenFile)
		}
		tok := strings.TrimSpace(string(data))
		if tok == "" {
			return "", "", fmt.Errorf("token file %s is empty", tokenFile)
		}
		return tok, "file", nil
	}
	envName := EnvName(format)
	if envName == "" {
		return "", "", nil
	}
	if tok := strings.TrimSpace(os.Getenv(envName)); tok != "" {
		return tok, "env:" + envName, nil
	}
	return "", "", nil
}

// endpointFor applies format-specific path defaults when the URL has no path.
func endpointFor(format string, u *url.URL) string {
	base := strings.TrimRight(u.String(), "/")
	path := strings.TrimRight(u.Path, "/")
	switch format {
	case FormatSplunkHEC:
		if path == "" {
			return base + "/services/collector/event"
		}
	case FormatElastic:
		if path == "" || path == "/" {
			return base + "/_bulk"
		}
		if !strings.HasSuffix(path, "/_bulk") {
			return base + "/_bulk"
		}
	case FormatOTLPHTTP:
		if path == "" {
			return base + "/v1/logs"
		}
	}
	return u.String()
}

// Ship formats and sends the payload batches with bounded retries on
// transient failures (network errors, HTTP 429 and 5xx). It returns the
// summary and an error if any batch could not be delivered. Token values are
// never included in returned summaries, errors or logs.
func Ship(ctx context.Context, events []trace.Event, findings []detect.Finding, opt Options) (Summary, error) {
	format, err := NormalizeFormat(opt.Format)
	if err != nil {
		return Summary{}, err
	}
	opt.Format = format
	if opt.BatchSize <= 0 {
		opt.BatchSize = DefaultBatchSize
	}
	if opt.MaxRetries <= 0 {
		opt.MaxRetries = DefaultMaxRetries
	}
	if opt.RetryDelay <= 0 {
		opt.RetryDelay = 250 * time.Millisecond
	}
	u, err := ValidateURL(opt.URL, opt.Insecure)
	if err != nil {
		return Summary{}, err
	}
	plan, err := BuildPlan(events, findings, opt)
	if err != nil {
		return Summary{}, err
	}
	sum := Summary{
		Format: format, URL: opt.URL, Host: plan.Host, BatchSize: opt.BatchSize, Batches: len(plan.Batches),
		Events: len(events), Findings: len(findings), Bytes: plan.Bytes, DryRun: opt.DryRun,
		TokenProvided: opt.Token != "", TokenSource: opt.TokenSource,
	}
	if opt.DryRun {
		sum.Status = "dry-run"
		return sum, nil
	}
	endpoint := endpointFor(format, u)
	client := opt.HTTPClient
	if client == nil {
		tr := &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
		}
		if opt.Insecure {
			tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // #nosec G402 -- explicit --insecure opt-in
		}
		client = &http.Client{Transport: tr, Timeout: 45 * time.Second}
	}
	for i, batch := range plan.Batches {
		attempts := opt.MaxRetries + 1
		var lastErr error
		delivered := false
		for attempt := 1; attempt <= attempts; attempt++ {
			if attempt > 1 {
				sum.Retries++
				select {
				case <-ctx.Done():
					lastErr = ctx.Err()
					attempt = attempts + 1
					continue
				case <-time.After(opt.RetryDelay * time.Duration(attempt-1)):
				}
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(batch.Body))
			if err != nil {
				return sum, fmt.Errorf("batch %d/%d: %w", i+1, len(plan.Batches), err)
			}
			applyHeaders(req, format, opt.Token)
			resp, err := client.Do(req)
			if err != nil {
				lastErr = sanitizeErr(err, opt.Token)
				continue
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes))
			_ = resp.Body.Close()
			switch {
			case resp.StatusCode >= 200 && resp.StatusCode < 300:
				if format == FormatElastic && resp.StatusCode == 200 && elasticHasErrors(body) {
					lastErr = fmt.Errorf("elastic _bulk reported item errors: %s", clipText(string(body), 200))
					continue
				}
				delivered = true
			case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
				lastErr = fmt.Errorf("HTTP %d from endpoint: %s", resp.StatusCode, clipText(string(body), 160))
				if ra := resp.Header.Get("Retry-After"); ra != "" {
					if secs, err := strconv.Atoi(strings.TrimSpace(ra)); err == nil && secs > 0 && secs <= 10 {
						select {
						case <-ctx.Done():
						case <-time.After(time.Duration(secs) * time.Second):
						}
					}
				}
			default:
				return sum, fmt.Errorf("batch %d/%d: HTTP %d from endpoint: %s", i+1, len(plan.Batches), resp.StatusCode, clipText(string(body), 160))
			}
			if delivered {
				break
			}
		}
		if !delivered {
			sum.Status = "failed"
			sum.Requests = i
			errMsg := "delivery failed"
			if lastErr != nil {
				errMsg = lastErr.Error()
			}
			sum.Error = errMsg
			return sum, fmt.Errorf("batch %d/%d: %s after %d attempt(s)", i+1, len(plan.Batches), errMsg, attempts)
		}
		sum.Requests++
	}
	sum.Status = "shipped"
	return sum, nil
}

func applyHeaders(req *http.Request, format, token string) {
	switch format {
	case FormatSplunkHEC:
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Splunk "+token)
		}
	case FormatElastic:
		req.Header.Set("Content-Type", "application/x-ndjson")
		if token != "" {
			req.Header.Set("Authorization", "ApiKey "+token)
		}
	case FormatOTLPHTTP:
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
	}
}

func elasticHasErrors(body []byte) bool {
	var r struct {
		Errors bool `json:"errors"`
	}
	return json.Unmarshal(body, &r) == nil && r.Errors
}

// sanitizeErr removes the token from an error message and unwraps *url.Error
// so the endpoint URL is reported without request headers.
func sanitizeErr(err error, token string) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	msg := err.Error()
	if token != "" {
		msg = strings.ReplaceAll(msg, token, "[REDACTED]")
	}
	return errors.New(msg)
}

func clipText(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}

// hostname is a variable so tests can stub it.
var hostname = defaultOSHostname
