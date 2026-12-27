package report

import (
	"bytes"
	"html/template"
	"strings"
)

type htmlFinding struct {
	ID             string
	Severity       string
	RuleID         string
	Title          string
	SessionID      string
	Agent          string
	Timestamp      string
	Summary        string
	Evidence       string
	EventIDs       string
	Tags           []string
	Recommendation string
	Source         string
	Search         string
}

type htmlEvent struct {
	ID      string
	Time    string
	Agent   string
	Type    string
	Session string
	Preview string
	Source  string
	Search  string
}

type htmlData struct {
	Version    string
	Target     string
	CaseDir    string
	Verified   bool
	Artifacts  int
	Events     int
	Sessions   int
	Findings   int
	Critical   int
	High       int
	Medium     int
	Low        int
	Redactions int
	Agents     string
	Items      []htmlFinding
	Timeline   []htmlEvent
	Warnings   []string
}

var htmlTemplate = template.Must(template.New("agentir").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AgentIR Report</title>
<style>
:root { --bg:#0b1020; --panel:#121a2f; --line:#24304f; --text:#e7ecf7; --muted:#93a1c0; --crit:#ff5d6c; --high:#ff9252; --med:#ffd166; --low:#6ecbff; --accent:#7dd3fc; --ok:#4ade80; }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--text); font:15px/1.55 ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif; }
main { max-width: 1120px; margin: 0 auto; padding: 40px 24px 80px; }
header { display:flex; justify-content:space-between; align-items:baseline; gap:16px; flex-wrap:wrap; border-bottom:1px solid var(--line); padding-bottom:18px; margin-bottom:24px; }
h1 { margin:0; font-size:26px; letter-spacing:-0.02em; }
.brand { color:var(--accent); }
.sub { color:var(--muted); font-size:13px; overflow-wrap:anywhere; }
.stats { display:grid; grid-template-columns:repeat(auto-fit,minmax(120px,1fr)); gap:12px; margin-bottom:26px; }
.stat { background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:14px 16px; }
.stat b { display:block; font-size:24px; }
.stat span { color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:0.08em; }
.banner { display:flex; gap:10px; flex-wrap:wrap; margin-bottom:22px; color:var(--muted); font-size:13px; }
.ok { color:var(--ok); }
.bad { color:var(--crit); }
.bar { display:flex; gap:8px; flex-wrap:wrap; margin: 0 0 22px; }
.pill { border-radius:999px; padding:4px 10px; font-size:12px; font-weight:700; border:1px solid var(--line); }
.critical { color:var(--crit); border-color:rgba(255,93,108,.4); background:rgba(255,93,108,.08); }
.high { color:var(--high); border-color:rgba(255,146,82,.4); background:rgba(255,146,82,.08); }
.medium { color:var(--med); border-color:rgba(255,209,102,.4); background:rgba(255,209,102,.08); }
.low { color:var(--low); border-color:rgba(110,203,255,.4); background:rgba(110,203,255,.08); }
h2 { font-size:19px; margin: 28px 0 12px; }
.finding { background:var(--panel); border:1px solid var(--line); border-left:4px solid var(--line); border-radius:10px; padding:18px 20px; margin-bottom:14px; }
.finding.critical { border-left-color:var(--crit); }
.finding.high { border-left-color:var(--high); }
.finding.medium { border-left-color:var(--med); }
.finding.low { border-left-color:var(--low); }
.finding h3 { margin:0 0 6px; font-size:17px; }
.finding h3 .id { color:var(--accent); font-family:ui-monospace, SFMono-Regular, Consolas, monospace; margin-right:8px; }
.meta { color:var(--muted); font-size:12.5px; display:flex; gap:14px; flex-wrap:wrap; margin:4px 0 8px; }
.evidence { margin:10px 0; padding:10px 12px; border-radius:8px; background:#0a0f1c; border:1px solid var(--line); font-family:ui-monospace, SFMono-Regular, Consolas, monospace; font-size:12.5px; overflow-wrap:anywhere; }
.fid { color:var(--muted); font-size:12px; font-family:ui-monospace, SFMono-Regular, Consolas, monospace; margin-bottom:6px; }
.next { margin-top:10px; padding:10px 12px; border-radius:8px; background:rgba(74,222,128,.06); border:1px solid rgba(74,222,128,.25); }
.next strong { color:var(--ok); }
.tags { display:flex; gap:6px; flex-wrap:wrap; margin-top:10px; }
.tag { font-size:11.5px; color:#b7c5e3; background:#0a0f1c; border:1px solid var(--line); border-radius:6px; padding:2px 7px; }
.empty { background:rgba(74,222,128,.08); border:1px solid rgba(74,222,128,.35); color:#b9f6ca; border-radius:10px; padding:18px; }
table { width:100%; border-collapse:collapse; font-size:12.5px; background:var(--panel); border:1px solid var(--line); border-radius:10px; overflow:hidden; }
th, td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--line); vertical-align:top; }
th { color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.06em; background:#0f1729; }
td.mono { font-family:ui-monospace, SFMono-Regular, Consolas, monospace; white-space:nowrap; }
td.preview { font-family:ui-monospace, SFMono-Regular, Consolas, monospace; overflow-wrap:anywhere; }
tr:last-child td { border-bottom:0; }
.warn { color:var(--muted); font-size:12.5px; }
.filters { display:flex; gap:8px; flex-wrap:wrap; align-items:center; margin:22px 0 6px; padding:12px; background:var(--panel); border:1px solid var(--line); border-radius:10px; }
.filters input, .filters select, .filters button { background:#0a0f1c; color:var(--text); border:1px solid var(--line); border-radius:8px; padding:6px 9px; font:inherit; font-size:12.5px; }
.filters input { flex:1 1 220px; min-width:160px; }
.filters button { cursor:pointer; }
.filters button:hover { border-color:var(--accent); }
.hidden { display:none !important; }
.muted { color:var(--muted); font-size:12px; }
footer { margin-top:32px; color:var(--muted); font-size:12px; border-top:1px solid var(--line); padding-top:14px; }
</style>
</head>
<body>
<main>
<header>
  <h1><span class="brand">Agent</span>IR</h1>
  <div class="sub">v{{.Version}} · offline agent forensics · target: {{.Target}}</div>
</header>
<section class="stats">
  <div class="stat"><b>{{.Findings}}</b><span>Findings</span></div>
  <div class="stat"><b>{{.Events}}</b><span>Timeline events</span></div>
  <div class="stat"><b>{{.Sessions}}</b><span>Sessions</span></div>
  <div class="stat"><b>{{.Redactions}}</b><span>Secrets redacted</span></div>
  <div class="stat"><b>{{.Artifacts}}</b><span>Evidence artifacts</span></div>
</section>
{{if .CaseDir}}
<div class="banner">
  <span>case: <strong>{{.CaseDir}}</strong></span>
  <span>evidence integrity: {{if .Verified}}<strong class="ok">verified</strong>{{else}}<strong class="bad">not verified</strong>{{end}}</span>
</div>
{{end}}
{{if .Findings}}
<div class="bar">
  {{if .Critical}}<span class="pill critical">CRITICAL {{.Critical}}</span>{{end}}
  {{if .High}}<span class="pill high">HIGH {{.High}}</span>{{end}}
  {{if .Medium}}<span class="pill medium">MEDIUM {{.Medium}}</span>{{end}}
  {{if .Low}}<span class="pill low">LOW {{.Low}}</span>{{end}}
</div>
<div class="filters" id="filters" role="search" aria-label="Report filters">
  <input id="filter-text" type="search" placeholder="Filter findings and timeline (text, path, URL, session)…" aria-label="Filter text">
  <select id="filter-severity" aria-label="Filter findings by severity"><option value="">All severities</option></select>
  <select id="filter-agent" aria-label="Filter by agent"><option value="">All agents</option></select>
  <select id="filter-type" aria-label="Filter timeline by event type"><option value="">All event types</option></select>
  <button id="filter-reset" type="button">Reset</button>
  <span id="filter-count" class="muted" aria-live="polite"></span>
</div>
{{range .Items}}
<article class="finding {{.Severity}}" data-finding="1" data-severity="{{.Severity}}" data-agent="{{.Agent}}" data-text="{{.Search}}">
  <h3><span class="id">{{.RuleID}}</span>{{.Title}}</h3>
  <div class="fid">finding id: {{.ID}}{{if .Source}} · source: {{.Source}}{{end}}</div>
  <div class="meta">
    <span>session: {{.SessionID}}</span>
    <span>agent: {{.Agent}}</span>
    <span>time: {{.Timestamp}}</span>
  </div>
  <div>{{.Summary}}</div>
  <div class="evidence">{{.Evidence}}</div>
  <div class="meta"><span>events: {{.EventIDs}}</span></div>
  {{if .Recommendation}}<div class="next"><strong>Next:</strong> {{.Recommendation}}</div>{{end}}
  {{if .Tags}}<div class="tags">{{range .Tags}}<span class="tag">{{.}}</span>{{end}}</div>{{end}}
</article>
{{end}}
{{else}}
<div class="empty">No detections fired across {{.Events}} timeline events. Absence of a finding is not proof of benign activity.</div>
{{end}}
{{if .Warnings}}
<h2>Warnings</h2>
{{range .Warnings}}<div class="warn">! {{.}}</div>{{end}}
{{end}}
{{if .Timeline}}
<h2>Timeline</h2>
<table>
<thead><tr><th>ID</th><th>Time</th><th>Agent</th><th>Type</th><th>Session</th><th>Summary</th></tr></thead>
<tbody>
{{range .Timeline}}<tr data-event="1" data-agent="{{.Agent}}" data-type="{{.Type}}" data-text="{{.Search}}"><td class="mono">{{.ID}}</td><td class="mono">{{.Time}}</td><td>{{.Agent}}</td><td>{{.Type}}</td><td class="mono">{{.Session}}</td><td class="preview">{{.Preview}}</td></tr>
{{end}}</tbody>
</table>
{{end}}
<footer>Generated offline by AgentIR from case evidence. Evidence originals are preserved in the vault; report fields were redacted by default. Findings are investigative leads, not proof of compromise.</footer>
</main>
<script>
(function () {
  var q = document.getElementById('filter-text');
  if (!q) return;
  var sev = document.getElementById('filter-severity');
  var agent = document.getElementById('filter-agent');
  var type = document.getElementById('filter-type');
  var reset = document.getElementById('filter-reset');
  var count = document.getElementById('filter-count');
  var findings = Array.prototype.slice.call(document.querySelectorAll('[data-finding="1"]'));
  var events = Array.prototype.slice.call(document.querySelectorAll('[data-event="1"]'));
  function fill(select, attr, nodes) {
    var seen = {}, vals = [];
    nodes.forEach(function (n) {
      var v = n.getAttribute(attr) || '';
      if (v && !seen[v]) { seen[v] = true; vals.push(v); }
    });
    vals.sort();
    vals.forEach(function (v) {
      var o = document.createElement('option');
      o.value = v; o.textContent = v;
      select.appendChild(o);
    });
  }
  fill(sev, 'data-severity', findings);
  fill(agent, 'data-agent', findings.concat(events));
  fill(type, 'data-type', events);
  function matches(el, needAgent, needType) {
    var text = (el.getAttribute('data-text') || '').toLowerCase();
    if (q.value && text.indexOf(q.value.trim().toLowerCase()) === -1) return false;
    if (needAgent && (el.getAttribute('data-agent') || '') !== agent.value) return false;
    if (needType && (el.getAttribute('data-type') || '') !== type.value) return false;
    return true;
  }
  function apply() {
    var shownF = 0, shownE = 0;
    findings.forEach(function (el) {
      var ok = matches(el, false, false) &&
        (!sev.value || (el.getAttribute('data-severity') || '') === sev.value) &&
        (!agent.value || (el.getAttribute('data-agent') || '') === agent.value);
      el.classList.toggle('hidden', !ok);
      if (ok) shownF++;
    });
    events.forEach(function (el) {
      var ok = matches(el, true, true);
      el.classList.toggle('hidden', !ok);
      if (ok) shownE++;
    });
    if (count) count.textContent = 'Showing ' + shownF + '/' + findings.length + ' findings · ' + shownE + '/' + events.length + ' events';
  }
  [q, sev, agent, type].forEach(function (el) {
    el.addEventListener('input', apply);
    el.addEventListener('change', apply);
  });
  reset.addEventListener('click', function () {
    q.value = ''; sev.value = ''; agent.value = ''; type.value = '';
    apply();
  });
  apply();
})();
</script>
</body>
</html>
`))

// RenderHTML renders a self-contained HTML report.
func RenderHTML(r Report) (string, error) {
	sev := r.Summary.BySeverity
	data := htmlData{
		Version:    r.Version,
		Target:     r.Target,
		Events:     r.Summary.Events,
		Sessions:   r.Summary.Sessions,
		Findings:   r.Summary.Findings,
		Critical:   sev["critical"],
		High:       sev["high"],
		Medium:     sev["medium"],
		Low:        sev["low"],
		Redactions: r.Redactions,
		Agents:     strings.Join(r.Summary.Agents, ", "),
		Warnings:   r.Warnings,
	}
	if r.Case != nil {
		data.CaseDir = r.Case.CaseDir
		data.Verified = r.Case.Verified
		data.Artifacts = len(r.Case.Manifest.Files)
	}
	for _, f := range r.Findings {
		search := strings.ToLower(strings.Join([]string{
			f.ID, f.RuleID, f.Title, f.Severity, f.SessionID, f.Agent, f.Timestamp,
			f.Summary, f.Evidence, strings.Join(f.EventIDs, " "), strings.Join(f.Tags, " "), f.Source,
		}, " "))
		data.Items = append(data.Items, htmlFinding{
			ID:             f.ID,
			Severity:       f.Severity,
			RuleID:         f.RuleID,
			Title:          f.Title,
			SessionID:      f.SessionID,
			Agent:          f.Agent,
			Timestamp:      f.Timestamp,
			Summary:        f.Summary,
			Evidence:       f.Evidence,
			EventIDs:       strings.Join(f.EventIDs, ", "),
			Tags:           f.Tags,
			Recommendation: f.Recommendation,
			Source:         f.Source,
			Search:         search,
		})
	}
	for _, ev := range r.Timeline {
		preview := ev.Preview(180)
		search := strings.ToLower(strings.Join([]string{
			ev.ID, ev.Timestamp, ev.Agent, ev.Type, ev.SessionID, ev.Source, ev.Tool, ev.Command,
			ev.FilePath, ev.URL, ev.MCPServer, ev.MCPTool, ev.Prompt, ev.Content, preview,
		}, " "))
		data.Timeline = append(data.Timeline, htmlEvent{
			ID:      ev.ID,
			Time:    ev.Timestamp,
			Agent:   ev.Agent,
			Type:    ev.Type,
			Session: ev.SessionID,
			Preview: preview,
			Source:  ev.Source,
			Search:  search,
		})
	}
	var buf bytes.Buffer
	if err := htmlTemplate.Execute(&buf, data); err != nil {
		return "", err
	}
	return strings.TrimLeft(buf.String(), "\n"), nil
}
