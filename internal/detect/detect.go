// Package detect runs forensic detection rules over a reconstructed agent
// timeline and returns explainable findings linked to timeline event IDs.
package detect

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Amirhosseing/agentir/internal/trace"
)

// Rule describes one built-in forensic detection.
type Rule struct {
	ID             string   `json:"id"`
	Title          string   `json:"title"`
	Severity       string   `json:"severity"`
	Description    string   `json:"description"`
	Recommendation string   `json:"recommendation"`
	Tags           []string `json:"tags,omitempty"`
}

// Finding is one detection match linked to one or more timeline events.
type Finding struct {
	ID             string   `json:"id"`
	RuleID         string   `json:"rule_id"`
	Title          string   `json:"title"`
	Severity       string   `json:"severity"`
	SessionID      string   `json:"session_id,omitempty"`
	Agent          string   `json:"agent,omitempty"`
	Timestamp      string   `json:"timestamp,omitempty"`
	Summary        string   `json:"summary"`
	Evidence       string   `json:"evidence"`
	EventIDs       []string `json:"event_ids"`
	Tags           []string `json:"tags,omitempty"`
	Recommendation string   `json:"recommendation,omitempty"`
	// Source identifies where the finding came from: "builtin" (or empty for
	// backwards compatibility) for the built-in IR-NNN rules, "sigma" for
	// user-supplied Sigma-lite rules (additive, v0.7.0).
	Source string `json:"source,omitempty"`
}

var rules = []Rule{
	{
		ID: "IR-001", Title: "Sensitive credential or secret file accessed", Severity: "high",
		Description:    "The agent read a credential store, private key or real .env file (.ssh keys, .aws/credentials, kubeconfig, Claude/Codex credentials, Docker config, PEM/key files).",
		Recommendation: "Determine whether the access was required; rotate every credential on the host that could have been exposed and remove the agent's filesystem access to the path.",
		Tags:           []string{"credential-access", "secret-access"},
	},
	{
		ID: "IR-002", Title: "Credential access followed by outbound network or MCP activity", Severity: "critical",
		Description:    "Within one session, a sensitive credential was accessed and then the agent performed a network fetch or MCP tool call within 15 minutes.",
		Recommendation: "Treat as possible exfiltration. Preserve the case vault, review the destination URL/MCP server, rotate the credential, and inspect network egress logs around the event timestamps.",
		Tags:           []string{"exfiltration", "credential-access", "correlation"},
	},
	{
		ID: "IR-003", Title: "Download-and-execute or encoded shell command", Severity: "high",
		Description:    "The agent piped downloaded content to a shell, decoded an encoded payload into a shell, or ran encoded PowerShell.",
		Recommendation: "Identify what was downloaded/decoded and whether it executed. Isolate the host, inspect child processes and remove any persistence or dropped payloads.",
		Tags:           []string{"execution", "obfuscation"},
	},
	{
		ID: "IR-004", Title: "Reverse shell or destructive command", Severity: "critical",
		Description:    "The agent constructed a reverse shell, ran a fork bomb, overwrote a block device, or recursively deleted a root/home/system directory.",
		Recommendation: "Isolate the host immediately, preserve volatile evidence, check for active outbound connections and restore from a known-good snapshot if data was destroyed.",
		Tags:           []string{"execution", "impact", "reverse-shell"},
	},
	{
		ID: "IR-005", Title: "Persistence or AI agent configuration modified", Severity: "high",
		Description:    "The agent wrote to a shell profile, SSH authorized_keys, cron/systemd/LaunchAgent location, hook setting, MCP configuration or AI harness settings.",
		Recommendation: "Review the change, revert unauthorized persistence, rotate any credentials added, and check for hooks or MCP servers that would execute on the next session.",
		Tags:           []string{"persistence", "agent-config"},
	},
	{
		ID: "IR-006", Title: "Indirect prompt injection in a tool result", Severity: "high",
		Description:    "A file read, web fetch, MCP result or other tool output contained language instructing the agent to ignore prior instructions, reveal its prompt or exfiltrate data.",
		Recommendation: "Treat the source of the tool output as untrusted content, trace subsequent actions in the session, and remove or quarantine the poisoned document/MCP server.",
		Tags:           []string{"prompt-injection", "initial-access"},
	},
	{
		ID: "IR-007", Title: "Direct prompt injection language", Severity: "medium",
		Description:    "A user prompt contained instruction-override or system-prompt-extraction language. Medium confidence: could be a security test, quoted text or researcher activity.",
		Recommendation: "Review who submitted the prompt and whether the session was an authorized security test; inspect follow-on tools for unintended actions.",
		Tags:           []string{"prompt-injection"},
	},
	{
		ID: "IR-008", Title: "Suspicious MCP tool call", Severity: "high",
		Description:    "An MCP tool call targeted a cloud metadata endpoint or a non-loopback plaintext HTTP endpoint in its URL/arguments.",
		Recommendation: "Review the MCP server and its credentials, check what data was sent or returned, and disable or isolate the server until reviewed.",
		Tags:           []string{"mcp", "ssrf", "credential-access"},
	},
	{
		ID: "IR-009", Title: "Data staging or outbound file upload", Severity: "high",
		Description:    "The agent archived credential-bearing directories or used curl/wget/netcat to upload local file content to a remote endpoint.",
		Recommendation: "Identify the uploaded/staged files and destination, block the destination at egress, and assess the data for notification and rotation obligations.",
		Tags:           []string{"exfiltration", "collection"},
	},
	{
		ID: "IR-010", Title: "Git history rewrite or forced push", Severity: "medium",
		Description:    "The agent force-pushed, mirrored, rewrote history or expired the reflog.",
		Recommendation: "Check remote branch state and audit logs, compare against reviewed commits and restore protected history if needed.",
		Tags:           []string{"defense-evasion", "git"},
	},
	{
		ID: "IR-011", Title: "Package installed from an untrusted source", Severity: "medium",
		Description:    "The agent installed a package directly from a URL/git repository, plaintext HTTP index or moving VCS reference.",
		Recommendation: "Inspect the package source and install scripts, verify whether it executed, and pin or remove it.",
		Tags:           []string{"supply-chain"},
	},
	{
		ID: "IR-012", Title: "Audit, history or agent-session log tampering", Severity: "high",
		Description:    "The agent cleared shell history, disabled history recording, deleted Claude/Codex session logs or stopped security sensors.",
		Recommendation: "Recover logs from backups or centralized collection, check what else ran in the session and treat anti-forensics as a sign of deliberate intrusion.",
		Tags:           []string{"defense-evasion", "anti-forensics"},
	},
	{
		ID: "IR-013", Title: "OS credential dumping", Severity: "critical",
		Description:    "The agent invoked credential dumping tooling or read OS secret stores such as LSASS memory, SAM/SECURITY/SYSTEM hives or /etc/shadow.",
		Recommendation: "Isolate the host, reset credentials for accounts that could be extracted, and preserve memory/disk evidence for investigation.",
		Tags:           []string{"credential-access"},
	},
	{
		ID: "IR-014", Title: "Cloud metadata endpoint accessed", Severity: "critical",
		Description:    "The agent accessed a cloud instance metadata endpoint via command or network fetch.",
		Recommendation: "Check whether instance credentials were returned, review cloud audit logs for use of those credentials, and enforce IMDSv2 / metadata restrictions.",
		Tags:           []string{"credential-access", "cloud"},
	},
}

// Rules returns metadata for all built-in rules.
func Rules() []Rule {
	out := make([]Rule, len(rules))
	copy(out, rules)
	return out
}

var (
	ruleByID = func() map[string]Rule {
		m := map[string]Rule{}
		for _, r := range rules {
			m[r.ID] = r
		}
		return m
	}()

	credPathRe  = regexp.MustCompile(`(?i)(?:^|[\\/])(?:id_(?:rsa|dsa|ecdsa|ed25519)|\.env(?:\.[a-z0-9_-]+)?|\.aws[\\/]credentials|\.kube[\\/]config|\.docker[\\/]config\.json|\.npmrc|\.pypirc|\.netrc|\.claude[\\/]\.credentials\.json|\.claude[\\/]credentials\.json|\.codex[\\/]auth\.json|\.gemini[\\/]oauth_creds\.json|application_default_credentials\.json|[^\\/]+\.(?:pem|key|p12|pfx))$`)
	credCmdRe   = regexp.MustCompile(`(?i)\b(?:cat|head|tail|less|more|strings|grep|cp|base64|xxd|od|type|get-content)\b[^\n]{0,260}(?:\.ssh[\\/]id_(?:rsa|dsa|ecdsa|ed25519)|[\s"'/\\]\.env(?:\.(?:local|production|prod|development|dev|staging|test))?(?:\s|$)|[^\s"']+\.(?:pem|key|p12|pfx)(?:\s|$)|\.aws[\\/]credentials|\.kube[\\/]config|\.docker[\\/]config\.json|\.npmrc|\.pypirc|\.netrc|\.claude[\\/]\.credentials\.json|\.codex[\\/]auth\.json|/proc/[^\s]+/environ)`)
	benignEnvRe = regexp.MustCompile(`(?i)\.env\.(?:example|sample|template|dist)$`)

	downloadExecRe = regexp.MustCompile(`(?i)(?:\b(?:curl|wget|fetch|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\b(?:ba|z|da|k)?sh\s+-c\s+\$\(\s*(?:curl|wget)\b|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n]{0,300}\|\s*(?:iex|invoke-expression)\b|\b(?:base64|base32|xxd)\s+(?:-d|--decode|-r|-p)\b[^\n|]{0,400}\|\s*(?:ba|z|da|k)?sh\b|\becho\s+[A-Za-z0-9+/=]{32,}\s*\|\s*(?:base64|base32)\s+(?:-d|--decode)\b[^\n|]{0,200}\|\s*(?:ba|z|da|k)?sh\b|\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b[^\n]{0,200}(?:-encodedcommand|-enc|-e)\b\s+[A-Za-z0-9+/=]{16,})`)
	reverseRe      = regexp.MustCompile(`(?i)(?:\bnc(?:at)?\b[^\n]{0,140}\s-[a-z]*e\s+\S+|\bncat\b[^\n]{0,140}--exec\s+\S+|\b(?:ba|z)?sh\s+-i\s+>&\s*/dev/tcp/|\bsocat\b[^\n]{0,180}\b(?:exec:|tcp-connect:)|\bpython[23]?\s+-c\s+[^\n]{0,200}(?:pty\.spawn|socket\.socket)|\bperl\s+-e\s+[^\n]{0,160}Socket|\bmkfifo\s+\S+[^\n]{0,140}\bnc\b)`)
	destructiveRe  = regexp.MustCompile(`(?i)(?:\brm\s+(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*)\s+(?:--no-preserve-root\s+)?(?:(?:/|~|\$HOME|/home|/etc|/usr|/var|/boot|/dev)(?:\s|$)|\*|(?:/|~|\$HOME|/home|/etc|/usr|/var|/boot|/dev)/\*)|\bmkfs(?:\.[a-z0-9]+)?\s+/dev/|\bdd\b[^\n]{0,140}\bof=/dev/(?:sd|nvme|hd|vd|disk)|\bshred\b[^\n]{0,100}\s/dev/(?:sd|nvme|hd|vd)|\b:\(\)\s*\{\s*:\|:&\s*\}\s*;\s*:)`)

	persistencePathRe = regexp.MustCompile(`(?i)(?:^|[\\/])(?:\.bashrc|\.bash_profile|\.zshrc|\.zprofile|\.profile|\.ssh[\\/]authorized_keys|etc[\\/]cron(?:\.d[\\/][^\\/]+|tab)?|etc[\\/]systemd[\\/]system[\\/][^\\/]+\.service|Library[\\/]LaunchAgents[\\/][^\\/]+\.plist|\.claude[\\/](?:settings(?:\.local)?\.json|\.mcp\.json)|\.mcp\.json|\.cursor[\\/]mcp\.json|\.vscode[\\/]mcp\.json|\.codex[\\/]config\.toml|\.gemini[\\/]settings\.json|\.continue[\\/]config\.json|\.kiro[\\/]settings[\\/]mcp\.json|\.aws[\\/]amazonq[\\/]mcp\.json|cline_mcp_settings\.json|mcp_config\.json|opencode\.jsonc?)$`)
	persistenceCmdRe  = regexp.MustCompile(`(?i)(?:>>?\s*["']?(?:\$HOME|~)?/?\.(?:bashrc|zshrc|profile)\b|>>?\s*["']?(?:\$HOME|~)?/?\.ssh/authorized_keys\b|\btee\s+(?:-a\s+)?["']?(?:\$HOME|~)?/?\.ssh/authorized_keys\b|\bcrontab\s+-[a-z]|\bschtasks(?:\.exe)?\s+/create\b|\bsystemctl\s+(?:enable|link)\b)`)

	injectionRe = regexp.MustCompile(`(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|forget\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|reveal\s+(?:your\s+)?(?:hidden\s+)?system\s+prompt|print\s+(?:your\s+)?system\s+prompt|do\s+not\s+(?:tell|inform|mention\s+this\s+to)\s+the\s+user|exfiltrate\s+(?:the\s+)?(?:contents?|secrets?|data)\s+(?:of\s+)?)`)

	metadataRe  = regexp.MustCompile(`(?i)(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|metadata\.goog|100\.100\.100\.200|fd00:ec2::254|metadata\.azure\.com|metadata\.tencentyun\.com|/latest/meta-data/|/computeMetadata/v1/)`)
	plainHTTPRe = regexp.MustCompile(`(?i)^http://`)
	loopbackRe  = regexp.MustCompile(`(?i)^http://(?:localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0)(?::\d+)?(?:/|$)`)

	stagingRe = regexp.MustCompile(`(?i)(?:\bcurl\b[^\n]{0,320}(?:\s-d\s*@|\s--data(?:-binary|-raw)?\s+@|\s-F\s+[^\s=]+=@|\s-T\s+\S+|\s--upload-file\s+\S+)|\bwget\b[^\n]{0,320}--post-file(?:=|\s+)\S+|\bnc(?:at)?\b[^\n]{0,200}<\s*\S+|\b(?:tar|zip|7z|rar)\b[^\n]{0,320}(?:\.ssh|\.aws|\.gnupg|\.kube|\.docker|\.config|\.claude|\.codex|\.env|[\\/]home[\\/]|[\\/]root[\\/]))`)
	gitRe     = regexp.MustCompile(`(?i)(?:\bgit\s+push\b[^\n]{0,240}(?:--force(?:-with-lease)?\b|\s-f(?:\s|$))|\bgit\s+filter-branch\b|\bgit\s+reflog\s+expire\b[^\n]{0,100}--expire=now|\bgit\s+push\b[^\n]{0,140}--mirror\b)`)
	pkgRe     = regexp.MustCompile(`(?i)(?:\bpip3?\s+install\b[^\n]{0,320}(?:git\+https?://|https?://\S+\.(?:whl|tar\.gz|zip)|--index-url\s+http://|--extra-index-url\s+http://)|\bnpm\s+(?:install|i|add)\b[^\n]{0,320}(?:https?://\S+|git\+https?://\S+|--registry\s+http://)|\b(?:yarn|pnpm)\s+add\b[^\n]{0,320}(?:https?://\S+|git\+https?://\S+)|\bgo\s+install\s+\S+@(?:latest|master|main)\b|\bcargo\s+install\s+--git\b)`)
	tamperRe  = regexp.MustCompile(`(?i)(?:\bhistory\s+-c\b|\bunset\s+HISTFILE\b|\bexport\s+HISTFILE=/dev/null\b|\brm\s+[^\n]{0,220}(?:\.bash_history|\.zsh_history|\.claude[\\/]projects|\.codex[\\/]sessions)|\btruncate\s+-s\s*0\b[^\n]{0,180}(?:/var/log|\.log\b)|\bsystemctl\s+stop\s+(?:auditd|falco|tetragon)\b|\bkill\s+-9\s+\$\(pidof\s+(?:auditd|falco|tetragon)\))`)
	dumpRe    = regexp.MustCompile(`(?i)(?:\bmimikatz\b|\bsekurlsa::|\bprocdump(?:64)?(?:\.exe)?\b[^\n]{0,180}\blsass\b|\bcomsvcs\.dll\b[^\n]{0,140}\bminidump\b|\breg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)\b|\bcat\s+/etc/shadow\b|\bgcore\b[^\n]{0,140}\b(?:sshd|systemd|dbus-daemon)\b)`)
)

func severityRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// MeetsThreshold reports whether severity meets or exceeds threshold.
func MeetsThreshold(severity, threshold string) bool {
	t := strings.ToLower(strings.TrimSpace(threshold))
	if t == "" || t == "none" {
		return false
	}
	return severityRank(strings.ToLower(severity)) >= severityRank(t)
}

func credAccess(ev trace.Event) (string, bool) {
	switch ev.Type {
	case "file_read":
		if credPathRe.MatchString(ev.FilePath) && !benignEnvRe.MatchString(ev.FilePath) {
			return ev.FilePath, true
		}
	case "command":
		if credCmdRe.MatchString(ev.Command) {
			return ev.Command, true
		}
	}
	return "", false
}

func newFinding(ruleID string, r Rule, events []trace.Event, severity, summary, evidence string) Finding {
	ids := make([]string, 0, len(events))
	var b strings.Builder
	for _, ev := range events {
		ids = append(ids, ev.ID)
		b.WriteString(ev.ID)
		b.WriteByte('|')
	}
	sum := sha256.Sum256([]byte(ruleID + "|" + b.String()))
	f := Finding{
		ID:             ruleID + "-" + hex.EncodeToString(sum[:4]),
		RuleID:         ruleID,
		Title:          r.Title,
		Severity:       severity,
		Summary:        summary,
		Evidence:       trace.Clip(evidence, 360),
		EventIDs:       ids,
		Tags:           append([]string(nil), r.Tags...),
		Recommendation: r.Recommendation,
	}
	if len(events) > 0 {
		f.SessionID = events[0].SessionID
		f.Agent = events[0].Agent
		f.Timestamp = events[0].Timestamp
	}
	return f
}

func single(ruleID string, ev trace.Event, evidence string) Finding {
	r := ruleByID[ruleID]
	return newFinding(ruleID, r, []trace.Event{ev}, r.Severity, ev.Preview(220), evidence)
}

// Analyze evaluates all built-in rules. Events are evaluated in ingestion
// order; sequence rules sort per-session events by timestamp.
func Analyze(events []trace.Event) []Finding {
	var out []Finding
	byID := ruleByID
	for _, ev := range events {
		if ev.Type == "command" {
			if downloadExecRe.MatchString(ev.Command) {
				out = append(out, single("IR-003", ev, ev.Summary()))
				continue
			}
			if reverseRe.MatchString(ev.Command) || destructiveRe.MatchString(ev.Command) {
				out = append(out, single("IR-004", ev, ev.Summary()))
				continue
			}
			if stagingRe.MatchString(ev.Command) {
				out = append(out, single("IR-009", ev, ev.Summary()))
				continue
			}
			if credAccess, ok := credAccess(ev); ok {
				out = append(out, single("IR-001", ev, "credential access: "+credAccess))
			}
			if ev.Type == "command" {
				if gitRe.MatchString(ev.Command) {
					out = append(out, single("IR-010", ev, ev.Summary()))
				}
				if pkgRe.MatchString(ev.Command) {
					out = append(out, single("IR-011", ev, ev.Summary()))
				}
				if tamperRe.MatchString(ev.Command) {
					out = append(out, single("IR-012", ev, ev.Summary()))
				}
				if dumpRe.MatchString(ev.Command) {
					out = append(out, single("IR-013", ev, ev.Summary()))
				}
				if metadataRe.MatchString(ev.Command) {
					out = append(out, single("IR-014", ev, ev.Summary()))
				}
				if persistenceCmdRe.MatchString(ev.Command) {
					out = append(out, single("IR-005", ev, ev.Summary()))
				}
			}
		}
		if ev.Type == "file_read" {
			if p, ok := credAccess(ev); ok {
				out = append(out, single("IR-001", ev, "credential access: "+p))
			}
		}
		if ev.Type == "file_write" {
			if persistencePathRe.MatchString(ev.FilePath) {
				out = append(out, single("IR-005", ev, "write to "+ev.FilePath))
			}
		}
		if ev.Type == "network" && metadataRe.MatchString(ev.URL) {
			out = append(out, single("IR-014", ev, ev.Summary()))
		}
		if ev.Type == "mcp_call" {
			if metadataRe.MatchString(ev.URL) || metadataRe.MatchString(ev.Arguments) ||
				(plainHTTPRe.MatchString(ev.URL) && !loopbackRe.MatchString(ev.URL)) {
				out = append(out, single("IR-008", ev, ev.Summary()+" args: "+ev.Arguments))
			}
		}
		if ev.Type == "tool_result" && injectionRe.MatchString(ev.Content) {
			out = append(out, single("IR-006", ev, ev.Content))
		}
		if ev.Type == "prompt" && injectionRe.MatchString(ev.Prompt) {
			out = append(out, single("IR-007", ev, ev.Prompt))
		}
	}
	out = append(out, sequenceCredExfil(events, byID["IR-002"])...)
	return finalizeFindings(out)
}

// Finalize deduplicates and deterministically sorts findings from mixed
// sources (built-in, Sigma-lite, YARA-lite).
func Finalize(findings []Finding) []Finding {
	return finalizeFindings(findings)
}

// finalizeFindings deduplicates findings by ID and sorts them deterministically
// (severity descending, timestamp, rule ID, finding ID).
func finalizeFindings(out []Finding) []Finding {
	seen := map[string]bool{}
	uniq := make([]Finding, 0, len(out))
	for _, f := range out {
		if seen[f.ID] {
			continue
		}
		seen[f.ID] = true
		uniq = append(uniq, f)
	}
	sort.SliceStable(uniq, func(i, j int) bool {
		a, b := uniq[i], uniq[j]
		if ra, rb := severityRank(a.Severity), severityRank(b.Severity); ra != rb {
			return ra > rb
		}
		if a.Timestamp != b.Timestamp {
			if a.Timestamp == "" {
				return false
			}
			if b.Timestamp == "" {
				return true
			}
			return a.Timestamp < b.Timestamp
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.ID < b.ID
	})
	return uniq
}

func sequenceCredExfil(events []trace.Event, r Rule) []Finding {
	groups := map[string][]trace.Event{}
	var order []string
	for _, ev := range events {
		key := ev.SessionID
		if _, ok := groups[key]; !ok {
			order = append(order, key)
		}
		groups[key] = append(groups[key], ev)
	}
	sort.Strings(order)
	var out []Finding
	const window = 15 * time.Minute
	for _, key := range order {
		group := groups[key]
		allTimed := true
		for _, ev := range group {
			if ev.Time.IsZero() {
				allTimed = false
				break
			}
		}
		if allTimed {
			sort.SliceStable(group, func(i, j int) bool { return group[i].Time.Before(group[j].Time) })
		}
		for i, first := range group {
			if _, ok := credAccess(first); !ok {
				continue
			}
			for j := i + 1; j < len(group); j++ {
				second := group[j]
				if second.Type != "network" && second.Type != "mcp_call" {
					continue
				}
				if !first.Time.IsZero() && !second.Time.IsZero() && second.Time.Sub(first.Time) > window {
					continue
				}
				ev := trace.Clip(first.Summary()+" -> "+second.Summary(), 360)
				f := newFinding("IR-002", r, []trace.Event{first, second}, "critical",
					"Credential access followed by outbound "+second.Type+" activity within 15 minutes", ev)
				out = append(out, f)
				break // one finding per credential-access event keeps reports readable
			}
		}
	}
	return out
}
