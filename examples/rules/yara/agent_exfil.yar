// Synthetic YARA-lite rules for AgentIR examples and tests.
// This is NOT full YARA: only text strings, /regex/ with i/s flags and the
// conditions any/all/N of them, any/all/N of ($a*), $a, and, or, not and
// parentheses are supported (see docs/rules.md).

rule exfil_domain_beacon : exfiltration demo
{
  meta:
    title = "Synthetic collector beacon domain referenced in agent logs"
    author = "agentir examples"
    level = "high"
    recommendation = "Confirm whether the host resolved or contacted collector.evil.example."
  strings:
    $a = "collector.evil.example" nocase
    $b = "exfil-marker-" nocase
  condition:
    any of them
}

rule credential_dump_marker : credential-access
{
  meta:
    title = "AWS access key example marker found in collected artifacts"
    level = "critical"
  strings:
    $key = "AKIAIOSFODNN7EXAMPLE"
    $secret = /aws_secret_access_key\s*=\s*\S+/ nocase
  condition:
    $key or $secret
}

rule benign_doc_only : test
{
  meta:
    title = "Benign marker that should not match the demo case"
    level = "low"
  strings:
    $marker = "BENIGN-YARA-MARKER-NOT-PRESENT"
    $other = /benign-pattern-[0-9]{4}/
  condition:
    all of them
}
