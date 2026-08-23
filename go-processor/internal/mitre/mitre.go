// Package mitre matches log messages against MITRE ATT&CK patterns.
// Optimised for throughput: patterns are compiled once at init, matching
// is O(n·patterns) per log line with no allocations in the hot path.
package mitre

import (
	"regexp"
	"strings"
)

// Detection is a matched MITRE ATT&CK technique.
type Detection struct {
	TechniqueID string
	TacticName  string
	Name        string
	Severity    string // "critical" | "high" | "medium" | "low"
}

type pattern struct {
	re          *regexp.Regexp
	techniqueID string
	tacticName  string
	name        string
	severity    string
	// triggers are conjunctive literal groups derived from the regex at init
	// (see prefilter.go): the lowered line must contain ≥1 literal from EVERY
	// group before the regex is worth running. nil (unprovable) = always run.
	triggers [][]string
}

var patterns []pattern

func init() {
	defs := []struct {
		regex, tid, tactic, name, sev string
	}{
		// Credential Access
		{`\b(mimikatz|sekurlsa|lsass\.exe|wce\.exe|fgdump|pwdump|cachedump)\b`, "T1003", "Credential Access", "Credential Dumping", "critical"},
		{`\b(failed|invalid|incorrect)\s+(password|credential|login|auth)\b`, "T1110", "Credential Access", "Brute Force", "medium"},
		{`\b(password.spray|spraying\s+password|spray\s+attack)\b`, "T1110.003", "Credential Access", "Password Spraying", "high"},
		{`\b(pass.the.hash|pth|overpass.the.hash)\b`, "T1550.002", "Credential Access", "Pass the Hash", "critical"},
		{`\b(pass.the.ticket|golden.ticket|silver.ticket|kerberoast)\b`, "T1558", "Credential Access", "Kerberoasting", "critical"},
		// Lateral Movement
		{`\b(psexec|wmiexec|smbexec|atexec|dcomexec)\b`, "T1021", "Lateral Movement", "Remote Service Execution", "high"},
		{`\b(rdp|3389)\b.*\b(login|connect|session)\b`, "T1021.001", "Lateral Movement", "Remote Desktop Protocol", "medium"},
		{`\b(wmi|winrm|powershell\s+remoting)\b`, "T1021.006", "Lateral Movement", "Windows Remote Management", "medium"},
		// Execution
		{`\b(powershell|pwsh)\s+.*(encodedcommand|-enc\s|-e\s+[A-Za-z0-9+/=]{20,})\b`, "T1059.001", "Execution", "PowerShell", "high"},
		{`\b(cmd\.exe|command\.exe)\s+.*(\/c|\/k)\s`, "T1059.003", "Execution", "Windows Command Shell", "medium"},
		{`\b(bash|sh|zsh)\s+.*(curl|wget|nc|netcat)\s`, "T1059.004", "Execution", "Unix Shell", "medium"},
		// Persistence
		{`\b(schtask|at\.exe|cron|crontab)\b.*\b(create|add|new|insert)\b`, "T1053", "Persistence", "Scheduled Task", "high"},
		{`\b(registry|reg\.exe)\b.*\b(HKLM|HKCU|CurrentVersion.Run)\b`, "T1547.001", "Persistence", "Registry Run Keys", "high"},
		{`\b(startup|autorun|bootkit|rootkit)\b`, "T1547", "Persistence", "Boot or Logon Autostart", "high"},
		// Defense Evasion
		{`\b(vssadmin|wbadmin|bcdedit)\b.*(delete|destroy|shadow)\b`, "T1490", "Impact", "Inhibit System Recovery", "critical"},
		{`\b(wevtutil\s+cl|clear.?eventlog|auditpol.*disable)\b`, "T1070.001", "Defense Evasion", "Indicator Removal", "high"},
		{`\b(base64|encodedcommand|certutil.*-decode)\b`, "T1027", "Defense Evasion", "Obfuscated Files", "medium"},
		// Exfiltration
		{`\b(exfil|exfiltrat|data.?theft)\b`, "T1041", "Exfiltration", "Exfiltration Over C2 Channel", "high"},
		{`\b(dns.?tunnel|iodine|dnscat)\b`, "T1071.004", "Command and Control", "DNS Tunneling", "high"},
		{`\b(curl|wget|scp|ftp|sftp)\b.*\b(upload|put|post|push)\b`, "T1048", "Exfiltration", "Exfiltration Over Alternative Protocol", "medium"},
		// Command and Control
		{`\b(reverse.?shell|bind.?shell|\/dev\/tcp|bash.?-i)\b`, "T1059", "Command and Control", "Reverse Shell", "critical"},
		{`\b(beacon|cobalt.?strike|meterpreter|metasploit)\b`, "T1071", "Command and Control", "C2 Framework", "critical"},
		{`\b(tor|.onion|proxy.?chain)\b`, "T1090", "Command and Control", "Proxy", "high"},
		// Reconnaissance
		{`\b(nmap|masscan|zmap|unicornscan|port.?scan)\b`, "T1046", "Discovery", "Network Service Scanning", "medium"},
		{`\b(ldapsearch|bloodhound|sharphound|adexplorer)\b`, "T1087", "Discovery", "Account Discovery", "high"},
		// Initial Access
		{`\b(sql.?injection|union\s+select|' or '1'='1|xss|cross.?site)\b`, "T1190", "Initial Access", "Exploit Public-Facing Application", "high"},
		{`\b(phish|spearphish|malicious.email|suspicious.attachment)\b`, "T1566", "Initial Access", "Phishing", "high"},
		{`\b(cve-\d{4}-\d{4,}|exploit.?kit|0.?day)\b`, "T1203", "Initial Access", "Exploitation for Client Execution", "critical"},
		// Impact
		{`\b(ransomware|encrypt.*files|ransom.note|.locky|.wannacry|.ryuk)\b`, "T1486", "Impact", "Data Encrypted for Impact", "critical"},
		{`\b(ddos|denial.of.service|syn.?flood|ping.?flood)\b`, "T1498", "Impact", "Network Denial of Service", "high"},
	}

	for _, d := range defs {
		re, err := regexp.Compile("(?i)" + d.regex)
		if err != nil {
			continue
		}
		patterns = append(patterns, pattern{
			re: re, techniqueID: d.tid, tacticName: d.tactic, name: d.name, severity: d.sev,
			triggers: triggerGroups("(?i)" + d.regex),
		})
	}
}

// Match returns all MITRE detections for a log message (deduped by techniqueID).
// The literal prefilter (prefilter.go) skips a pattern's regex unless the line
// contains its required trigger literals — benign lines (the vast majority)
// cost a handful of substring scans instead of ~31 regex executions.
func Match(message string) []Detection {
	lower := strings.ToLower(message)
	seen := make(map[string]struct{}, 4)
	var results []Detection

	for i := range patterns {
		p := &patterns[i]
		if _, dup := seen[p.techniqueID]; dup {
			continue
		}
		if p.triggers != nil && !triggersHit(lower, p.triggers) {
			continue
		}
		if p.re.MatchString(lower) {
			seen[p.techniqueID] = struct{}{}
			results = append(results, Detection{
				TechniqueID: p.techniqueID,
				TacticName:  p.tacticName,
				Name:        p.name,
				Severity:    p.severity,
			})
		}
	}
	return results
}

// HighestSeverity returns the most severe detection's severity, techniqueID, and
// name. It returns the NAME too so callers don't mix the winning technique's ID
// with detections[0]'s name — matches append in pattern order, so detections[0]
// is the lowest-indexed match, not the most severe, which produced
// self-contradicting alerts (e.g. tag T1486 labeled with the "Brute Force" name).
func HighestSeverity(detections []Detection) (severity, techniqueID, name string) {
	rank := map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}
	best := 0
	for _, d := range detections {
		if r := rank[d.Severity]; r > best {
			best = r
			severity = d.Severity
			techniqueID = d.TechniqueID
			name = d.Name
		}
	}
	return
}
