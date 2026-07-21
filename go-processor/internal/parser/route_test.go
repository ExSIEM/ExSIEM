package parser

import "testing"

// Guards that each sample line is detected by the expected parser. This pins
// the format-detection ordering and, for sysmon, verifies the hoisted
// (package-level) regexes still extract the same fields as the previous
// per-call regexp.MustCompile.
func TestParserRouting(t *testing.T) {
	want := map[string]string{
		"cef":        "cef",
		"leef":       "leef",
		"syslog5424": "syslog5424",
		"syslog3164": "syslog3164",
		"weblog":     "web",
		"json":       "suricata",
		"sysmon":     "sysmon",
		"raw":        "raw",
	}
	for name, line := range samples {
		p := Parse(line)
		if p == nil {
			t.Fatalf("%s: Parse returned nil", name)
		}
		if p.ParserUsed != want[name] {
			t.Errorf("%s: ParserUsed = %q, want %q", name, p.ParserUsed, want[name])
		}
	}
}

func TestSysmonFieldExtraction(t *testing.T) {
	p := Parse(samples["sysmon"])
	if p.ParserUsed != "sysmon" {
		t.Fatalf("ParserUsed = %q, want sysmon", p.ParserUsed)
	}
	if p.Hostname != "WIN-HOST-01" {
		t.Errorf("Hostname = %q, want WIN-HOST-01", p.Hostname)
	}
	// EventID 1 is not in the warn list, so it must stay "info".
	if p.Message != "Windows Event 1" {
		t.Errorf("Message = %q, want %q", p.Message, "Windows Event 1")
	}
}

// CEF/LEEF forwarded inside a syslog envelope (ArcSight/Palo-Alto "CEF over syslog")
// must be routed to the CEF/LEEF parser, not swallowed by the syslog parser — otherwise
// every security field and the CEF severity are lost and level comes from the PRI.
func TestCEFOverSyslogDelegation(t *testing.T) {
	// RFC5424-wrapped CEF, severity 8 (→ error), with src/dst/dpt/proto/act/suser.
	line5424 := `<134>1 2026-06-01T12:00:00Z fw01 panos 12345 - - CEF:0|Palo Alto|PAN-OS|10.1|threat|Malware detected|8|src=1.2.3.4 dst=5.6.7.8 dpt=443 proto=tcp act=blocked suser=jdoe`
	p := Parse(line5424)
	if p == nil {
		t.Fatal("Parse(CEF-over-5424) returned nil")
	}
	if p.ParserUsed != "cef" {
		t.Errorf("ParserUsed = %q, want cef (CEF-over-syslog must delegate)", p.ParserUsed)
	}
	if p.Level != "error" {
		t.Errorf("Level = %q, want error (CEF severity 8, not syslog PRI)", p.Level)
	}
	if p.SourceIP != "1.2.3.4" || p.DestIP != "5.6.7.8" || p.Port != 443 || p.Protocol != "tcp" {
		t.Errorf("fields = src %q dst %q port %d proto %q, want 1.2.3.4/5.6.7.8/443/tcp", p.SourceIP, p.DestIP, p.Port, p.Protocol)
	}
	// RFC3164-wrapped LEEF must likewise reach the LEEF parser.
	line3164 := `<134>Jun  1 12:00:00 fw01 leefsrc: LEEF:2.0|Lancope|StealthWatch|1.0|threat|src=9.8.7.6	dst=1.1.1.1	msg=exfil detected`
	p2 := Parse(line3164)
	if p2 == nil {
		t.Fatal("Parse(LEEF-over-3164) returned nil")
	}
	if p2.ParserUsed != "leef" {
		t.Errorf("ParserUsed = %q, want leef (LEEF-over-syslog must delegate)", p2.ParserUsed)
	}
}

// The raw fallback's block/deny keyword override must ONLY escalate an
// informational line to "warn" — it must never LOWER an error inferLevel already
// derived. reBlocked's tokens (reject|deny|drop|…) co-occur with real errors, so
// clobbering error→warn silently under-alerts.
func TestRawBlockKeywordDoesNotDowngradeError(t *testing.T) {
	cases := []struct {
		line string
		want string
	}{
		// error-level lines that also carry a block/deny token — must stay "error".
		{"ERROR: authentication token rejected for user admin", "error"},
		{"CRITICAL: database access denied - corruption detected", "error"},
		{"kernel fatal error: packet dropped by driver", "error"},
		// purely informational line with a block token — escalates to "warn".
		{"connection blocked by policy for host 10.0.0.5", "warn"},
		// informational line, no block token — stays "info".
		{"user session started for account jdoe", "info"},
	}
	for _, c := range cases {
		p := Parse(c.line)
		if p == nil {
			t.Fatalf("Parse(%q) returned nil", c.line)
		}
		if p.ParserUsed != "raw" {
			t.Fatalf("Parse(%q): ParserUsed = %q, want raw (test assumes raw fallback)", c.line, p.ParserUsed)
		}
		if p.Level != c.want {
			t.Errorf("Parse(%q): Level = %q, want %q", c.line, p.Level, c.want)
		}
	}
}
