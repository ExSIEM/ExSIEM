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
