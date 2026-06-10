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
