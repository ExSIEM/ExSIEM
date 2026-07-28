package parser

import "testing"

// normalizeLevel must map NUMERIC severity strings the SAME way the Node reference
// (server/logParsers.ts normalizeLevel) does: its regex maps "8".."10" → error,
// "4".."7" → warn, "0"/"1" → debug, and everything else (incl. "2"/"3" and any
// out-of-range value) → info. The Go port only understood textual tokens, so a
// numeric severity reaching normalizeLevel (FortiGate `pri=4`, a generic-JSON
// `"severity":"5"`, …) fell through to "info" — leveled info in the Go firehose but
// warn/error in the Node lane, breaking any level-keyed alert/retention gate.
func TestNormalizeLevelNumericParity(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"0", "debug"}, {"1", "debug"},
		{"2", "info"}, {"3", "info"}, // Node: fall through to info
		{"4", "warn"}, {"5", "warn"}, {"6", "warn"}, {"7", "warn"},
		{"8", "error"}, {"9", "error"}, {"10", "error"},
		{"11", "info"}, {"100", "info"}, {"-1", "info"}, // out of range → info (Node parity)
		{" 5 ", "warn"}, // surrounding whitespace tolerated
		// textual tokens are unchanged by the numeric branch
		{"warning", "warn"}, {"critical", "error"}, {"trace", "debug"}, {"foo", "info"},
	}
	for _, c := range cases {
		if got := normalizeLevel(c.in); got != c.want {
			t.Errorf("normalizeLevel(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// End-to-end: a FortiGate line whose only severity signal is a numeric `pri=` must
// be leveled the same as Node parseFortinet (normalizeLevel(fields.pri)). pri=4 → warn.
// Before the fix parseFortiGateKV produced "info".
func TestFortiGateNumericPriLevelParity(t *testing.T) {
	line := `devname=FG100 logid=0000000013 type=traffic subtype=forward srcip=10.0.0.5 dstip=8.8.8.8 dstport=443 pri=4 action=accept`
	p := Parse(line)
	if p == nil || p.ParserUsed != "fortigate" {
		t.Fatalf("not claimed as fortigate: %+v", p)
	}
	if p.Level != "warn" {
		t.Errorf("level = %q, want warn (pri=4 via Node parity)", p.Level)
	}
}
