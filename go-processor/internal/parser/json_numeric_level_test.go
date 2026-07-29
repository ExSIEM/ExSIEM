package parser

import "testing"

// Generic-JSON events commonly carry a NUMERIC severity/level (e.g. `"severity":9`),
// not a quoted string. The Node reference (server/logParsers.ts _buildGenericJsonResult)
// stringifies it via _str(number) before normalizeLevel, so 8-10→error, 4-7→warn,
// 0-1→debug, 2-3→info. The Go generic-JSON path used stringField, which reads only
// string values, so it dropped every numeric level/severity and under-leveled the event
// to "info" — a Go↔Node level-parity break on any retention/alert gate keyed on level.
// This test drives the real Parse() dispatch and asserts the leveled outcome matches Node.
func TestJSONNumericSeverityLevelParity(t *testing.T) {
	cases := []struct {
		name string
		line string
		want string
	}{
		{"numeric-severity-9-error", `{"severity":9,"message":"boom"}`, "error"},
		{"numeric-severity-10-error", `{"severity":10,"message":"x"}`, "error"},
		{"numeric-severity-5-warn", `{"severity":5,"message":"x"}`, "warn"},
		{"numeric-severity-4-warn", `{"severity":4,"message":"x"}`, "warn"},
		{"numeric-severity-0-debug", `{"severity":0,"message":"x"}`, "debug"},
		{"numeric-severity-1-debug", `{"severity":1,"message":"x"}`, "debug"},
		{"numeric-severity-2-info", `{"severity":2,"message":"x"}`, "info"},
		{"numeric-level-9-error", `{"level":9,"message":"x"}`, "error"},
		// String form must keep working (regression guard for the pre-existing path).
		{"string-severity-9-error", `{"severity":"9","message":"x"}`, "error"},
		// Out-of-range numeric → info in both lanes (Node normalizeLevel is bounded 0..10).
		{"numeric-severity-15-info", `{"severity":15,"message":"x"}`, "info"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Parse(c.line)
			if got.Level != c.want {
				t.Fatalf("Parse(%s).Level = %q, want %q (parser=%s)", c.line, got.Level, c.want, got.ParserUsed)
			}
		})
	}
}
