package parser

import (
	"strings"
	"testing"
	"time"
)

func strPtr(s string) *string { return &s }
func intPtr(n int) *int       { return &n }

func setParsers(t *testing.T, defs []CustomParserDef) (int, int) {
	t.Helper()
	loaded, skipped, err := SetCustomParsers(defs, 1)
	if err != nil {
		t.Fatalf("SetCustomParsers: %v", err)
	}
	t.Cleanup(func() { SetCustomParsers(nil, 0) })
	return loaded, skipped
}

func acmeParser() CustomParserDef {
	return CustomParserDef{
		ID: "p1", TenantID: "tenant-a", Name: "AcmeFW", Priority: 100,
		DetectRegex:    `^acmefw\|`,
		DetectContains: "acmefw|",
		FieldRules: []CustomFieldRule{
			{Field: "timestamp", Regex: `\|(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\|`},
			{Field: "action", Regex: `\|(deny|allow)\|`},
			{Field: "sourceIp", Regex: `src=([\d.]+)`},
			{Field: "port", Regex: `dpt=(\d+)`, Type: "number"},
			{Field: "level", Regex: `sev=(\w+)`, Map: map[string]string{"high": "warn", "critical": "error"}},
			{Field: "sessionId", Regex: `sess=(\w+)`},
			{Field: "channel", Value: strPtr("fw-lane")},
			{Field: "message", Regex: `msg=(.+)$`},
		},
		DefaultSource: "acmefw", DefaultCategory: "firewall", DefaultLevel: "info",
		TimestampField: "timestamp", TimestampFormat: "YYYY-MM-DD HH:mm:ss",
	}
}

const acmeLine = "acmefw|2026-08-19 10:00:01|deny|src=203.0.113.7|dpt=23|sev=high|sess=91f2|msg=telnet blocked"

func TestCustomParserCoreFields(t *testing.T) {
	setParsers(t, []CustomParserDef{acmeParser()})

	p := ParseWithTenant(acmeLine, "tenant-a")
	if p == nil {
		t.Fatal("nil parse")
	}
	if p.ParserUsed != "custom:AcmeFW" {
		t.Fatalf("ParserUsed = %q, want custom:AcmeFW", p.ParserUsed)
	}
	if p.SourceIP != "203.0.113.7" {
		t.Errorf("SourceIP = %q", p.SourceIP)
	}
	if p.Port != 23 {
		t.Errorf("Port = %d, want 23", p.Port)
	}
	if p.Action != "deny" {
		t.Errorf("Action = %q", p.Action)
	}
	if p.Level != "warn" { // sev=high mapped
		t.Errorf("Level = %q, want warn (mapped)", p.Level)
	}
	if p.Source != "acmefw" || p.Category != "firewall" {
		t.Errorf("defaults not applied: source=%q category=%q", p.Source, p.Category)
	}
	if p.Message != "telnet blocked" {
		t.Errorf("Message = %q", p.Message)
	}
	want := time.Date(2026, 8, 19, 10, 0, 1, 0, time.UTC)
	if !p.Timestamp.Equal(want) {
		t.Errorf("Timestamp = %v, want %v", p.Timestamp, want)
	}
}

func TestCustomParserCustomFields(t *testing.T) {
	setParsers(t, []CustomParserDef{acmeParser()})
	p := ParseWithTenant(acmeLine, "tenant-a")
	if p == nil || p.Fields == nil {
		t.Fatal("expected Fields map")
	}
	if p.Fields["sessionId"] != "91f2" {
		t.Errorf("sessionId = %q", p.Fields["sessionId"])
	}
	if p.Fields["channel"] != "fw-lane" {
		t.Errorf("static custom field channel = %q", p.Fields["channel"])
	}
	if _, ok := p.Fields["sourceIp"]; ok {
		t.Error("core field leaked into Fields map")
	}
}

func TestCustomParserTenantIsolation(t *testing.T) {
	setParsers(t, []CustomParserDef{acmeParser()})
	// Another tenant must NOT get tenant-a's parser; the line falls to built-ins.
	p := ParseWithTenant(acmeLine, "tenant-b")
	if p == nil {
		t.Fatal("nil parse")
	}
	if strings.HasPrefix(p.ParserUsed, "custom:") {
		t.Fatalf("tenant-b got tenant-a's parser (%s)", p.ParserUsed)
	}
	// A global (tenant-less) parser applies to everyone.
	g := acmeParser()
	g.TenantID = ""
	setParsers(t, []CustomParserDef{g})
	p = ParseWithTenant(acmeLine, "tenant-b")
	if p == nil || p.ParserUsed != "custom:AcmeFW" {
		t.Fatalf("global parser did not apply: %v", p.ParserUsed)
	}
}

func TestCustomParserNoMatchFallsThrough(t *testing.T) {
	setParsers(t, []CustomParserDef{acmeParser()})
	line := `<134>Aug 19 10:00:01 host sshd[123]: Failed password for admin from 10.0.0.1 port 22 ssh2`
	p := ParseWithTenant(line, "tenant-a")
	if p == nil {
		t.Fatal("nil parse")
	}
	if strings.HasPrefix(p.ParserUsed, "custom:") {
		t.Fatalf("custom parser wrongly claimed a syslog line: %s", p.ParserUsed)
	}
	if p.SourceIP != "10.0.0.1" {
		t.Errorf("built-in chain degraded: SourceIP = %q", p.SourceIP)
	}
}

func TestRE2IncompatibleSkipped(t *testing.T) {
	lookahead := acmeParser()
	lookahead.ID = "p2"
	lookahead.Name = "JSOnly"
	lookahead.DetectRegex = `^(?=acmefw)` // lookahead — RE2 rejects
	loaded, skipped := setParsers(t, []CustomParserDef{acmeParser(), lookahead})
	if loaded != 1 || skipped != 1 {
		t.Fatalf("loaded=%d skipped=%d, want 1/1", loaded, skipped)
	}
	// A rule-level RE2-incompatible regex drops the rule, keeps the parser.
	partial := acmeParser()
	partial.FieldRules = append(partial.FieldRules, CustomFieldRule{Field: "bad", Regex: `(?<=x)(\w+)`})
	loaded, skipped = setParsers(t, []CustomParserDef{partial})
	if loaded != 1 || skipped != 0 {
		t.Fatalf("loaded=%d skipped=%d, want 1/0", loaded, skipped)
	}
	p := ParseWithTenant(acmeLine, "tenant-a")
	if p == nil || p.ParserUsed != "custom:AcmeFW" {
		t.Fatal("parser with one bad rule should still run")
	}
}

func TestGroupSemantics(t *testing.T) {
	def := CustomParserDef{
		ID: "g", TenantID: "t", Name: "Groups", DetectRegex: `^g `,
		FieldRules: []CustomFieldRule{
			{Field: "user", Regex: `user=(\w+)`},                                       // default group 1
			{Field: "wholeMatch", Regex: `id=\w+`, Group: intPtr(0)},                   // explicit 0 = whole match
			{Field: "oob", Regex: `user=(\w+)`, Group: intPtr(9), Default: "fallback"}, // OOB → default
		},
	}
	setParsers(t, []CustomParserDef{def})
	p := ParseWithTenant("g user=alice id=xyz", "t")
	if p == nil {
		t.Fatal("nil parse")
	}
	if p.User != "alice" {
		t.Errorf("User = %q", p.User)
	}
	if p.Fields["wholeMatch"] != "id=xyz" {
		t.Errorf("group 0 = %q, want whole match", p.Fields["wholeMatch"])
	}
	if p.Fields["oob"] != "fallback" {
		t.Errorf("out-of-bounds group = %q, want default", p.Fields["oob"])
	}
}

func TestFieldNameGuards(t *testing.T) {
	def := CustomParserDef{
		ID: "e", TenantID: "t", Name: "Evil", DetectRegex: `^evil `,
		FieldRules: []CustomFieldRule{
			{Field: "message", Regex: `evil (.+)$`},
			{Field: "__proto__", Value: strPtr("x")},
			{Field: "rawLine", Value: strPtr("clobber")},
			{Field: "9bad", Value: strPtr("x")},
			{Field: "bigValue", Regex: `evil (.+)$`},
		},
	}
	setParsers(t, []CustomParserDef{def})
	p := ParseWithTenant("evil "+strings.Repeat("v", 2000), "t")
	if p == nil {
		t.Fatal("nil parse")
	}
	for _, banned := range []string{"__proto__", "rawLine", "9bad"} {
		if _, ok := p.Fields[banned]; ok {
			t.Errorf("banned field %q stored", banned)
		}
	}
	if got := len(p.Fields["bigValue"]); got > maxCustomFieldValueLen {
		t.Errorf("value not capped: %d bytes", got)
	}
	if !strings.HasPrefix(p.RawLine, "evil ") {
		t.Errorf("RawLine clobbered: %q", p.RawLine[:20])
	}
}

func TestTimestampFormats(t *testing.T) {
	cases := []struct {
		format, value string
		want          time.Time
	}{
		{"YYYY-MM-DD HH:mm:ss", "2026-08-19 10:00:01", time.Date(2026, 8, 19, 10, 0, 1, 0, time.UTC)},
		{"DD/MM/YYYY hh:mm:ss A", "19/08/2026 03:15:00 PM", time.Date(2026, 8, 19, 15, 15, 0, 0, time.UTC)},
		{"MMM D HH:mm:ss", "Aug 9 07:05:06", time.Date(time.Now().UTC().Year(), 8, 9, 7, 5, 6, 0, time.UTC)},
		{"X", "1765000000", time.Unix(1765000000, 0).UTC()},
		{"YYYY-MM-DDTHH:mm:ssZ", "2026-08-19T10:00:01+02:00", time.Date(2026, 8, 19, 8, 0, 1, 0, time.UTC)},
	}
	for _, c := range cases {
		got, ok := parseTimestampWithFormat(c.value, c.format)
		if !ok {
			t.Errorf("format %q value %q: no parse", c.format, c.value)
			continue
		}
		if !got.Equal(c.want) {
			t.Errorf("format %q value %q: got %v want %v", c.format, c.value, got, c.want)
		}
	}
	// Impossible components rejected.
	if _, ok := parseTimestampWithFormat("2026-13-40 99:99:99", "YYYY-MM-DD HH:mm:ss"); ok {
		t.Error("impossible timestamp accepted")
	}
}

func TestSetFromJSONWireFormat(t *testing.T) {
	payload := []byte(`{"version":42,"count":1,"parsers":[{"id":"w1","tenantId":"t","name":"Wire","priority":100,` +
		`"detectRegex":"^wire ","fieldRules":[{"field":"user","regex":"user=(\\w+)"},{"field":"n","regex":"n=(\\d+)","type":"number","group":1}]}]}`)
	loaded, skipped, err := SetCustomParsersFromJSON(payload)
	if err != nil || loaded != 1 || skipped != 0 {
		t.Fatalf("wire load: loaded=%d skipped=%d err=%v", loaded, skipped, err)
	}
	t.Cleanup(func() { SetCustomParsers(nil, 0) })
	p := ParseWithTenant("wire user=bob n=7", "t")
	if p == nil || p.User != "bob" || p.Fields["n"] != "7" {
		t.Fatalf("wire-format parser failed: %+v", p)
	}
	l, s, v := CustomParserStats()
	if l != 1 || s != 0 || v != 42 {
		t.Errorf("stats = %d/%d/%d", l, s, v)
	}
	if _, _, err := SetCustomParsersFromJSON([]byte("not json")); err == nil {
		t.Error("bad JSON accepted")
	}
}
