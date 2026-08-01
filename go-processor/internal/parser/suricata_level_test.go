package parser

import "testing"

// Suricata EVE alert level must bucket by alert.severity, matching the Node reference
// (server/logParsers.ts parseSuricataEVE: severity<=1 → error, ==2 → warn, else/absent
// → info). The Go firehose previously hard-coded level="warn" for EVERY alert, so a
// Priority-1 (severity 1) malware alert was downgraded error→warn and a severity-3 /
// severity-absent alert was inflated info→warn — on the Go lane only, making any
// level>=error alerting/retention/routing gate fire non-deterministically per-lane.
// Also pins port/protocol extraction (Node sets dest_port/proto; the old branch didn't).
// Companion to TestPaloAltoThreatLevelParity.
func TestSuricataAlertLevelParity(t *testing.T) {
	base := func(sevJSON string) string {
		return `{"timestamp":"2026-07-02T14:23:11Z","flow_id":1,"event_type":"alert",` +
			`"src_ip":"192.168.1.100","dest_ip":"203.0.113.5","dest_port":80,"proto":"TCP",` +
			`"alert":{"signature":"ET MALWARE Beacon"` + sevJSON + `}}`
	}
	cases := []struct {
		name  string
		line  string
		level string
	}{
		{"severity 1 → error", base(`,"severity":1`), "error"},
		{"severity 2 → warn", base(`,"severity":2`), "warn"},
		{"severity 3 → info", base(`,"severity":3`), "info"},
		{"severity 4 → info", base(`,"severity":4`), "info"},
		{"severity absent → info (NOT warn)", base(``), "info"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := Parse(c.line)
			if p == nil {
				t.Fatalf("Parse returned nil")
			}
			if p.ParserUsed != "suricata" {
				t.Fatalf("parserUsed = %q, want suricata", p.ParserUsed)
			}
			if p.Level != c.level {
				t.Errorf("level = %q, want %q", p.Level, c.level)
			}
			// Identity fields the old branch under-extracted.
			if p.Port != 80 {
				t.Errorf("port = %d, want 80 (dest_port)", p.Port)
			}
			// Suricata writes "TCP"; both lanes now fold protocol to ONE canonical
			// lowercase spelling (normProto / safeProto). The same protocol was
			// being stored as "tcp", "TCP" and "Tcp" across vendors, so a rule
			// written protocol=tcp silently missed whichever spelling it did not
			// happen to use.
			if p.Protocol != "tcp" {
				t.Errorf("protocol = %q, want tcp (canonical, folded from Suricata's TCP)", p.Protocol)
			}
			if p.SourceIP != "192.168.1.100" || p.DestIP != "203.0.113.5" {
				t.Errorf("src/dst = %q/%q", p.SourceIP, p.DestIP)
			}
		})
	}

	// Non-alert event types keep level=info and get the correct per-type category.
	for _, c := range []struct{ et, category string }{
		{"dns", "dns"}, {"http", "web"}, {"flow", "flow"},
	} {
		line := `{"timestamp":"2026-07-02T14:23:11Z","flow_id":2,"event_type":"` + c.et +
			`","src_ip":"10.0.0.7","dest_ip":"8.8.8.8","dest_port":53,"proto":"UDP","dns":{"rrname":"x.com"}}`
		p := Parse(line)
		if p == nil || p.ParserUsed != "suricata" {
			t.Fatalf("%s: not claimed as suricata", c.et)
		}
		if p.Level != "info" {
			t.Errorf("%s: level = %q, want info", c.et, p.Level)
		}
		if p.Category != c.category {
			t.Errorf("%s: category = %q, want %q", c.et, p.Category, c.category)
		}
	}
}
