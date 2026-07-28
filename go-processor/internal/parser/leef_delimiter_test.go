package parser

import "testing"

// LEEF 2.0 defines an EXPLICIT delimiter field (6-header form):
//
//	LEEF:2.0|Vendor|Product|Version|EventID|<delim>|k=v<delim>k=v...
//
// The Go firehose lane previously knew only the 5-header form, so it folded the
// delimiter into the first extension value (src=203.0.113.7^ instead of
// 203.0.113.7), diverging from the Node reference (server/logParsers.ts parseLEEF)
// and silently defeating any detection keyed on identity fields — in the Go lane
// only. This pins the two lanes in agreement. Mirrors the Node regression
// (tests/security-regression.test.ts #413) + the parity harness.
func TestLEEF2ExplicitDelimiter(t *testing.T) {
	cases := []struct {
		name                          string
		line                          string
		sourceIP, destIP, user, proto string
		port                          int
	}{
		{
			name:     "caret delimiter (literal char)",
			line:     "LEEF:2.0|Lancope|StealthWatch|1.0|41|^|src=203.0.113.7^dst=10.1.1.9^usrName=admin^proto=tcp^dstPort=443",
			sourceIP: "203.0.113.7", destIP: "10.1.1.9", user: "admin", proto: "tcp", port: 443,
		},
		{
			name:     "hex tab delimiter x09",
			line:     "LEEF:2.0|IBM|QRadar|1.0|99|x09|src=198.51.100.4\tdst=10.2.2.2\tusrName=svc\tdstPort=22",
			sourceIP: "198.51.100.4", destIP: "10.2.2.2", user: "svc", port: 22,
		},
		{
			name:     "hex pipe delimiter 0x7c",
			line:     "LEEF:2.0|Vend|Prod|2.1|7|0x7c|src=192.0.2.55|dst=10.3.3.3|usrName=root|dstPort=3389",
			sourceIP: "192.0.2.55", destIP: "10.3.3.3", user: "root", port: 3389,
		},
		{
			name:     "empty delimiter field defaults to tab",
			line:     "LEEF:2.0|Vend|Prod|1.0|5||src=203.0.113.9\tdst=10.4.4.4\tusrName=ops",
			sourceIP: "203.0.113.9", destIP: "10.4.4.4", user: "ops",
		},
		{
			name:     "5-header LEEF 2.0 (tab, no delimiter field) still works",
			line:     "LEEF:2.0|Vend|Prod|1.0|5|src=203.0.113.11\tdst=10.5.5.5\tusrName=neo",
			sourceIP: "203.0.113.11", destIP: "10.5.5.5", user: "neo",
		},
		{
			name:     "LEEF 1.0 pipe-delimited still works (version not 2.x)",
			line:     "LEEF:1.0|Vend|Prod|1.0|5|src=203.0.113.13|dst=10.6.6.6|usrName=trinity",
			sourceIP: "203.0.113.13", destIP: "10.6.6.6", user: "trinity",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := Parse(c.line)
			if p == nil {
				t.Fatalf("Parse returned nil")
			}
			if p.ParserUsed != "leef" {
				t.Fatalf("parserUsed = %q, want leef", p.ParserUsed)
			}
			if p.SourceIP != c.sourceIP {
				t.Errorf("sourceIP = %q, want %q", p.SourceIP, c.sourceIP)
			}
			if p.DestIP != c.destIP {
				t.Errorf("destIP = %q, want %q", p.DestIP, c.destIP)
			}
			if p.User != c.user {
				t.Errorf("user = %q, want %q", p.User, c.user)
			}
			if c.proto != "" && p.Protocol != c.proto {
				t.Errorf("proto = %q, want %q", p.Protocol, c.proto)
			}
			if c.port != 0 && p.Port != c.port {
				t.Errorf("port = %d, want %d", p.Port, c.port)
			}
		})
	}
}
