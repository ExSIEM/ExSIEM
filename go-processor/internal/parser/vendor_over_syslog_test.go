package parser

import "testing"

// Vendor formats forwarded inside a syslog <PRI> envelope must be routed to the
// vendor parser (Cisco/auth/Palo Alto/…), NOT swallowed by the generic syslog
// parser. reSys3164/reSys5424 match the envelope FIRST, so before this delegation
// a Cisco firewall deny or an sshd auth failure carried over syslog was stored as
// ParserUsed="syslog3164"/"syslog5424" with category="syslog", level from the PRI,
// and EVERY identity field (src/dst/port/user/action) dropped — while the Node
// lane recursively re-parses the inner payload and extracts them. Same raw line,
// different fidelity per transport. This pins the fix (mirrors route_test style).
func TestVendorOverSyslogDelegation(t *testing.T) {
	cases := []struct {
		name       string
		line       string
		wantParser string
		wantCat    string
		wantLevel  string
		wantSrc    string
		wantAction string
		wantUser   string
	}{
		{
			name:       "cisco-asa-deny-over-3164",
			line:       `<134>Aug 10 12:00:00 fw01 %ASA-6-106023: Deny tcp src outside:203.0.113.5/443 dst inside:10.0.0.5/51234 by access-group`,
			wantParser: "cisco",
			wantCat:    "firewall",
			wantLevel:  "info",
			wantSrc:    "203.0.113.5",
			wantAction: "blocked",
		},
		{
			name:       "sshd-auth-fail-over-3164",
			line:       `<38>Aug 10 12:00:00 host sshd[123]: Failed password for invalid user admin from 1.2.3.4 port 22 ssh2`,
			wantParser: "authlog",
			wantCat:    "authentication",
			wantLevel:  "warn",
			wantSrc:    "1.2.3.4",
			wantAction: "login_failed",
			wantUser:   "admin",
		},
		{
			name:       "cisco-asa-deny-over-5424",
			line:       `<134>1 2026-06-01T12:00:00Z fw01 cisco 1 - - %ASA-6-106023: Deny tcp src outside:203.0.113.5/443 dst inside:10.0.0.5/51234`,
			wantParser: "cisco",
			wantCat:    "firewall",
			wantSrc:    "203.0.113.5",
			wantAction: "blocked",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := Parse(c.line)
			if p == nil {
				t.Fatalf("Parse returned nil")
			}
			if p.ParserUsed != c.wantParser {
				t.Errorf("ParserUsed = %q, want %q (vendor-over-syslog must delegate, not be shadowed by generic syslog)", p.ParserUsed, c.wantParser)
			}
			if c.wantCat != "" && p.Category != c.wantCat {
				t.Errorf("Category = %q, want %q", p.Category, c.wantCat)
			}
			if c.wantLevel != "" && p.Level != c.wantLevel {
				t.Errorf("Level = %q, want %q", p.Level, c.wantLevel)
			}
			if c.wantSrc != "" && p.SourceIP != c.wantSrc {
				t.Errorf("SourceIP = %q, want %q", p.SourceIP, c.wantSrc)
			}
			if c.wantAction != "" && p.Action != c.wantAction {
				t.Errorf("Action = %q, want %q", p.Action, c.wantAction)
			}
			if c.wantUser != "" && p.User != c.wantUser {
				t.Errorf("User = %q, want %q", p.User, c.wantUser)
			}
			// The original enveloped line must be preserved verbatim in RawLine.
			if p.RawLine != c.line {
				t.Errorf("RawLine = %q, want original line preserved", p.RawLine)
			}
		})
	}
}

// A GENUINE plain application syslog line (non-vendor appname) must still route to
// the syslog3164 parser — the delegation must not over-claim ordinary syslog.
func TestPlainSyslogNotOverClaimed(t *testing.T) {
	line := `<34>Oct 11 22:14:15 mymachine myapp[1234]: worker pool resized to 8 handling request queue`
	p := Parse(line)
	if p == nil {
		t.Fatal("Parse returned nil")
	}
	if p.ParserUsed != "syslog3164" {
		t.Errorf("ParserUsed = %q, want syslog3164 (plain syslog must not be mis-claimed by a vendor parser)", p.ParserUsed)
	}
}
