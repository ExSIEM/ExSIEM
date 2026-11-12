package parser

// Cisco generic-branch enrichment (Node parseCiscoSyslog parity). The generic
// branch — everything that is not an ASA for/to connection line or an FTD
// structured line — extracted the FIRST IP only: no port, no protocol, no
// destination IP, users matched case-sensitively, and there was no "failed"
// action tier. An IOS ACL "denied tcp ... 10.0.0.22(445)" line carried its
// service port, protocol and dest IP on the Node lane and nothing on the
// firehose — the same-line-different-fidelity class.

import "testing"

func TestCiscoIosAclPortProtoAndDest(t *testing.T) {
	p := Parse("%SEC-6-IPACCESSLOGP: list OUTSIDE_IN denied tcp 203.0.113.7(51515) -> 10.0.0.22(445), 1 packet")
	if p.ParserUsed != "cisco" {
		t.Fatalf("parser: %s", p.ParserUsed)
	}
	if p.SourceIP != "203.0.113.7" || p.DestIP != "10.0.0.22" {
		t.Fatalf("ips: %s -> %s (dest was never extracted before)", p.SourceIP, p.DestIP)
	}
	// IOS writes src(sport) -> dst(dport). The port column is the DESTINATION
	// port on every other firewall record, and the first IP(port) on this line
	// is the source's ephemeral port — which is what both lanes used to file.
	// Both now prefer the pair after "->"; Node's chain is the reference.
	if p.Port != 445 {
		t.Fatalf("port: %d, want 445 (the destination port after ->)", p.Port)
	}
	if p.Protocol != "tcp" {
		t.Fatalf("protocol: %q, want tcp", p.Protocol)
	}
	if p.Action != "blocked" {
		t.Fatalf("action: %q, want blocked", p.Action)
	}
}

func TestCiscoUserCaseInsensitiveAndVtyShape(t *testing.T) {
	// Lowercase "user <...>" — the old regex only matched capital-U "User".
	p := Parse("%ASA-6-716001: Group <VPN> user <jsmith> IP <198.51.100.44> WebVPN session started.")
	if p.User != "jsmith" {
		t.Fatalf("user: %q, want jsmith (case-insensitive match)", p.User)
	}
	if p.SourceIP != "198.51.100.44" {
		t.Fatalf("named client IP: %q", p.SourceIP)
	}
	// The "by <admin> on vty" shape Node extracts and the old port ignored.
	p2 := Parse("%SYS-5-CONFIG_I: Configured from console by netadmin on vty0 (10.0.0.99)")
	if p2.User != "netadmin" {
		t.Fatalf("vty user: %q, want netadmin", p2.User)
	}
}

func TestCiscoFailedActionTier(t *testing.T) {
	p := Parse("%ASA-6-113005: AAA user authentication Rejected : reason = Invalid password : server = 10.1.1.5 : user = bwhite")
	// "Rejected" hits the blocked tier first (Node order) — assert the ORDER,
	// not just the new tier.
	if p.Action != "blocked" {
		t.Fatalf("action: %q, want blocked (Rejected matches the first tier)", p.Action)
	}
	if p.User != "bwhite" {
		t.Fatalf("user: %q", p.User)
	}
	// A line whose only verb is "failed" reaches the new last tier.
	p2 := Parse("%ASA-6-611102: User authentication failed: Uname: probe")
	if p2.Action != "failed" {
		t.Fatalf("action: %q, want failed (the tier the old port lacked)", p2.Action)
	}
}

func TestPaloAltoActionFallsBackToSubtype(t *testing.T) {
	// f[30] (action) empty → Node uses the subtype; the old port left it empty.
	line := "1,2026/08/01 10:00:00,0072,THREAT,vulnerability,1,2026/08/01 10:00:00,203.0.113.9,10.2.2.2,0.0.0.0,0.0.0.0,rule1,,,web-browsing,vsys1,z1,z2,e1/1,e1/2,fwd,2026/08/01 10:00:00,1234,1,55555,443,0,0,0x0,tcp,,desc,tid,any"
	p := Parse(line)
	if p.ParserUsed != "paloalto" {
		t.Fatalf("parser: %s", p.ParserUsed)
	}
	if p.Action != "vulnerability" {
		t.Fatalf("action: %q, want subtype fallback 'vulnerability'", p.Action)
	}
}
