package parser

import "testing"

// Table-driven routing + identity-field tests for the Round-282 vendor
// parsers. Field expectations mirror server/logParsers.ts — the parity
// harness (tools/parity-go-node.mjs) enforces the same agreement over the
// full CI corpus; these are the fast in-package regression net.
func TestVendorParsers(t *testing.T) {
	cases := []struct {
		name       string
		line       string
		parserUsed string
		sourceIP   string
		destIP     string
		port       int
		user       string
	}{
		{
			name:       "asa built connection (directional src/dst)",
			line:       "%ASA-6-302013: Built inbound TCP connection 11077 for outside:203.0.113.5/49722 (203.0.113.5/49722) to inside:10.1.1.5/443 (10.1.1.5/443)",
			parserUsed: "cisco", sourceIP: "203.0.113.5", destIP: "10.1.1.5", port: 443,
		},
		{
			name:       "ftd colon fields (DstPort preferred)",
			line:       "%FTD-1-430003: AccessControlRuleAction: Block, SrcIP: 203.0.113.66, DstIP: 10.0.0.8, SrcPort: 51820, DstPort: 445, Protocol: tcp",
			parserUsed: "cisco", sourceIP: "203.0.113.66", destIP: "10.0.0.8", port: 445,
		},
		{
			name:       "asa aaa user extraction",
			line:       "%ASA-6-113005: AAA user authentication Rejected : reason = AAA failure : server = 10.1.1.10 : user = bwhite : user IP = 10.4.4.4",
			parserUsed: "cisco", sourceIP: "10.4.4.4", user: "bwhite",
		},
		{
			name:       "sshd failed password",
			line:       "Jul 21 10:00:00 web01 sshd[999]: Failed password for invalid user admin7 from 203.0.113.9 port 40007 ssh2",
			parserUsed: "authlog", sourceIP: "203.0.113.9", port: 40007, user: "admin7",
		},
		{
			name:       "systemd session user (trailing dot stripped like Node)",
			line:       "Oct 15 14:22:31 web01 systemd[1]: Started Session 42 of user root.",
			parserUsed: "authlog", user: "root",
		},
		{
			name:       "cron cmd user",
			line:       "Oct 15 14:25:01 web01 CRON[24600]: (root) CMD (/usr/local/bin/backup.sh)",
			parserUsed: "authlog", user: "root",
		},
		{
			name:       "paloalto traffic csv (f7/f8/f25 positions)",
			line:       "1,2026/07/21 10:00:00,013201001234,TRAFFIC,end,2561,2026/07/21 10:00:00,10.2.3.4,8.8.8.8,0.0.0.0,0.0.0.0,rule1,corp\\alice,,dns,vsys1,trust,untrust,ethernet1/2,ethernet1/1,fwd,2026/07/21 10:00:00,55555,1,53211,53,0,0,0x19,udp,allow,196,98,98,2,2026/07/21 10:00:00,0,any,0",
			parserUsed: "paloalto", sourceIP: "10.2.3.4", destIP: "8.8.8.8", port: 53, user: "corp\\alice",
		},
		{
			name:       "fortigate traffic kv",
			line:       `date=2026-07-21 time=10:00:00 devname="FGT-100F" devid="FGT100F123" logid="0000000013" type="traffic" subtype="forward" srcip=10.0.1.5 dstip=8.8.4.4 dstport=853 proto=17 action=deny policyname=BlockDoT`,
			parserUsed: "fortigate", sourceIP: "10.0.1.5", destIP: "8.8.4.4", port: 853,
		},
		{
			name:       "sonicwall triple-format src/dst",
			line:       `id=firewall sn=C0EAE4123456 time="2026-07-21 10:00:00" fw=203.0.113.1 pri=5 c=64 m=36 msg="TCP connection dropped" src=10.9.8.7:52000:X0 dst=192.0.2.10:443:X1 proto=tcp/https`,
			parserUsed: "sonicwall", sourceIP: "10.9.8.7", destIP: "192.0.2.10", port: 443,
		},
		{
			name:       "juniper rt_flow deny",
			line:       `RT_FLOW_SESSION_DENY: session denied 10.3.3.3/33001->198.51.100.9/22 ssh 6(0) policy deny-all`,
			parserUsed: "juniper", sourceIP: "10.3.3.3", destIP: "198.51.100.9", port: 22,
		},
		{
			name:       "cef with syslog header (contains-gate)",
			line:       `<134>Jul 21 10:00:00 host1 CEF:0|Vendor|Product|1.0|100|Test Event|5|src=10.1.1.1 dst=10.2.2.2 dpt=443`,
			parserUsed: "cef", sourceIP: "10.1.1.1", destIP: "10.2.2.2",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := Parse(tc.line)
			if p.ParserUsed != tc.parserUsed {
				t.Fatalf("parserUsed = %q, want %q", p.ParserUsed, tc.parserUsed)
			}
			if tc.sourceIP != "" && p.SourceIP != tc.sourceIP {
				t.Errorf("sourceIP = %q, want %q", p.SourceIP, tc.sourceIP)
			}
			if tc.destIP != "" && p.DestIP != tc.destIP {
				t.Errorf("destIP = %q, want %q", p.DestIP, tc.destIP)
			}
			if tc.port != 0 && p.Port != tc.port {
				t.Errorf("port = %d, want %d", p.Port, tc.port)
			}
			if tc.user != "" && p.User != tc.user {
				t.Errorf("user = %q, want %q", p.User, tc.user)
			}
		})
	}
}

// auditd user resolution must mirror Node parseAuditd exactly, or the two lanes
// disagree on identity for every auditd record — a parity mis-claim. The old Go
// code read a bare kv["uid"], so a SYSCALL record running as root (uid=0) lost
// the login user (auid) and emitted "0". Node prefers auid, renders it as
// "uid=<n>", and skips the 0xFFFFFFFF UNSET sentinel; Go now matches.
func TestAuditdUserMirrorsNode(t *testing.T) {
	cases := []struct {
		name string
		line string
		user string
	}{
		{
			name: "auid preferred over effective uid=0, uid= prefixed",
			line: `type=SYSCALL msg=audit(1687905123.456:789): arch=c000003e syscall=59 success=yes auid=1001 uid=0 gid=0 euid=0 comm="bash" key="exec_monitor"`,
			user: "uid=1001",
		},
		{
			name: "account name wins when present",
			line: `type=USER_AUTH msg=audit(1687905200.1:9): acct="jdoe" auid=1001 uid=0 res=success`,
			user: "jdoe",
		},
		{
			name: "UNSET auid (4294967295) is skipped, falls to uid",
			line: `type=SYSCALL msg=audit(1687905300.2:10): auid=4294967295 uid=1002 comm="cron"`,
			user: "uid=1002",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := Parse(tc.line)
			if p.ParserUsed != "auditd" {
				t.Fatalf("parserUsed = %q, want auditd", p.ParserUsed)
			}
			if p.User != tc.user {
				t.Errorf("user = %q, want %q", p.User, tc.user)
			}
		})
	}
}

// A non-address value in a vendor address field must not land in SourceIP/DestIP
// — the Node full chain runs every address through safeIp(), so the firehose
// lane must reject non-IPs too or the lanes disagree. FortiGate's srcip carrying
// a placeholder is the case the parity corpus caught.
func TestFortiGateRejectsNonIP(t *testing.T) {
	p := Parse("2026-08-01T10:00:00 host1 devname=FG: srcip=notanip dstip=10.0.0.8 action=blocked policyid=3")
	if p.ParserUsed != "fortigate" {
		t.Fatalf("parserUsed = %q, want fortigate", p.ParserUsed)
	}
	if p.SourceIP != "" {
		t.Errorf("sourceIP = %q, want empty (non-address rejected)", p.SourceIP)
	}
	if p.DestIP != "10.0.0.8" {
		t.Errorf("destIP = %q, want 10.0.0.8 (a real address must pass through)", p.DestIP)
	}
}

// CEF src=/dst= carry addresses; the Node parseCEF runs both through safeIp, so
// the firehose CEF parser must reject non-addresses too or the lanes disagree.
// Same class as the FortiGate case, a separate code path (parser.go parseCEF).
func TestCEFRejectsNonIP(t *testing.T) {
	p := Parse("CEF:0|Vendor|Product|1.0|100|test|5|src=notanip dst=10.0.0.8 dpt=443")
	if p.ParserUsed != "cef" {
		t.Fatalf("parserUsed = %q, want cef", p.ParserUsed)
	}
	if p.SourceIP != "" {
		t.Errorf("sourceIP = %q, want empty (non-address rejected)", p.SourceIP)
	}
	if p.DestIP != "10.0.0.8" {
		t.Errorf("destIP = %q, want 10.0.0.8 (a real address must pass through)", p.DestIP)
	}
}

// An rspamd milter verdict must PUNT (parserUsed=="raw"), not be claimed by the
// generic JSON parser. Node has a dedicated parser that maps the SIEM user to
// the sender (`from`); the generic JSON lane would grab the literal `user` and
// disagree on identity. The punt is gated on rspamd's signature so ordinary
// JSON is unaffected.
func TestRspamdPunts(t *testing.T) {
	line := `{"action":"reject","symbols":{"PHISHING":{"score":8.5}},"score":16.8,"required_score":15.0,"user":"amcguire@acme.example","ip":"203.0.113.99","from":"billing@vendor-invoices.example"}`
	if p := Parse(line); p.ParserUsed != "raw" {
		t.Fatalf("rspamd verdict claimed as %q, want raw (punt to Node's specialized parser); user=%q", p.ParserUsed, p.User)
	}
	// A plain JSON app log with none of the rspamd signature must STILL be claimed
	// — the punt must not swallow ordinary JSON.
	if p := Parse(`{"level":"error","message":"db timeout","user":"svc"}`); p.ParserUsed != "json" {
		t.Fatalf("ordinary JSON should be claimed as json, got %q", p.ParserUsed)
	}
}

// A line no parser claims must still punt (ParserUsed=="raw") — the punt lane
// depends on this signal; a vendor parser that claims garbage would silently
// bypass the Node full chain.
func TestUnknownStillPunts(t *testing.T) {
	p := Parse("completely unstructured line with no recognizable format markers whatsoever")
	if p.ParserUsed != "raw" {
		t.Fatalf("expected raw (punt), got %q", p.ParserUsed)
	}
}

// The auth-log parser's process allowlist must match auth DAEMONS, not any
// vendor whose syslog tag merely CONTAINS an auth word. OneLogin's SSO events
// carry the tag "onelogin:", which contains the substring "login" — the old
// strings.Contains allowlist mis-claimed the line as generic authlog, DROPPING
// user=jdoe and ipaddr=203.0.113.40 (which the Node onelogin-syslog parser
// keeps) and mis-leveling it. A claim suppresses the punt to the Node vendor
// chain, so those identity fields were lost for good. The line must PUNT (raw)
// so the Node chain claims it.
func TestOneLoginNotMisclaimedAsAuthlog(t *testing.T) {
	line := "Jul 21 12:10:33 sso01 onelogin: event_type=user_locked_out user_name=jdoe ipaddr=203.0.113.40 app_name=Workday notes=too_many_failed_attempts"
	p := Parse(line)
	if p.ParserUsed == "authlog" {
		t.Fatalf("onelogin SSO line mis-claimed as authlog (should punt to Node vendor chain); got parserUsed=%q level=%q user=%q sourceIP=%q",
			p.ParserUsed, p.Level, p.User, p.SourceIP)
	}
	if p.ParserUsed != "raw" {
		t.Errorf("expected raw (punt), got parserUsed=%q", p.ParserUsed)
	}
}

// Guard the token-boundary allowlist against the inverse regression: genuine
// auth daemons whose tag is a compound token (systemd-logind, crond) must STILL
// be claimed — token splitting on separators keeps them while rejecting glued
// vendor names like "onelogin".
func TestAuthDaemonCompoundTagsStillClaimed(t *testing.T) {
	for _, line := range []string{
		"Oct 15 14:22:31 web01 systemd-logind[1]: New session 42 of user root.",
		"Oct 15 14:25:01 web01 crond[24600]: (root) CMD (/usr/local/bin/backup.sh)",
	} {
		if p := Parse(line); p.ParserUsed != "authlog" {
			t.Errorf("auth daemon line not claimed as authlog: %q → parserUsed=%q", line, p.ParserUsed)
		}
	}
}
