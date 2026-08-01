package parser

// Zeek fidelity: the Go lane must extract the SAME identity fields Node does
// for the same raw line — port and protocol above all, since those are the two
// most common predicates in network detection rules. The old parseZeek emitted
// "Zeek conn" with the two IPs only, so a rule like `port=4444 proto=tcp` hit
// on the Node lane and silently missed on the Go firehose for identical input
// (the F-03 same-line-different-fidelity class).

import (
	"testing"
	"time"
)

// A realistic conn.log line: ts uid orig_h orig_p resp_h resp_p proto service …
const zeekConn = "1700000000.123456\tCxT1\t10.0.0.5\t51515\t203.0.113.9\t4444\ttcp\t-\t3.2\t1024\t2048\tSF\t-\t-\t0\tShADad\t5\t512\t4\t256\t-"

func TestZeekConnExtractsPortAndProto(t *testing.T) {
	p := Parse(zeekConn)
	if p.ParserUsed != "zeek" {
		t.Fatalf("expected zeek parser, got %s", p.ParserUsed)
	}
	if p.SourceIP != "10.0.0.5" || p.DestIP != "203.0.113.9" {
		t.Fatalf("ips: %s -> %s", p.SourceIP, p.DestIP)
	}
	if p.Port != 4444 {
		t.Fatalf("dest port dropped: got %d, want 4444 (Node extracts fields[off+5])", p.Port)
	}
	if p.Protocol != "tcp" {
		t.Fatalf("protocol dropped: got %q, want tcp", p.Protocol)
	}
	if want := time.Unix(1700000000, 0).UTC().Year(); p.Timestamp.Year() != want {
		t.Fatalf("timestamp not taken from the record: %v", p.Timestamp)
	}
}

func TestZeekSyslogForwardedTypeMarkerShift(t *testing.T) {
	// Zeek forwarded via syslog carries the log type in field 0, shifting every
	// column right by one (Node parseZeek "v13 QA #11"). The old route regex
	// required the float first, so these lines fell to raw and lost everything.
	line := "dns\t1700000000.5\tCxT2\t10.0.0.7\t53533\t198.51.100.3\t53\tudp\t7\texample.com\t-\t-\t-\tA"
	p := Parse(line)
	if p.ParserUsed != "zeek" {
		t.Fatalf("marker-shifted line not claimed: parser=%s", p.ParserUsed)
	}
	if p.SourceIP != "10.0.0.7" || p.DestIP != "198.51.100.3" || p.Port != 53 {
		t.Fatalf("shifted columns misread: %s -> %s port %d", p.SourceIP, p.DestIP, p.Port)
	}
	if p.Category != "dns" {
		t.Fatalf("dns.log category: got %q, want dns (Node parity)", p.Category)
	}
}

func TestZeekSslProtocolIsTransportNotTlsVersion(t *testing.T) {
	// ssl.log carries the TLS version where conn.log has proto. Node writes
	// protocol=tcp (SSL is always over TCP); the version string must not
	// corrupt protocol analytics.
	line := "ssl\t1700000000.5\tCxT3\t10.0.0.8\t51000\t203.0.113.4\t443\tTLSv12\t-\t-\texample.org"
	p := Parse(line)
	if p.ParserUsed != "zeek" {
		t.Fatalf("ssl line not claimed: %s", p.ParserUsed)
	}
	if p.Protocol != "tcp" {
		t.Fatalf("protocol: got %q, want tcp (TLSv12 is a version, not a transport)", p.Protocol)
	}
	if p.Category != "encrypted" {
		t.Fatalf("category: got %q, want encrypted", p.Category)
	}
}

func TestZeekShortTsvNotClaimed(t *testing.T) {
	// Fewer than 8 fields is not a Zeek record (Node requires ≥8): positional
	// extraction from a short TSV would be noise presented as telemetry.
	p := Parse("1700000000.1\tabc\t10.0.0.1\t80\t10.0.0.2")
	if p.ParserUsed == "zeek" {
		t.Fatalf("5-field TSV must not be claimed as zeek")
	}
}

// Zeek's TSV logs do not share ONE column layout. dhcp.log and files.log put
// entirely different things where conn.log has (orig_p, resp_h, resp_p), so the
// positional read wrote a MAC address and a Zeek connection UID into DestIP —
// an identity field, mis-claimed. Node gained a conn-shape guard; until the Go
// lane matched it the two lanes disagreed on DestIP for the same raw line.

func TestZeekDhcpDoesNotWriteMacIntoDestIP(t *testing.T) {
	// dhcp.log: ts uids client_addr server_addr mac host_name … — off+4 is the
	// MAC, not resp_h, and off+6 is the client hostname, not a transport.
	line := "1700000000.5\tCxyz789\t192.168.1.100\t192.168.1.1\t00:0c:29:aa:bb:cc\tlaptop-01\tlaptop-01.corp.local\tcorp.local\t192.168.1.100\t192.168.1.100\t3600.0"
	p := Parse(line)
	if p.DestIP == "00:0c:29:aa:bb:cc" {
		t.Fatalf("MAC address stored as DestIP")
	}
	if p.SourceIP != "192.168.1.100" || p.DestIP != "192.168.1.1" {
		t.Fatalf("addresses not recovered by scan: %s -> %s", p.SourceIP, p.DestIP)
	}
	if p.Port != 0 {
		t.Fatalf("port %d invented from a non-conn-shaped record", p.Port)
	}
	if p.Protocol == "laptop-01" {
		t.Fatalf("client hostname stored as protocol")
	}
}

func TestZeekFilesDoesNotWriteUidIntoDestIP(t *testing.T) {
	// files.log: ts fuid tx_hosts rx_hosts conn_uids source depth analyzers … —
	// off+3 is an IP (not a port) and off+4 is the connection UID.
	line := "1700000000.5\tFabc123\t10.0.0.10\t10.0.0.20\tCxyz789\tHTTP\t0\tSHA256\ttext/plain\treport.txt\t1024"
	p := Parse(line)
	if p.DestIP == "Cxyz789" {
		t.Fatalf("Zeek UID stored as DestIP")
	}
	if p.SourceIP != "10.0.0.10" || p.DestIP != "10.0.0.20" {
		t.Fatalf("tx/rx hosts not recovered: %s -> %s", p.SourceIP, p.DestIP)
	}
}

func TestZeekWeirdNameIsNotAProtocol(t *testing.T) {
	// weird.log IS conn-shaped through off+5, but off+6 holds the weird NAME.
	// Only the transport allowlist keeps that out of the protocol field.
	line := "weird\t1700000000.5\tCxT9\t10.0.0.5\t51515\t203.0.113.9\t80\tunknown_HTTP_method\t-\tF\tbro"
	p := Parse(line)
	if p.Protocol != "" {
		t.Fatalf("protocol %q — a weird name is not a transport", p.Protocol)
	}
	// The conn-shaped tuple is still trusted: those columns really are addresses.
	if p.SourceIP != "10.0.0.5" || p.DestIP != "203.0.113.9" || p.Port != 80 {
		t.Fatalf("conn-shaped columns lost: %s -> %s:%d", p.SourceIP, p.DestIP, p.Port)
	}
}
