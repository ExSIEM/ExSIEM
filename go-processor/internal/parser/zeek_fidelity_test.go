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
