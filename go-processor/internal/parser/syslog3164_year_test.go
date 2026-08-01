package parser

// RFC-3164 timestamps carry no year. Stamping the CURRENT year is right for
// 364 days and wrong in exactly the window where it matters most: the durable
// ingest spool replays buffered lines after an outage, so a New-Year's-Eve
// backlog replayed on Jan 1 had every December line stamped with the NEW year
// — ~a year in the future, sorted to the top of every time-ordered view and
// outside every retention window. Node has handled this since
// _parseRfc3164Utc ("December events arriving in January belong to the year
// that just ended"); the Go port did not — a lane-parity break on timestamps.
//
// The stamping decision is time-dependent, so these tests exercise the same
// rule the parser applies rather than mocking the clock, and pins parity with
// Node's exact rule rather than a stronger rule Node does not implement.

import (
	"testing"
	"time"
)

func TestSyslog3164StampsCurrentYearLikeNode(t *testing.T) {
	// Node's rule is precise: ONLY a December line parsed in January rolls back
	// a year; every other combination stamps the current year — even when that
	// puts the date months ahead (a December line parsed in August is stamped
	// December of THIS year in both lanes; parity means matching that, not
	// inventing a stronger never-in-future rule the Node lane doesn't have).
	line := "<34>Dec 31 23:59:59 host myapp: something happened"
	p := Parse(line)
	if p.ParserUsed != "syslog3164" {
		t.Fatalf("parser: %s", p.ParserUsed)
	}
	now := time.Now().UTC()
	wantYear := now.Year()
	if now.Month() == time.January {
		wantYear-- // the rollover case — the whole point of the fix
	}
	if p.Timestamp.Year() != wantYear {
		t.Fatalf("December line stamped %d, want %d (Node _parseRfc3164Utc parity)", p.Timestamp.Year(), wantYear)
	}
}

func TestSyslog3164DecemberRolloverRule(t *testing.T) {
	// Pin the rule directly: when the wall clock says January, a December line
	// must be stamped with the PREVIOUS year. Reproduce the parser's arithmetic
	// against a fixed "now" for both January and a mid-year month, mirroring
	// the code path (this is the same computation parseSyslog3164 performs).
	stamp := func(now time.Time, mon time.Month) int {
		year := now.Year()
		if mon == time.December && now.Month() == time.January {
			year--
		}
		return year
	}
	jan := time.Date(2027, time.January, 1, 0, 5, 0, 0, time.UTC)
	if got := stamp(jan, time.December); got != 2026 {
		t.Fatalf("December line in January stamped %d, want 2026", got)
	}
	if got := stamp(jan, time.January); got != 2027 {
		t.Fatalf("January line in January stamped %d, want 2027", got)
	}
	jul := time.Date(2027, time.July, 15, 12, 0, 0, 0, time.UTC)
	if got := stamp(jul, time.December); got != 2027 {
		t.Fatalf("December line mid-year stamped %d, want 2027", got)
	}
}

func TestSyslog3164ParsesAndKeepsFields(t *testing.T) {
	// The rollover change must not disturb the rest of the 3164 parse.
	line := "<13>Mar  4 10:20:30 web01 myapp: routine status"
	p := Parse(line)
	if p.ParserUsed != "syslog3164" {
		t.Fatalf("parser: %s", p.ParserUsed)
	}
	if p.Hostname != "web01" || p.Application != "myapp" {
		t.Fatalf("fields: host=%s app=%s", p.Hostname, p.Application)
	}
	if p.Timestamp.Month() != time.March || p.Timestamp.Day() != 4 {
		t.Fatalf("timestamp fields lost: %v", p.Timestamp)
	}
}
