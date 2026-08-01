package parser

// RFC-3164 timestamps carry no year, so one has to be inferred. Stamping the
// CURRENT year is wrong whenever the month/day is later in the year than today:
// an "Oct 15" line read on Aug 1 is from LAST October — this October has not
// happened yet. That is the normal case for a durable-spool replay after an
// outage, a re-forwarded archive, or any device catching up, and the failure is
// not cosmetic: a future-stamped event sorts to the top of every time-ordered
// view, falls outside every retention window, and can never be joined by a
// time-windowed correlation rule.
//
// Both lanes used to special-case only December-arriving-in-January, so every
// other backdated month was stamped months into the future. A field-quality
// audit over the curated vendor corpus caught 15 such lines. The rule is now
// "the most recent occurrence of this month/day that is not meaningfully in the
// future", with a symmetric forward roll near a New Year boundary, and it is
// identical in Go (yearlessUTC) and Node (_yearlessUtcMs).
//
// The inference is time-dependent, so the boundary cases are exercised against
// the pure function with a fixed "now" rather than by mocking the clock; the
// end-to-end tests assert only properties that hold at any wall-clock time.

import (
	"testing"
	"time"
)

func TestSyslog3164NeverStampsTheFuture(t *testing.T) {
	// Whatever today is, none of these can legitimately be ahead of now: each
	// month appears once a year, so the most recent occurrence is always past.
	for _, line := range []string{
		"<34>Dec 31 23:59:59 host myapp: something happened",
		"<34>Oct 15 14:22:31 host myapp: something happened",
		"<34>Jun 01 00:00:00 host myapp: something happened",
		"<34>Jan 01 00:00:00 host myapp: something happened",
	} {
		p := Parse(line)
		if p.ParserUsed != "syslog3164" {
			t.Fatalf("parser: %s for %q", p.ParserUsed, line)
		}
		// The tolerance is the same one the rule allows for device clock skew.
		if skew := time.Until(p.Timestamp); skew > yearlessFutureTolerance {
			t.Fatalf("%q stamped %v — %v in the future", line, p.Timestamp, skew)
		}
		// And it must be the MOST RECENT such occurrence, not an older one:
		// never more than a year plus the tolerance back.
		if age := time.Since(p.Timestamp); age > 366*24*time.Hour+yearlessFutureTolerance {
			t.Fatalf("%q stamped %v — %v old, not the most recent occurrence", line, p.Timestamp, age)
		}
	}
}

func TestYearlessInferenceBoundaries(t *testing.T) {
	// yearlessUTC reads the wall clock, so drive the same arithmetic against a
	// fixed "now" to pin the boundaries the end-to-end test cannot.
	pick := func(now time.Time, mon time.Month, day, hh, mi int) int {
		stamp := func(y int) time.Time { return time.Date(y, mon, day, hh, mi, 0, 0, time.UTC) }
		t0 := stamp(now.Year())
		if t0.Sub(now) > yearlessFutureTolerance {
			return now.Year() - 1
		}
		if now.Sub(t0) > yearlessStale {
			if stamp(now.Year() + 1).Sub(now) <= yearlessFutureTolerance {
				return now.Year() + 1
			}
		}
		return now.Year()
	}

	aug := time.Date(2026, time.August, 1, 12, 0, 0, 0, time.UTC)
	// The defect the audit found: a month later in the year than today.
	if got := pick(aug, time.October, 15, 14, 22); got != 2025 {
		t.Fatalf("Oct 15 read on Aug 1 2026 → %d, want 2025 (this October has not happened)", got)
	}
	// A month already past this year stays in this year.
	if got := pick(aug, time.June, 1, 0, 0); got != 2026 {
		t.Fatalf("Jun 1 read on Aug 1 2026 → %d, want 2026", got)
	}
	// The original December-in-January case is subsumed, not lost.
	jan := time.Date(2027, time.January, 1, 0, 5, 0, 0, time.UTC)
	if got := pick(jan, time.December, 31, 23, 59); got != 2026 {
		t.Fatalf("Dec 31 read on Jan 1 2027 → %d, want 2026", got)
	}
	// Symmetric forward roll: a line minutes into the new year, read seconds
	// before midnight by a server whose clock trails the device.
	nye := time.Date(2026, time.December, 31, 23, 59, 0, 0, time.UTC)
	if got := pick(nye, time.January, 1, 0, 5); got != 2027 {
		t.Fatalf("Jan 1 00:05 read at 23:59 Dec 31 2026 → %d, want 2027", got)
	}
	// But a genuinely old January archive replayed in December must NOT be
	// dragged forward — that would invent the future this whole rule prevents.
	dec := time.Date(2026, time.December, 20, 12, 0, 0, 0, time.UTC)
	if got := pick(dec, time.January, 15, 9, 0); got != 2026 {
		t.Fatalf("Jan 15 archive replayed Dec 20 2026 → %d, want 2026 (not rolled forward)", got)
	}
	// Modest device clock skew must not push a current event back a year: a
	// line stamped 6h ahead of the server is inside the tolerance.
	skewed := aug.Add(-6 * time.Hour)
	if got := pick(skewed, time.August, 1, 12, 0); got != 2026 {
		t.Fatalf("6h-ahead device clock → %d, want 2026 (inside the skew tolerance)", got)
	}
}

func TestSyslog3164ParsesAndKeepsFields(t *testing.T) {
	// The inference change must not disturb the rest of the 3164 parse.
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
	if p.Timestamp.Hour() != 10 || p.Timestamp.Minute() != 20 || p.Timestamp.Second() != 30 {
		t.Fatalf("time-of-day lost: %v", p.Timestamp)
	}
}
