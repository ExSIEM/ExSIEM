package parser

import (
	"testing"
	"time"
)

// The Kafka lane stamped time.Now() on every CEF/LEEF record while the Node
// lane read the device time from rt/end/devTime, so the two lanes disagreed by
// the forwarder's lag. deviceTime must prefer the record's own time.
func TestDeviceTimePrefersRecordTime(t *testing.T) {
	cases := []struct {
		name string
		kv   map[string]string
		want time.Time
	}{
		{"cef rt epoch ms", map[string]string{"rt": "1700000000000"}, time.Unix(1700000000, 0).UTC()},
		{"cef end epoch s", map[string]string{"end": "1700000000"}, time.Unix(1700000000, 0).UTC()},
		{"leef devTime rfc3339", map[string]string{"devTime": "2023-11-14T22:13:20Z"}, time.Unix(1700000000, 0).UTC()},
		{"leef devTime MMM dd yyyy", map[string]string{"devTime": "Nov 14 2023 22:13:20"}, time.Unix(1700000000, 0).UTC()},
	}
	for _, c := range cases {
		got := deviceTime(c.kv)
		if !got.Equal(c.want) {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
	// Implausible or absent → receive time (within a second of now).
	for _, kv := range []map[string]string{{}, {"rt": "42"}, {"rt": "9999999999999999"}, {"devTime": "not a time"}} {
		got := deviceTime(kv)
		if d := time.Since(got); d < 0 || d > time.Second {
			t.Errorf("fallback for %v should be now, got %v", kv, got)
		}
	}
	// A parsed CEF line carries its rt, not now.
	p := parseCEF("CEF:0|Vendor|Product|1.0|100|Name|5|rt=1700000000000 src=10.0.0.1")
	if p == nil || !p.Timestamp.Equal(time.Unix(1700000000, 0).UTC()) {
		t.Fatalf("parseCEF timestamp = %v", p)
	}
}

// CEF allows `rt=MMM dd HH:mm:ss` with no year. The lane fell to receive time;
// the year is inferred with the RFC-3164 rule, as on the Node lane.
func TestDeviceTimeYearlessCEF(t *testing.T) {
	ref := time.Now().UTC().Add(-10 * 24 * time.Hour)
	v := ref.Format("Jan 2") + " 22:13:20"
	want := yearlessUTC(ref.Month(), ref.Day(), 22, 13, 20, 0, syslogTZOffsetMin)
	if got := deviceTime(map[string]string{"rt": v}); !got.Equal(want) {
		t.Fatalf("rt=%s: got %v want %v", v, got, want)
	}
	if got := deviceTime(map[string]string{"rt": v + ".250"}); !got.Equal(want.Add(250 * time.Millisecond)) {
		t.Fatalf("rt=%s.250: got %v", v, got)
	}
}
