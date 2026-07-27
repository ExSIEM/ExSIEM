package parser

import (
	"runtime"
	"strings"
	"testing"
)

// A plain strings.Split on a comma-heavy attacker line that merely contains the
// ",TRAFFIC,"/",THREAT," marker allocates an N+1-element slice for N commas — a memory-
// amplification DoS (a ~4 MB comma line explodes to tens of MB of transient headers per
// line, per worker → GC thrash / OOM). SplitN caps the fragment count so the allocation
// is bounded regardless of line length. Measured via TotalAlloc (cumulative — GC does
// not reduce it), so this cleanly distinguishes ~4 KB (SplitN) from tens of MB (Split);
// reverting to strings.Split fails this test.
func TestPaloAltoSplitIsBounded(t *testing.T) {
	// ~4 MB of commas behind the marker; f[3] is empty so it returns nil AFTER the split
	// (the allocation we're guarding already happened by then).
	big := "x,TRAFFIC," + strings.Repeat(",", 4_000_000)

	var m1, m2 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m1)
	if got := parsePaloAltoCSV(big); got != nil {
		t.Fatalf("a comma-only line should not parse as a real PAN-OS record; got %+v", got)
	}
	runtime.ReadMemStats(&m2)

	const limit = 1 << 20 // 1 MB — SplitN(256) uses ~4 KB; plain Split on 4M commas ~64 MB
	if delta := m2.TotalAlloc - m1.TotalAlloc; delta > limit {
		t.Fatalf("parsePaloAltoCSV allocated %d bytes on a 4 MB comma line — the split is not bounded (want < %d)", delta, limit)
	}
}

// The cap must preserve EVERY parsed field for genuine PAN-OS lines (a too-small cap
// would fold f[30]/the tail into the wrong element). Builds a realistic 40-field line.
func TestPaloAltoParityPreservedUnderCap(t *testing.T) {
	f := make([]string, 40)
	for i := range f {
		f[i] = ""
	}
	f[2] = "fw01"      // hostname
	f[3] = "TRAFFIC"   // type
	f[4] = "end"       // subtype
	f[7] = "10.0.0.1"  // src ip
	f[8] = "8.8.8.8"   // dst ip
	f[12] = "alice"    // user
	f[25] = "443"      // port
	f[29] = "tcp"      // protocol
	f[30] = "allow"    // action
	f[39] = "tail-msg" // last field → message tail
	p := parsePaloAltoCSV(strings.Join(f, ","))
	if p == nil {
		t.Fatal("a valid 40-field TRAFFIC line must parse")
	}
	checks := map[string][2]string{
		"SourceIP": {p.SourceIP, "10.0.0.1"},
		"DestIP":   {p.DestIP, "8.8.8.8"},
		"User":     {p.User, "alice"},
		"Protocol": {p.Protocol, "tcp"},
		"Action":   {p.Action, "allow"},
		"Level":    {p.Level, "info"},
		"Category": {p.Category, "firewall"},
	}
	for name, pair := range checks {
		if pair[0] != pair[1] {
			t.Errorf("%s: got %q want %q", name, pair[0], pair[1])
		}
	}
	if p.Port != 443 {
		t.Errorf("Port: got %d want 443", p.Port)
	}
	if !strings.HasSuffix(p.Message, "tail-msg") {
		t.Errorf("Message tail (f[len-1]) not preserved: %q", p.Message)
	}

	// THREAT parity: level/category escalate (must match the Node lane).
	f[3] = "THREAT"
	pt := parsePaloAltoCSV(strings.Join(f, ","))
	if pt == nil || pt.Level != "error" || pt.Category != "threat" {
		t.Fatalf("THREAT line must parse as error/threat; got %+v", pt)
	}
}
