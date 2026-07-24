package parser

import "testing"

// Round 348: parsePaloAltoCSV level/category must match Node's parsePaloAlto —
// THREAT → error/threat, TRAFFIC → info/firewall — so the SAME raw line gets the
// same level whichever pipeline (Go firehose vs TS) ingests it.
func TestPaloAltoThreatLevelParity(t *testing.T) {
	// A PAN-OS THREAT CSV record with >=31 fields (f[3]=THREAT).
	threat := "1,2024/01/01 12:00:00,001801,THREAT,vulnerability,2049,a,10.0.0.5,203.0.113.9,c,d,e,jsmith,g,h,i,j,k,l,m,n,o,p,q,r,443,s,t,u,tcp,alert,extra-critical-exploit"
	p := parsePaloAltoCSV(threat)
	if p == nil {
		t.Fatal("THREAT line did not parse")
	}
	if p.Level != "error" {
		t.Errorf("THREAT level = %q, want %q (Node parity)", p.Level, "error")
	}
	if p.Category != "threat" {
		t.Errorf("THREAT category = %q, want %q (Node parity)", p.Category, "threat")
	}
	if p.SourceIP != "10.0.0.5" || p.DestIP != "203.0.113.9" || p.User != "jsmith" || p.Port != 443 {
		t.Errorf("identity fields drifted: src=%q dst=%q user=%q port=%d", p.SourceIP, p.DestIP, p.User, p.Port)
	}

	// TRAFFIC stays info/firewall.
	traffic := "1,2024/01/01 12:00:00,001801,TRAFFIC,end,2049,a,10.0.0.5,203.0.113.9,c,d,e,jsmith,g,h,i,j,k,l,m,n,o,p,q,r,443,s,t,u,tcp,allow,ok"
	tp := parsePaloAltoCSV(traffic)
	if tp == nil {
		t.Fatal("TRAFFIC line did not parse")
	}
	if tp.Level != "info" || tp.Category != "firewall" {
		t.Errorf("TRAFFIC level/category = %q/%q, want info/firewall", tp.Level, tp.Category)
	}
}
