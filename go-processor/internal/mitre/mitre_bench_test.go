package mitre

import "testing"

// benchLines model a realistic mix: mostly benign traffic (auth success, web,
// firewall, syslog noise) with the occasional line that trips a pattern. The
// prefilter's value is on the benign majority; the attack lines keep the
// regex hit path in the measurement.
var benchLines = []string{
	`Accepted password for admin from 10.0.0.5 port 51422 ssh2`,
	`GET /index.html HTTP/1.1 200 1043 from 192.168.1.4`,
	`Failed password for invalid user oracle from 203.0.113.9 port 40022`,
	`kernel: UFW BLOCK IN=eth0 OUT= SRC=198.51.100.7 DST=10.0.0.2 PROTO=TCP DPT=445`,
	`powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA executed by user`,
	`systemd[1]: Started Daily apt download activities.`,
	`%ASA-6-302013: Built outbound TCP connection 1234 for outside:203.0.113.5/443 to inside:10.0.0.7/51000`,
	`dhcpd: DHCPACK on 10.0.0.31 to aa:bb:cc:dd:ee:ff via eth1`,
}

func BenchmarkMatch(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = Match(benchLines[i%len(benchLines)])
	}
}

// BenchmarkMatchFullScan is the ungated reference cost, kept so the prefilter
// speedup stays visible in `go test -bench` output over time.
func BenchmarkMatchFullScan(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = matchFullScan(benchLines[i%len(benchLines)])
	}
}
