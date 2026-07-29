package parser

import "testing"

// Representative one-liners for each format the detector handles.
var samples = map[string]string{
	"cef":        `CEF:0|Security|threatmanager|1.0|100|worm detected|7|src=10.0.0.1 dst=2.1.2.2 spt=1232 msg=worm stopped suser=admin act=blocked`,
	"leef":       `LEEF:1.0|Lancope|StealthWatch|1.0|41|src=192.0.2.0 dst=172.50.123.1 sev=5 usrName=joe act=deny`,
	"syslog5424": `<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su 1234 ID47 - 'su root' failed for lonvick on /dev/pts/8`,
	// Generic application syslog (non-vendor appname) — stays on the syslog3164
	// path. A vendor/auth payload (Cisco "%…:", "sshd[pid]:") is intentionally
	// delegated to its vendor parser now (see TestVendorOverSyslogDelegation), so
	// this sample must be a line no vendor parser claims.
	"syslog3164": `<34>Oct 11 22:14:15 mymachine myapp[1234]: worker pool resized to 8 handling request queue`,
	"weblog":     `127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326`,
	"json":       `{"event_type":"alert","src_ip":"1.2.3.4","dest_ip":"5.6.7.8","alert":{"signature":"ET MALWARE Win32/Trojan"},"timestamp":"2024-01-02T15:04:05Z"}`,
	"sysmon":     `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon' Guid='{5770385f}'/><EventID>1</EventID><Computer>WIN-HOST-01</Computer></System></Event>`,
	"raw":        `kernel: process started with pid 4242 connecting to 10.0.0.5 error: permission denied for resource`,
}

// Per-format throughput + allocation profile.
func BenchmarkParse(b *testing.B) {
	for name, line := range samples {
		line := line
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(line)))
			for i := 0; i < b.N; i++ {
				_ = Parse(line)
			}
		})
	}
}

// Mixed stream — round-robins all formats to model a realistic ingest mix.
func BenchmarkParseMixed(b *testing.B) {
	lines := make([]string, 0, len(samples))
	for _, l := range samples {
		lines = append(lines, l)
	}
	b.ReportAllocs()
	var bytes int64
	for _, l := range lines {
		bytes += int64(len(l))
	}
	b.SetBytes(bytes / int64(len(lines)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Parse(lines[i%len(lines)])
	}
}
