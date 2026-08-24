package writer

import (
	"fmt"
	"math/rand"
	"os"
	"testing"
	"time"
)

// Integration throughput test for the real BatchWriter against a live
// ClickHouse. Skipped unless EXSIEM_CH_BENCH_DSN is set, e.g.:
//
//	EXSIEM_CH_BENCH_DSN=clickhouse://default:@127.0.0.1:9000/exsiem \
//	  go test ./internal/writer/ -run TestInsertThroughput -v
//
// Requires the security_logs schema (clickhouse/001_init.sql) to exist.
func TestInsertThroughput(t *testing.T) {
	dsn := os.Getenv("EXSIEM_CH_BENCH_DSN")
	if dsn == "" {
		t.Skip("EXSIEM_CH_BENCH_DSN not set — skipping ClickHouse integration benchmark")
	}

	const (
		totalRows = 2_000_000
		chunk     = 20_000
	)

	w, err := NewBatchWriter(dsn, "default", "", "exsiem", chunk, 500, 2)
	if err != nil {
		t.Fatalf("NewBatchWriter: %v", err)
	}
	defer w.Close()

	rows := makeRows(chunk)
	start := time.Now()
	for sent := 0; sent < totalRows; sent += chunk {
		// Refresh timestamps so data spreads over a realistic window.
		for i := range rows {
			rows[i].Timestamp = time.Now().UTC().Add(-time.Duration(rand.Intn(3600)) * time.Second)
		}
		w.WriteBatch(rows)
	}
	w.Flush()
	elapsed := time.Since(start)

	stats := w.Stats()
	if stats["dropped"] != 0 {
		t.Fatalf("writer dropped %d rows (inserted %d)", stats["dropped"], stats["inserted"])
	}
	rps := float64(stats["inserted"]) / elapsed.Seconds()
	t.Logf("inserted %d rows in %.2fs  →  %.0f rows/sec  (%d flushes)",
		stats["inserted"], elapsed.Seconds(), rps, stats["flushes"])
}

func makeRows(n int) []LogRow {
	sources := []string{"firewall", "auth", "web", "suricata", "windows", "zeek"}
	levels := []string{"info", "info", "info", "warn", "error"}
	cats := []string{"security", "syslog", "web", "ids", "firewall"}
	rows := make([]LogRow, n)
	for i := range rows {
		rows[i] = LogRow{
			ID:        fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", rand.Uint32(), rand.Intn(0xffff), rand.Intn(0xffff), rand.Intn(0xffff), rand.Int63n(1<<47)),
			TenantID:  fmt.Sprintf("tenant-%d", i%4),
			Timestamp: time.Now().UTC(),
			Source:    sources[i%len(sources)],
			Level:     levels[i%len(levels)],
			Category:  cats[i%len(cats)],
			Message:   fmt.Sprintf("connection from 10.0.%d.%d to 192.168.1.%d port %d action=%s seq=%d", i%256, (i*7)%256, i%256, 1024+i%50000, levels[i%len(levels)], i),
			SourceIP:  fmt.Sprintf("10.0.%d.%d", i%256, (i*7)%256),
			DestIP:    fmt.Sprintf("192.168.1.%d", i%256),
			Port:      uint16(1024 + i%50000),
			Protocol:  "tcp",
			Action:    "allowed",
			User:      fmt.Sprintf("user%d", i%500),
			Hostname:  fmt.Sprintf("host-%03d", i%100),
			RawLine:   fmt.Sprintf("<134>1 2026-06-10T12:00:00Z host-%03d app %d - - connection from 10.0.%d.%d established with session parameters and extended metadata field padding", i%100, i, i%256, (i*7)%256),

			ParserUsed:    "syslog5424",
			AIThreatScore: float32(i%100) / 100.0,
			AICategory:    cats[i%len(cats)],
		}
	}
	return rows
}
