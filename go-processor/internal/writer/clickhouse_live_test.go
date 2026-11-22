package writer

// ExSIEM — release regression test.
//
// The real BatchWriter against a real ClickHouse: rows go in, the acks fire,
// and the same rows are read back.
//
// Until this existed nothing in CI talked to a ClickHouse. The client library
// was moved 21 releases in one step (2.30.0 → 2.51.0, to clear three reachable
// vulnerabilities) and the only evidence it still worked was that the module
// compiled and the unit tests — which stub the insert — passed.
//
// Skipped unless EXSIEM_CH_TEST_DSN is set. CI's go-processor job starts
// clickhouse-server at the version docker-compose.clickhouse-only.yml pins,
// applies clickhouse/001_init.sql, sets the DSN, and fails if this test did
// not actually run.
//
//	EXSIEM_CH_TEST_DSN=clickhouse://exsiem:pw@127.0.0.1:9000/exsiem \
//	  go test ./internal/writer/ -run TestLive -count=1 -v

import (
	"context"
	"fmt"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func liveWriter(t *testing.T, flushSize int) *BatchWriter {
	t.Helper()
	dsn := os.Getenv("EXSIEM_CH_TEST_DSN")
	if dsn == "" {
		t.Skip("EXSIEM_CH_TEST_DSN not set — skipping the live ClickHouse test")
	}
	w, err := NewBatchWriter(dsn, "default", "", "exsiem", flushSize, 200, 2)
	if err != nil {
		t.Fatalf("NewBatchWriter: %v", err)
	}
	return w
}

func TestLiveInsertAckAndReadBack(t *testing.T) {
	w := liveWriter(t, 1000)
	defer w.Close()

	const n = 5000
	tenant := fmt.Sprintf("live-%d", time.Now().UnixNano())
	rows := makeRows(n)
	for i := range rows {
		rows[i].ID = fmt.Sprintf("%s-%06d", tenant, i)
		rows[i].TenantID = tenant
		rows[i].Timestamp = time.Now().UTC().Add(-time.Duration(i) * time.Millisecond)
		rows[i].CustomFields = map[string]string{"seq": fmt.Sprintf("%d", i), "kind": "live-test"}
	}

	var acked atomic.Int64
	for _, r := range rows {
		w.WriteAcked(r, func() { acked.Add(1) })
	}
	w.Flush()
	deadline := time.Now().Add(60 * time.Second)
	for acked.Load() < n && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		w.Flush()
	}
	if got := acked.Load(); got != n {
		t.Fatalf("%d of %d rows were acknowledged as durable within 60 s (stats: %v)", got, n, w.Stats())
	}
	if st := w.Stats(); st["dropped"] != 0 || st["inserted"] < n {
		t.Fatalf("the writer reports dropped=%d inserted=%d for %d rows", st["dropped"], st["inserted"], n)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var count, distinct uint64
	if err := w.conn.QueryRow(ctx, "SELECT count(), uniqExact(id) FROM security_logs WHERE tenant_id = ?", tenant).Scan(&count, &distinct); err != nil {
		t.Fatalf("reading the rows back: %v", err)
	}
	if count != n || distinct != n {
		t.Fatalf("ClickHouse holds %d rows (%d distinct ids) for this run; %d were acknowledged", count, distinct, n)
	}

	// One row, field by field: what was written is what is there.
	want := rows[1234]
	var (
		message, sourceIP, destIP, protocol, action, user, hostname, rawLine, parser string
		port                                                                         uint16
		seq                                                                          string
	)
	if err := w.conn.QueryRow(ctx,
		"SELECT message, source_ip, dest_ip, port, protocol, action, user, hostname, raw_line, parser_used, custom_fields['seq'] FROM security_logs WHERE tenant_id = ? AND id = ?",
		tenant, want.ID,
	).Scan(&message, &sourceIP, &destIP, &port, &protocol, &action, &user, &hostname, &rawLine, &parser, &seq); err != nil {
		t.Fatalf("reading row %s back: %v", want.ID, err)
	}
	if message != want.Message || sourceIP != want.SourceIP || destIP != want.DestIP || port != want.Port ||
		protocol != want.Protocol || action != want.Action || user != want.User || hostname != want.Hostname ||
		rawLine != want.RawLine || parser != want.ParserUsed || seq != "1234" {
		t.Fatalf("row %s came back different from what was written:\n got message=%q src=%q dst=%q port=%d proto=%q action=%q user=%q host=%q parser=%q seq=%q\nwant message=%q src=%q dst=%q port=%d proto=%q action=%q user=%q host=%q parser=%q seq=%q",
			want.ID, message, sourceIP, destIP, port, protocol, action, user, hostname, parser, seq,
			want.Message, want.SourceIP, want.DestIP, want.Port, want.Protocol, want.Action, want.User, want.Hostname, want.ParserUsed, "1234")
	}
}

// A row that only reaches ClickHouse through the size-triggered flush (no
// explicit Flush call) is stored too: the path the processor actually runs.
func TestLiveSizeTriggeredFlush(t *testing.T) {
	w := liveWriter(t, 500)
	defer w.Close()

	tenant := fmt.Sprintf("live-size-%d", time.Now().UnixNano())
	rows := makeRows(1500)
	for i := range rows {
		rows[i].ID = fmt.Sprintf("%s-%06d", tenant, i)
		rows[i].TenantID = tenant
	}
	w.WriteBatch(rows)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var count uint64
	for {
		if err := w.conn.QueryRow(ctx, "SELECT count() FROM security_logs WHERE tenant_id = ?", tenant).Scan(&count); err != nil {
			t.Fatalf("reading the rows back: %v", err)
		}
		if count == 1500 || ctx.Err() != nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if count != 1500 {
		t.Fatalf("ClickHouse holds %d of the 1500 rows written without an explicit Flush (stats: %v)", count, w.Stats())
	}
}
