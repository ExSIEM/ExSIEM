package writer

// ExSIEM — release regression test (2.1402.0 audit AGT-08, AGT-09, AGT-11, AGT-17).

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func countingAcks(n int, c *atomic.Int64) []Ack {
	acks := make([]Ack, n)
	for i := range acks {
		acks[i] = func() { c.Add(1) }
	}
	return acks
}

// A row is acked (its Kafka offset may be committed) only once it is durable:
// inserted, or fsynced to the spool. A dropped batch acks nothing.
func TestAcksOnlyDurableRows(t *testing.T) {
	rows := []LogRow{{ID: "a", TenantID: "t"}, {ID: "b", TenantID: "t"}}

	var ok atomic.Int64
	w := &BatchWriter{}
	w.insertFn = func([]LogRow) error { return nil }
	w.inflight.Add(2)
	w.insertRows(rows, countingAcks(2, &ok))
	if ok.Load() != 2 {
		t.Fatalf("inserted rows acked %d times, want 2", ok.Load())
	}

	dir := t.TempDir()
	var spooled atomic.Int64
	w = &BatchWriter{spoolDir: dir, spoolMaxB: 1 << 20}
	w.insertFn = func([]LogRow) error { return errors.New("clickhouse down") }
	w.inflight.Add(2)
	w.insertRows(rows, []Ack{
		func() {
			// The ack runs after the spool file is on disk, never before.
			if entries, _ := os.ReadDir(dir); len(entries) != 1 {
				t.Errorf("ack ran before the spool file existed (%d entries)", len(entries))
			}
			spooled.Add(1)
		},
		func() { spooled.Add(1) },
	})
	if spooled.Load() != 2 {
		t.Fatalf("spooled rows acked %d times, want 2", spooled.Load())
	}

	var dropped atomic.Int64
	w = &BatchWriter{} // no spool
	w.insertFn = func([]LogRow) error { return errors.New("clickhouse down") }
	w.inflight.Add(2)
	w.insertRows(rows, countingAcks(2, &dropped))
	if dropped.Load() != 0 {
		t.Fatalf("a DROPPED batch was acked %d times: its offsets would be committed and the rows lost", dropped.Load())
	}
	if w.Stats()["unacked"] != 2 || w.Stats()["dropped"] != 2 {
		t.Fatalf("drop accounting: %v", w.Stats())
	}
}

// Acks travel with the batch through WriteAcked → Flush → flusher.
func TestWriteAckedCarriesAcksToTheFlusher(t *testing.T) {
	w, _ := newTestWriter(2, 60_000)
	var acked atomic.Int64
	w.WriteAcked(LogRow{ID: "1"}, func() { acked.Add(1) })
	w.WriteAcked(LogRow{ID: "2"}, func() { acked.Add(1) })
	w.Close()
	if acked.Load() != 2 {
		t.Fatalf("acked %d of 2 rows after Close drained the writer", acked.Load())
	}
}

// AGT-17: the moment rows start waiting is recorded, so a first insert that
// never completes can be seen as a stall.
func TestPendingSinceIsRecordedBeforeAnyFlush(t *testing.T) {
	w := &BatchWriter{flushSize: 1000, batch: make([]LogRow, 0, 10)}
	w.stopTimer = true
	w.Write(LogRow{ID: "x"})
	st := w.Stats()
	if st["inflight"] != 1 || st["last_flush_unix"] != 0 || st["pending_since_unix"] <= 0 {
		t.Fatalf("want inflight=1, last_flush_unix=0, pending_since_unix>0; got %v", st)
	}
}

// AGT-09: a spool directory that cannot be created or written is reported, so
// NewBatchWriter refuses to start instead of silently running without it.
func TestCheckSpoolDir(t *testing.T) {
	good := filepath.Join(t.TempDir(), "spool")
	if err := CheckSpoolDir(good); err != nil {
		t.Fatalf("a writable dir was refused: %v", err)
	}
	if entries, _ := os.ReadDir(good); len(entries) != 0 {
		t.Fatalf("the probe file was left behind: %v", entries)
	}
	file := filepath.Join(t.TempDir(), "plain-file")
	os.WriteFile(file, []byte("x"), 0o600)
	if err := CheckSpoolDir(filepath.Join(file, "spool")); err == nil {
		t.Fatal("a spool dir under a regular file was accepted")
	}
}

// AGT-11: the DSN as logged never carries userinfo.
func TestRedactDSN(t *testing.T) {
	for dsn, want := range map[string]string{
		"clickhouse://default:s3cr3t@ch:9000/exsiem":      "clickhouse://***@ch:9000/exsiem",
		"clickhouse://u:p@ss@word@ch:9440/db?secure=true": "clickhouse://***@ch:9440/db?…",
		"clickhouse://ch:9000":                            "clickhouse://ch:9000",
		"clickhouse://ch:9000/db?password=leak":           "clickhouse://ch:9000/db?…",
	} {
		got := RedactDSN(dsn)
		if got != want {
			t.Errorf("RedactDSN(%q)=%q want %q", dsn, got, want)
		}
		if strings.Contains(got, "s3cr3t") || strings.Contains(got, "word") || strings.Contains(got, "leak") {
			t.Errorf("RedactDSN(%q) leaks a secret: %q", dsn, got)
		}
	}
}
